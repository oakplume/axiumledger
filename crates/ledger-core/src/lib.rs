//! Pure deterministic state machine and swarm board for `verus-harness`.

mod dag;
mod pregate;
mod state;
#[cfg(test)]
mod tests;

use ledger_proto::{
    agent_uuid_from_pubkey, block_hash, verify_block_signature, Block, FileHash, Hash32,
    OracleMetrics, PubKey32, Tx,
};

pub use pregate::{
    compute_module_spec_hash, render_executive_summary, validate_pregate_bundle,
    PregateValidationReport,
};

pub use state::{
    ActionAuditEntry, BoardEntry, LedgerState, PolicyDenialEntry, ProposalRecord, ProposalStatus,
    RegisteredAgent, RejectReason, TaskState, TaskStatus, WorkflowPhase, MAX_LEASE_DURATION_NS,
};

use dag::{build_initial_dag, plan_task_split, plan_work_reopen, recompute_ready_statuses};

/// Returns the protocol version supported by `ledger-core`.
pub const fn supported_protocol_version() -> u32 {
    ledger_proto::PROTOCOL_VERSION
}

/// Computes a deterministic BLAKE3 digest over sorted `(path, blake3)` pairs of a spec manifest.
pub fn compute_blueprint_manifest_hash(manifest: &[FileHash]) -> Hash32 {
    let mut entries: Vec<(&str, &Hash32)> = manifest
        .iter()
        .map(|entry| (entry.path.as_str(), &entry.blake3))
        .collect();
    entries.sort_unstable_by(|(path_a, hash_a), (path_b, hash_b)| {
        path_a.cmp(path_b).then_with(|| hash_a.cmp(hash_b))
    });

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"verus-harness:blueprint-manifest:v1");
    hasher.update(&(entries.len() as u64).to_le_bytes());
    for (path, file_hash) in entries {
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update(file_hash);
    }
    *hasher.finalize().as_bytes()
}

/// Atomically validates and applies `block` to `state`.
///
/// All cryptographic, structural, phase, authorization, and DAG invariants are
/// checked before mutating `state`; a rejected block leaves `state` unchanged.
pub fn apply_block(state: &mut LedgerState, block: &Block) -> Result<(), RejectReason> {
    if state.phase == WorkflowPhase::Sealed {
        return Err(RejectReason::LedgerSealed);
    }

    verify_block_signature(block).map_err(|err| RejectReason::InvalidSignature(err.to_string()))?;

    let next_tip_hash =
        block_hash(block).map_err(|err| RejectReason::InvalidSignature(err.to_string()))?;

    if block.header.height != state.height {
        return Err(RejectReason::HeightMismatch {
            expected: state.height,
            actual: block.header.height,
        });
    }

    if block.header.prev_hash != state.tip_hash {
        return Err(RejectReason::PrevHashMismatch);
    }

    let signer = block.header.signer_pubkey;

    match &block.tx {
        Tx::IntentSubmitted {
            instructions_hash,
            external_auditor_pubkey,
            oracle_pubkey,
            coordinator_pubkey,
        } => {
            if !matches!(
                state.phase,
                WorkflowPhase::Uninitialized | WorkflowPhase::AwaitingBlueprintRevision
            ) {
                return Err(RejectReason::InvalidPhase {
                    expected: WorkflowPhase::Uninitialized,
                    actual: state.phase,
                });
            }
            require_signer(signer, state.human_root_pubkey)?;

            state.instructions_hash = Some(*instructions_hash);
            state.external_auditor_pubkey = Some(*external_auditor_pubkey);
            state.oracle_pubkey = Some(*oracle_pubkey);
            state.coordinator_pubkey = Some(*coordinator_pubkey);
            state.phase = WorkflowPhase::AwaitingBlueprintAudit;
        }

        Tx::BlueprintValidated {
            draft_spec_manifest_hash,
            audit_report_hash,
        } => {
            require_phase(state.phase, WorkflowPhase::AwaitingBlueprintAudit)?;
            require_optional_signer(signer, state.external_auditor_pubkey)?;

            state.audited_spec_manifest_hash = Some(*draft_spec_manifest_hash);
            state.last_audit_report_hash = Some(*audit_report_hash);
            state.phase = WorkflowPhase::AwaitingBlueprintConfirm;
        }

        Tx::BlueprintRejected { audit_report_hash } => {
            require_phase(state.phase, WorkflowPhase::AwaitingBlueprintAudit)?;
            require_optional_signer(signer, state.external_auditor_pubkey)?;

            state.audited_spec_manifest_hash = None;
            state.last_audit_report_hash = Some(*audit_report_hash);
            state.phase = WorkflowPhase::AwaitingBlueprintRevision;
        }

        Tx::BlueprintConfirmed {
            frozen_spec_manifest,
        } => {
            require_phase(state.phase, WorkflowPhase::AwaitingBlueprintConfirm)?;
            require_signer(signer, state.human_root_pubkey)?;

            let manifest_hash = compute_blueprint_manifest_hash(frozen_spec_manifest);
            if state.audited_spec_manifest_hash != Some(manifest_hash) {
                return Err(RejectReason::BlueprintManifestMismatch);
            }
            state.blueprint_manifest_hash = Some(manifest_hash);
            state.frozen_spec_manifest = frozen_spec_manifest.clone();
            if state.tasks.is_empty() {
                state.phase = WorkflowPhase::AwaitingDagConfirm;
            } else if state
                .tasks
                .values()
                .all(|t| matches!(t.status, TaskStatus::Completed | TaskStatus::Split))
            {
                state.phase = WorkflowPhase::AwaitingExternalVerification;
            } else {
                state.phase = WorkflowPhase::AutonomousExecution;
            }
        }

        Tx::DagConfirmed { tasks } => {
            require_phase(state.phase, WorkflowPhase::AwaitingDagConfirm)?;
            require_signer(signer, state.human_root_pubkey)?;

            let built_tasks = build_initial_dag(tasks)?;
            state.tasks = built_tasks;
            state.phase = WorkflowPhase::AutonomousExecution;
        }

        Tx::AgentRegister {
            worker_pubkey,
            role,
            model_tier,
        } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;
            require_coordinator_or_human(signer, state)?;

            let uuid = agent_uuid_from_pubkey(worker_pubkey);
            state.registered_agents.insert(
                uuid,
                RegisteredAgent {
                    pubkey: *worker_pubkey,
                    uuid,
                    role: *role,
                    model_tier: model_tier.clone(),
                },
            );
        }

        Tx::LockClaim {
            task_id,
            lease_until_ns,
        } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;

            if *lease_until_ns <= block.header.timestamp_ns {
                return Err(RejectReason::InvalidLease {
                    lease_until_ns: *lease_until_ns,
                    block_timestamp_ns: block.header.timestamp_ns,
                });
            }

            let duration_ns = lease_until_ns.saturating_sub(block.header.timestamp_ns);
            if duration_ns > MAX_LEASE_DURATION_NS {
                return Err(RejectReason::LeaseDurationExceedsMax {
                    duration_ns,
                    max_duration_ns: MAX_LEASE_DURATION_NS,
                });
            }

            let task = state
                .tasks
                .get(task_id)
                .ok_or_else(|| RejectReason::UnknownTask(task_id.clone()))?;

            let deps_complete = task.depends_on.iter().all(|dep| {
                state
                    .tasks
                    .get(dep)
                    .is_some_and(|dep_task| dep_task.status == TaskStatus::Completed)
            });
            if !deps_complete {
                return Err(RejectReason::DependenciesIncomplete(task_id.clone()));
            }

            if task.status != TaskStatus::Ready {
                return Err(RejectReason::InvalidTaskStatus {
                    task_id: task_id.clone(),
                    expected: TaskStatus::Ready,
                    actual: task.status,
                });
            }

            if let Some(task_mut) = state.tasks.get_mut(task_id) {
                task_mut.status = TaskStatus::Locked;
                task_mut.locked_by = Some(block.header.signer_uuid);
                task_mut.lease_until_ns = Some(*lease_until_ns);
            }
        }

        Tx::BoardPost {
            task_id,
            kind,
            payload_hash,
        } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;

            let is_registered = state
                .registered_agents
                .get(&block.header.signer_uuid)
                .is_some_and(|agent| agent.pubkey == signer);
            let is_privileged = signer == state.human_root_pubkey
                || state.coordinator_pubkey == Some(signer)
                || state.oracle_pubkey == Some(signer);

            if !is_registered && !is_privileged {
                return Err(RejectReason::UnauthorizedSigner);
            }

            if !state.tasks.contains_key(task_id) {
                return Err(RejectReason::UnknownTask(task_id.clone()));
            }

            state.swarm_board.push(BoardEntry {
                height: block.header.height,
                timestamp_ns: block.header.timestamp_ns,
                signer_uuid: block.header.signer_uuid,
                task_id: task_id.clone(),
                kind: *kind,
                payload_hash: *payload_hash,
            });
        }

        Tx::TaskSplit {
            parent_task_id,
            subtasks,
        } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;
            require_optional_signer(signer, state.coordinator_pubkey)?;

            let updated_tasks = plan_task_split(&state.tasks, parent_task_id, subtasks)?;
            state.tasks = updated_tasks;
        }

        Tx::ProofCandidate {
            task_id,
            base_commit_hash,
            git_commit_hash,
        } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;

            let task = state
                .tasks
                .get(task_id)
                .ok_or_else(|| RejectReason::UnknownTask(task_id.clone()))?;

            if task.status != TaskStatus::Locked {
                return Err(RejectReason::InvalidTaskStatus {
                    task_id: task_id.clone(),
                    expected: TaskStatus::Locked,
                    actual: task.status,
                });
            }

            if task.locked_by != Some(block.header.signer_uuid) {
                return Err(RejectReason::LockOwnerMismatch(task_id.clone()));
            }

            if let Some(task_mut) = state.tasks.get_mut(task_id) {
                task_mut.status = TaskStatus::PendingVerification;
                task_mut.pending_base_commit = Some(base_commit_hash.clone());
                task_mut.pending_commit = Some(git_commit_hash.clone());
            }
            if !state.candidate_submitter_pubkeys.contains(&signer) {
                state.candidate_submitter_pubkeys.push(signer);
            }
        }

        Tx::ProofVerified {
            task_id,
            git_commit_hash,
            artifact_hash: _,
        } => {
            apply_proof_verified(state, signer, task_id, git_commit_hash, None)?;
        }

        Tx::ProofVerifiedWithMetrics {
            task_id,
            git_commit_hash,
            artifact_hash: _,
            metrics,
        } => {
            apply_proof_verified(state, signer, task_id, git_commit_hash, Some(metrics))?;
        }

        Tx::ProofRejected {
            task_id,
            git_commit_hash,
            error_log_hash: _,
        } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;
            require_optional_signer(signer, state.oracle_pubkey)?;

            let task = state
                .tasks
                .get(task_id)
                .ok_or_else(|| RejectReason::UnknownTask(task_id.clone()))?;

            if task.status != TaskStatus::PendingVerification {
                return Err(RejectReason::InvalidTaskStatus {
                    task_id: task_id.clone(),
                    expected: TaskStatus::PendingVerification,
                    actual: task.status,
                });
            }

            let expected_commit = task.pending_commit.as_deref().unwrap_or("");
            if expected_commit != git_commit_hash.as_str() {
                return Err(RejectReason::CommitHashMismatch {
                    task_id: task_id.clone(),
                    expected: expected_commit.to_string(),
                    actual: git_commit_hash.clone(),
                });
            }

            if let Some(task_mut) = state.tasks.get_mut(task_id) {
                task_mut.retry_count = task_mut.retry_count.saturating_add(1);
                task_mut.status = TaskStatus::Ready;
                task_mut.locked_by = None;
                task_mut.lease_until_ns = None;
                task_mut.pending_base_commit = None;
                task_mut.pending_commit = None;
            }
        }

        Tx::LeaseExpire { task_id } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;
            require_coordinator_or_human(signer, state)?;

            let task = state
                .tasks
                .get(task_id)
                .ok_or_else(|| RejectReason::UnknownTask(task_id.clone()))?;

            if !matches!(
                task.status,
                TaskStatus::Locked | TaskStatus::PendingVerification
            ) {
                return Err(RejectReason::TaskNotLocked {
                    task_id: task_id.clone(),
                    actual: task.status,
                });
            }

            let lease_expired = task
                .lease_until_ns
                .is_some_and(|lease_until| block.header.timestamp_ns > lease_until);
            if !lease_expired {
                return Err(RejectReason::LeaseNotExpired {
                    task_id: task_id.clone(),
                });
            }

            if let Some(task_mut) = state.tasks.get_mut(task_id) {
                task_mut.status = TaskStatus::Ready;
                task_mut.locked_by = None;
                task_mut.lease_until_ns = None;
                task_mut.pending_base_commit = None;
                task_mut.pending_commit = None;
            }
        }

        Tx::WorkVerified {
            final_commit_hash: _,
            test_report_hash,
        } => {
            require_phase(state.phase, WorkflowPhase::AwaitingExternalVerification)?;
            require_authorized_auditor(signer, state)?;
            if state.candidate_submitter_pubkeys.contains(&signer) {
                return Err(RejectReason::SeparationOfDutiesViolation);
            }
            if state.work_verified_signers.contains(&signer) {
                return Err(RejectReason::DuplicateAuditorApproval);
            }

            state.work_verified_signers.push(signer);
            state.last_test_report_hash = Some(*test_report_hash);
            let required = usize::from(state.required_auditor_approvals.max(1));
            if state.work_verified_signers.len() >= required {
                state.phase = WorkflowPhase::AwaitingSeal;
            }
        }

        Tx::WorkRejected {
            test_report_hash,
            reopen_tasks,
        } => {
            require_phase(state.phase, WorkflowPhase::AwaitingExternalVerification)?;
            require_authorized_auditor(signer, state)?;

            let updated_tasks = plan_work_reopen(&state.tasks, reopen_tasks)?;
            state.tasks = updated_tasks;
            state.work_verified_signers.clear();
            state.last_test_report_hash = Some(*test_report_hash);
            state.phase = WorkflowPhase::AutonomousExecution;
        }

        Tx::BlueprintSealed { final_tip_hash } => {
            require_phase(state.phase, WorkflowPhase::AwaitingSeal)?;
            require_signer(signer, state.human_root_pubkey)?;

            if *final_tip_hash != state.tip_hash {
                return Err(RejectReason::FinalTipHashMismatch);
            }

            state.phase = WorkflowPhase::Sealed;
        }

        Tx::IntentUpdated { instructions_hash } => {
            if matches!(
                state.phase,
                WorkflowPhase::Uninitialized | WorkflowPhase::AwaitingSeal
            ) {
                return Err(RejectReason::InvalidPhase {
                    expected: WorkflowPhase::AutonomousExecution,
                    actual: state.phase,
                });
            }
            require_signer(signer, state.human_root_pubkey)?;
            state.instructions_hash = Some(*instructions_hash);
        }

        Tx::BlueprintRevisionRequested { reason_hash } => {
            if !matches!(
                state.phase,
                WorkflowPhase::AutonomousExecution | WorkflowPhase::AwaitingExternalVerification
            ) {
                return Err(RejectReason::InvalidPhase {
                    expected: WorkflowPhase::AutonomousExecution,
                    actual: state.phase,
                });
            }
            require_signer(signer, state.human_root_pubkey)?;
            state.audited_spec_manifest_hash = None;
            state.work_verified_signers.clear();
            state.last_audit_report_hash = Some(*reason_hash);
            state.phase = WorkflowPhase::AwaitingBlueprintAudit;
        }

        Tx::DagAmended { tasks } => {
            require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;
            require_coordinator_or_human(signer, state)?;

            for existing in state.tasks.values() {
                if matches!(
                    existing.status,
                    TaskStatus::Locked | TaskStatus::PendingVerification
                ) {
                    return Err(RejectReason::CannotAmendLockedTask(existing.id.clone()));
                }
            }

            let mut amended = build_initial_dag(tasks)?;
            for (id, prev) in &state.tasks {
                if prev.status == TaskStatus::Completed {
                    if let Some(node) = amended.get_mut(id) {
                        node.status = TaskStatus::Completed;
                    }
                }
            }
            recompute_ready_statuses(&mut amended);
            state.tasks = amended;
            if state
                .tasks
                .values()
                .all(|t| matches!(t.status, TaskStatus::Completed | TaskStatus::Split))
            {
                state.phase = WorkflowPhase::AwaitingExternalVerification;
            }
        }

        Tx::OrgPolicySet {
            required_auditor_approvals,
            additional_auditor_pubkeys,
            protected_paths,
        } => {
            if state.phase == WorkflowPhase::Uninitialized {
                return Err(RejectReason::InvalidPhase {
                    expected: WorkflowPhase::AwaitingBlueprintAudit,
                    actual: state.phase,
                });
            }
            require_signer(signer, state.human_root_pubkey)?;
            let total_auditors = 1usize.saturating_add(additional_auditor_pubkeys.len());
            if *required_auditor_approvals == 0
                || usize::from(*required_auditor_approvals) > total_auditors
            {
                return Err(RejectReason::InvalidOrgPolicy(format!(
                    "required_auditor_approvals ({}) must be in 1..={total_auditors}",
                    required_auditor_approvals
                )));
            }
            state.required_auditor_approvals = *required_auditor_approvals;
            state.additional_auditor_pubkeys = additional_auditor_pubkeys.clone();
            state.protected_paths = protected_paths.clone();
        }

        Tx::AgentProfileRegistered { manifest } => {
            require_coordinator_or_human(signer, state)?;
            if manifest.max_steps == 0 {
                return Err(RejectReason::InvalidPolicyManifest(
                    "max_steps must be greater than 0".to_string(),
                ));
            }
            let uuid = agent_uuid_from_pubkey(&manifest.agent_pubkey);
            state.agent_profiles.insert(uuid, manifest.clone());
        }

        Tx::ProposalSubmitted {
            proposal_id,
            kind,
            summary,
            payload_hash,
        } => {
            let trimmed_id = proposal_id.trim();
            if trimmed_id.is_empty() || summary.trim().is_empty() {
                return Err(RejectReason::InvalidPolicyManifest(
                    "proposal_id and summary must not be empty".to_string(),
                ));
            }
            if state.proposals.contains_key(trimmed_id) {
                return Err(RejectReason::DuplicateProposal(trimmed_id.to_string()));
            }
            let signer_uuid = block.header.signer_uuid;
            let authorized_proposer = signer == state.human_root_pubkey
                || state.coordinator_pubkey == Some(signer)
                || state.agent_profiles.contains_key(&signer_uuid);
            if !authorized_proposer {
                return Err(RejectReason::UnregisteredAgentProfile);
            }
            state.proposals.insert(
                trimmed_id.to_string(),
                ProposalRecord {
                    proposal_id: trimmed_id.to_string(),
                    kind: *kind,
                    summary: summary.clone(),
                    payload_hash: *payload_hash,
                    proposer_pubkey: signer,
                    proposer_uuid: signer_uuid,
                    submitted_height: block.header.height,
                    status: ProposalStatus::Pending,
                    decided_by: None,
                    decision_note_hash: None,
                },
            );
        }

        Tx::ProposalDecided {
            proposal_id,
            decision,
            note_hash,
        } => {
            let is_human_or_auditor = signer == state.human_root_pubkey
                || require_authorized_auditor(signer, state).is_ok();
            if !is_human_or_auditor {
                return Err(RejectReason::UnauthorizedSigner);
            }
            let proposal = state
                .proposals
                .get_mut(proposal_id)
                .ok_or_else(|| RejectReason::UnknownProposal(proposal_id.clone()))?;
            if proposal.status != ProposalStatus::Pending {
                return Err(RejectReason::ProposalAlreadyDecided(proposal_id.clone()));
            }
            if proposal.proposer_pubkey == signer && signer != state.human_root_pubkey {
                return Err(RejectReason::SeparationOfDutiesViolation);
            }
            proposal.status = (*decision).into();
            proposal.decided_by = Some(signer);
            proposal.decision_note_hash = Some(*note_hash);
        }

        Tx::ActionAudit {
            profile,
            action,
            context_hash,
            input_hash,
            output_hash,
        } => {
            if action.trim().is_empty() {
                return Err(RejectReason::InvalidPolicyManifest(
                    "action must not be empty".to_string(),
                ));
            }
            let signer_uuid = block.header.signer_uuid;
            if let Some(manifest) = state.agent_profiles.get(&signer_uuid) {
                if manifest.profile != *profile {
                    return Err(RejectReason::ProfileMismatch {
                        expected: manifest.profile,
                        actual: *profile,
                    });
                }
            } else if signer != state.human_root_pubkey && state.coordinator_pubkey != Some(signer)
            {
                return Err(RejectReason::UnregisteredAgentProfile);
            }
            state.action_audits.push(ActionAuditEntry {
                height: block.header.height,
                timestamp_ns: block.header.timestamp_ns,
                signer_uuid,
                profile: *profile,
                action: action.clone(),
                context_hash: *context_hash,
                input_hash: *input_hash,
                output_hash: *output_hash,
            });
        }

        Tx::PolicyDenied {
            profile,
            action,
            reason,
            input_hash,
        } => {
            let authorized = signer == state.human_root_pubkey
                || state.coordinator_pubkey == Some(signer)
                || state.oracle_pubkey == Some(signer);
            if !authorized {
                return Err(RejectReason::UnauthorizedSigner);
            }
            state.policy_denials.push(PolicyDenialEntry {
                height: block.header.height,
                timestamp_ns: block.header.timestamp_ns,
                signer_uuid: block.header.signer_uuid,
                profile: *profile,
                action: action.clone(),
                reason: reason.clone(),
                input_hash: *input_hash,
            });
        }
    }

    if state.height == 0 {
        state.genesis_block_hash = Some(next_tip_hash);
    }
    state.height = state.height.saturating_add(1);
    state.tip_hash = next_tip_hash;
    Ok(())
}

fn require_phase(actual: WorkflowPhase, expected: WorkflowPhase) -> Result<(), RejectReason> {
    if actual == expected {
        Ok(())
    } else {
        Err(RejectReason::InvalidPhase { expected, actual })
    }
}

fn require_signer(actual: PubKey32, expected: PubKey32) -> Result<(), RejectReason> {
    if actual == expected {
        Ok(())
    } else {
        Err(RejectReason::UnauthorizedSigner)
    }
}

fn require_optional_signer(
    actual: PubKey32,
    expected: Option<PubKey32>,
) -> Result<(), RejectReason> {
    if expected == Some(actual) {
        Ok(())
    } else {
        Err(RejectReason::UnauthorizedSigner)
    }
}

fn require_authorized_auditor(actual: PubKey32, state: &LedgerState) -> Result<(), RejectReason> {
    if state.external_auditor_pubkey == Some(actual)
        || state.additional_auditor_pubkeys.contains(&actual)
    {
        Ok(())
    } else {
        Err(RejectReason::UnauthorizedSigner)
    }
}

fn require_coordinator_or_human(actual: PubKey32, state: &LedgerState) -> Result<(), RejectReason> {
    if actual == state.human_root_pubkey || state.coordinator_pubkey == Some(actual) {
        Ok(())
    } else {
        Err(RejectReason::UnauthorizedSigner)
    }
}

fn apply_proof_verified(
    state: &mut LedgerState,
    signer: PubKey32,
    task_id: &str,
    git_commit_hash: &str,
    metrics: Option<&OracleMetrics>,
) -> Result<(), RejectReason> {
    require_phase(state.phase, WorkflowPhase::AutonomousExecution)?;
    require_optional_signer(signer, state.oracle_pubkey)?;

    let task = state
        .tasks
        .get(task_id)
        .ok_or_else(|| RejectReason::UnknownTask(task_id.to_string()))?;

    if task.status != TaskStatus::PendingVerification {
        return Err(RejectReason::InvalidTaskStatus {
            task_id: task_id.to_string(),
            expected: TaskStatus::PendingVerification,
            actual: task.status,
        });
    }

    let expected_commit = task.pending_commit.as_deref().unwrap_or("");
    if expected_commit != git_commit_hash {
        return Err(RejectReason::CommitHashMismatch {
            task_id: task_id.to_string(),
            expected: expected_commit.to_string(),
            actual: git_commit_hash.to_string(),
        });
    }

    if let Some(task_mut) = state.tasks.get_mut(task_id) {
        task_mut.status = TaskStatus::Completed;
        task_mut.locked_by = None;
        task_mut.lease_until_ns = None;
        task_mut.pending_base_commit = None;
        task_mut.pending_commit = None;
    }

    if let Some(recorded) = metrics {
        state.proof_metrics.insert(
            (task_id.to_string(), git_commit_hash.to_string()),
            recorded.clone(),
        );
    }

    recompute_ready_statuses(&mut state.tasks);

    let all_completed = state
        .tasks
        .values()
        .filter(|t| t.status != TaskStatus::Split)
        .all(|t| t.status == TaskStatus::Completed);
    if all_completed {
        state.phase = WorkflowPhase::AwaitingExternalVerification;
    }
    Ok(())
}
