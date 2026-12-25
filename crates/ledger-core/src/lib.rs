//! Pure deterministic state machine and swarm board for `verus-harness`.

mod dag;
mod state;
#[cfg(test)]
mod tests;

use ledger_proto::{
    agent_uuid_from_pubkey, block_hash, verify_block_signature, Block, FileHash, Hash32, PubKey32,
    Tx,
};

pub use state::{
    BoardEntry, LedgerState, RegisteredAgent, RejectReason, TaskState, TaskStatus, WorkflowPhase,
    MAX_LEASE_DURATION_NS,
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
            state.phase = WorkflowPhase::AwaitingDagConfirm;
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
        }

        Tx::ProofVerified {
            task_id,
            git_commit_hash,
            artifact_hash: _,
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
                task_mut.status = TaskStatus::Completed;
                task_mut.locked_by = None;
                task_mut.lease_until_ns = None;
                task_mut.pending_base_commit = None;
                task_mut.pending_commit = None;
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
            require_optional_signer(signer, state.external_auditor_pubkey)?;

            state.last_test_report_hash = Some(*test_report_hash);
            state.phase = WorkflowPhase::AwaitingSeal;
        }

        Tx::WorkRejected {
            test_report_hash,
            reopen_tasks,
        } => {
            require_phase(state.phase, WorkflowPhase::AwaitingExternalVerification)?;
            require_optional_signer(signer, state.external_auditor_pubkey)?;

            let updated_tasks = plan_work_reopen(&state.tasks, reopen_tasks)?;
            state.tasks = updated_tasks;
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

fn require_coordinator_or_human(actual: PubKey32, state: &LedgerState) -> Result<(), RejectReason> {
    if actual == state.human_root_pubkey || state.coordinator_pubkey == Some(actual) {
        Ok(())
    } else {
        Err(RejectReason::UnauthorizedSigner)
    }
}
