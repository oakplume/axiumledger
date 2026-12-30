//! Structured query engine, JSON state/block projections, SLSA evidence builder,
//! and Prometheus `/metrics` renderer for the distributed `ledgerd` Control Plane.

use std::collections::BTreeMap;

use ledger_core::{LedgerState, TaskStatus, WorkflowPhase};
use ledger_proto::{block_hash, Block, Tx};
use serde_json::{json, Value};

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns the canonical variant name of a [`Tx`].
pub fn tx_kind_name(tx: &Tx) -> &'static str {
    match tx {
        Tx::IntentSubmitted { .. } => "IntentSubmitted",
        Tx::BlueprintValidated { .. } => "BlueprintValidated",
        Tx::BlueprintRejected { .. } => "BlueprintRejected",
        Tx::BlueprintConfirmed { .. } => "BlueprintConfirmed",
        Tx::DagConfirmed { .. } => "DagConfirmed",
        Tx::WorkVerified { .. } => "WorkVerified",
        Tx::WorkRejected { .. } => "WorkRejected",
        Tx::BlueprintSealed { .. } => "BlueprintSealed",
        Tx::AgentRegister { .. } => "AgentRegister",
        Tx::LockClaim { .. } => "LockClaim",
        Tx::BoardPost { .. } => "BoardPost",
        Tx::TaskSplit { .. } => "TaskSplit",
        Tx::ProofCandidate { .. } => "ProofCandidate",
        Tx::ProofVerified { .. } => "ProofVerified",
        Tx::ProofVerifiedWithMetrics { .. } => "ProofVerifiedWithMetrics",
        Tx::ProofRejected { .. } => "ProofRejected",
        Tx::LeaseExpire { .. } => "LeaseExpire",
        Tx::IntentUpdated { .. } => "IntentUpdated",
        Tx::BlueprintRevisionRequested { .. } => "BlueprintRevisionRequested",
        Tx::DagAmended { .. } => "DagAmended",
        Tx::OrgPolicySet { .. } => "OrgPolicySet",
        Tx::AgentProfileRegistered { .. } => "AgentProfileRegistered",
        Tx::ProposalSubmitted { .. } => "ProposalSubmitted",
        Tx::ProposalDecided { .. } => "ProposalDecided",
        Tx::ActionAudit { .. } => "ActionAudit",
        Tx::PolicyDenied { .. } => "PolicyDenied",
    }
}

/// Extracts the task ID associated with a transaction, if any.
pub fn tx_task_id(tx: &Tx) -> Option<&str> {
    match tx {
        Tx::LockClaim { task_id, .. }
        | Tx::BoardPost { task_id, .. }
        | Tx::ProofCandidate { task_id, .. }
        | Tx::ProofVerified { task_id, .. }
        | Tx::ProofVerifiedWithMetrics { task_id, .. }
        | Tx::ProofRejected { task_id, .. }
        | Tx::LeaseExpire { task_id } => Some(task_id.as_str()),
        Tx::TaskSplit { parent_task_id, .. } => Some(parent_task_id.as_str()),
        _ => None,
    }
}

/// Extracts the git commit hash associated with a transaction, if any.
pub fn tx_commit_hash(tx: &Tx) -> Option<&str> {
    match tx {
        Tx::ProofCandidate {
            git_commit_hash, ..
        }
        | Tx::ProofVerified {
            git_commit_hash, ..
        }
        | Tx::ProofVerifiedWithMetrics {
            git_commit_hash, ..
        }
        | Tx::ProofRejected {
            git_commit_hash, ..
        } => Some(git_commit_hash.as_str()),
        Tx::WorkVerified {
            final_commit_hash, ..
        } => Some(final_commit_hash.as_str()),
        _ => None,
    }
}

/// Produces a concise human-readable summary for a transaction.
pub fn tx_summary(tx: &Tx) -> String {
    match tx {
        Tx::IntentSubmitted { .. } => "Gate 1: Intent submitted & role keys authorized".to_string(),
        Tx::BlueprintValidated { .. } => "Gate 2: Blueprint validated by auditor".to_string(),
        Tx::BlueprintRejected { .. } => "Gate 2: Blueprint rejected by auditor".to_string(),
        Tx::BlueprintConfirmed {
            frozen_spec_manifest,
        } => format!(
            "Gate 3: Blueprint frozen ({} files)",
            frozen_spec_manifest.len()
        ),
        Tx::DagConfirmed { tasks } => format!("Gate 4: DAG confirmed ({} tasks)", tasks.len()),
        Tx::WorkVerified {
            final_commit_hash, ..
        } => format!("Gate 5a: Work verified commit={final_commit_hash}"),
        Tx::WorkRejected { reopen_tasks, .. } => {
            format!("Gate 5a: Work rejected reopen={}", reopen_tasks.join(","))
        }
        Tx::BlueprintSealed { .. } => "Gate 5b: Ledger sealed".to_string(),
        Tx::AgentRegister {
            role, model_tier, ..
        } => format!("Agent registered role={role:?} tier={model_tier}"),
        Tx::LockClaim { task_id, .. } => format!("Lock claimed task={task_id}"),
        Tx::BoardPost { task_id, kind, .. } => format!("Board post task={task_id} kind={kind:?}"),
        Tx::TaskSplit {
            parent_task_id,
            subtasks,
        } => format!(
            "Task split parent={parent_task_id} into {} subtasks",
            subtasks.len()
        ),
        Tx::ProofCandidate {
            task_id,
            git_commit_hash,
            ..
        } => format!("Proof candidate task={task_id} commit={git_commit_hash}"),
        Tx::ProofVerified {
            task_id,
            git_commit_hash,
            ..
        } => format!("Proof verified task={task_id} commit={git_commit_hash}"),
        Tx::ProofVerifiedWithMetrics {
            task_id,
            git_commit_hash,
            metrics,
            ..
        } => format!(
            "Proof verified task={task_id} commit={git_commit_hash} cycles={} allocs={} wall_ms={}",
            metrics.cycles, metrics.allocations, metrics.wall_ms
        ),
        Tx::ProofRejected {
            task_id,
            git_commit_hash,
            ..
        } => format!("Proof rejected task={task_id} commit={git_commit_hash}"),
        Tx::LeaseExpire { task_id } => format!("Lease expired task={task_id}"),
        Tx::IntentUpdated { .. } => "Intent updated mid-run".to_string(),
        Tx::BlueprintRevisionRequested { .. } => "Blueprint revision requested".to_string(),
        Tx::DagAmended { tasks } => format!("DAG amended ({} tasks)", tasks.len()),
        Tx::OrgPolicySet {
            required_auditor_approvals,
            protected_paths,
            ..
        } => format!(
            "Org policy set required_auditors={required_auditor_approvals} protected_paths={}",
            protected_paths.len()
        ),
        Tx::AgentProfileRegistered { manifest } => format!(
            "Agent profile registered profile={:?} read_only={} policy={:?}",
            manifest.profile, manifest.read_only, manifest.approval_policy
        ),
        Tx::ProposalSubmitted {
            proposal_id,
            kind,
            summary,
            ..
        } => format!("Proposal submitted id={proposal_id} kind={kind:?} summary={summary}"),
        Tx::ProposalDecided {
            proposal_id,
            decision,
            ..
        } => format!("Proposal decided id={proposal_id} decision={decision:?}"),
        Tx::ActionAudit {
            profile, action, ..
        } => format!("Action audit profile={profile:?} action={action}"),
        Tx::PolicyDenied {
            profile,
            action,
            reason,
            ..
        } => format!("Policy denied profile={profile:?} action={action} reason={reason}"),
    }
}

/// Projects a [`Block`] into a structured JSON object for the Control Plane API and SSE stream.
pub fn block_to_json(block: &Block) -> Value {
    let hash_hex = block_hash(block)
        .map(|h| encode_hex(&h))
        .unwrap_or_else(|_| String::new());
    json!({
        "height": block.header.height,
        "timestamp_ns": block.header.timestamp_ns,
        "prev_hash": encode_hex(&block.header.prev_hash),
        "block_hash": hash_hex,
        "signer_uuid": encode_hex(&block.header.signer_uuid),
        "signer_pubkey": encode_hex(&block.header.signer_pubkey),
        "tx_kind": tx_kind_name(&block.tx),
        "task_id": tx_task_id(&block.tx),
        "commit": tx_commit_hash(&block.tx),
        "summary": tx_summary(&block.tx),
    })
}

/// Projects the full live [`LedgerState`] into JSON for the Grafana-style Control Plane UI.
pub fn state_to_json(state: &LedgerState, blocks: &[Block], now_ns: i64) -> Value {
    let mut status_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for label in [
        "Blocked",
        "Ready",
        "Locked",
        "PendingVerification",
        "Completed",
        "Split",
    ] {
        status_counts.insert(label, 0);
    }

    let mut verified_commits: BTreeMap<&str, &str> = BTreeMap::new();
    for blk in blocks {
        if let Tx::ProofVerified {
            task_id,
            git_commit_hash,
            ..
        }
        | Tx::ProofVerifiedWithMetrics {
            task_id,
            git_commit_hash,
            ..
        } = &blk.tx
        {
            verified_commits.insert(task_id.as_str(), git_commit_hash.as_str());
        }
    }

    let mut active_leases = 0usize;
    let mut expired_leases = 0usize;
    let mut tasks_json = Vec::with_capacity(state.tasks.len());

    for task in state.tasks.values() {
        let status_label = match task.status {
            TaskStatus::Blocked => "Blocked",
            TaskStatus::Ready => "Ready",
            TaskStatus::Locked => "Locked",
            TaskStatus::PendingVerification => "PendingVerification",
            TaskStatus::Completed => "Completed",
            TaskStatus::Split => "Split",
        };
        if let Some(slot) = status_counts.get_mut(status_label) {
            *slot += 1;
        }

        let (lease_remaining_secs, lease_expired) = match (task.status, task.lease_until_ns) {
            (TaskStatus::Locked, Some(until)) => {
                if now_ns > until {
                    expired_leases += 1;
                    (Some(0i64), true)
                } else {
                    active_leases += 1;
                    (Some((until - now_ns) / 1_000_000_000), false)
                }
            }
            _ => (None, false),
        };

        tasks_json.push(json!({
            "id": task.id,
            "target_module": task.target_module,
            "depends_on": task.depends_on,
            "status": status_label,
            "locked_by": task.locked_by.map(|u| encode_hex(&u)),
            "lease_until_ns": task.lease_until_ns,
            "lease_remaining_secs": lease_remaining_secs,
            "lease_expired": lease_expired,
            "pending_commit": task.pending_commit,
            "verified_commit": verified_commits.get(task.id.as_str()).copied(),
        }));
    }

    let mut tx_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut rejections = 0usize;
    for blk in blocks {
        let kind = tx_kind_name(&blk.tx);
        *tx_counts.entry(kind).or_insert(0) += 1;
        if matches!(
            blk.tx,
            Tx::ProofRejected { .. } | Tx::BlueprintRejected { .. } | Tx::WorkRejected { .. }
        ) {
            rejections += 1;
        }
    }

    let frozen_specs: Vec<Value> = state
        .frozen_spec_manifest
        .iter()
        .map(|f| {
            json!({
                "path": f.path,
                "blake3": encode_hex(&f.blake3),
            })
        })
        .collect();

    let board: Vec<Value> = state
        .swarm_board
        .iter()
        .rev()
        .take(50)
        .map(|entry| {
            json!({
                "block_height": entry.height,
                "task_id": entry.task_id,
                "kind": format!("{:?}", entry.kind),
                "author_uuid": encode_hex(&entry.signer_uuid),
                "payload_hash": encode_hex(&entry.payload_hash),
                "timestamp_ns": entry.timestamp_ns,
            })
        })
        .collect();

    json!({
        "phase": format!("{:?}", state.phase),
        "phase_index": phase_index(state.phase),
        "height": state.height,
        "tip_hash": encode_hex(&state.tip_hash),
        "genesis_block_hash": state.genesis_block_hash.map(|h| encode_hex(&h)),
        "blueprint_manifest_hash": state.blueprint_manifest_hash.map(|h| encode_hex(&h)),
        "policy": {
            "required_auditor_approvals": state.required_auditor_approvals,
            "current_auditor_approvals": state.work_verified_signers.len(),
            "additional_auditor_count": state.additional_auditor_pubkeys.len(),
            "protected_paths": state.protected_paths,
        },
        "metrics": {
            "total_blocks": blocks.len(),
            "total_tasks": state.tasks.len(),
            "task_status_counts": status_counts,
            "tx_counts": tx_counts,
            "rejections": rejections,
            "active_leases": active_leases,
            "expired_leases": expired_leases,
            "registered_agents": state.registered_agents.len(),
            "registered_profiles": state.agent_profiles.len(),
            "pending_proposals": state.pending_proposals().len(),
            "action_audits": state.action_audits.len(),
            "policy_denials": state.policy_denials.len(),
        },
        "tasks": tasks_json,
        "frozen_spec_manifest": frozen_specs,
        "swarm_board": board,
        "proposals": proposals_to_json(state),
        "agent_profiles": profiles_to_json(state),
    })
}

/// Projects all proposals (pending & decided) for the Control Plane Approval Queue API.
pub fn proposals_to_json(state: &LedgerState) -> Value {
    let items: Vec<Value> = state
        .proposals
        .values()
        .map(|p| {
            json!({
                "proposal_id": p.proposal_id,
                "kind": format!("{:?}", p.kind),
                "summary": p.summary,
                "payload_hash": encode_hex(&p.payload_hash),
                "proposer_uuid": encode_hex(&p.proposer_uuid),
                "submitted_height": p.submitted_height,
                "status": format!("{:?}", p.status),
                "decided_by": p.decided_by.map(|k| encode_hex(&k)),
            })
        })
        .collect();
    json!(items)
}

/// Projects all registered PAA spawn-policy profiles, action audits, and policy denials.
pub fn profiles_to_json(state: &LedgerState) -> Value {
    let items: Vec<Value> = state
        .agent_profiles
        .iter()
        .map(|(uuid, m)| {
            json!({
                "agent_uuid": encode_hex(uuid),
                "profile": format!("{:?}", m.profile),
                "approval_policy": format!("{:?}", m.approval_policy),
                "read_only": m.read_only,
                "allowed_tools": m.allowed_tools,
                "max_steps": m.max_steps,
            })
        })
        .collect();
    json!(items)
}

fn phase_index(phase: WorkflowPhase) -> u8 {
    match phase {
        WorkflowPhase::Uninitialized => 0,
        WorkflowPhase::AwaitingBlueprintAudit | WorkflowPhase::AwaitingBlueprintRevision => 1,
        WorkflowPhase::AwaitingBlueprintConfirm => 2,
        WorkflowPhase::AwaitingDagConfirm => 3,
        WorkflowPhase::AutonomousExecution => 4,
        WorkflowPhase::AwaitingExternalVerification => 5,
        WorkflowPhase::AwaitingSeal => 6,
        WorkflowPhase::Sealed => 7,
    }
}

/// Parsed Grafana-Explore-style query expression over ledger blocks and tasks.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedQuery {
    pub tx_eq: Option<String>,
    pub tx_ne: Option<String>,
    pub task: Option<String>,
    pub signer: Option<String>,
    pub commit: Option<String>,
    pub status: Option<String>,
    pub min_height: Option<u64>,
    pub max_height: Option<u64>,
    pub limit: usize,
    pub free_terms: Vec<String>,
}

impl ParsedQuery {
    /// Parses a whitespace-delimited query string like `tx=ProofRejected task=task_1 height>=2 limit=50`.
    pub fn parse(raw: &str) -> Self {
        let mut q = Self {
            limit: 200,
            ..Self::default()
        };
        for token in raw.split_whitespace() {
            if let Some(val) = token.strip_prefix("tx!=") {
                q.tx_ne = Some(val.to_ascii_lowercase());
            } else if let Some(val) = token.strip_prefix("tx=") {
                q.tx_eq = Some(val.to_ascii_lowercase());
            } else if let Some(val) = token.strip_prefix("task=") {
                q.task = Some(val.to_ascii_lowercase());
            } else if let Some(val) = token.strip_prefix("signer=") {
                q.signer = Some(val.to_ascii_lowercase());
            } else if let Some(val) = token.strip_prefix("commit=") {
                q.commit = Some(val.to_ascii_lowercase());
            } else if let Some(val) = token.strip_prefix("status=") {
                q.status = Some(val.to_ascii_lowercase());
            } else if let Some(val) = token.strip_prefix("height>=") {
                if let Ok(n) = val.parse::<u64>() {
                    q.min_height = Some(n);
                }
            } else if let Some(val) = token.strip_prefix("height<=") {
                if let Ok(n) = val.parse::<u64>() {
                    q.max_height = Some(n);
                }
            } else if let Some(val) = token.strip_prefix("limit=") {
                if let Ok(n) = val.parse::<usize>() {
                    q.limit = n.clamp(1, 2000);
                }
            } else {
                q.free_terms.push(token.to_ascii_lowercase());
            }
        }
        q
    }
}

/// Executes a structured query over committed blocks and DAG tasks.
pub fn execute_query(state: &LedgerState, blocks: &[Block], raw_query: &str, now_ns: i64) -> Value {
    let parsed = ParsedQuery::parse(raw_query);

    let mut matched_blocks = Vec::new();
    for blk in blocks.iter().rev() {
        if let Some(min_h) = parsed.min_height {
            if blk.header.height < min_h {
                continue;
            }
        }
        if let Some(max_h) = parsed.max_height {
            if blk.header.height > max_h {
                continue;
            }
        }

        let kind_lower = tx_kind_name(&blk.tx).to_ascii_lowercase();
        if let Some(ref eq) = parsed.tx_eq {
            if !kind_lower.contains(eq) {
                continue;
            }
        }
        if let Some(ref ne) = parsed.tx_ne {
            if kind_lower.contains(ne) {
                continue;
            }
        }

        let task_lower = tx_task_id(&blk.tx).map(str::to_ascii_lowercase);
        if let Some(ref want_task) = parsed.task {
            if !task_lower.as_deref().is_some_and(|t| t.contains(want_task)) {
                continue;
            }
        }

        let signer_uuid = encode_hex(&blk.header.signer_uuid);
        let signer_pub = encode_hex(&blk.header.signer_pubkey);
        if let Some(ref want_signer) = parsed.signer {
            if !signer_uuid.contains(want_signer) && !signer_pub.contains(want_signer) {
                continue;
            }
        }

        let commit_lower = tx_commit_hash(&blk.tx).map(str::to_ascii_lowercase);
        if let Some(ref want_commit) = parsed.commit {
            if !commit_lower
                .as_deref()
                .is_some_and(|c| c.contains(want_commit))
            {
                continue;
            }
        }

        if !parsed.free_terms.is_empty() {
            let summary_lower = tx_summary(&blk.tx).to_ascii_lowercase();
            let haystack = format!(
                "{kind_lower} {} {} {signer_uuid} {summary_lower}",
                task_lower.as_deref().unwrap_or(""),
                commit_lower.as_deref().unwrap_or("")
            );
            if !parsed.free_terms.iter().all(|term| haystack.contains(term)) {
                continue;
            }
        }

        matched_blocks.push(block_to_json(blk));
        if matched_blocks.len() >= parsed.limit {
            break;
        }
    }

    let mut verified_commits: BTreeMap<&str, &str> = BTreeMap::new();
    for blk in blocks {
        if let Tx::ProofVerified {
            task_id,
            git_commit_hash,
            ..
        }
        | Tx::ProofVerifiedWithMetrics {
            task_id,
            git_commit_hash,
            ..
        } = &blk.tx
        {
            verified_commits.insert(task_id.as_str(), git_commit_hash.as_str());
        }
    }

    let mut matched_tasks = Vec::new();
    for task in state.tasks.values() {
        let status_label = format!("{:?}", task.status);
        let status_lower = status_label.to_ascii_lowercase();
        if let Some(ref want_status) = parsed.status {
            if !status_lower.contains(want_status) {
                continue;
            }
        }
        if let Some(ref want_task) = parsed.task {
            if !task.id.to_ascii_lowercase().contains(want_task) {
                continue;
            }
        }
        let verified_commit = verified_commits.get(task.id.as_str()).copied();
        if let Some(ref want_commit) = parsed.commit {
            let pending_match = task
                .pending_commit
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains(want_commit));
            let verified_match =
                verified_commit.is_some_and(|c| c.to_ascii_lowercase().contains(want_commit));
            if !pending_match && !verified_match {
                continue;
            }
        }
        if !parsed.free_terms.is_empty() {
            let hay = format!(
                "{} {} {status_lower}",
                task.id.to_ascii_lowercase(),
                task.target_module.to_ascii_lowercase()
            );
            if !parsed.free_terms.iter().all(|term| hay.contains(term)) {
                continue;
            }
        }
        let lease_expired = matches!(
            (task.status, task.lease_until_ns),
            (TaskStatus::Locked, Some(until)) if now_ns > until
        );
        matched_tasks.push(json!({
            "id": task.id,
            "target_module": task.target_module,
            "status": status_label,
            "lease_expired": lease_expired,
            "pending_commit": task.pending_commit,
            "verified_commit": verified_commit,
        }));
    }

    json!({
        "query": raw_query,
        "matched_block_count": matched_blocks.len(),
        "matched_task_count": matched_tasks.len(),
        "blocks": matched_blocks,
        "tasks": matched_tasks,
    })
}

/// Renders Prometheus exposition metrics for scraping by Grafana / Prometheus.
pub fn render_prometheus_metrics(state: &LedgerState, blocks: &[Block], now_ns: i64) -> String {
    let mut out = String::new();
    out.push_str("# HELP axiomledger_height Current committed ledger height\n");
    out.push_str("# TYPE axiomledger_height gauge\n");
    out.push_str(&format!("axiomledger_height {}\n", state.height));

    out.push_str("# HELP axiomledger_phase_index Current workflow phase index (0-7)\n");
    out.push_str("# TYPE axiomledger_phase_index gauge\n");
    out.push_str(&format!(
        "axiomledger_phase_index {}\n",
        phase_index(state.phase)
    ));

    let mut status_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut expired_leases = 0usize;
    for task in state.tasks.values() {
        let label = match task.status {
            TaskStatus::Blocked => "Blocked",
            TaskStatus::Ready => "Ready",
            TaskStatus::Locked => "Locked",
            TaskStatus::PendingVerification => "PendingVerification",
            TaskStatus::Completed => "Completed",
            TaskStatus::Split => "Split",
        };
        *status_counts.entry(label).or_insert(0) += 1;
        if matches!(
            (task.status, task.lease_until_ns),
            (TaskStatus::Locked, Some(until)) if now_ns > until
        ) {
            expired_leases += 1;
        }
    }

    out.push_str("# HELP axiomledger_tasks_total Tasks grouped by status\n");
    out.push_str("# TYPE axiomledger_tasks_total gauge\n");
    for (status, count) in status_counts {
        out.push_str(&format!(
            "axiomledger_tasks_total{{status=\"{status}\"}} {count}\n"
        ));
    }

    out.push_str("# HELP axiomledger_expired_leases Current count of expired task locks\n");
    out.push_str("# TYPE axiomledger_expired_leases gauge\n");
    out.push_str(&format!("axiomledger_expired_leases {expired_leases}\n"));

    let mut tx_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for blk in blocks {
        *tx_counts.entry(tx_kind_name(&blk.tx)).or_insert(0) += 1;
    }
    out.push_str("# HELP axiomledger_blocks_total Committed blocks grouped by transaction type\n");
    out.push_str("# TYPE axiomledger_blocks_total counter\n");
    for (kind, count) in tx_counts {
        out.push_str(&format!(
            "axiomledger_blocks_total{{tx=\"{kind}\"}} {count}\n"
        ));
    }

    out.push_str(
        "# HELP axiomledger_auditor_approvals Current Gate 5a auditor approvals recorded\n",
    );
    out.push_str("# TYPE axiomledger_auditor_approvals gauge\n");
    out.push_str(&format!(
        "axiomledger_auditor_approvals {}\n",
        state.work_verified_signers.len()
    ));

    out
}

/// Builds either the AxiomLedger compliance evidence JSON or a SLSA Provenance v1 / in-toto v1 statement.
pub fn build_evidence_json(state: &LedgerState, blocks: &[Block], slsa: bool) -> Value {
    if slsa {
        let subjects: Vec<Value> = blocks
            .iter()
            .filter_map(|blk| match &blk.tx {
                Tx::ProofVerified {
                    task_id,
                    git_commit_hash,
                    ..
                } => Some(json!({
                    "name": format!("task:{task_id}"),
                    "digest": { "gitCommit": git_commit_hash }
                })),
                _ => None,
            })
            .collect();

        let materials: Vec<Value> = state
            .frozen_spec_manifest
            .iter()
            .map(|f| {
                json!({
                    "uri": f.path,
                    "digest": { "blake3": encode_hex(&f.blake3) }
                })
            })
            .collect();

        json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": subjects,
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://axiomledger.dev/verus-harness/v1",
                    "externalParameters": {
                        "phase": format!("{:?}", state.phase),
                        "height": state.height,
                        "tip_hash": encode_hex(&state.tip_hash),
                        "genesis_block_hash": state.genesis_block_hash.map(|h| encode_hex(&h)),
                    },
                    "resolvedDependencies": materials,
                },
                "runDetails": {
                    "builder": { "id": "https://axiomledger.dev/oracle/v1" },
                    "metadata": {
                        "block_count": blocks.len(),
                        "required_auditor_approvals": state.required_auditor_approvals,
                        "recorded_auditor_approvals": state.work_verified_signers.len(),
                    }
                }
            }
        })
    } else {
        json!({
            "schema": "axiomledger.compliance-evidence.v1",
            "phase": format!("{:?}", state.phase),
            "height": state.height,
            "tip_hash": encode_hex(&state.tip_hash),
            "genesis_block_hash": state.genesis_block_hash.map(|h| encode_hex(&h)),
            "blueprint_manifest_hash": state.blueprint_manifest_hash.map(|h| encode_hex(&h)),
            "blocks": blocks.iter().map(block_to_json).collect::<Vec<_>>(),
        })
    }
}
