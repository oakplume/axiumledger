//! Formatting and live-tailing helpers for the `swarm-board` command.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::time::Duration;

use ledger_core::{BoardEntry, TaskState, WorkflowPhase};
use ledger_proto::{Block, Hash32, Tx};
use ledgerd::TipSubscriber;

use crate::crypto::encode_hex;
use crate::CliError;

const MAX_PREVIEW_CHARS: usize = 120;

/// Converts UTF-8 blob bytes into a concise single-line preview string.
pub fn format_blob_preview(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let mut chars = collapsed.chars();
    let prefix: String = chars.by_ref().take(MAX_PREVIEW_CHARS).collect();
    if chars.next().is_some() {
        Some(format!("{prefix}..."))
    } else {
        Some(prefix)
    }
}

/// Renders a human-readable snapshot of workflow phase, tip, DAG task states, and board posts.
pub fn render_state_snapshot(
    phase: WorkflowPhase,
    height: u64,
    tip_hash: &Hash32,
    tasks: &[TaskState],
    swarm_board: &[BoardEntry],
) -> String {
    render_state_snapshot_with_blobs(
        phase,
        height,
        tip_hash,
        tasks,
        swarm_board,
        &BTreeMap::new(),
    )
}

/// Renders a human-readable snapshot including resolved UTF-8 previews for board post payloads.
pub fn render_state_snapshot_with_blobs(
    phase: WorkflowPhase,
    height: u64,
    tip_hash: &Hash32,
    tasks: &[TaskState],
    swarm_board: &[BoardEntry],
    blob_previews: &BTreeMap<Hash32, String>,
) -> String {
    let mut out = String::new();
    writeln_buf(&mut out, &format!("Phase: {phase:?}"));
    writeln_buf(&mut out, &format!("Height: {height}"));
    writeln_buf(&mut out, &format!("Tip: {}", encode_hex(tip_hash)));

    writeln_buf(&mut out, &format!("Tasks ({}):", tasks.len()));
    if tasks.is_empty() {
        writeln_buf(&mut out, "  (none)");
    } else {
        for task in tasks {
            let locker = task
                .locked_by
                .as_ref()
                .map(|uuid| encode_hex(uuid))
                .unwrap_or_else(|| "-".to_string());
            let deps = if task.depends_on.is_empty() {
                "-".to_string()
            } else {
                task.depends_on.join(",")
            };
            writeln_buf(
                &mut out,
                &format!(
                    "  - {} [{:?}] module={} deps={} locked_by={} retries={}",
                    task.id, task.status, task.target_module, deps, locker, task.retry_count
                ),
            );
        }
    }

    writeln_buf(&mut out, &format!("Swarm Board ({}):", swarm_board.len()));
    if swarm_board.is_empty() {
        writeln_buf(&mut out, "  (no posts)");
    } else {
        for entry in swarm_board {
            if let Some(preview) = blob_previews.get(&entry.payload_hash) {
                writeln_buf(
                    &mut out,
                    &format!(
                        "  - h={} ts={} signer={} task={} kind={:?} payload={} preview={preview:?}",
                        entry.height,
                        entry.timestamp_ns,
                        encode_hex(&entry.signer_uuid),
                        entry.task_id,
                        entry.kind,
                        encode_hex(&entry.payload_hash),
                    ),
                );
            } else {
                writeln_buf(
                    &mut out,
                    &format!(
                        "  - h={} ts={} signer={} task={} kind={:?} payload={}",
                        entry.height,
                        entry.timestamp_ns,
                        encode_hex(&entry.signer_uuid),
                        entry.task_id,
                        entry.kind,
                        encode_hex(&entry.payload_hash),
                    ),
                );
            }
        }
    }

    out
}

/// Formats a single broadcast [`Block`] for `swarm-board --follow` output.
pub fn format_tip_block(block: &Block) -> String {
    let summary = summarize_tx(&block.tx);
    format!(
        "[block h={} ts={} signer={}] {}",
        block.header.height,
        block.header.timestamp_ns,
        encode_hex(&block.header.signer_uuid),
        summary
    )
}

/// Tails `Pub0` broadcasts and writes formatted lines to `out`.
///
/// Stops after `max_events` blocks if `Some(limit)` is provided; otherwise tails indefinitely.
pub fn follow_tip_blocks<W: Write>(
    subscriber: &TipSubscriber,
    out: &mut W,
    poll_timeout: Duration,
    max_events: Option<usize>,
) -> Result<usize, CliError> {
    let mut received = 0usize;
    while max_events.is_none_or(|limit| received < limit) {
        if let Some(block) = subscriber.recv_block(poll_timeout)? {
            writeln!(out, "{}", format_tip_block(&block))?;
            out.flush()?;
            received += 1;
        }
    }
    Ok(received)
}

fn summarize_tx(tx: &Tx) -> String {
    match tx {
        Tx::IntentSubmitted { .. } => "IntentSubmitted".to_string(),
        Tx::BlueprintValidated { .. } => "BlueprintValidated".to_string(),
        Tx::BlueprintRejected { .. } => "BlueprintRejected".to_string(),
        Tx::BlueprintConfirmed {
            frozen_spec_manifest,
        } => format!("BlueprintConfirmed(files={})", frozen_spec_manifest.len()),
        Tx::DagConfirmed { tasks } => format!("DagConfirmed(tasks={})", tasks.len()),
        Tx::WorkVerified {
            final_commit_hash, ..
        } => format!("WorkVerified(commit={final_commit_hash})"),
        Tx::WorkRejected { reopen_tasks, .. } => {
            format!("WorkRejected(reopen={})", reopen_tasks.join(","))
        }
        Tx::BlueprintSealed { final_tip_hash } => {
            format!("BlueprintSealed(tip={})", encode_hex(final_tip_hash))
        }
        Tx::AgentRegister {
            role, model_tier, ..
        } => format!("AgentRegister(role={role:?}, tier={model_tier})"),
        Tx::LockClaim {
            task_id,
            lease_until_ns,
        } => format!("LockClaim(task={task_id}, lease_until_ns={lease_until_ns})"),
        Tx::BoardPost {
            task_id,
            kind,
            payload_hash,
        } => format!(
            "BoardPost(task={task_id}, kind={kind:?}, payload={})",
            encode_hex(payload_hash)
        ),
        Tx::TaskSplit {
            parent_task_id,
            subtasks,
        } => format!(
            "TaskSplit(parent={parent_task_id}, subtasks={})",
            subtasks.len()
        ),
        Tx::ProofCandidate {
            task_id,
            base_commit_hash,
            git_commit_hash,
        } => format!(
            "ProofCandidate(task={task_id}, base={base_commit_hash}, commit={git_commit_hash})"
        ),
        Tx::ProofVerified {
            task_id,
            git_commit_hash,
            ..
        } => format!("ProofVerified(task={task_id}, commit={git_commit_hash})"),
        Tx::ProofVerifiedWithMetrics {
            task_id,
            git_commit_hash,
            metrics,
            ..
        } => format!(
            "ProofVerifiedWithMetrics(task={task_id}, commit={git_commit_hash}, cycles={}, allocs={}, wall_ms={})",
            metrics.cycles, metrics.allocations, metrics.wall_ms
        ),
        Tx::ProofRejected {
            task_id,
            git_commit_hash,
            ..
        } => format!("ProofRejected(task={task_id}, commit={git_commit_hash})"),
        Tx::LeaseExpire { task_id } => format!("LeaseExpire(task={task_id})"),
        Tx::IntentUpdated { instructions_hash } => {
            format!("IntentUpdated(hash={})", encode_hex(instructions_hash))
        }
        Tx::BlueprintRevisionRequested { reason_hash } => {
            format!(
                "BlueprintRevisionRequested(reason={})",
                encode_hex(reason_hash)
            )
        }
        Tx::DagAmended { tasks } => format!("DagAmended(tasks={})", tasks.len()),
        Tx::OrgPolicySet {
            required_auditor_approvals,
            additional_auditor_pubkeys,
            ..
        } => format!(
            "OrgPolicySet(required={required_auditor_approvals}, extra_auditors={})",
            additional_auditor_pubkeys.len()
        ),
        Tx::AgentProfileRegistered { manifest } => format!(
            "AgentProfileRegistered(profile={:?}, read_only={})",
            manifest.profile, manifest.read_only
        ),
        Tx::ProposalSubmitted {
            proposal_id, kind, ..
        } => format!("ProposalSubmitted(id={proposal_id}, kind={kind:?})"),
        Tx::ProposalDecided {
            proposal_id,
            decision,
            ..
        } => format!("ProposalDecided(id={proposal_id}, decision={decision:?})"),
        Tx::ActionAudit {
            profile, action, ..
        } => format!("ActionAudit(profile={profile:?}, action={action})"),
        Tx::PolicyDenied {
            profile,
            action,
            reason,
            ..
        } => format!("PolicyDenied(profile={profile:?}, action={action}, reason={reason})"),
    }
}

fn writeln_buf(buf: &mut String, line: &str) {
    if buf.write_str(line).is_ok() {
        buf.push('\n');
    }
}
