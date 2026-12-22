//! Formatting and live-tailing helpers for the `swarm-board` command.

use std::fmt::Write as _;
use std::io::Write;
use std::time::Duration;

use ledger_core::{BoardEntry, TaskState, WorkflowPhase};
use ledger_proto::{Block, Hash32, Tx};
use ledgerd::TipSubscriber;

use crate::crypto::encode_hex;
use crate::CliError;

/// Renders a human-readable snapshot of workflow phase, tip, DAG task states, and board posts.
pub fn render_state_snapshot(
    phase: WorkflowPhase,
    height: u64,
    tip_hash: &Hash32,
    tasks: &[TaskState],
    swarm_board: &[BoardEntry],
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
        Tx::BlueprintConfirmed {
            frozen_spec_manifest,
        } => format!("BlueprintConfirmed(files={})", frozen_spec_manifest.len()),
        Tx::DagConfirmed { tasks } => format!("DagConfirmed(tasks={})", tasks.len()),
        Tx::WorkVerified {
            final_commit_hash, ..
        } => format!("WorkVerified(commit={final_commit_hash})"),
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
            git_commit_hash,
        } => format!("ProofCandidate(task={task_id}, commit={git_commit_hash})"),
        Tx::ProofVerified {
            task_id,
            git_commit_hash,
            ..
        } => format!("ProofVerified(task={task_id}, commit={git_commit_hash})"),
        Tx::ProofRejected {
            task_id,
            git_commit_hash,
            ..
        } => format!("ProofRejected(task={task_id}, commit={git_commit_hash})"),
        Tx::LeaseExpire { task_id } => format!("LeaseExpire(task={task_id})"),
    }
}

fn writeln_buf(buf: &mut String, line: &str) {
    if buf.write_str(line).is_ok() {
        buf.push('\n');
    }
}
