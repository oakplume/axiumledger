//! Agentic Assistant endpoint backing the Grafana-style Control Plane side drawer.
//!
//! Routes natural-language questions to the currently wrapped LLM CLI (when configured via
//! `--assistant-cmd` / `--worker`) with a read-only cryptographic ledger context snapshot,
//! and provides a deterministic built-in NL-to-query investigation engine when no external
//! LLM binary is configured or when running air-gapped.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const ASSISTANT_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const ASSISTANT_POLL_INTERVAL: Duration = Duration::from_millis(20);

use ledger_core::{LedgerState, TaskStatus};
use ledger_proto::{Block, Tx};
use serde_json::{json, Value};

use crate::blobs::BlobStore;
use crate::query::{encode_hex, execute_query, state_to_json, tx_kind_name, tx_summary};

/// Configuration for invoking a wrapped LLM CLI as the Control Plane Assistant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantConfig {
    /// Executable name or path (e.g. `codex`, `claude`, `opencode`, or a local model wrapper).
    pub cmd: String,
    /// Arguments passed to the executable (supports `{prompt}` placeholder; otherwise piped on stdin).
    pub args: Vec<String>,
}

/// Translates a natural-language question into a structured AxiomLedger query string.
pub fn translate_nl_to_query(question: &str, state: &LedgerState) -> String {
    let lower = question.to_ascii_lowercase();
    let mut parts: Vec<String> = Vec::new();

    if lower.contains("reject") || lower.contains("fail") || lower.contains("error") {
        parts.push("tx=Rejected".to_string());
    } else if lower.contains("verif") || lower.contains("pass") {
        parts.push("tx=Verified".to_string());
    } else if lower.contains("policy") || lower.contains("auditor") || lower.contains("sod") {
        parts.push("tx=OrgPolicySet".to_string());
    } else if lower.contains("blocked") {
        parts.push("status=Blocked".to_string());
    } else if lower.contains("lock") || lower.contains("lease") {
        parts.push("status=Locked".to_string());
    } else if lower.contains("ready") {
        parts.push("status=Ready".to_string());
    } else if lower.contains("complete") || lower.contains("done") {
        parts.push("status=Completed".to_string());
    }

    for task_id in state.tasks.keys() {
        if lower.contains(&task_id.to_ascii_lowercase()) {
            parts.push(format!("task={task_id}"));
            break;
        }
    }

    parts.push("limit=50".to_string());
    parts.join(" ")
}

/// Runs an assistant investigation against the live AxiomLedger state, committed blocks,
/// and BLAKE3-verified blob store (e.g., Oracle rejection logs and worker handoffs).
pub fn run_assistant_query(
    state: &LedgerState,
    blocks: &[Block],
    blobs: Option<&BlobStore>,
    question: &str,
    now_ns: i64,
    cfg: Option<&AssistantConfig>,
) -> Value {
    let trimmed = question.trim();
    let executed_query = translate_nl_to_query(trimmed, state);
    let query_res = execute_query(state, blocks, &executed_query, now_ns);
    let chart = build_assistant_chart(blocks, trimmed);
    let blob_snippets = collect_verified_blob_snippets(blocks, blobs);
    let ledger_ctx = json!({
        "phase": format!("{:?}", state.phase),
        "height": state.height,
        "tip_hash": encode_hex(&state.tip_hash),
        "genesis_block_hash": state.genesis_block_hash.map(|h| encode_hex(&h)),
        "verified_blob_count": blob_snippets.len(),
    });

    if let Some(assistant_cfg) = cfg {
        let prompt = build_llm_prompt(
            state,
            blocks,
            &blob_snippets,
            trimmed,
            &executed_query,
            now_ns,
        );
        match invoke_wrapped_llm(assistant_cfg, &prompt) {
            Ok(llm_text) => {
                return json!({
                    "question": trimmed,
                    "mode": "llm",
                    "provider": assistant_cfg.cmd,
                    "executed_query": executed_query,
                    "ledger_context": ledger_ctx,
                    "answer": llm_text,
                    "chart": chart,
                    "matched_block_count": query_res["matched_block_count"],
                    "matched_task_count": query_res["matched_task_count"],
                    "blocks": query_res["blocks"],
                    "tasks": query_res["tasks"],
                });
            }
            Err(err) => {
                let fallback = synthesize_local_answer(
                    state,
                    blocks,
                    &blob_snippets,
                    trimmed,
                    &query_res,
                    now_ns,
                );
                return json!({
                    "question": trimmed,
                    "mode": "local-nl-fallback",
                    "provider": assistant_cfg.cmd,
                    "provider_error": err,
                    "executed_query": executed_query,
                    "ledger_context": ledger_ctx,
                    "answer": fallback,
                    "chart": chart,
                    "matched_block_count": query_res["matched_block_count"],
                    "matched_task_count": query_res["matched_task_count"],
                    "blocks": query_res["blocks"],
                    "tasks": query_res["tasks"],
                });
            }
        }
    }

    let answer =
        synthesize_local_answer(state, blocks, &blob_snippets, trimmed, &query_res, now_ns);
    json!({
        "question": trimmed,
        "mode": "local-nl",
        "provider": "built-in",
        "executed_query": executed_query,
        "ledger_context": ledger_ctx,
        "answer": answer,
        "chart": chart,
        "matched_block_count": query_res["matched_block_count"],
        "matched_task_count": query_res["matched_task_count"],
        "blocks": query_res["blocks"],
        "tasks": query_res["tasks"],
    })
}

fn collect_verified_blob_snippets(blocks: &[Block], blobs: Option<&BlobStore>) -> Vec<String> {
    let Some(store) = blobs else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for blk in blocks.iter().rev() {
        let hash = match blk.tx {
            Tx::ProofRejected { error_log_hash, .. } => Some(("ProofRejected", error_log_hash)),
            Tx::BoardPost { payload_hash, .. } => Some(("BoardPost", payload_hash)),
            _ => None,
        };
        if let Some((label, h)) = hash {
            if let Ok(bytes) = store.get(&h) {
                let text = String::from_utf8_lossy(&bytes);
                let preview: String = text.trim().chars().take(400).collect();
                if !preview.is_empty() {
                    out.push(format!("H{} {label}: {preview}", blk.header.height));
                    if out.len() >= 5 {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn build_llm_prompt(
    state: &LedgerState,
    blocks: &[Block],
    blob_snippets: &[String],
    question: &str,
    executed_query: &str,
    now_ns: i64,
) -> String {
    let snapshot = state_to_json(state, blocks, now_ns);
    let recent: Vec<String> = blocks
        .iter()
        .rev()
        .take(25)
        .map(|b| {
            format!(
                "H{}: {} - {}",
                b.header.height,
                tx_kind_name(&b.tx),
                tx_summary(&b.tx)
            )
        })
        .collect();
    let blobs_section = if blob_snippets.is_empty() {
        "None".to_string()
    } else {
        blob_snippets.join("\n")
    };
    format!(
        "You are AxiomLedger Assistant, grounded strictly in the live cryptographic AxiomLedger.\n\
         Answer the user's question concisely using ONLY the AxiomLedger state, blocks, and BLAKE3-verified blobs below.\n\
         Cite exact block heights (e.g., H8) when referencing events.\n\
         Executed AxiomLedger query: {executed_query}\n\
         Live AxiomLedger state JSON:\n{}\n\
         Recent committed blocks (newest first):\n{}\n\
         BLAKE3-verified rejection/handoff blobs:\n{}\n\n\
         User question: {question}\n",
        snapshot,
        recent.join("\n"),
        blobs_section
    )
}

fn invoke_wrapped_llm(cfg: &AssistantConfig, prompt: &str) -> Result<String, String> {
    invoke_wrapped_llm_with_timeout(cfg, prompt, ASSISTANT_CMD_TIMEOUT)
}

pub(crate) fn invoke_wrapped_llm_with_timeout(
    cfg: &AssistantConfig,
    prompt: &str,
    timeout: Duration,
) -> Result<String, String> {
    let mut uses_placeholder = false;
    let resolved_args: Vec<String> = cfg
        .args
        .iter()
        .map(|arg| {
            if arg.contains("{prompt}") {
                uses_placeholder = true;
                arg.replace("{prompt}", prompt)
            } else {
                arg.clone()
            }
        })
        .collect();

    let mut command = Command::new(&cfg.cmd);
    command
        .args(&resolved_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !uses_placeholder {
        command.stdin(Stdio::piped());
    }

    let mut child = command.spawn().map_err(|err| {
        tracing::warn!(cmd = %cfg.cmd, error = %err, "failed to launch assistant provider");
        format!("assistant provider '{}' failed to launch", cfg.cmd)
    })?;

    if !uses_placeholder {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(prompt.as_bytes()).map_err(|err| {
                tracing::warn!(cmd = %cfg.cmd, error = %err, "failed to write prompt to assistant provider");
                format!("assistant provider '{}' failed to receive prompt", cfg.cmd)
            })?;
        }
    }

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    tracing::warn!(cmd = %cfg.cmd, timeout_secs = timeout.as_secs(), "assistant provider timed out");
                    return Err(format!("assistant provider '{}' timed out", cfg.cmd));
                }
                thread::sleep(ASSISTANT_POLL_INTERVAL);
            }
            Err(err) => {
                tracing::warn!(cmd = %cfg.cmd, error = %err, "failed waiting for assistant provider");
                return Err(format!("assistant provider '{}' failed", cfg.cmd));
            }
        }
    };

    let mut stdout_bytes = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut stdout_bytes);
    }
    let mut stderr_bytes = Vec::new();
    if let Some(mut err_pipe) = child.stderr.take() {
        let _ = err_pipe.read_to_end(&mut stderr_bytes);
    }

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        tracing::warn!(cmd = %cfg.cmd, status = %status, stderr = %stderr, "assistant provider exited with error");
        return Err(format!(
            "assistant provider '{}' exited with status {}",
            cfg.cmd, status
        ));
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    if stdout.is_empty() {
        return Err(format!(
            "assistant provider '{}' returned empty output",
            cfg.cmd
        ));
    }
    Ok(stdout)
}

fn build_assistant_chart(blocks: &[Block], question: &str) -> Value {
    let lower = question.to_ascii_lowercase();
    let title = if lower.contains("reject") || lower.contains("fail") || lower.contains("error") {
        "Rejections & Verification Events by Block Window"
    } else {
        "Ledger Transaction Activity by Type"
    };

    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for blk in blocks {
        *counts.entry(tx_kind_name(&blk.tx)).or_insert(0) += 1;
    }
    let points: Vec<Value> = counts
        .into_iter()
        .map(|(label, count)| json!({ "label": label, "value": count }))
        .collect();

    json!({
        "title": title,
        "points": points,
    })
}

fn synthesize_local_answer(
    state: &LedgerState,
    blocks: &[Block],
    blob_snippets: &[String],
    question: &str,
    query_res: &Value,
    now_ns: i64,
) -> String {
    let completed = state
        .tasks
        .values()
        .filter(|t| t.status == TaskStatus::Completed)
        .count();
    let locked = state
        .tasks
        .values()
        .filter(|t| t.status == TaskStatus::Locked)
        .count();
    let expired = state
        .tasks
        .values()
        .filter(|t| {
            matches!(
                (t.status, t.lease_until_ns),
                (TaskStatus::Locked, Some(until)) if now_ns > until
            )
        })
        .count();
    let rejections = blocks
        .iter()
        .filter(|b| {
            matches!(
                b.tx,
                Tx::ProofRejected { .. } | Tx::BlueprintRejected { .. } | Tx::WorkRejected { .. }
            )
        })
        .count();
    let verified = blocks
        .iter()
        .filter(|b| matches!(b.tx, Tx::ProofVerified { .. }))
        .count();

    let lower = question.to_ascii_lowercase();
    let matched_blocks = query_res["matched_block_count"].as_u64().unwrap_or(0);
    let matched_tasks = query_res["matched_task_count"].as_u64().unwrap_or(0);

    if lower.contains("reject") || lower.contains("fail") || lower.contains("error") {
        let mut msg = format!(
            "Found {rejections} rejection event(s) and {verified} verified proof(s) across {} committed blocks (phase: {:?}). Query matched {matched_blocks} block(s) and {matched_tasks} task(s).",
            blocks.len(),
            state.phase
        );
        if let Some(first_blob) = blob_snippets.first() {
            msg.push_str(&format!("\nLatest verified ledger log: {first_blob}"));
        }
        msg
    } else if lower.contains("gate") || lower.contains("readiness") || lower.contains("seal") {
        format!(
            "Current phase is {:?} at height {}. Tasks completed: {completed}/{}. Gate 5a auditor approvals: {}/{}. Frozen specs: {} file(s). Expired leases: {expired}.",
            state.phase,
            state.height,
            state.tasks.len(),
            state.work_verified_signers.len(),
            state.required_auditor_approvals,
            state.frozen_spec_manifest.len(),
        )
    } else {
        format!(
            "Ledger is in {:?} at height {} ({} blocks). Tasks: {completed}/{} completed, {locked} locked ({expired} expired). Oracle verdicts: {verified} verified, {rejections} rejected. Matched {matched_blocks} block(s) and {matched_tasks} task(s).",
            state.phase,
            state.height,
            blocks.len(),
            state.tasks.len(),
        )
    }
}
