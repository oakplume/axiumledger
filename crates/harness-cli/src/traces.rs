//! Read-only replay of sealed `.ledger` files into JSONL SFT/GRPO training traces.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use ledger_core::{apply_block, LedgerState};
use ledger_proto::{Block, FileHash, FrameReader, Hash32, OracleMetrics, Tx};
use serde::Serialize;

use crate::CliError;

/// One deterministic training-trace row exported for SFT / compiler-guided GRPO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrainingTraceRow {
    pub task_id: String,
    pub frozen_specs: Vec<TraceFileDigest>,
    pub rejected_height: u64,
    pub rejected_commit: String,
    pub rejected_diff: Option<String>,
    pub oracle_diagnostic: Option<String>,
    pub verified_height: Option<u64>,
    pub verified_commit: Option<String>,
    pub verified_diff: Option<String>,
    pub metrics: Option<OracleMetrics>,
}

/// Serializable `(path, blake3_hex)` entry for [`TrainingTraceRow::frozen_specs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceFileDigest {
    pub path: String,
    pub blake3: String,
}

#[derive(Debug, Clone)]
struct RejectionRecord {
    height: u64,
    commit: String,
    base_commit: Option<String>,
    error_log_hash: Hash32,
}

/// Replays a `.ledger` file strictly read-only from Block 0 and returns deterministic
/// `(frozen_specs, rejected_diff, oracle_diagnostic, verified_diff)` trace rows.
pub fn extract_traces_from_ledger_file(
    ledger_path: &Path,
    blobs_dir: Option<&Path>,
    repo_path: Option<&Path>,
    include_unverified: bool,
) -> Result<Vec<TrainingTraceRow>, CliError> {
    let blocks = FrameReader::read_all_readonly(ledger_path)?;
    extract_traces_from_blocks(&blocks, blobs_dir, repo_path, include_unverified)
}

/// Replays an in-memory block slice from Block 0, verifying state transitions via `ledger-core`,
/// and builds deterministic [`TrainingTraceRow`] entries.
pub fn extract_traces_from_blocks(
    blocks: &[Block],
    blobs_dir: Option<&Path>,
    repo_path: Option<&Path>,
    include_unverified: bool,
) -> Result<Vec<TrainingTraceRow>, CliError> {
    let genesis = blocks.first().ok_or_else(|| {
        CliError::InvalidArgument("ledger contains zero blocks; cannot export traces".to_string())
    })?;
    let mut state = LedgerState::new(genesis.header.signer_pubkey);
    for block in blocks {
        apply_block(&mut state, block).map_err(|err| {
            CliError::InvalidArgument(format!(
                "ledger replay failed at height {}: {err}",
                block.header.height
            ))
        })?;
    }

    let frozen_specs = encode_manifest(&state.frozen_spec_manifest);
    let mut latest_candidate: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut pending_rejections: BTreeMap<String, Vec<RejectionRecord>> = BTreeMap::new();
    let mut rows = Vec::new();

    for block in blocks {
        match &block.tx {
            Tx::ProofCandidate {
                task_id,
                base_commit_hash,
                git_commit_hash,
            } => {
                latest_candidate.insert(
                    (task_id.clone(), git_commit_hash.clone()),
                    base_commit_hash.clone(),
                );
            }
            Tx::ProofRejected {
                task_id,
                git_commit_hash,
                error_log_hash,
            } => {
                let base_commit = latest_candidate
                    .get(&(task_id.clone(), git_commit_hash.clone()))
                    .cloned();
                pending_rejections
                    .entry(task_id.clone())
                    .or_default()
                    .push(RejectionRecord {
                        height: block.header.height,
                        commit: git_commit_hash.clone(),
                        base_commit,
                        error_log_hash: *error_log_hash,
                    });
            }
            Tx::ProofVerified {
                task_id,
                git_commit_hash,
                ..
            } => {
                emit_verified_pairs(
                    &mut rows,
                    &mut pending_rejections,
                    &latest_candidate,
                    &frozen_specs,
                    blobs_dir,
                    repo_path,
                    task_id,
                    git_commit_hash,
                    block.header.height,
                    None,
                )?;
            }
            Tx::ProofVerifiedWithMetrics {
                task_id,
                git_commit_hash,
                metrics,
                ..
            } => {
                emit_verified_pairs(
                    &mut rows,
                    &mut pending_rejections,
                    &latest_candidate,
                    &frozen_specs,
                    blobs_dir,
                    repo_path,
                    task_id,
                    git_commit_hash,
                    block.header.height,
                    Some(metrics),
                )?;
            }
            _ => {}
        }
    }

    if include_unverified {
        for (task_id, rejects) in pending_rejections {
            for rej in rejects {
                rows.push(TrainingTraceRow {
                    task_id: task_id.clone(),
                    frozen_specs: frozen_specs.clone(),
                    rejected_height: rej.height,
                    rejected_commit: rej.commit.clone(),
                    rejected_diff: resolve_git_diff(
                        repo_path,
                        rej.base_commit.as_deref(),
                        &rej.commit,
                    )?,
                    oracle_diagnostic: read_blob_utf8(blobs_dir, &rej.error_log_hash)?,
                    verified_height: None,
                    verified_commit: None,
                    verified_diff: None,
                    metrics: None,
                });
            }
        }
    }

    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
fn emit_verified_pairs(
    rows: &mut Vec<TrainingTraceRow>,
    pending_rejections: &mut BTreeMap<String, Vec<RejectionRecord>>,
    latest_candidate: &BTreeMap<(String, String), String>,
    frozen_specs: &[TraceFileDigest],
    blobs_dir: Option<&Path>,
    repo_path: Option<&Path>,
    task_id: &str,
    git_commit_hash: &str,
    verified_height: u64,
    metrics: Option<&OracleMetrics>,
) -> Result<(), CliError> {
    let verified_base = latest_candidate
        .get(&(task_id.to_string(), git_commit_hash.to_string()))
        .cloned();
    let verified_diff = resolve_git_diff(repo_path, verified_base.as_deref(), git_commit_hash)?;
    if let Some(rejects) = pending_rejections.remove(task_id) {
        for rej in rejects {
            rows.push(TrainingTraceRow {
                task_id: task_id.to_string(),
                frozen_specs: frozen_specs.to_vec(),
                rejected_height: rej.height,
                rejected_commit: rej.commit.clone(),
                rejected_diff: resolve_git_diff(
                    repo_path,
                    rej.base_commit.as_deref(),
                    &rej.commit,
                )?,
                oracle_diagnostic: read_blob_utf8(blobs_dir, &rej.error_log_hash)?,
                verified_height: Some(verified_height),
                verified_commit: Some(git_commit_hash.to_string()),
                verified_diff: verified_diff.clone(),
                metrics: metrics.cloned(),
            });
        }
    }
    Ok(())
}

/// Writes trace rows as deterministic JSONL (one JSON object per line).
pub fn write_traces_jsonl(
    rows: &[TrainingTraceRow],
    writer: &mut dyn Write,
) -> Result<(), CliError> {
    for row in rows {
        let encoded = serde_json::to_string(row)?;
        writeln!(writer, "{encoded}")?;
    }
    Ok(())
}

fn encode_manifest(manifest: &[FileHash]) -> Vec<TraceFileDigest> {
    manifest
        .iter()
        .map(|entry| TraceFileDigest {
            path: entry.path.clone(),
            blake3: encode_hex(&entry.blake3),
        })
        .collect()
}

fn read_blob_utf8(blobs_dir: Option<&Path>, hash: &Hash32) -> Result<Option<String>, CliError> {
    let Some(dir) = blobs_dir else {
        return Ok(None);
    };
    let blob_path = dir.join(encode_hex(hash));
    if !blob_path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(blob_path)?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn is_valid_git_hex_ref(value: &str) -> bool {
    (7..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_git_diff(
    repo_path: Option<&Path>,
    base_commit: Option<&str>,
    commit: &str,
) -> Result<Option<String>, CliError> {
    let (Some(repo), Some(base)) = (repo_path, base_commit) else {
        return Ok(None);
    };
    if !is_valid_git_hex_ref(base) || !is_valid_git_hex_ref(commit) {
        return Err(CliError::InvalidArgument(format!(
            "invalid git commit reference for diff: '{base}..{commit}'"
        )));
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", &format!("{base}..{commit}"), "--"])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CliError::InvalidArgument(format!(
            "git diff failed for {base}..{commit}: {}",
            stderr.trim()
        )));
    }
    Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
