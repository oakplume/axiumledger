//! Workspace diagnostics (`axiomledger doctor`) and long-term sealed-ledger rotation (`axiomledger new-run`).

use std::fs;
use std::io::Write;
use std::path::Path;

use ledger_core::{apply_block, LedgerState, TaskStatus, WorkflowPhase};
use ledger_proto::{FrameReader, Hash32, Tx};
use ledgerd::{LedgerClient, ProposeResponse};

use crate::config::LoadedConfig;
use crate::crypto::{decode_hex_32, encode_hex, is_encrypted_key_file};
use crate::manifest::hash_file;
use crate::{current_timestamp_ns, CliError, KeyRole};

/// Inspects key isolation, frozen-spec drift, intent drift, stalled locks, and sealed status.
pub fn run_doctor<W: Write>(
    cfg: &LoadedConfig,
    intent_file: Option<&Path>,
    out: &mut W,
) -> Result<(), CliError> {
    let repo_path = cfg.repo_path();
    let mut warnings = 0usize;

    if let Some(keys_dir) = cfg.keys_dir() {
        if keys_dir.starts_with(&repo_path) {
            warnings += 1;
            writeln!(
                out,
                "WARN: private keys directory ({}) is inside the Git repository; re-run `axiomledger init` without an in-repo --keys-dir",
                keys_dir.display()
            )?;
        } else {
            writeln!(out, "OK: private keys isolated at {}", keys_dir.display())?;
        }
    }

    // Verify human.key and auditor.key are encrypted at rest (prevents local agents from forging gates).
    let mut all_gate_keys_encrypted = true;
    for role in [KeyRole::Human, KeyRole::Auditor] {
        let key_path = cfg.key_path(role);
        if key_path.is_file() && !is_encrypted_key_file(&key_path)? {
            all_gate_keys_encrypted = false;
            warnings += 1;
            writeln!(
                out,
                "WARN: {}.key ({}) is stored in plaintext — any local agent running as your OS user could forge {} gates (run `axiomledger protect-key --key {}`)",
                role.as_str(),
                key_path.display(),
                role.as_str(),
                key_path.display()
            )?;
        }
    }
    if all_gate_keys_encrypted {
        writeln!(
            out,
            "OK: human.key and auditor.key are encrypted at rest (Argon2id + ChaCha20-Poly1305)"
        )?;
    }

    let client = match LedgerClient::connect(&cfg.config.propose_addr) {
        Ok(c) => c,
        Err(err) => {
            warnings += 1;
            writeln!(
                out,
                "WARN: ledgerd unreachable at {} ({err}); start `axiomledger up` to check live state",
                cfg.config.propose_addr
            )?;
            writeln!(out, "doctor_warnings={warnings}")?;
            return Ok(());
        }
    };

    let ProposeResponse::StateSnapshot {
        phase,
        height,
        frozen_spec_manifest,
        tasks,
        ..
    } = client.get_state()?
    else {
        return Err(CliError::UnexpectedResponse(
            "expected StateSnapshot from ledgerd".to_string(),
        ));
    };

    writeln!(out, "OK: ledgerd online phase={phase:?} height={height}")?;

    if phase == WorkflowPhase::Sealed {
        writeln!(
            out,
            "INFO: ledger is Sealed; run `axiomledger new-run` to archive it and start a fresh run"
        )?;
    }

    // Check frozen spec manifest against working tree
    for entry in &frozen_spec_manifest {
        let full_path = repo_path.join(&entry.path);
        if !full_path.is_file() {
            warnings += 1;
            writeln!(
                out,
                "WARN: frozen spec missing on disk: {} (run `git checkout -- {}` or `axiomledger amend-blueprint`)",
                entry.path, entry.path
            )?;
            continue;
        }
        let actual_hash = hash_file(&full_path)?;
        if actual_hash != entry.blake3 {
            warnings += 1;
            writeln!(
                out,
                "WARN: frozen spec drift detected: {} (run `git checkout -- {}` to restore, or `axiomledger amend-blueprint` to formally re-audit)",
                entry.path, entry.path
            )?;
        }
    }

    // Check intent.md drift against latest IntentSubmitted / IntentUpdated hash
    if let Some(intent_path) = intent_file {
        if intent_path.is_file() {
            let blocks = client.get_blocks(0)?;
            let latest_intent_hash: Option<Hash32> = blocks.iter().rev().find_map(|b| match b.tx {
                Tx::IntentSubmitted {
                    instructions_hash, ..
                }
                | Tx::IntentUpdated { instructions_hash } => Some(instructions_hash),
                _ => None,
            });
            if let Some(recorded_hash) = latest_intent_hash {
                let disk_hash = hash_file(intent_path)?;
                if disk_hash != recorded_hash {
                    warnings += 1;
                    writeln!(
                        out,
                        "WARN: intent drift detected on {} (run `axiomledger update-intent --file {}` to publish)",
                        intent_path.display(),
                        intent_path.display()
                    )?;
                }
            }
        }
    }

    // Check expired task locks
    let now_ns = current_timestamp_ns()?;
    for task in &tasks {
        if task.status == TaskStatus::Locked {
            if let Some(until) = task.lease_until_ns {
                if now_ns > until {
                    warnings += 1;
                    writeln!(
                        out,
                        "WARN: task '{}' lock is expired (run `axiomledger unlock-task --task {}`)",
                        task.id, task.id
                    )?;
                }
            }
        }
    }

    writeln!(out, "doctor_warnings={warnings}")?;
    Ok(())
}

/// Archives a sealed `active.ledger` to `<ledgers_dir>/<genesis_hash>.ledger` so a fresh
/// blueprint run can start while preserving `meta.ledger`, `blobs/`, and keys.
pub fn run_new_run<W: Write>(cfg: &LoadedConfig, out: &mut W) -> Result<(), CliError> {
    let active_path = cfg.ledger_path();
    if !active_path.is_file() {
        return Err(CliError::InvalidArgument(format!(
            "active ledger does not exist at {}",
            active_path.display()
        )));
    }

    let human_pubkey = decode_hex_32("human_pubkey", cfg.pubkey(KeyRole::Human))?;
    let report = FrameReader::read_all_with_report(&active_path)?;
    let mut state = LedgerState::new(human_pubkey);
    for block in &report.blocks {
        apply_block(&mut state, block)
            .map_err(|err| CliError::ProposalRejected(err.to_string()))?;
    }

    if state.phase != WorkflowPhase::Sealed {
        return Err(CliError::InvalidArgument(format!(
            "cannot archive active ledger in phase {:?}; run `axiomledger seal` first",
            state.phase
        )));
    }

    let genesis = state.genesis_block_hash.ok_or_else(|| {
        CliError::InvalidArgument("sealed ledger is missing genesis block hash".to_string())
    })?;
    let archive_name = format!("{}.ledger", encode_hex(&genesis));
    let archive_path = active_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&archive_name);

    fs::rename(&active_path, &archive_path)?;
    writeln!(
        out,
        "archived={} ready_for_new_run=true active_ledger={}",
        archive_path.display(),
        active_path.display()
    )?;
    Ok(())
}
