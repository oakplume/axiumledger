//! Core verification pipeline and CAS-retried verdict submission to `ledgerd`.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ledger_core::TaskStatus;
use ledger_proto::{sign_block, FileHash, Hash32, SigningKey, Tx};
use ledgerd::{LedgerClient, ProposeResponse};

use crate::audit::{
    audit_diff_added_lines, check_frozen_spec_manifest, hash_str, run_custom_verify_cmd,
    run_mock_verus_scan, run_real_verus,
};
use crate::error::OracleError;
use crate::git::{CheckoutOutcome, TempCheckout};

const MAX_CAS_RETRIES: usize = 16;

/// Runtime configuration for `verus-oracle`.
#[derive(Debug, Clone)]
pub struct OracleConfig {
    pub repo_path: PathBuf,
    pub propose_addr: String,
    pub tip_addr: String,
    pub oracle_signing_key: SigningKey,
    pub mock_verus: bool,
    pub verus_bin: Option<PathBuf>,
    pub verify_cmd: Option<String>,
    pub verify_args: Vec<String>,
}

/// Deterministic outcome produced by verifying a candidate git commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Verified {
        artifact_hash: Hash32,
        log_bytes: Vec<u8>,
    },
    Rejected {
        reason: String,
        error_log_hash: Hash32,
        log_bytes: Vec<u8>,
    },
}

impl VerificationOutcome {
    /// Returns the raw verification log bytes whose BLAKE3 digest matches `artifact_hash` or `error_log_hash`.
    pub fn log_bytes(&self) -> &[u8] {
        match self {
            Self::Verified { log_bytes, .. } | Self::Rejected { log_bytes, .. } => log_bytes,
        }
    }
}

/// Executes the full fresh-context verification pipeline against `commit_hash` in `repo_path`:
/// 1. Clean temporary checkout (dropped automatically on return)
/// 2. Frozen specification manifest BLAKE3 verification
/// 3. Trusted-boundary git diff audit across `base_commit_hash..commit_hash`
/// 4. Verus verification (real `cargo verus verify -- --no-cheating` or `--mock-verus`)
pub fn verify_commit(
    repo_path: &Path,
    base_commit_hash: &str,
    commit_hash: &str,
    frozen_spec_manifest: &[FileHash],
    mock_verus: bool,
    verus_bin: Option<&Path>,
) -> Result<VerificationOutcome, OracleError> {
    verify_commit_with_cmd(
        repo_path,
        base_commit_hash,
        commit_hash,
        frozen_spec_manifest,
        mock_verus,
        verus_bin,
        None,
        &[],
    )
}

/// Executes the fresh-context verification pipeline, optionally running a pluggable
/// compliance/test/security command (`verify_cmd` + `verify_args`) instead of `cargo verus`.
#[allow(clippy::too_many_arguments)]
pub fn verify_commit_with_cmd(
    repo_path: &Path,
    base_commit_hash: &str,
    commit_hash: &str,
    frozen_spec_manifest: &[FileHash],
    mock_verus: bool,
    verus_bin: Option<&Path>,
    verify_cmd: Option<&str>,
    verify_args: &[String],
) -> Result<VerificationOutcome, OracleError> {
    let checkout = match TempCheckout::create(repo_path, commit_hash)? {
        CheckoutOutcome::Ready(checkout) => checkout,
        CheckoutOutcome::InvalidCommit(reason) => {
            let error_log_hash = hash_str(&reason);
            let log_bytes = reason.as_bytes().to_vec();
            return Ok(VerificationOutcome::Rejected {
                reason,
                error_log_hash,
                log_bytes,
            });
        }
    };

    if let Err(reason) = check_frozen_spec_manifest(checkout.path(), frozen_spec_manifest) {
        let error_log_hash = hash_str(&reason);
        let log_bytes = reason.as_bytes().to_vec();
        return Ok(VerificationOutcome::Rejected {
            reason,
            error_log_hash,
            log_bytes,
        });
    }

    let diff_text = checkout.diff_commit(base_commit_hash, commit_hash)?;
    if let Err(violations) = audit_diff_added_lines(&diff_text) {
        let log = violations.join("\n");
        let error_log_hash = hash_str(&log);
        return Ok(VerificationOutcome::Rejected {
            reason: format!(
                "trusted-boundary audit failed ({} violation(s)): {}",
                violations.len(),
                violations[0]
            ),
            error_log_hash,
            log_bytes: log.into_bytes(),
        });
    }

    if let Some(cmd) = verify_cmd {
        run_custom_verify_cmd(checkout.path(), cmd, verify_args)
    } else if mock_verus {
        run_mock_verus_scan(checkout.path())
    } else {
        run_real_verus(checkout.path(), verus_bin)
    }
}

/// Fetches the frozen spec manifest from `ledgerd`, verifies `git_commit_hash` against
/// `base_commit_hash`, stores the verification log in `ledgerd`'s `BlobStore`, and submits a
/// signed `Tx::ProofVerified` or `Tx::ProofRejected` block with CAS tip retry.
pub fn verify_and_submit(
    config: &OracleConfig,
    task_id: &str,
    base_commit_hash: &str,
    git_commit_hash: &str,
) -> Result<VerificationOutcome, OracleError> {
    let client = LedgerClient::connect(&config.propose_addr)?;
    let initial = fetch_state_snapshot(&client)?;

    let outcome = verify_commit_with_cmd(
        &config.repo_path,
        base_commit_hash,
        git_commit_hash,
        &initial.frozen_spec_manifest,
        config.mock_verus,
        config.verus_bin.as_deref(),
        config.verify_cmd.as_deref(),
        &config.verify_args,
    )?;

    let _stored_hash = client.put_blob(outcome.log_bytes())?;

    submit_verdict_with_retry(
        &client,
        &config.oracle_signing_key,
        task_id,
        git_commit_hash,
        &outcome,
    )?;

    Ok(outcome)
}

pub(crate) struct OracleStateSnapshot {
    pub(crate) height: u64,
    pub(crate) tip_hash: Hash32,
    pub(crate) tasks: Vec<ledger_core::TaskState>,
    pub(crate) frozen_spec_manifest: Vec<FileHash>,
}

pub(crate) fn fetch_state_snapshot(
    client: &LedgerClient,
) -> Result<OracleStateSnapshot, OracleError> {
    extract_state_snapshot(client.get_state()?)
}

pub(crate) fn extract_state_snapshot(
    response: ProposeResponse,
) -> Result<OracleStateSnapshot, OracleError> {
    match response {
        ProposeResponse::StateSnapshot {
            height,
            tip_hash,
            tasks,
            frozen_spec_manifest,
            ..
        } => Ok(OracleStateSnapshot {
            height,
            tip_hash,
            tasks,
            frozen_spec_manifest,
        }),
        other => Err(OracleError::UnexpectedResponse(format!("{other:?}"))),
    }
}

fn submit_verdict_with_retry(
    client: &LedgerClient,
    signing_key: &SigningKey,
    task_id: &str,
    git_commit_hash: &str,
    outcome: &VerificationOutcome,
) -> Result<(), OracleError> {
    submit_verdict_with_ops(
        signing_key,
        task_id,
        git_commit_hash,
        outcome,
        || client.get_state(),
        |prev_hash, block| client.propose_block(prev_hash, block),
    )
}

pub(crate) fn submit_verdict_with_ops<FState, FPropose>(
    signing_key: &SigningKey,
    task_id: &str,
    git_commit_hash: &str,
    outcome: &VerificationOutcome,
    mut get_state: FState,
    mut propose_block: FPropose,
) -> Result<(), OracleError>
where
    FState: FnMut() -> Result<ProposeResponse, ledgerd::LedgerdError>,
    FPropose: FnMut(Hash32, ledger_proto::Block) -> Result<ProposeResponse, ledgerd::LedgerdError>,
{
    for attempt in 0..MAX_CAS_RETRIES {
        let snapshot = extract_state_snapshot(get_state()?)?;

        let still_pending = snapshot.tasks.iter().any(|task| {
            task.id == task_id
                && task.status == TaskStatus::PendingVerification
                && task.pending_commit.as_deref() == Some(git_commit_hash)
        });
        if !still_pending {
            tracing::info!(
                task_id,
                commit = git_commit_hash,
                "skipping verdict submission because task is no longer pending this commit"
            );
            return Ok(());
        }

        let tx = build_verdict_tx(task_id, git_commit_hash, outcome);
        let timestamp_ns = current_timestamp_ns()?;
        let block = sign_block(
            signing_key,
            snapshot.height,
            snapshot.tip_hash,
            timestamp_ns,
            tx,
        )?;

        match propose_block(snapshot.tip_hash, block)? {
            ProposeResponse::Ack { height, .. } => {
                tracing::info!(
                    task_id,
                    commit = git_commit_hash,
                    height,
                    verified = matches!(outcome, VerificationOutcome::Verified { .. }),
                    "committed oracle verdict"
                );
                return Ok(());
            }
            ProposeResponse::Rejected { reason } if is_cas_conflict(&reason) => {
                tracing::info!(
                    task_id,
                    attempt = attempt + 1,
                    reason,
                    "CAS tip conflict while submitting verdict; retrying"
                );
            }
            ProposeResponse::Rejected { reason } => {
                return Err(OracleError::ProposalRejected(reason));
            }
            other => {
                return Err(OracleError::UnexpectedResponse(format!("{other:?}")));
            }
        }
    }

    Err(OracleError::CasRetriesExhausted {
        attempts: MAX_CAS_RETRIES,
    })
}

fn build_verdict_tx(task_id: &str, git_commit_hash: &str, outcome: &VerificationOutcome) -> Tx {
    match outcome {
        VerificationOutcome::Verified { artifact_hash, .. } => Tx::ProofVerified {
            task_id: task_id.to_string(),
            git_commit_hash: git_commit_hash.to_string(),
            artifact_hash: *artifact_hash,
        },
        VerificationOutcome::Rejected { error_log_hash, .. } => Tx::ProofRejected {
            task_id: task_id.to_string(),
            git_commit_hash: git_commit_hash.to_string(),
            error_log_hash: *error_log_hash,
        },
    }
}

pub(crate) fn is_cas_conflict(reason: &str) -> bool {
    reason.contains("CAS prev_hash mismatch") || reason.contains("prev_hash mismatch")
}

fn current_timestamp_ns() -> Result<i64, OracleError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| OracleError::Clock(err.to_string()))?;
    i64::try_from(duration.as_nanos()).map_err(|err| OracleError::Clock(err.to_string()))
}
