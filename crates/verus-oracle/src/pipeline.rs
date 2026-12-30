//! Core verification pipeline and CAS-retried verdict submission to `ledgerd`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ledger_core::TaskStatus;
use ledger_proto::{sign_block, FileHash, Hash32, OracleMetrics, SigningKey, Tx};
use ledgerd::{LedgerClient, ProposeResponse};

use crate::audit::{
    audit_diff_added_lines, check_frozen_spec_manifest, hash_str, run_custom_verify_cmd,
    run_mock_verus_scan, run_real_verus, DEFAULT_VERIFY_TIMEOUT_SECS,
};
use crate::bench::run_benchmark_cmd;
use crate::error::OracleError;
use crate::git::{CheckoutOutcome, TempCheckout};
use crate::hooks::{run_verification_hooks, HooksOutcome, VerificationHooks};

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
    pub timeout_secs: u64,
    pub rlimit: Option<u64>,
    pub hooks: VerificationHooks,
    pub bench_cmd: Option<String>,
    pub bench_args: Vec<String>,
}

/// Optional execution controls for [`verify_commit_with_options`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub verus_bin: Option<PathBuf>,
    pub verify_cmd: Option<String>,
    pub verify_args: Vec<String>,
    pub timeout_secs: Option<u64>,
    pub rlimit: Option<u64>,
    pub hooks: VerificationHooks,
    pub bench_cmd: Option<String>,
    pub bench_args: Vec<String>,
}

/// Deterministic outcome produced by verifying a candidate git commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Verified {
        artifact_hash: Hash32,
        log_bytes: Vec<u8>,
        metrics: Option<OracleMetrics>,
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
    verify_commit_with_options(
        repo_path,
        base_commit_hash,
        commit_hash,
        frozen_spec_manifest,
        mock_verus,
        &VerifyOptions {
            verus_bin: verus_bin.map(Path::to_path_buf),
            verify_cmd: verify_cmd.map(str::to_string),
            verify_args: verify_args.to_vec(),
            ..VerifyOptions::default()
        },
    )
}

/// Executes the full fresh-context verification pipeline with solver fuel limits, optional
/// holdout/vacuity/mutation hooks, and optional deterministic benchmark metrics collection.
pub fn verify_commit_with_options(
    repo_path: &Path,
    base_commit_hash: &str,
    commit_hash: &str,
    frozen_spec_manifest: &[FileHash],
    mock_verus: bool,
    options: &VerifyOptions,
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

    let timeout_secs = options.timeout_secs.unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS);
    if timeout_secs == 0 {
        return Err(OracleError::CliArgs(
            "timeout_secs must be greater than zero".to_string(),
        ));
    }
    let timeout = Duration::from_secs(timeout_secs);

    let primary = if let Some(cmd) = options.verify_cmd.as_deref() {
        run_custom_verify_cmd(
            checkout.path(),
            cmd,
            &options.verify_args,
            timeout,
            options.rlimit,
        )
    } else if mock_verus {
        run_mock_verus_scan(checkout.path())
    } else {
        run_real_verus(
            checkout.path(),
            options.verus_bin.as_deref(),
            timeout,
            options.rlimit,
        )
    }?;

    let (mut log_bytes, _primary_hash) = match primary {
        VerificationOutcome::Verified {
            artifact_hash,
            log_bytes,
            ..
        } => (log_bytes, artifact_hash),
        rejected => return Ok(rejected),
    };

    match run_verification_hooks(checkout.path(), &options.hooks, timeout, options.rlimit)? {
        HooksOutcome::Passed(hook_logs) => {
            if !hook_logs.is_empty() {
                if !log_bytes.is_empty() {
                    log_bytes.push(b'\n');
                }
                log_bytes.extend_from_slice(&hook_logs);
            }
        }
        HooksOutcome::Failed {
            reason,
            log_bytes: hook_logs,
        } => {
            if !log_bytes.is_empty() {
                log_bytes.push(b'\n');
            }
            log_bytes.extend_from_slice(&hook_logs);
            let error_log_hash = *blake3::hash(&log_bytes).as_bytes();
            return Ok(VerificationOutcome::Rejected {
                reason,
                error_log_hash,
                log_bytes,
            });
        }
    }

    let metrics = match options.bench_cmd.as_deref() {
        Some(bench_cmd) => match run_benchmark_cmd(
            checkout.path(),
            bench_cmd,
            &options.bench_args,
            timeout,
            options.rlimit,
        ) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                let reason = format!("benchmark command failed: {err}");
                if !log_bytes.is_empty() {
                    log_bytes.push(b'\n');
                }
                log_bytes.extend_from_slice(reason.as_bytes());
                let error_log_hash = *blake3::hash(&log_bytes).as_bytes();
                return Ok(VerificationOutcome::Rejected {
                    reason,
                    error_log_hash,
                    log_bytes,
                });
            }
        },
        None => None,
    };

    let artifact_hash = *blake3::hash(&log_bytes).as_bytes();
    Ok(VerificationOutcome::Verified {
        artifact_hash,
        log_bytes,
        metrics,
    })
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

    let outcome = verify_commit_with_options(
        &config.repo_path,
        base_commit_hash,
        git_commit_hash,
        &initial.frozen_spec_manifest,
        config.mock_verus,
        &VerifyOptions {
            verus_bin: config.verus_bin.clone(),
            verify_cmd: config.verify_cmd.clone(),
            verify_args: config.verify_args.clone(),
            timeout_secs: Some(config.timeout_secs),
            rlimit: config.rlimit,
            hooks: config.hooks.clone(),
            bench_cmd: config.bench_cmd.clone(),
            bench_args: config.bench_args.clone(),
        },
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
        VerificationOutcome::Verified {
            artifact_hash,
            metrics: Some(metrics),
            ..
        } => Tx::ProofVerifiedWithMetrics {
            task_id: task_id.to_string(),
            git_commit_hash: git_commit_hash.to_string(),
            artifact_hash: *artifact_hash,
            metrics: metrics.clone(),
        },
        VerificationOutcome::Verified {
            artifact_hash,
            metrics: None,
            ..
        } => Tx::ProofVerified {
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
