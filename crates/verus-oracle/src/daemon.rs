//! Background `Pub0` subscriber daemon for `verus-oracle`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ledger_core::TaskStatus;
use ledger_proto::Tx;
use ledgerd::{LedgerClient, TipSubscriber};

use crate::error::OracleError;
use crate::pipeline::{fetch_state_snapshot, verify_and_submit, OracleConfig};

const SUB_POLL_TIMEOUT: Duration = Duration::from_millis(50);

/// Handle to a running [`OracleDaemon`] background thread.
pub struct OracleHandle {
    shutdown: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl OracleHandle {
    /// Signals the daemon loop to stop and waits for the background thread to exit cleanly.
    pub fn shutdown(mut self) -> Result<(), OracleError> {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            handle.join().map_err(|_| OracleError::ThreadJoin)?;
        }
        Ok(())
    }
}

impl Drop for OracleHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            if handle.join().is_err() {
                tracing::error!("oracle background thread panicked during drop");
            }
        }
    }
}

/// Fresh-context verification daemon that catches up pending candidates and tails `Pub0`.
pub struct OracleDaemon;

impl OracleDaemon {
    /// Connects to `ledgerd` (`Sub0` and `Req0`), processes any existing `PendingVerification`
    /// tasks, and spawns the background verification loop.
    pub fn start(config: OracleConfig) -> Result<OracleHandle, OracleError> {
        let subscriber = TipSubscriber::connect(&config.tip_addr)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);

        let join_handle = thread::Builder::new()
            .name("verus-oracle-daemon".to_string())
            .spawn(move || {
                run_daemon_loop(&config, &subscriber, &thread_shutdown);
            })?;

        tracing::info!("verus-oracle daemon started");

        Ok(OracleHandle {
            shutdown,
            join_handle: Some(join_handle),
        })
    }
}

fn run_daemon_loop(config: &OracleConfig, subscriber: &TipSubscriber, shutdown: &AtomicBool) {
    if let Err(err) = catch_up_pending_candidates(config) {
        tracing::warn!(error = %err, "initial pending-verification catch-up failed");
    }

    while !shutdown.load(Ordering::Acquire) {
        match subscriber.recv_block(SUB_POLL_TIMEOUT) {
            Ok(Some(block)) => {
                if let Tx::ProofCandidate {
                    task_id,
                    base_commit_hash,
                    git_commit_hash,
                } = block.tx
                {
                    if let Err(err) =
                        verify_and_submit(config, &task_id, &base_commit_hash, &git_commit_hash)
                    {
                        tracing::error!(
                            task_id,
                            base_commit = base_commit_hash,
                            commit = git_commit_hash,
                            error = %err,
                            "failed to verify proof candidate"
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(error = %err, "Pub0 receive error in oracle daemon");
            }
        }
    }
}

fn catch_up_pending_candidates(config: &OracleConfig) -> Result<(), OracleError> {
    let client = LedgerClient::connect(&config.propose_addr)?;
    let snapshot = fetch_state_snapshot(&client)?;

    for task in snapshot.tasks {
        if task.status == TaskStatus::PendingVerification {
            if let Some(commit) = task.pending_commit {
                let base_commit = task.pending_base_commit.as_deref().unwrap_or("");
                if let Err(err) = verify_and_submit(config, &task.id, base_commit, &commit) {
                    tracing::error!(
                        task_id = task.id,
                        base_commit,
                        commit,
                        error = %err,
                        "failed to verify pending candidate during catch-up"
                    );
                }
            }
        }
    }

    Ok(())
}
