//! Parallel `@worker-*` pool executing DAG tasks in isolated `git worktree`s.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ledger_core::{BoardEntry, TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{agent_uuid_from_pubkey, AgentRole, AgentUuid, BoardPostKind, SigningKey, Tx};
use ledgerd::{LedgerClient, TipSubscriber};
use tokio::task::JoinHandle;

use crate::error::SwarmError;
use crate::executor::{TaskExecutionContext, WorkerExecutor};
use crate::rpc::{
    fetch_state_snapshot, generate_ephemeral_keypair, propose_tx_with_cas, CasOutcome,
    DEFAULT_CAS_RETRIES,
};
use crate::worktree::WorktreeManager;

const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(60);
const DEFAULT_WORKER_POLL: Duration = Duration::from_millis(40);
const DEFAULT_MODEL_TIER: &str = "tier-1";

/// Configuration for [`WorkerPool`].
pub struct WorkerPoolConfig {
    pub repo_path: PathBuf,
    pub propose_addr: String,
    pub tip_addr: String,
    pub coordinator_signing_key: SigningKey,
    pub worker_count: usize,
    pub lease_duration: Duration,
    pub poll_interval: Duration,
    pub model_tier: String,
}

impl WorkerPoolConfig {
    /// Creates a [`WorkerPoolConfig`] with sensible defaults for lease duration and polling.
    pub fn new(
        repo_path: PathBuf,
        propose_addr: String,
        tip_addr: String,
        coordinator_signing_key: SigningKey,
        worker_count: usize,
    ) -> Self {
        Self {
            repo_path,
            propose_addr,
            tip_addr,
            coordinator_signing_key,
            worker_count,
            lease_duration: DEFAULT_LEASE_DURATION,
            poll_interval: DEFAULT_WORKER_POLL,
            model_tier: DEFAULT_MODEL_TIER.to_string(),
        }
    }
}

/// Handle to a running [`WorkerPool`] of concurrent Tokio tasks.
pub struct WorkerPoolHandle {
    shutdown: Arc<AtomicBool>,
    handles: Vec<JoinHandle<Result<(), SwarmError>>>,
}

impl WorkerPoolHandle {
    /// Returns `true` when every worker task in the pool has finished.
    pub fn is_finished(&self) -> bool {
        self.handles.iter().all(JoinHandle::is_finished)
    }

    /// Waits for all worker tasks to finish naturally (e.g., when `AutonomousExecution` ends).
    pub async fn wait(mut self) -> Result<(), SwarmError> {
        let mut first_err: Option<SwarmError> = None;
        for handle in self.handles.drain(..) {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(join_err) => {
                    if first_err.is_none() {
                        first_err = Some(SwarmError::TaskJoin(join_err.to_string()));
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Signals all workers to stop and waits for them to exit cleanly.
    pub async fn shutdown(self) -> Result<(), SwarmError> {
        self.shutdown.store(true, Ordering::Release);
        self.wait().await
    }
}

impl Drop for WorkerPoolHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

/// Parallel worker pool that claims `Ready` DAG tasks via CAS and executes them in git worktrees.
pub struct WorkerPool;

impl WorkerPool {
    /// Spawns `config.worker_count` concurrent worker tasks on the current Tokio runtime.
    pub fn spawn(
        config: WorkerPoolConfig,
        executor: Arc<dyn WorkerExecutor>,
    ) -> Result<WorkerPoolHandle, SwarmError> {
        if config.worker_count == 0 {
            return Err(SwarmError::CliArgs(
                "worker_count must be at least 1".to_string(),
            ));
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let worktrees = WorktreeManager::new(config.repo_path.clone());
        let shared_config = Arc::new(config);
        let mut handles = Vec::with_capacity(shared_config.worker_count);

        for worker_idx in 0..shared_config.worker_count {
            let cfg = Arc::clone(&shared_config);
            let exec = Arc::clone(&executor);
            let wt = worktrees.clone();
            let stop = Arc::clone(&shutdown);

            let handle = tokio::spawn(async move {
                tokio::task::spawn_blocking(move || {
                    run_worker_loop(worker_idx, &cfg, &exec, &wt, &stop)
                })
                .await
                .map_err(|err| SwarmError::TaskJoin(err.to_string()))?
            });
            handles.push(handle);
        }

        Ok(WorkerPoolHandle { shutdown, handles })
    }
}

/// Returns `true` once the workflow has progressed past `AutonomousExecution`.
pub(crate) fn is_post_execution_phase(phase: WorkflowPhase) -> bool {
    matches!(
        phase,
        WorkflowPhase::AwaitingExternalVerification
            | WorkflowPhase::AwaitingSeal
            | WorkflowPhase::Sealed
    )
}

/// Collects all `BoardPostKind::Handoff` entries emitted by `task`'s direct `depends_on` parents.
pub(crate) fn collect_parent_handoffs(
    task: &TaskState,
    swarm_board: &[BoardEntry],
) -> Vec<BoardEntry> {
    swarm_board
        .iter()
        .filter(|entry| {
            entry.kind == BoardPostKind::Handoff
                && task.depends_on.iter().any(|dep| dep == &entry.task_id)
        })
        .cloned()
        .collect()
}

fn run_worker_loop(
    worker_idx: usize,
    config: &WorkerPoolConfig,
    executor: &Arc<dyn WorkerExecutor>,
    worktrees: &WorktreeManager,
    shutdown: &AtomicBool,
) -> Result<(), SwarmError> {
    let worker_key = generate_ephemeral_keypair()?;
    let worker_pubkey = worker_key.verifying_key().to_bytes();
    let worker_uuid = agent_uuid_from_pubkey(&worker_pubkey);

    let client = LedgerClient::connect(&config.propose_addr)?;
    let subscriber = TipSubscriber::connect(&config.tip_addr)?;
    let lease_ns = i64::try_from(config.lease_duration.as_nanos())
        .map_err(|err| SwarmError::Clock(err.to_string()))?;

    let mut registered = false;

    while !shutdown.load(Ordering::Acquire) {
        let snapshot = fetch_state_snapshot(&client)?;
        if is_post_execution_phase(snapshot.phase) {
            tracing::info!(
                worker = worker_idx,
                phase = ?snapshot.phase,
                "workflow left AutonomousExecution; worker exiting cleanly"
            );
            break;
        }

        if snapshot.phase != WorkflowPhase::AutonomousExecution {
            wait_for_tip_or_timeout(&subscriber, config.poll_interval);
            continue;
        }

        if !registered {
            let outcome = propose_tx_with_cas(
                &client,
                &config.coordinator_signing_key,
                DEFAULT_CAS_RETRIES,
                |latest, _| {
                    (latest.phase == WorkflowPhase::AutonomousExecution).then(|| {
                        Tx::AgentRegister {
                            worker_pubkey,
                            role: AgentRole::Worker,
                            model_tier: config.model_tier.clone(),
                        }
                    })
                },
            )?;
            match outcome {
                CasOutcome::Committed { .. } => registered = true,
                CasOutcome::Skipped => continue,
                CasOutcome::Rejected(reason) => {
                    return Err(SwarmError::ProposalRejected(format!(
                        "worker-{worker_idx} registration rejected: {reason}"
                    )));
                }
            }
        }

        let ready_tasks: Vec<TaskState> = snapshot
            .tasks
            .into_iter()
            .filter(|task| task.status == TaskStatus::Ready)
            .collect();

        if ready_tasks.is_empty() {
            wait_for_tip_or_timeout(&subscriber, config.poll_interval);
            continue;
        }

        let candidate = &ready_tasks[worker_idx % ready_tasks.len()];
        let claimed = try_claim_task(&client, &worker_key, &candidate.id, lease_ns)?;
        if !claimed {
            continue;
        }

        let session = WorkerSession {
            worker_idx,
            client: &client,
            subscriber: &subscriber,
            worker_key: &worker_key,
            worker_uuid,
            poll_interval: config.poll_interval,
            executor,
            worktrees,
            shutdown,
        };
        execute_claimed_task(&session, candidate)?;
    }

    Ok(())
}

fn try_claim_task(
    client: &LedgerClient,
    worker_key: &SigningKey,
    task_id: &str,
    lease_ns: i64,
) -> Result<bool, SwarmError> {
    let outcome =
        propose_tx_with_cas(client, worker_key, DEFAULT_CAS_RETRIES, |latest, now_ns| {
            let can_claim = latest.phase == WorkflowPhase::AutonomousExecution
                && latest
                    .tasks
                    .iter()
                    .any(|task| task.id == task_id && task.status == TaskStatus::Ready);
            can_claim.then(|| Tx::LockClaim {
                task_id: task_id.to_string(),
                lease_until_ns: now_ns.saturating_add(lease_ns),
            })
        })?;

    match outcome {
        CasOutcome::Committed { .. } => Ok(true),
        CasOutcome::Skipped | CasOutcome::Rejected(_) => Ok(false),
    }
}

struct WorkerSession<'a> {
    worker_idx: usize,
    client: &'a LedgerClient,
    subscriber: &'a TipSubscriber,
    worker_key: &'a SigningKey,
    worker_uuid: AgentUuid,
    poll_interval: Duration,
    executor: &'a Arc<dyn WorkerExecutor>,
    worktrees: &'a WorktreeManager,
    shutdown: &'a AtomicBool,
}

fn execute_claimed_task(session: &WorkerSession<'_>, task: &TaskState) -> Result<(), SwarmError> {
    let task_id = task.id.as_str();
    let snapshot = fetch_state_snapshot(session.client)?;
    let parent_handoffs = collect_parent_handoffs(task, &snapshot.swarm_board);
    let worktree = session.worktrees.create_worktree(task_id)?;

    let ctx = TaskExecutionContext {
        task_id: task.id.clone(),
        target_module: task.target_module.clone(),
        worktree_path: worktree.path().to_path_buf(),
        parent_handoffs,
    };

    // WorktreeHandle::drop cleans up the worktree automatically if execute() returns Err.
    let output = session.executor.execute(&ctx)?;

    let payload_hash = *blake3::hash(&output.handoff_payload).as_bytes();
    let handoff_outcome = propose_tx_with_cas(
        session.client,
        session.worker_key,
        DEFAULT_CAS_RETRIES,
        |latest, _| {
            (latest.phase == WorkflowPhase::AutonomousExecution).then(|| Tx::BoardPost {
                task_id: task_id.to_string(),
                kind: BoardPostKind::Handoff,
                payload_hash,
            })
        },
    )?;
    if let CasOutcome::Rejected(reason) = handoff_outcome {
        tracing::warn!(
            worker = session.worker_idx,
            task_id,
            reason,
            "handoff rejected"
        );
    }

    let candidate_commit = output.git_commit_hash.clone();
    let candidate_outcome = propose_tx_with_cas(
        session.client,
        session.worker_key,
        DEFAULT_CAS_RETRIES,
        |latest, _| {
            let still_locked_by_us = latest.phase == WorkflowPhase::AutonomousExecution
                && latest.tasks.iter().any(|t| {
                    t.id == task_id
                        && t.status == TaskStatus::Locked
                        && t.locked_by == Some(session.worker_uuid)
                });
            still_locked_by_us.then(|| Tx::ProofCandidate {
                task_id: task_id.to_string(),
                git_commit_hash: candidate_commit.clone(),
            })
        },
    )?;

    if matches!(candidate_outcome, CasOutcome::Committed { .. }) {
        wait_for_task_resolution(
            session.client,
            session.subscriber,
            task_id,
            session.worker_uuid,
            session.poll_interval,
            session.shutdown,
        )?;
    }

    worktree.cleanup()?;
    Ok(())
}

fn wait_for_task_resolution(
    client: &LedgerClient,
    subscriber: &TipSubscriber,
    task_id: &str,
    worker_uuid: AgentUuid,
    poll_interval: Duration,
    shutdown: &AtomicBool,
) -> Result<(), SwarmError> {
    while !shutdown.load(Ordering::Acquire) {
        let snapshot = fetch_state_snapshot(client)?;
        if is_post_execution_phase(snapshot.phase) {
            return Ok(());
        }

        let still_ours = snapshot.tasks.iter().any(|task| {
            task.id == task_id
                && task.status == TaskStatus::PendingVerification
                && task.locked_by == Some(worker_uuid)
        });
        if !still_ours {
            return Ok(());
        }

        wait_for_tip_or_timeout(subscriber, poll_interval);
    }
    Ok(())
}

fn wait_for_tip_or_timeout(subscriber: &TipSubscriber, timeout: Duration) {
    if let Err(err) = subscriber.recv_block(timeout) {
        tracing::warn!(error = %err, "worker Pub0 receive error");
    }
}
