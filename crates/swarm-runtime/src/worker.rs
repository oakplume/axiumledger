//! Parallel `@worker-*` pool executing DAG tasks in isolated `git worktree`s.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ledger_core::{BoardEntry, TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{
    agent_uuid_from_pubkey, AgentRole, AgentUuid, Block, BoardPostKind, Hash32, SigningKey, Tx,
};
use ledgerd::{LedgerClient, TipSubscriber};
use tokio::task::JoinHandle;

use crate::error::SwarmError;
use crate::executor::{TaskExecutionContext, WorkerExecutor};
use crate::rpc::{
    fetch_state_snapshot, generate_ephemeral_keypair, propose_tx_with_cas, CasOutcome,
    DEFAULT_CAS_RETRIES,
};
use crate::worktree::{WorktreeHandle, WorktreeManager};

/// Default task lock lease duration (15 minutes — realistic for LLM agent runs).
pub const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(900);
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

/// Derives the deterministic swarm integration branch name `swarm/<genesis_short>` from the
/// ledger's genesis block hash.
pub(crate) fn integration_branch_name(genesis_block_hash: Option<Hash32>) -> Option<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hash = genesis_block_hash?;
    let mut short_hex = String::with_capacity(12);
    for &byte in &hash[..6] {
        short_hex.push(HEX[(byte >> 4) as usize] as char);
        short_hex.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Some(format!("swarm/{short_hex}"))
}

/// Collects the latest verified commit hash for each direct parent in `depends_on` from `blocks`.
pub(crate) fn collect_verified_parent_commits(
    depends_on: &[String],
    blocks: &[Block],
) -> Vec<String> {
    let mut latest_by_task = BTreeMap::<&str, &str>::new();
    for block in blocks {
        if let Tx::ProofVerified {
            task_id,
            git_commit_hash,
            ..
        }
        | Tx::ProofVerifiedWithMetrics {
            task_id,
            git_commit_hash,
            ..
        } = &block.tx
        {
            latest_by_task.insert(task_id.as_str(), git_commit_hash.as_str());
        }
    }

    depends_on
        .iter()
        .filter_map(|dep| {
            latest_by_task
                .get(dep.as_str())
                .map(|hash| (*hash).to_string())
        })
        .collect()
}

/// Prepares an isolated worktree for `task_id` on `integration_branch` (merging verified parent
/// commits first) or falls back to `HEAD` when no integration branch is configured.
pub(crate) fn prepare_task_worktree<FBlocks>(
    worktrees: &WorktreeManager,
    task_id: &str,
    depends_on: &[String],
    integration_branch: Option<&str>,
    fetch_blocks: FBlocks,
) -> Result<WorktreeHandle, SwarmError>
where
    FBlocks: FnOnce() -> Result<Vec<Block>, SwarmError>,
{
    match integration_branch {
        Some(branch) => {
            worktrees.ensure_integration_branch(branch)?;
            if !depends_on.is_empty() {
                let blocks = fetch_blocks()?;
                for parent_commit in collect_verified_parent_commits(depends_on, &blocks) {
                    if let Err(err) = worktrees.merge_commit_into_branch(branch, &parent_commit) {
                        match err {
                            SwarmError::MergeConflict {
                                branch: conflict_branch,
                                commit,
                                details,
                            } => {
                                tracing::warn!(
                                    task_id,
                                    branch = %conflict_branch,
                                    parent_commit = %commit,
                                    details = %details,
                                    "skipping conflicting parent commit merge; continuing task from integration branch"
                                );
                            }
                            other => return Err(other),
                        }
                    }
                }
            }
            worktrees.create_worktree_from(task_id, branch)
        }
        None => worktrees.create_worktree(task_id),
    }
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
        if let Err(err) = execute_claimed_task(&session, candidate) {
            tracing::error!(
                worker_idx,
                task_id = %candidate.id,
                error = %err,
                "worker failed while executing claimed task"
            );
            return Err(err);
        }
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
    let mut parent_handoff_blobs = Vec::with_capacity(parent_handoffs.len());
    for entry in &parent_handoffs {
        parent_handoff_blobs.push(session.client.get_blob(entry.payload_hash)?);
    }

    let blocks = session.client.get_blocks(0)?;
    let intent_text = blocks.iter().find_map(|block| match &block.tx {
        Tx::IntentSubmitted {
            instructions_hash, ..
        } => session
            .client
            .get_blob(*instructions_hash)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        _ => None,
    });
    let last_rejection_log = blocks.iter().rev().find_map(|block| match &block.tx {
        Tx::ProofRejected {
            task_id: rejected_task,
            error_log_hash,
            ..
        } if rejected_task == task_id => session
            .client
            .get_blob(*error_log_hash)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        _ => None,
    });

    let integration_branch = integration_branch_name(snapshot.genesis_block_hash);
    let worktree = prepare_task_worktree(
        session.worktrees,
        task_id,
        &task.depends_on,
        integration_branch.as_deref(),
        || Ok(blocks.clone()),
    )?;

    let base_commit_hash = worktree.base_commit_hash().to_string();

    let ctx = TaskExecutionContext {
        task_id: task.id.clone(),
        target_module: task.target_module.clone(),
        worktree_path: worktree.path().to_path_buf(),
        parent_handoffs,
        parent_handoff_blobs,
        intent_text,
        last_rejection_log,
    };

    // WorktreeHandle::drop cleans up the worktree automatically if execute() returns Err.
    // Once execute() commits to shared .git/objects, remove the worktree before submitting
    // ProofCandidate so a fast retry by another worker after ProofRejected cannot race on
    // the same `.worktrees/wt-<task_id>` path.
    let output = session.executor.execute(&ctx)?;
    worktree.cleanup()?;

    let payload_hash = session.client.put_blob(&output.handoff_payload)?;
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
                base_commit_hash: base_commit_hash.clone(),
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

        if let Some(branch) = integration_branch.as_deref() {
            let resolved_snap = fetch_state_snapshot(session.client)?;
            let is_completed = resolved_snap
                .tasks
                .iter()
                .any(|t| t.id == task_id && t.status == TaskStatus::Completed);
            if is_completed {
                merge_completed_commit_or_escalate(
                    session.worker_idx,
                    session.client,
                    session.worker_key,
                    session.worktrees,
                    task_id,
                    branch,
                    &candidate_commit,
                )?;
            }
        }
    }

    Ok(())
}

/// Merges a verified task commit into `integration_branch`. If a git merge conflict occurs,
/// records a warning and posts a `BoardPostKind::Escalation` on the ledger instead of aborting
/// the swarm daemon so independent tasks continue running.
#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_completed_commit_or_escalate(
    worker_idx: usize,
    client: &LedgerClient,
    worker_key: &SigningKey,
    worktrees: &WorktreeManager,
    task_id: &str,
    branch: &str,
    candidate_commit: &str,
) -> Result<(), SwarmError> {
    match worktrees.merge_commit_into_branch(branch, candidate_commit) {
        Ok(_) => Ok(()),
        Err(SwarmError::MergeConflict {
            branch: conflict_branch,
            commit,
            details,
        }) => {
            tracing::warn!(
                worker = worker_idx,
                task_id,
                branch = %conflict_branch,
                commit = %commit,
                details = %details,
                "merge conflict integrating verified task commit; escalating instead of crashing swarm"
            );
            let msg = format!(
                "merge conflict integrating verified commit {commit} for task '{task_id}' into '{conflict_branch}': {details}. Rebase onto '{conflict_branch}' and re-apply changes."
            );
            let payload_hash = client.put_blob(msg.as_bytes())?;
            let esc_outcome =
                propose_tx_with_cas(client, worker_key, DEFAULT_CAS_RETRIES, |latest, _| {
                    (latest.phase == WorkflowPhase::AutonomousExecution).then(|| Tx::BoardPost {
                        task_id: task_id.to_string(),
                        kind: BoardPostKind::Escalation,
                        payload_hash,
                    })
                })?;
            if let CasOutcome::Rejected(reason) = esc_outcome {
                tracing::warn!(
                    worker = worker_idx,
                    task_id,
                    reason,
                    "merge conflict escalation post rejected"
                );
            }
            Ok(())
        }
        Err(other) => Err(other),
    }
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
