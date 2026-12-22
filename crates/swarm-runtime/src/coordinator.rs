//! `@coordinator` daemon: monitors leases, escalates repeated rejections, and splits stalled tasks.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ledger_core::{TaskStatus, WorkflowPhase};
use ledger_proto::{BoardPostKind, SigningKey, TaskNode, Tx};
use ledgerd::{LedgerClient, TipSubscriber};

use crate::error::SwarmError;
use crate::rpc::{
    current_timestamp_ns, fetch_state_snapshot, propose_tx_with_cas, CasOutcome, StateSnapshot,
    DEFAULT_CAS_RETRIES,
};

/// Default rejection threshold before `@coordinator` posts an escalation `BoardPost`.
pub const DEFAULT_ESCALATION_THRESHOLD: u32 = 3;

/// Default rejection threshold before `@coordinator` emits a `TaskSplit`.
pub const DEFAULT_SPLIT_THRESHOLD: u32 = 6;

const DEFAULT_COORDINATOR_POLL: Duration = Duration::from_millis(50);

/// Configuration for [`Coordinator`].
pub struct CoordinatorConfig {
    pub propose_addr: String,
    pub tip_addr: String,
    pub coordinator_signing_key: SigningKey,
    pub escalation_threshold: u32,
    pub split_threshold: u32,
    pub poll_interval: Duration,
}

impl CoordinatorConfig {
    /// Creates a [`CoordinatorConfig`] using default thresholds (escalate at 3, split at 6).
    pub fn new(
        propose_addr: String,
        tip_addr: String,
        coordinator_signing_key: SigningKey,
    ) -> Self {
        Self {
            propose_addr,
            tip_addr,
            coordinator_signing_key,
            escalation_threshold: DEFAULT_ESCALATION_THRESHOLD,
            split_threshold: DEFAULT_SPLIT_THRESHOLD,
            poll_interval: DEFAULT_COORDINATOR_POLL,
        }
    }
}

/// Handle to a running [`Coordinator`] background thread.
pub struct CoordinatorHandle {
    shutdown: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl CoordinatorHandle {
    /// Signals the coordinator loop to stop and waits for the background thread to exit cleanly.
    pub fn shutdown(mut self) -> Result<(), SwarmError> {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            handle
                .join()
                .map_err(|_| SwarmError::TaskJoin("coordinator thread panicked".to_string()))?;
        }
        Ok(())
    }
}

impl Drop for CoordinatorHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            if handle.join().is_err() {
                tracing::error!("coordinator background thread panicked during drop");
            }
        }
    }
}

/// Background `@coordinator` daemon subscribing to `Pub0` and polling `GetState`.
pub struct Coordinator;

impl Coordinator {
    /// Connects to `ledgerd`'s `Pub0` socket and starts the coordinator monitoring loop.
    pub fn start(config: CoordinatorConfig) -> Result<CoordinatorHandle, SwarmError> {
        let subscriber = TipSubscriber::connect(&config.tip_addr)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);

        let join_handle = thread::Builder::new()
            .name("swarm-coordinator".to_string())
            .spawn(move || {
                run_coordinator_loop(&config, &subscriber, &thread_shutdown);
            })?;

        tracing::info!("swarm coordinator started");

        Ok(CoordinatorHandle {
            shutdown,
            join_handle: Some(join_handle),
        })
    }
}

/// Deterministically plans coordinator remediation transactions for `snapshot` at `now_ns`.
///
/// Only emits actions during [`WorkflowPhase::AutonomousExecution`]:
/// 1. `Tx::LeaseExpire` for any locked/pending task with `now_ns > lease_until_ns`.
/// 2. `Tx::TaskSplit` for any active task with `retry_count >= split_threshold`.
/// 3. `Tx::BoardPost(Escalation)` for any active task with `retry_count >= escalation_threshold`
///    that has not already been escalated on `swarm_board`.
pub fn plan_coordinator_actions(
    snapshot: &StateSnapshot,
    now_ns: i64,
    escalation_threshold: u32,
    split_threshold: u32,
) -> Vec<Tx> {
    if snapshot.phase != WorkflowPhase::AutonomousExecution {
        return Vec::new();
    }

    let existing_ids: BTreeSet<&str> = snapshot.tasks.iter().map(|task| task.id.as_str()).collect();
    let mut actions = Vec::new();

    for task in &snapshot.tasks {
        if matches!(
            task.status,
            TaskStatus::Locked | TaskStatus::PendingVerification
        ) && task
            .lease_until_ns
            .is_some_and(|lease_until| now_ns > lease_until)
        {
            actions.push(Tx::LeaseExpire {
                task_id: task.id.clone(),
            });
        }

        if matches!(task.status, TaskStatus::Completed | TaskStatus::Split) {
            continue;
        }

        if task.retry_count >= split_threshold {
            let subtasks = build_split_subtasks(&task.id, &task.target_module, &existing_ids);
            actions.push(Tx::TaskSplit {
                parent_task_id: task.id.clone(),
                subtasks,
            });
        } else if task.retry_count >= escalation_threshold {
            let already_escalated = snapshot
                .swarm_board
                .iter()
                .any(|entry| entry.task_id == task.id && entry.kind == BoardPostKind::Escalation);
            if !already_escalated {
                let payload = format!(
                    "escalation:task={};retries={};action=promote_model_tier",
                    task.id, task.retry_count
                );
                let payload_hash = *blake3::hash(payload.as_bytes()).as_bytes();
                actions.push(Tx::BoardPost {
                    task_id: task.id.clone(),
                    kind: BoardPostKind::Escalation,
                    payload_hash,
                });
            }
        }
    }

    actions
}

/// Executes a single coordinator inspection and remediation pass against `ledgerd`.
///
/// Returns the number of coordinator blocks committed during this pass.
pub fn run_coordinator_cycle(
    client: &LedgerClient,
    signing_key: &SigningKey,
    escalation_threshold: u32,
    split_threshold: u32,
) -> Result<usize, SwarmError> {
    let snapshot = fetch_state_snapshot(client)?;
    let now_ns = current_timestamp_ns()?;
    let planned =
        plan_coordinator_actions(&snapshot, now_ns, escalation_threshold, split_threshold);

    let mut committed = 0usize;
    for action in planned {
        let outcome = propose_tx_with_cas(
            client,
            signing_key,
            DEFAULT_CAS_RETRIES,
            |latest, latest_now_ns| {
                action_still_applicable(
                    latest,
                    latest_now_ns,
                    &action,
                    escalation_threshold,
                    split_threshold,
                )
                .then(|| action.clone())
            },
        )?;

        match outcome {
            CasOutcome::Committed { height, .. } => {
                committed += 1;
                tracing::info!(height, tx = ?action, "coordinator committed remediation block");
            }
            CasOutcome::Skipped => {
                tracing::debug!(tx = ?action, "coordinator skipped stale action after CAS refresh");
            }
            CasOutcome::Rejected(reason) => {
                tracing::warn!(reason, tx = ?action, "coordinator action rejected by ledgerd");
            }
        }
    }

    Ok(committed)
}

pub(crate) fn action_still_applicable(
    snapshot: &StateSnapshot,
    now_ns: i64,
    action: &Tx,
    escalation_threshold: u32,
    split_threshold: u32,
) -> bool {
    if snapshot.phase != WorkflowPhase::AutonomousExecution {
        return false;
    }

    match action {
        Tx::LeaseExpire { task_id } => snapshot.tasks.iter().any(|task| {
            task.id == *task_id
                && matches!(
                    task.status,
                    TaskStatus::Locked | TaskStatus::PendingVerification
                )
                && task
                    .lease_until_ns
                    .is_some_and(|lease_until| now_ns > lease_until)
        }),
        Tx::BoardPost {
            task_id,
            kind: BoardPostKind::Escalation,
            ..
        } => {
            let needs_escalation = snapshot.tasks.iter().any(|task| {
                task.id == *task_id
                    && !matches!(task.status, TaskStatus::Completed | TaskStatus::Split)
                    && task.retry_count >= escalation_threshold
                    && task.retry_count < split_threshold
            });
            let already_escalated = snapshot
                .swarm_board
                .iter()
                .any(|entry| entry.task_id == *task_id && entry.kind == BoardPostKind::Escalation);
            needs_escalation && !already_escalated
        }
        Tx::TaskSplit { parent_task_id, .. } => snapshot.tasks.iter().any(|task| {
            task.id == *parent_task_id
                && !matches!(task.status, TaskStatus::Completed | TaskStatus::Split)
                && task.retry_count >= split_threshold
        }),
        _ => false,
    }
}

fn build_split_subtasks(
    parent_id: &str,
    target_module: &str,
    existing_ids: &BTreeSet<&str>,
) -> Vec<TaskNode> {
    let mut suffix = 1u32;
    let (part1_id, part2_id) = loop {
        let candidate1 = if suffix == 1 {
            format!("{parent_id}__part1")
        } else {
            format!("{parent_id}__split{suffix}_part1")
        };
        let candidate2 = if suffix == 1 {
            format!("{parent_id}__part2")
        } else {
            format!("{parent_id}__split{suffix}_part2")
        };
        if !existing_ids.contains(candidate1.as_str())
            && !existing_ids.contains(candidate2.as_str())
        {
            break (candidate1, candidate2);
        }
        suffix = suffix.saturating_add(1);
    };

    vec![
        TaskNode {
            id: part1_id.clone(),
            target_module: format!("{target_module}::part1"),
            depends_on: Vec::new(),
        },
        TaskNode {
            id: part2_id,
            target_module: format!("{target_module}::part2"),
            depends_on: vec![part1_id],
        },
    ]
}

fn run_coordinator_loop(
    config: &CoordinatorConfig,
    subscriber: &TipSubscriber,
    shutdown: &AtomicBool,
) {
    let client = match LedgerClient::connect(&config.propose_addr) {
        Ok(client) => client,
        Err(err) => {
            tracing::error!(error = %err, "coordinator failed to connect to ledgerd");
            return;
        }
    };

    while !shutdown.load(Ordering::Acquire) {
        if let Err(err) = run_coordinator_cycle(
            &client,
            &config.coordinator_signing_key,
            config.escalation_threshold,
            config.split_threshold,
        ) {
            tracing::warn!(error = %err, "coordinator monitoring cycle failed");
        }

        if let Err(err) = subscriber.recv_block(config.poll_interval) {
            tracing::warn!(error = %err, "coordinator Pub0 receive error");
        }
    }
}
