//! Pure DAG validation, topological acyclicity checks, and task-split rewiring.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ledger_proto::{TaskId, TaskNode};

use crate::state::{RejectReason, TaskState, TaskStatus};

/// Validates a fresh DAG for `DagConfirmed` and builds the initial `TaskState` map.
pub(crate) fn build_initial_dag(
    nodes: &[TaskNode],
) -> Result<BTreeMap<TaskId, TaskState>, RejectReason> {
    if nodes.is_empty() {
        return Err(RejectReason::InvalidDag(
            "DAG must contain at least one task".to_string(),
        ));
    }

    let mut tasks = BTreeMap::new();
    for node in nodes {
        if node.id.is_empty() {
            return Err(RejectReason::InvalidDag(
                "task id must not be empty".to_string(),
            ));
        }
        if tasks.contains_key(&node.id) {
            return Err(RejectReason::InvalidDag(format!(
                "duplicate task id: {}",
                node.id
            )));
        }
        let status = if node.depends_on.is_empty() {
            TaskStatus::Ready
        } else {
            TaskStatus::Blocked
        };
        tasks.insert(
            node.id.clone(),
            TaskState {
                id: node.id.clone(),
                target_module: node.target_module.clone(),
                depends_on: node.depends_on.clone(),
                status,
                locked_by: None,
                lease_until_ns: None,
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 0,
            },
        );
    }

    for task in tasks.values() {
        for dep in &task.depends_on {
            if dep == &task.id {
                return Err(RejectReason::InvalidDag(format!(
                    "task {} cannot depend on itself",
                    task.id
                )));
            }
            if !tasks.contains_key(dep) {
                return Err(RejectReason::InvalidDag(format!(
                    "task {} depends on missing task {}",
                    task.id, dep
                )));
            }
        }
    }

    ensure_acyclic(&tasks)?;
    Ok(tasks)
}

/// Validates a `TaskSplit` against `existing_tasks` and returns the full post-split task map.
///
/// The original `existing_tasks` map is untouched so callers preserve atomicity on error.
pub(crate) fn plan_task_split(
    existing_tasks: &BTreeMap<TaskId, TaskState>,
    parent_task_id: &TaskId,
    subtasks: &[TaskNode],
) -> Result<BTreeMap<TaskId, TaskState>, RejectReason> {
    let parent = existing_tasks
        .get(parent_task_id)
        .ok_or_else(|| RejectReason::UnknownTask(parent_task_id.clone()))?;

    if matches!(parent.status, TaskStatus::Completed | TaskStatus::Split) {
        return Err(RejectReason::CannotSplitTask {
            task_id: parent_task_id.clone(),
            status: parent.status,
        });
    }

    if subtasks.is_empty() {
        return Err(RejectReason::InvalidDag(
            "taskSplit requires at least one subtask".to_string(),
        ));
    }

    let mut subtask_ids = BTreeSet::new();
    for sub in subtasks {
        if sub.id.is_empty() {
            return Err(RejectReason::InvalidDag(
                "subtask id must not be empty".to_string(),
            ));
        }
        if !subtask_ids.insert(sub.id.clone()) {
            return Err(RejectReason::InvalidDag(format!(
                "duplicate subtask id: {}",
                sub.id
            )));
        }
        if existing_tasks.contains_key(&sub.id) {
            return Err(RejectReason::InvalidDag(format!(
                "subtask id {} already exists in DAG",
                sub.id
            )));
        }
    }

    let mut referenced_as_dep_within_split = BTreeSet::new();
    for sub in subtasks {
        for dep in &sub.depends_on {
            if dep == &sub.id {
                return Err(RejectReason::InvalidDag(format!(
                    "subtask {} cannot depend on itself",
                    sub.id
                )));
            }
            if dep == parent_task_id {
                return Err(RejectReason::InvalidDag(format!(
                    "subtask {} cannot depend on split parent {}",
                    sub.id, parent_task_id
                )));
            }
            if subtask_ids.contains(dep) {
                referenced_as_dep_within_split.insert(dep.clone());
            } else if let Some(existing_dep) = existing_tasks.get(dep) {
                if existing_dep.status == TaskStatus::Split {
                    return Err(RejectReason::InvalidDag(format!(
                        "subtask {} cannot depend on already-split task {}",
                        sub.id, dep
                    )));
                }
            } else {
                return Err(RejectReason::InvalidDag(format!(
                    "subtask {} depends on missing task {}",
                    sub.id, dep
                )));
            }
        }
    }

    let leaf_subtask_ids: Vec<TaskId> = subtasks
        .iter()
        .filter(|sub| !referenced_as_dep_within_split.contains(&sub.id))
        .map(|sub| sub.id.clone())
        .collect();

    if leaf_subtask_ids.is_empty() {
        return Err(RejectReason::InvalidDag(
            "subtasks contain a cycle".to_string(),
        ));
    }

    let mut updated = existing_tasks.clone();

    if let Some(parent_entry) = updated.get_mut(parent_task_id) {
        parent_entry.status = TaskStatus::Split;
        parent_entry.locked_by = None;
        parent_entry.lease_until_ns = None;
        parent_entry.pending_base_commit = None;
        parent_entry.pending_commit = None;
    }

    let parent_deps = parent.depends_on.clone();
    for sub in subtasks {
        let mut deps = sub.depends_on.clone();
        let has_internal_dep = deps.iter().any(|dep| subtask_ids.contains(dep));
        if !has_internal_dep {
            for parent_dep in &parent_deps {
                if !deps.contains(parent_dep) {
                    deps.push(parent_dep.clone());
                }
            }
        }
        updated.insert(
            sub.id.clone(),
            TaskState {
                id: sub.id.clone(),
                target_module: sub.target_module.clone(),
                depends_on: deps,
                status: TaskStatus::Blocked,
                locked_by: None,
                lease_until_ns: None,
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 0,
            },
        );
    }

    for task in updated.values_mut() {
        if task.id == *parent_task_id || subtask_ids.contains(&task.id) {
            continue;
        }
        if task.depends_on.contains(parent_task_id) {
            let mut rewired = Vec::with_capacity(task.depends_on.len() + leaf_subtask_ids.len());
            for dep in &task.depends_on {
                if dep == parent_task_id {
                    for leaf in &leaf_subtask_ids {
                        if !rewired.contains(leaf) {
                            rewired.push(leaf.clone());
                        }
                    }
                } else if !rewired.contains(dep) {
                    rewired.push(dep.clone());
                }
            }
            task.depends_on = rewired;
        }
    }

    ensure_acyclic(&updated)?;
    recompute_ready_statuses(&mut updated);

    Ok(updated)
}

/// Promotes any `Blocked` task whose dependencies are all `Completed` to `Ready`.
pub(crate) fn recompute_ready_statuses(tasks: &mut BTreeMap<TaskId, TaskState>) {
    let newly_ready: Vec<TaskId> = tasks
        .values()
        .filter(|task| task.status == TaskStatus::Blocked)
        .filter(|task| {
            task.depends_on.iter().all(|dep| {
                tasks
                    .get(dep)
                    .is_some_and(|dep_task| dep_task.status == TaskStatus::Completed)
            })
        })
        .map(|task| task.id.clone())
        .collect();

    for task_id in newly_ready {
        if let Some(task) = tasks.get_mut(&task_id) {
            task.status = TaskStatus::Ready;
        }
    }
}

/// Validates `reopen_tasks` and returns a post-rejection task map with reopened tasks
/// and all of their transitive dependents reset for re-execution.
pub(crate) fn plan_work_reopen(
    existing_tasks: &BTreeMap<TaskId, TaskState>,
    reopen_tasks: &[TaskId],
) -> Result<BTreeMap<TaskId, TaskState>, RejectReason> {
    if reopen_tasks.is_empty() {
        return Err(RejectReason::EmptyReopenTasks);
    }

    let mut reopened_set = BTreeSet::new();
    for task_id in reopen_tasks {
        let task = existing_tasks
            .get(task_id)
            .ok_or_else(|| RejectReason::UnknownTask(task_id.clone()))?;
        if task.status == TaskStatus::Split {
            return Err(RejectReason::CannotReopenSplitTask(task_id.clone()));
        }
        reopened_set.insert(task_id.clone());
    }

    let mut dependents: BTreeMap<&TaskId, Vec<&TaskId>> = BTreeMap::new();
    for task in existing_tasks.values() {
        if task.status == TaskStatus::Split {
            continue;
        }
        for dep in &task.depends_on {
            dependents.entry(dep).or_default().push(&task.id);
        }
    }

    let mut affected = reopened_set.clone();
    let mut queue: VecDeque<TaskId> = reopened_set.iter().cloned().collect();
    while let Some(current) = queue.pop_front() {
        if let Some(children) = dependents.get(&current) {
            for child in children {
                if affected.insert((*child).clone()) {
                    queue.push_back((*child).clone());
                }
            }
        }
    }

    let mut updated = existing_tasks.clone();
    for task_id in &affected {
        if let Some(task) = updated.get_mut(task_id) {
            task.status = TaskStatus::Blocked;
            task.locked_by = None;
            task.lease_until_ns = None;
            task.pending_base_commit = None;
            task.pending_commit = None;
            if reopened_set.contains(task_id) {
                task.retry_count = task.retry_count.saturating_add(1);
            }
        }
    }

    recompute_ready_statuses(&mut updated);
    Ok(updated)
}

/// Verifies that the active (non-Split) task graph is acyclic via Kahn's algorithm.
fn ensure_acyclic(tasks: &BTreeMap<TaskId, TaskState>) -> Result<(), RejectReason> {
    let active_ids: BTreeSet<&TaskId> = tasks
        .values()
        .filter(|task| task.status != TaskStatus::Split)
        .map(|task| &task.id)
        .collect();

    let mut in_degree: BTreeMap<&TaskId, usize> =
        active_ids.iter().map(|id| (*id, 0usize)).collect();
    let mut dependents: BTreeMap<&TaskId, Vec<&TaskId>> = BTreeMap::new();

    for id in &active_ids {
        if let Some(task) = tasks.get(*id) {
            let unique_deps: BTreeSet<&TaskId> = task
                .depends_on
                .iter()
                .filter(|dep| active_ids.contains(dep))
                .collect();
            for dep in unique_deps {
                if let Some(deg) = in_degree.get_mut(id) {
                    *deg += 1;
                }
                dependents.entry(dep).or_default().push(id);
            }
        }
    }

    let mut queue: VecDeque<&TaskId> = in_degree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(id, _)| *id)
        .collect();

    let mut visited = 0usize;
    while let Some(node) = queue.pop_front() {
        visited += 1;
        if let Some(children) = dependents.get(node) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if visited != active_ids.len() {
        return Err(RejectReason::InvalidDag("DAG contains a cycle".to_string()));
    }

    Ok(())
}
