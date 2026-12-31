//! Isolated `git worktree` lifecycle management for parallel swarm workers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::SwarmError;

static MERGE_WT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Manages isolated `.worktrees/wt-<sanitized_task_id>` directories inside a Git repository.
///
/// Serializes `git worktree add` / `remove` metadata operations with an internal mutex so parallel
/// workers never race on `.git` lock files while executing concurrently inside their worktrees.
#[derive(Clone)]
pub struct WorktreeManager {
    repo_path: PathBuf,
    git_lock: Arc<Mutex<()>>,
}

/// RAII handle to an active isolated `git worktree` that removes itself on explicit cleanup or drop.
pub struct WorktreeHandle {
    repo_path: PathBuf,
    worktree_path: PathBuf,
    base_commit_hash: String,
    git_lock: Arc<Mutex<()>>,
    cleaned: bool,
}

/// Sanitizes a task ID into a safe filesystem component for `.worktrees/wt-<id>`.
pub fn sanitize_task_id(task_id: &str) -> String {
    let sanitized: String = task_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();

    if sanitized.is_empty() {
        "task".to_string()
    } else {
        sanitized
    }
}

/// Resolves `git_ref` inside `repo_path` to a 40-character commit hash.
pub fn resolve_ref(repo_path: &Path, git_ref: &str) -> Result<String, SwarmError> {
    let stdout = run_git_checked(
        Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .arg("rev-parse")
            .arg("--verify")
            .arg(format!("{git_ref}^{{commit}}")),
        "git rev-parse",
    )?;
    Ok(stdout.trim().to_string())
}

/// Ensures local integration branch `branch_name` exists in `repo_path`, creating it at `HEAD` if
/// absent, and returns its current 40-character commit hash.
pub fn ensure_integration_branch(
    repo_path: &Path,
    branch_name: &str,
) -> Result<String, SwarmError> {
    let full_ref = format!("refs/heads/{branch_name}");
    if let Ok(existing) = resolve_ref(repo_path, &full_ref) {
        return Ok(existing);
    }

    run_git_checked(
        Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .arg("branch")
            .arg(branch_name)
            .arg("HEAD"),
        "git branch",
    )?;
    resolve_ref(repo_path, &full_ref)
}

/// Merges `commit_hash` into local branch `branch_name` without mutating the main repo working tree.
///
/// Idempotent when `commit_hash` is already an ancestor of `branch_name`, fast-forwards via
/// `git update-ref` when linear, and otherwise merges via `--no-ff` inside a temporary detached
/// worktree before advancing `refs/heads/<branch_name>`.
pub fn merge_commit_into_branch(
    repo_path: &Path,
    branch_name: &str,
    commit_hash: &str,
) -> Result<String, SwarmError> {
    let current_head = ensure_integration_branch(repo_path, branch_name)?;
    let full_ref = format!("refs/heads/{branch_name}");

    if is_ancestor(repo_path, commit_hash, &current_head)? {
        return Ok(current_head);
    }

    if is_ancestor(repo_path, &current_head, commit_hash)? {
        let target = resolve_ref(repo_path, commit_hash)?;
        run_git_checked(
            Command::new("git")
                .arg("-C")
                .arg(repo_path)
                .arg("update-ref")
                .arg(&full_ref)
                .arg(&target)
                .arg(&current_head),
            "git update-ref fast-forward",
        )?;
        return Ok(target);
    }

    let worktrees_root = repo_path.join(".worktrees");
    fs::create_dir_all(&worktrees_root)?;
    let seq = MERGE_WT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let merge_wt_path = worktrees_root.join(format!("wt-merge-{}-{seq}", std::process::id()));

    run_git_checked(
        Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .arg("-c")
            .arg("core.autocrlf=false")
            .arg("worktree")
            .arg("add")
            .arg("--detach")
            .arg(&merge_wt_path)
            .arg(&current_head),
        "git worktree add (merge)",
    )?;

    let merge_result = (|| -> Result<String, SwarmError> {
        let merge_output = run_git(
            Command::new("git")
                .arg("-C")
                .arg(&merge_wt_path)
                .arg("-c")
                .arg("user.name=verus-swarm")
                .arg("-c")
                .arg("user.email=swarm@verus.local")
                .arg("merge")
                .arg("--no-ff")
                .arg("-m")
                .arg(format!("swarm: merge {commit_hash} into {branch_name}"))
                .arg(commit_hash),
            "git merge --no-ff",
        )?;
        if !merge_output.status.success() {
            return Err(classify_merge_failure(
                &merge_wt_path,
                branch_name,
                commit_hash,
                &merge_output.stdout,
                &merge_output.stderr,
            ));
        }
        let merged_head = resolve_ref(&merge_wt_path, "HEAD")?;
        run_git_checked(
            Command::new("git")
                .arg("-C")
                .arg(repo_path)
                .arg("update-ref")
                .arg(&full_ref)
                .arg(&merged_head)
                .arg(&current_head),
            "git update-ref merge",
        )?;
        Ok(merged_head)
    })();

    let cleanup_result = remove_worktree_unlocked(repo_path, &merge_wt_path);
    let merged = merge_result?;
    cleanup_result?;
    Ok(merged)
}

pub(crate) fn classify_merge_failure(
    merge_wt_path: &Path,
    branch_name: &str,
    commit_hash: &str,
    stdout: &[u8],
    stderr: &[u8],
) -> SwarmError {
    let out_str = String::from_utf8_lossy(stdout);
    let err_str = String::from_utf8_lossy(stderr);
    let unmerged = run_git(
        Command::new("git")
            .arg("-C")
            .arg(merge_wt_path)
            .arg("diff")
            .arg("--name-only")
            .arg("--diff-filter=U"),
        "git diff --diff-filter=U",
    )
    .ok()
    .filter(|out| out.status.success())
    .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
    .unwrap_or_default();
    if !unmerged.is_empty() || out_str.contains("CONFLICT") || err_str.contains("CONFLICT") {
        let details = if !unmerged.is_empty() {
            format!("unmerged files: {}", unmerged.replace('\n', ", "))
        } else {
            format!("{}{}", err_str.trim(), out_str.trim())
        };
        return SwarmError::MergeConflict {
            branch: branch_name.to_string(),
            commit: commit_hash.to_string(),
            details,
        };
    }
    SwarmError::Git(format!(
        "git merge --no-ff failed: {}{}",
        err_str.trim(),
        out_str.trim()
    ))
}

fn is_ancestor(repo_path: &Path, ancestor: &str, descendant: &str) -> Result<bool, SwarmError> {
    let output = run_git(
        Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .arg("merge-base")
            .arg("--is-ancestor")
            .arg(ancestor)
            .arg(descendant),
        "git merge-base --is-ancestor",
    )?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(SwarmError::Git(format!(
                "git merge-base --is-ancestor failed: {}",
                stderr.trim()
            )))
        }
    }
}

impl WorktreeManager {
    /// Creates a new [`WorktreeManager`] targeting `repo_path`.
    pub fn new(repo_path: PathBuf) -> Self {
        Self {
            repo_path,
            git_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Returns the root path of the managed Git repository.
    pub fn repo_path(&self) -> &Path {
        &self.repo_path
    }

    /// Returns the target worktree directory path `.worktrees/wt-<sanitized_task_id>`.
    pub fn worktree_path_for(&self, task_id: &str) -> PathBuf {
        self.repo_path
            .join(".worktrees")
            .join(format!("wt-{}", sanitize_task_id(task_id)))
    }

    /// Serialized wrapper around [`ensure_integration_branch`] protected by the manager's lock.
    pub fn ensure_integration_branch(&self, branch_name: &str) -> Result<String, SwarmError> {
        let _guard = self
            .git_lock
            .lock()
            .map_err(|_| SwarmError::Git("worktree mutex poisoned".to_string()))?;
        ensure_integration_branch(&self.repo_path, branch_name)
    }

    /// Serialized wrapper around [`merge_commit_into_branch`] protected by the manager's lock.
    pub fn merge_commit_into_branch(
        &self,
        branch_name: &str,
        commit_hash: &str,
    ) -> Result<String, SwarmError> {
        let _guard = self
            .git_lock
            .lock()
            .map_err(|_| SwarmError::Git("worktree mutex poisoned".to_string()))?;
        merge_commit_into_branch(&self.repo_path, branch_name, commit_hash)
    }

    /// Creates a fresh detached `git worktree` at `.worktrees/wt-<sanitized_task_id>` from `HEAD`.
    pub fn create_worktree(&self, task_id: &str) -> Result<WorktreeHandle, SwarmError> {
        self.create_worktree_from(task_id, "HEAD")
    }

    /// Creates a fresh detached `git worktree` at `.worktrees/wt-<sanitized_task_id>` starting at
    /// `start_ref` and records the resolved `base_commit_hash`.
    pub fn create_worktree_from(
        &self,
        task_id: &str,
        start_ref: &str,
    ) -> Result<WorktreeHandle, SwarmError> {
        let _guard = self
            .git_lock
            .lock()
            .map_err(|_| SwarmError::Git("worktree mutex poisoned".to_string()))?;

        let base_commit_hash = resolve_ref(&self.repo_path, start_ref)?;

        let worktrees_root = self.repo_path.join(".worktrees");
        fs::create_dir_all(&worktrees_root)?;

        let worktree_path = self.worktree_path_for(task_id);
        if worktree_path.exists() {
            remove_worktree_unlocked(&self.repo_path, &worktree_path)?;
        }

        run_git_checked(
            Command::new("git")
                .arg("-C")
                .arg(&self.repo_path)
                .arg("-c")
                .arg("core.autocrlf=false")
                .arg("worktree")
                .arg("add")
                .arg("--detach")
                .arg(&worktree_path)
                .arg(&base_commit_hash),
            "git worktree add",
        )?;

        Ok(WorktreeHandle {
            repo_path: self.repo_path.clone(),
            worktree_path,
            base_commit_hash,
            git_lock: Arc::clone(&self.git_lock),
            cleaned: false,
        })
    }

    /// Stages all changes inside `worktree_path`, creates a commit, and returns its 40-char hash.
    pub fn commit_in_worktree(worktree_path: &Path, message: &str) -> Result<String, SwarmError> {
        run_git_checked(
            Command::new("git")
                .arg("-C")
                .arg(worktree_path)
                .arg("add")
                .arg("-A"),
            "git add",
        )?;

        run_git_checked(
            Command::new("git")
                .arg("-C")
                .arg(worktree_path)
                .arg("-c")
                .arg("user.name=swarm-worker")
                .arg("-c")
                .arg("user.email=worker@verus-harness.local")
                .arg("commit")
                .arg("--allow-empty")
                .arg("-m")
                .arg(message),
            "git commit",
        )?;

        let stdout = run_git_checked(
            Command::new("git")
                .arg("-C")
                .arg(worktree_path)
                .arg("rev-parse")
                .arg("HEAD"),
            "git rev-parse HEAD",
        )?;

        Ok(stdout.trim().to_string())
    }
}

impl WorktreeHandle {
    /// Returns the filesystem path of this isolated worktree.
    pub fn path(&self) -> &Path {
        &self.worktree_path
    }

    /// Returns the 40-character base commit hash from which this worktree was created.
    pub fn base_commit_hash(&self) -> &str {
        &self.base_commit_hash
    }

    /// Stages and commits all changes in this worktree, returning the new commit hash.
    pub fn commit_all(&self, message: &str) -> Result<String, SwarmError> {
        WorktreeManager::commit_in_worktree(&self.worktree_path, message)
    }

    /// Removes the worktree cleanly via `git worktree remove --force` with directory fallback.
    pub fn cleanup(mut self) -> Result<(), SwarmError> {
        self.cleaned = true;
        let _guard = self
            .git_lock
            .lock()
            .map_err(|_| SwarmError::Git("worktree mutex poisoned".to_string()))?;
        remove_worktree_unlocked(&self.repo_path, &self.worktree_path)
    }
}

impl Drop for WorktreeHandle {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        if let Ok(_guard) = self.git_lock.lock() {
            if let Err(err) = remove_worktree_unlocked(&self.repo_path, &self.worktree_path) {
                tracing::warn!(path = %self.worktree_path.display(), error = %err, "drop worktree cleanup failed");
            }
        }
    }
}

fn remove_worktree_unlocked(repo_path: &Path, worktree_path: &Path) -> Result<(), SwarmError> {
    let remove_output = run_git(
        Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .arg("worktree")
            .arg("remove")
            .arg("--force")
            .arg(worktree_path),
        "git worktree remove",
    )?;
    if !remove_output.status.success() {
        tracing::debug!(path = %worktree_path.display(), "git worktree remove fallback");
    }

    if worktree_path.exists() {
        fs::remove_dir_all(worktree_path)?;
    }

    let prune_output = run_git(
        Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .arg("worktree")
            .arg("prune"),
        "git worktree prune",
    )?;
    if !prune_output.status.success() {
        tracing::warn!("git worktree prune returned non-zero");
    }

    Ok(())
}

fn run_git_checked(cmd: &mut Command, label: &str) -> Result<String, SwarmError> {
    let output = run_git(cmd, label)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SwarmError::Git(format!(
            "{label} failed: {}",
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git(cmd: &mut Command, label: &str) -> Result<std::process::Output, SwarmError> {
    cmd.output()
        .map_err(|err| SwarmError::Git(format!("failed to invoke {label}: {err}")))
}
