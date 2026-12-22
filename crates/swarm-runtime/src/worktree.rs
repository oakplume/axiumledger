//! Isolated `git worktree` lifecycle management for parallel swarm workers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use crate::error::SwarmError;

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

    /// Creates a fresh detached `git worktree` at `.worktrees/wt-<sanitized_task_id>`.
    pub fn create_worktree(&self, task_id: &str) -> Result<WorktreeHandle, SwarmError> {
        let _guard = self
            .git_lock
            .lock()
            .map_err(|_| SwarmError::Git("worktree mutex poisoned".to_string()))?;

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
                .arg("HEAD"),
            "git worktree add",
        )?;

        Ok(WorktreeHandle {
            repo_path: self.repo_path.clone(),
            worktree_path,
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
