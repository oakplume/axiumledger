//! Isolated temporary git checkout and commit diff extraction for fresh-context verification.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::OracleError;

static CHECKOUT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of attempting to check out a candidate commit into a clean temporary directory.
pub(crate) enum CheckoutOutcome {
    Ready(TempCheckout),
    InvalidCommit(String),
}

/// RAII handle to a temporary git checkout directory that cleans itself up on drop.
pub(crate) struct TempCheckout {
    path: PathBuf,
}

impl TempCheckout {
    /// Clones `repo_path` into a fresh temporary directory and checks out `commit_hash` detached.
    pub(crate) fn create(
        repo_path: &Path,
        commit_hash: &str,
    ) -> Result<CheckoutOutcome, OracleError> {
        let trimmed = commit_hash.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return Ok(CheckoutOutcome::InvalidCommit(format!(
                "invalid git commit reference: '{commit_hash}'"
            )));
        }

        let seq = CHECKOUT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let checkout_dir = std::env::temp_dir().join(format!("verus-oracle-checkout-{pid}-{seq}"));

        let null_hooks = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let hooks_cfg = format!("core.hooksPath={null_hooks}");

        let clone_output = run_git_cmd(
            Command::new("git")
                .arg("-c")
                .arg("core.autocrlf=false")
                .arg("-c")
                .arg(&hooks_cfg)
                .arg("-c")
                .arg("core.symlinks=false")
                .arg("-c")
                .arg("core.fsmonitor=false")
                .arg("clone")
                .arg("--no-hardlinks")
                .arg("--no-checkout")
                .arg(repo_path)
                .arg(&checkout_dir),
            "git clone",
        )?;

        if !clone_output.status.success() {
            let stderr = String::from_utf8_lossy(&clone_output.stderr);
            return Err(OracleError::Git(format!(
                "git clone from {} failed: {}",
                repo_path.display(),
                stderr.trim()
            )));
        }

        let checkout = Self { path: checkout_dir };

        let co_output = run_git_cmd(
            Command::new("git")
                .arg("-C")
                .arg(&checkout.path)
                .arg("-c")
                .arg("core.autocrlf=false")
                .arg("-c")
                .arg(&hooks_cfg)
                .arg("-c")
                .arg("core.symlinks=false")
                .arg("-c")
                .arg("core.fsmonitor=false")
                .arg("checkout")
                .arg("--detach")
                .arg(trimmed),
            "git checkout",
        )?;

        if !co_output.status.success() {
            let stderr = String::from_utf8_lossy(&co_output.stderr);
            return Ok(CheckoutOutcome::InvalidCommit(format!(
                "git checkout {trimmed} failed: {}",
                stderr.trim()
            )));
        }

        Ok(CheckoutOutcome::Ready(checkout))
    }

    /// Returns the filesystem path of the temporary checkout directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the unified diff (`--unified=0`) introduced between `base_commit_hash` and
    /// `commit_hash`. When `base_commit_hash` is empty, falls back to `git show <commit_hash>`.
    pub(crate) fn diff_commit(
        &self,
        base_commit_hash: &str,
        commit_hash: &str,
    ) -> Result<String, OracleError> {
        let base_trimmed = base_commit_hash.trim();
        let commit_trimmed = commit_hash.trim();

        if base_trimmed.is_empty() {
            let output = run_git_cmd(
                Command::new("git")
                    .arg("-C")
                    .arg(&self.path)
                    .arg("show")
                    .arg("--format=")
                    .arg("--unified=0")
                    .arg("--no-color")
                    .arg(commit_trimmed),
                "git show",
            )?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(OracleError::Git(format!(
                    "git show {commit_trimmed} failed: {}",
                    stderr.trim()
                )));
            }

            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }

        if base_trimmed.starts_with('-') {
            return Err(OracleError::Git(format!(
                "invalid base commit reference: '{base_commit_hash}'"
            )));
        }

        let range = format!("{base_trimmed}..{commit_trimmed}");
        let output = run_git_cmd(
            Command::new("git")
                .arg("-C")
                .arg(&self.path)
                .arg("diff")
                .arg("--unified=0")
                .arg("--no-color")
                .arg(&range),
            "git diff",
        )?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(OracleError::Git(format!(
                "git diff {range} failed: {}",
                stderr.trim()
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn run_git_cmd(cmd: &mut Command, label: &str) -> Result<std::process::Output, OracleError> {
    cmd.output()
        .map_err(|err| OracleError::Git(format!("failed to invoke {label}: {err}")))
}

impl Drop for TempCheckout {
    fn drop(&mut self) {
        if self.path.exists() {
            if let Err(err) = fs::remove_dir_all(&self.path) {
                tracing::warn!(path = %self.path.display(), error = %err, "failed to remove temporary checkout");
            }
        }
    }
}
