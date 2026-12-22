//! Task execution abstraction (`WorkerExecutor`), command runner, and deterministic mock executor.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::ValueEnum;
use ledger_core::BoardEntry;
use ledger_proto::TaskId;

use crate::error::SwarmError;
use crate::worktree::{sanitize_task_id, WorktreeManager};

/// Built-in cross-platform worker presets that eliminate shell wrapper scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WorkerPreset {
    /// OpenAI Codex CLI (`codex exec --full-auto <prompt>`).
    Codex,
    /// OpenCode CLI (`opencode run <prompt>`), including local Ollama/vLLM models.
    Opencode,
    /// Built-in deterministic mock worker for CI and dry runs.
    Mock,
}

impl WorkerPreset {
    /// Canonical lowercase CLI label for this preset.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Mock => "mock",
        }
    }
}

/// Renders the standard task prompt passed to preset AI CLI workers.
pub fn render_default_worker_prompt(ctx: &TaskExecutionContext) -> String {
    format!(
        "You are an AxiomLedger swarm worker in an isolated git worktree ({}).\n\
         Implement task '{}' for target module '{}'.\n\
         Observed parent handoffs: {}.\n\
         Rules: do NOT modify any frozen spec files, and do NOT add trusted/external \
         bypass attributes or unverified proof escapes.\n\
         Verify your changes locally and print a concise handoff summary to stdout.",
        ctx.worktree_path.display(),
        ctx.task_id,
        ctx.target_module,
        ctx.parent_handoffs.len(),
    )
}

/// Substitutes `{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`,
/// and `{prompt}` placeholders in a worker argument template.
pub fn render_arg_template(template: &str, ctx: &TaskExecutionContext) -> String {
    let mut rendered = template
        .replace("{task_id}", &ctx.task_id)
        .replace("{target_module}", &ctx.target_module)
        .replace("{worktree_path}", &ctx.worktree_path.to_string_lossy())
        .replace(
            "{parent_handoff_count}",
            &ctx.parent_handoffs.len().to_string(),
        );
    if rendered.contains("{prompt}") {
        rendered = rendered.replace("{prompt}", &render_default_worker_prompt(ctx));
    }
    rendered
}

/// Resolves a bare program name on Windows to `.exe`/`.cmd`/`.bat` in `PATH` when needed,
/// so npm-installed shims like `codex.cmd` and `opencode.cmd` execute identically to Linux.
pub fn resolve_program_in_path(program: &str, path_env: Option<&std::ffi::OsStr>) -> PathBuf {
    let candidate = Path::new(program);
    if candidate.components().count() > 1 || candidate.extension().is_some() {
        return candidate.to_path_buf();
    }

    if let Some(paths) = path_env {
        let extensions: &[&str] = if cfg!(windows) {
            &["exe", "cmd", "bat"]
        } else {
            &[""]
        };
        for dir in std::env::split_paths(paths) {
            for ext in extensions {
                let full = if ext.is_empty() {
                    dir.join(program)
                } else {
                    dir.join(format!("{program}.{ext}"))
                };
                if full.is_file() {
                    return full;
                }
            }
        }
    }

    candidate.to_path_buf()
}

/// Context passed to a [`WorkerExecutor`] for a single claimed DAG task.
#[derive(Debug, Clone)]
pub struct TaskExecutionContext {
    pub task_id: TaskId,
    pub target_module: String,
    pub worktree_path: PathBuf,
    pub parent_handoffs: Vec<BoardEntry>,
    pub parent_handoff_blobs: Vec<Vec<u8>>,
}

/// Artifact produced by a [`WorkerExecutor`] after completing work inside an isolated worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskOutput {
    pub git_commit_hash: String,
    pub handoff_payload: Vec<u8>,
}

/// Pluggable task execution strategy invoked by workers inside an isolated `git worktree`.
pub trait WorkerExecutor: Send + Sync {
    fn execute(&self, ctx: &TaskExecutionContext) -> Result<TaskOutput, SwarmError>;
}

/// Deterministic mock executor for `--mock` mode and integration tests.
///
/// Writes a Verus-safe Rust artifact file inside the task's worktree, commits it, and returns
/// a deterministic handoff payload summarizing the task and observed parent handoffs.
#[derive(Debug, Default, Clone)]
pub struct MockWorkerExecutor;

impl MockWorkerExecutor {
    /// Creates a new deterministic [`MockWorkerExecutor`].
    pub fn new() -> Self {
        Self
    }
}

impl WorkerExecutor for MockWorkerExecutor {
    fn execute(&self, ctx: &TaskExecutionContext) -> Result<TaskOutput, SwarmError> {
        let safe_id = sanitize_task_id(&ctx.task_id);
        let output_dir = ctx.worktree_path.join("swarm_artifacts");
        fs::create_dir_all(&output_dir)?;

        let artifact_path = output_dir.join(format!("{safe_id}.rs"));
        let parent_summary: Vec<String> = ctx
            .parent_handoffs
            .iter()
            .map(|entry| format!("{}@{}", entry.task_id, entry.height))
            .collect();

        let source = format!(
            "// Generated by swarm-runtime mock worker for task {}\n\
             // Target module: {}\n\
             // Observed parent handoffs: {}\n\
             pub fn task_{}_ready() -> bool {{\n    true\n}}\n",
            ctx.task_id,
            ctx.target_module,
            parent_summary.join(","),
            safe_id.replace('-', "_"),
        );
        fs::write(&artifact_path, source)?;

        let commit_message = format!("swarm: complete {}", ctx.task_id);
        let git_commit_hash =
            WorktreeManager::commit_in_worktree(&ctx.worktree_path, &commit_message)?;

        let handoff_payload = format!(
            "handoff:task={};module={};parents={};commit={}",
            ctx.task_id,
            ctx.target_module,
            parent_summary.join(","),
            git_commit_hash
        )
        .into_bytes();

        Ok(TaskOutput {
            git_commit_hash,
            handoff_payload,
        })
    }
}

/// Production executor that invokes an external command inside the task's isolated worktree.
#[derive(Debug, Clone)]
pub struct CommandWorkerExecutor {
    program: String,
    args: Vec<String>,
}

impl CommandWorkerExecutor {
    /// Creates a new [`CommandWorkerExecutor`] for `program` and `args`.
    pub fn new(program: String, args: Vec<String>) -> Self {
        Self { program, args }
    }

    /// Creates a [`CommandWorkerExecutor`] for a built-in cross-platform [`WorkerPreset`].
    /// Returns `None` for [`WorkerPreset::Mock`], which uses [`MockWorkerExecutor`].
    pub fn from_preset(preset: WorkerPreset) -> Option<Self> {
        match preset {
            WorkerPreset::Codex => Some(Self::new(
                "codex".to_string(),
                vec![
                    "exec".to_string(),
                    "--full-auto".to_string(),
                    "{prompt}".to_string(),
                ],
            )),
            WorkerPreset::Opencode => Some(Self::new(
                "opencode".to_string(),
                vec!["run".to_string(), "{prompt}".to_string()],
            )),
            WorkerPreset::Mock => None,
        }
    }

    /// Returns the configured executable name or path.
    pub fn program(&self) -> &str {
        &self.program
    }

    /// Returns the configured argument templates.
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

impl WorkerExecutor for CommandWorkerExecutor {
    fn execute(&self, ctx: &TaskExecutionContext) -> Result<TaskOutput, SwarmError> {
        let resolved_program =
            resolve_program_in_path(&self.program, std::env::var_os("PATH").as_deref());
        let rendered_args: Vec<String> = self
            .args
            .iter()
            .map(|arg| render_arg_template(arg, ctx))
            .collect();

        let output = Command::new(&resolved_program)
            .args(&rendered_args)
            .current_dir(&ctx.worktree_path)
            .env("SWARM_TASK_ID", &ctx.task_id)
            .env("SWARM_TARGET_MODULE", &ctx.target_module)
            .env("SWARM_WORKTREE_PATH", &ctx.worktree_path)
            .env(
                "SWARM_PARENT_HANDOFF_COUNT",
                ctx.parent_handoffs.len().to_string(),
            )
            .output()
            .map_err(|err| SwarmError::Execution {
                task_id: ctx.task_id.clone(),
                message: format!("failed to spawn '{}': {err}", self.program),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(SwarmError::Execution {
                task_id: ctx.task_id.clone(),
                message: format!(
                    "command '{}' exited with {}: {}",
                    self.program,
                    output.status,
                    stderr.trim()
                ),
            });
        }

        let commit_message = format!("swarm: complete {}", ctx.task_id);
        let git_commit_hash =
            WorktreeManager::commit_in_worktree(&ctx.worktree_path, &commit_message)?;

        let handoff_payload = if output.stdout.is_empty() {
            format!("handoff:task={};commit={}", ctx.task_id, git_commit_hash).into_bytes()
        } else {
            output.stdout
        };

        Ok(TaskOutput {
            git_commit_hash,
            handoff_payload,
        })
    }
}
