//! Autonomous swarm coordinator (`@coordinator`) and parallel worker pool (`@worker-*`) runtime.

mod cli;
mod coordinator;
mod error;
mod executor;
mod rpc;
pub mod sandbox;
#[cfg(test)]
mod tests;
mod worker;
mod worktree;

pub use cli::{parse_config_from, run_from_args, run_with_args, CliArgs, RuntimeConfig};
pub use coordinator::{
    plan_coordinator_actions, run_coordinator_cycle, Coordinator, CoordinatorConfig,
    CoordinatorHandle, DEFAULT_ESCALATION_THRESHOLD, DEFAULT_SPLIT_THRESHOLD,
};
pub use error::SwarmError;
pub use executor::{
    render_arg_template, render_default_worker_prompt, resolve_program_in_path,
    CommandWorkerExecutor, MockWorkerExecutor, TaskExecutionContext, TaskOutput, WorkerExecutor,
    WorkerPreset,
};
pub use rpc::{
    current_timestamp_ns, extract_state_snapshot, fetch_state_snapshot, generate_ephemeral_keypair,
    load_signing_key, CasOutcome, StateSnapshot,
};
pub use sandbox::{
    build_bwrap_args, build_srt_settings_json, validate_policy, wrap_command, SandboxMode,
    SandboxPolicy,
};
pub use worker::{WorkerPool, WorkerPoolConfig, WorkerPoolHandle};
pub use worktree::{
    ensure_integration_branch, merge_commit_into_branch, resolve_ref, sanitize_task_id,
    WorktreeHandle, WorktreeManager,
};
