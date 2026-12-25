//! Command-line argument parsing and daemon entrypoint for `swarm-runtime`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use ledger_proto::SigningKey;

use crate::coordinator::{Coordinator, CoordinatorConfig};
use crate::error::SwarmError;
use crate::executor::{CommandWorkerExecutor, MockWorkerExecutor, WorkerExecutor, WorkerPreset};
use crate::rpc::load_signing_key;
use crate::sandbox::SandboxMode;
use crate::worker::{WorkerPool, WorkerPoolConfig, DEFAULT_LEASE_DURATION};

/// Autonomous swarm coordinator and worker pool runtime (`@coordinator` + `@worker-*`).
#[derive(Parser)]
#[command(
    name = "swarm-runtime",
    about = "Autonomous swarm coordinator and worker pool runtime for verus-harness"
)]
pub struct CliArgs {
    /// Path to the local Git repository where isolated task worktrees are created.
    #[arg(long)]
    pub repo: PathBuf,

    /// `nng` address for `ledgerd`'s `Rep0` proposal socket.
    #[arg(long)]
    pub propose_addr: String,

    /// `nng` address for `ledgerd`'s `Pub0` tip broadcast socket.
    #[arg(long)]
    pub tip_addr: String,

    /// Path to the 32-byte hex-encoded Ed25519 seed file for `COORDINATOR_KEY`.
    #[arg(long)]
    pub coordinator_key: PathBuf,

    /// Number of concurrent workers in the pool.
    #[arg(long, default_value_t = 4)]
    pub workers: usize,

    /// Use the deterministic mock worker executor instead of spawning an external command.
    #[arg(long, default_value_t = false)]
    pub mock: bool,

    /// Built-in cross-platform worker preset (`codex`, `opencode`, `mock`).
    #[arg(long, value_enum)]
    pub worker: Option<WorkerPreset>,

    /// External command executed per task when `--mock` and `--worker` are not set.
    #[arg(long, default_value = "cargo")]
    pub worker_cmd: String,

    /// Arguments passed to `--worker-cmd` (may be repeated; supports `{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`, `{prompt}`).
    #[arg(long = "worker-arg", allow_hyphen_values = true)]
    pub worker_args: Vec<String>,

    /// Task lock lease duration in seconds (default 900 = 15 minutes; max 3600 = 1 hour).
    #[arg(long, default_value_t = DEFAULT_LEASE_DURATION.as_secs())]
    pub lease_secs: u64,

    /// Optional OS sandbox wrapper for worker commands (`none`, `srt`, `bwrap`).
    #[arg(long, value_enum, default_value_t = SandboxMode::None)]
    pub sandbox: SandboxMode,

    /// Paths denied for read access inside the sandbox (may be repeated; e.g. keys directory).
    #[arg(long = "deny-read")]
    pub deny_read_paths: Vec<PathBuf>,
}

/// Validated runtime configuration produced by parsing [`CliArgs`].
pub struct RuntimeConfig {
    pub repo_path: PathBuf,
    pub propose_addr: String,
    pub tip_addr: String,
    pub coordinator_signing_key: SigningKey,
    pub workers: usize,
    pub mock: bool,
    pub worker_preset: Option<WorkerPreset>,
    pub worker_cmd: String,
    pub worker_args: Vec<String>,
    pub lease_duration: Duration,
    pub sandbox: SandboxMode,
    pub deny_read_paths: Vec<PathBuf>,
}

impl CliArgs {
    /// Converts parsed CLI arguments into a validated [`RuntimeConfig`].
    pub fn into_config(self) -> Result<RuntimeConfig, SwarmError> {
        if self.workers == 0 {
            return Err(SwarmError::CliArgs(
                "--workers must be at least 1".to_string(),
            ));
        }
        if self.lease_secs == 0 || self.lease_secs > 3600 {
            return Err(SwarmError::CliArgs(
                "--lease-secs must be between 1 and 3600".to_string(),
            ));
        }
        let coordinator_signing_key = load_signing_key(&self.coordinator_key)?;
        Ok(RuntimeConfig {
            repo_path: self.repo,
            propose_addr: self.propose_addr,
            tip_addr: self.tip_addr,
            coordinator_signing_key,
            workers: self.workers,
            mock: self.mock,
            worker_preset: self.worker,
            worker_cmd: self.worker_cmd,
            worker_args: self.worker_args,
            lease_duration: Duration::from_secs(self.lease_secs),
            sandbox: self.sandbox,
            deny_read_paths: self.deny_read_paths,
        })
    }
}

/// Parses CLI arguments from an explicit iterator into a [`RuntimeConfig`].
pub fn parse_config_from<I, T>(args: I) -> Result<RuntimeConfig, SwarmError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = CliArgs::try_parse_from(args).map_err(|err| SwarmError::CliArgs(err.to_string()))?;
    cli.into_config()
}

/// Runs `swarm-runtime` with explicit CLI arguments until `stop` becomes true or workers complete.
pub fn run_with_args<I, T>(args: I, stop: &AtomicBool) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    if let Err(err) = tracing_subscriber::fmt::try_init() {
        tracing::debug!(error = %err, "tracing subscriber already initialized");
    }

    let cli = match CliArgs::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            print!("{err}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            tracing::error!(error = %err, "invalid swarm-runtime arguments");
            return ExitCode::FAILURE;
        }
    };

    match run_runtime(cli, stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "swarm-runtime exited with error");
            ExitCode::FAILURE
        }
    }
}

fn run_runtime(cli: CliArgs, stop: &AtomicBool) -> Result<(), SwarmError> {
    let config = cli.into_config()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let coordinator_handle = Coordinator::start(CoordinatorConfig::new(
        config.propose_addr.clone(),
        config.tip_addr.clone(),
        config.coordinator_signing_key.clone(),
    ))?;

    let executor: Arc<dyn WorkerExecutor> = if config.mock {
        Arc::new(MockWorkerExecutor::new())
    } else if let Some(preset) = config.worker_preset {
        match CommandWorkerExecutor::from_preset(preset) {
            Some(cmd_executor) => {
                Arc::new(cmd_executor.with_sandbox(config.sandbox, config.deny_read_paths))
            }
            None => Arc::new(MockWorkerExecutor::new()),
        }
    } else {
        Arc::new(
            CommandWorkerExecutor::new(config.worker_cmd, config.worker_args)
                .with_sandbox(config.sandbox, config.deny_read_paths),
        )
    };

    let mut pool_config = WorkerPoolConfig::new(
        config.repo_path,
        config.propose_addr,
        config.tip_addr,
        config.coordinator_signing_key,
        config.workers,
    );
    pool_config.lease_duration = config.lease_duration;

    let pool_result = runtime.block_on(async move {
        let pool_handle = WorkerPool::spawn(pool_config, executor)?;
        while !stop.load(Ordering::Acquire) && !pool_handle.is_finished() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        pool_handle.shutdown().await
    });

    coordinator_handle.shutdown()?;
    pool_result
}

/// Entrypoint for the `swarm-runtime` binary.
pub fn run_from_args() -> ExitCode {
    run_with_args(std::env::args_os(), &AtomicBool::new(false))
}
