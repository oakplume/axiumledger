//! Process-isolated daemon dispatcher (`axiomledger daemon ...`) and unified supervisor (`axiomledger up`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use clap::Subcommand;
use ledgerd::LedgerClient;
use swarm_runtime::{SandboxMode, WorkerPreset};

use crate::config::LoadedConfig;
use crate::{CliError, KeyRole};

const LEDGERD_READY_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Internal daemon subcommands spawned as isolated child OS processes by `axiomledger up`.
#[derive(Debug, Subcommand)]
pub enum DaemonKind {
    /// Run the single-writer `ledgerd` sequencer process.
    Ledgerd {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the fresh-context `verus-oracle` verifier process.
    Oracle {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the `swarm-runtime` coordinator and worker pool process.
    Swarm {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

/// Options controlling `axiomledger up`.
#[derive(Debug, Clone)]
pub struct UpOptions {
    pub worker: Option<WorkerPreset>,
    pub workers: usize,
    pub worker_cmd: Option<String>,
    pub worker_args: Vec<String>,
    pub lease_secs: u64,
    pub sandbox: SandboxMode,
    pub mock_verus: bool,
    pub verus_bin: Option<PathBuf>,
    pub verify_cmd: Option<String>,
    pub verify_args: Vec<String>,
    pub oracle_timeout_secs: Option<u64>,
    pub oracle_rlimit: Option<u64>,
    pub holdout_cmd: Option<String>,
    pub holdout_args: Vec<String>,
    pub vacuity_cmd: Option<String>,
    pub vacuity_args: Vec<String>,
    pub mutation_cmd: Option<String>,
    pub mutation_args: Vec<String>,
    pub bench_cmd: Option<String>,
    pub bench_args: Vec<String>,
    pub no_swarm: bool,
    /// Optional HTTP/HTTPS Control Plane UI & remote RPC bind address (e.g. `127.0.0.1:8080`).
    pub http_addr: Option<String>,
    /// Optional Bearer API token for Control Plane & remote RPC endpoints.
    pub api_token: Option<String>,
    /// Optional PEM-encoded TLS server certificate chain.
    pub tls_cert: Option<PathBuf>,
    /// Optional PEM-encoded TLS server private key.
    pub tls_key: Option<PathBuf>,
    /// Optional PEM-encoded client CA bundle for strict mTLS.
    pub tls_client_ca: Option<PathBuf>,
    /// Optional explicit wrapped LLM CLI for the Control Plane Assistant (defaults to the wrapped `--worker` / `--worker-cmd`).
    pub assistant_cmd: Option<String>,
    /// Arguments passed to `--assistant-cmd`.
    pub assistant_args: Vec<String>,
}

/// Command-line specification for a single isolated child daemon process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSpec {
    pub name: &'static str,
    pub args: Vec<String>,
}

/// Executes a single daemon in the current process until `stop` becomes true.
pub fn run_daemon(kind: DaemonKind, stop: &AtomicBool) -> ExitCode {
    match kind {
        DaemonKind::Ledgerd { args } => {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push("ledgerd".to_string());
            full.extend(args);
            ledgerd::run_with_args(full, stop)
        }
        DaemonKind::Oracle { args } => {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push("verus-oracle".to_string());
            full.extend(args);
            verus_oracle::run_with_args(full, stop)
        }
        DaemonKind::Swarm { args } => {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push("swarm-runtime".to_string());
            full.extend(args);
            swarm_runtime::run_with_args(full, stop)
        }
    }
}

/// Builds the exact child-process argument lists for `ledgerd`, `oracle`, and optionally `swarm`.
pub fn build_daemon_specs(loaded: &LoadedConfig, opts: &UpOptions) -> Vec<DaemonSpec> {
    let mut specs = Vec::with_capacity(3);

    let mut ledgerd_args = vec![
        "daemon".to_string(),
        "ledgerd".to_string(),
        "--ledger".to_string(),
        loaded.ledger_path().to_string_lossy().into_owned(),
        "--meta-ledger".to_string(),
        loaded.meta_ledger_path().to_string_lossy().into_owned(),
        "--human-root-pubkey".to_string(),
        loaded.pubkey(KeyRole::Human).to_string(),
        "--propose-addr".to_string(),
        loaded.config.propose_addr.clone(),
        "--tip-addr".to_string(),
        loaded.config.tip_addr.clone(),
    ];
    if let Some(addr) = &opts.http_addr {
        ledgerd_args.push("--http-addr".to_string());
        ledgerd_args.push(addr.clone());
    }
    if let Some(token) = &opts.api_token {
        ledgerd_args.push("--api-token".to_string());
        ledgerd_args.push(token.clone());
    }
    if let Some(cert) = &opts.tls_cert {
        ledgerd_args.push("--tls-cert".to_string());
        ledgerd_args.push(cert.to_string_lossy().into_owned());
    }
    if let Some(key) = &opts.tls_key {
        ledgerd_args.push("--tls-key".to_string());
        ledgerd_args.push(key.to_string_lossy().into_owned());
    }
    if let Some(ca) = &opts.tls_client_ca {
        ledgerd_args.push("--tls-client-ca".to_string());
        ledgerd_args.push(ca.to_string_lossy().into_owned());
    }
    let effective_assistant = if let Some(cmd) = &opts.assistant_cmd {
        Some((cmd.clone(), opts.assistant_args.clone()))
    } else if let Some(cmd) = &opts.worker_cmd {
        Some((cmd.clone(), opts.worker_args.clone()))
    } else {
        match opts.worker {
            Some(WorkerPreset::Codex) => Some((
                "codex".to_string(),
                vec!["exec".to_string(), "{prompt}".to_string()],
            )),
            Some(WorkerPreset::Opencode) => Some((
                "opencode".to_string(),
                vec!["run".to_string(), "{prompt}".to_string()],
            )),
            _ => None,
        }
    };
    if let Some((cmd, args)) = effective_assistant {
        ledgerd_args.push("--assistant-cmd".to_string());
        ledgerd_args.push(cmd);
        for arg in args {
            ledgerd_args.push("--assistant-arg".to_string());
            ledgerd_args.push(arg);
        }
    }
    specs.push(DaemonSpec {
        name: "ledgerd",
        args: ledgerd_args,
    });

    let mut oracle_args = vec![
        "daemon".to_string(),
        "oracle".to_string(),
        "--repo".to_string(),
        loaded.repo_path().to_string_lossy().into_owned(),
        "--propose-addr".to_string(),
        loaded.config.propose_addr.clone(),
        "--tip-addr".to_string(),
        loaded.config.tip_addr.clone(),
        "--key".to_string(),
        loaded
            .key_path(KeyRole::Oracle)
            .to_string_lossy()
            .into_owned(),
    ];
    if opts.mock_verus {
        oracle_args.push("--mock-verus".to_string());
    }
    if let Some(bin) = &opts.verus_bin {
        oracle_args.push("--verus-bin".to_string());
        oracle_args.push(bin.to_string_lossy().into_owned());
    }
    if let Some(cmd) = &opts.verify_cmd {
        oracle_args.push("--verify-cmd".to_string());
        oracle_args.push(cmd.clone());
        for arg in &opts.verify_args {
            oracle_args.push("--verify-arg".to_string());
            oracle_args.push(arg.clone());
        }
    }
    if let Some(timeout_secs) = opts.oracle_timeout_secs {
        oracle_args.push("--timeout-secs".to_string());
        oracle_args.push(timeout_secs.to_string());
    }
    if let Some(rlimit) = opts.oracle_rlimit {
        oracle_args.push("--rlimit".to_string());
        oracle_args.push(rlimit.to_string());
    }
    if let Some(cmd) = &opts.holdout_cmd {
        oracle_args.push("--holdout-cmd".to_string());
        oracle_args.push(cmd.clone());
        for arg in &opts.holdout_args {
            oracle_args.push("--holdout-arg".to_string());
            oracle_args.push(arg.clone());
        }
    }
    if let Some(cmd) = &opts.vacuity_cmd {
        oracle_args.push("--vacuity-cmd".to_string());
        oracle_args.push(cmd.clone());
        for arg in &opts.vacuity_args {
            oracle_args.push("--vacuity-arg".to_string());
            oracle_args.push(arg.clone());
        }
    }
    if let Some(cmd) = &opts.mutation_cmd {
        oracle_args.push("--mutation-cmd".to_string());
        oracle_args.push(cmd.clone());
        for arg in &opts.mutation_args {
            oracle_args.push("--mutation-arg".to_string());
            oracle_args.push(arg.clone());
        }
    }
    if let Some(cmd) = &opts.bench_cmd {
        oracle_args.push("--bench-cmd".to_string());
        oracle_args.push(cmd.clone());
        for arg in &opts.bench_args {
            oracle_args.push("--bench-arg".to_string());
            oracle_args.push(arg.clone());
        }
    }
    specs.push(DaemonSpec {
        name: "oracle",
        args: oracle_args,
    });

    if !opts.no_swarm {
        let mut swarm_args = vec![
            "daemon".to_string(),
            "swarm".to_string(),
            "--repo".to_string(),
            loaded.repo_path().to_string_lossy().into_owned(),
            "--propose-addr".to_string(),
            loaded.config.propose_addr.clone(),
            "--tip-addr".to_string(),
            loaded.config.tip_addr.clone(),
            "--coordinator-key".to_string(),
            loaded
                .key_path(KeyRole::Coordinator)
                .to_string_lossy()
                .into_owned(),
            "--workers".to_string(),
            opts.workers.to_string(),
            "--lease-secs".to_string(),
            opts.lease_secs.to_string(),
            "--sandbox".to_string(),
            opts.sandbox.as_str().to_string(),
        ];
        if opts.sandbox != SandboxMode::None {
            if let Some(keys_dir) = loaded.keys_dir() {
                swarm_args.push("--deny-read".to_string());
                swarm_args.push(keys_dir.to_string_lossy().into_owned());
            }
        }
        if let Some(preset) = opts.worker {
            swarm_args.push("--worker".to_string());
            swarm_args.push(preset.as_str().to_string());
        } else if let Some(cmd) = &opts.worker_cmd {
            swarm_args.push("--worker-cmd".to_string());
            swarm_args.push(cmd.clone());
            for arg in &opts.worker_args {
                swarm_args.push("--worker-arg".to_string());
                swarm_args.push(arg.clone());
            }
        }
        specs.push(DaemonSpec {
            name: "swarm",
            args: swarm_args,
        });
    }

    specs
}

/// Spawns isolated child OS processes for `ledgerd`, `oracle`, and optionally `swarm`,
/// supervising them until `stop` becomes true or a required daemon fails.
pub fn run_up<W: Write>(
    exe: &Path,
    loaded: &LoadedConfig,
    opts: &UpOptions,
    stop: &AtomicBool,
    out: &mut W,
) -> Result<(), CliError> {
    if opts.workers == 0 {
        return Err(CliError::InvalidArgument(
            "--workers must be at least 1".to_string(),
        ));
    }

    let specs = build_daemon_specs(loaded, opts);
    let mut children: Vec<(&'static str, Child)> = Vec::with_capacity(specs.len());

    let mut iter = specs.into_iter();
    let ledgerd_spec = iter.next().ok_or_else(|| {
        CliError::InvalidArgument("missing ledgerd daemon specification".to_string())
    })?;
    let mut ledgerd_child = spawn_daemon(exe, &ledgerd_spec)?;
    writeln!(
        out,
        "started=ledgerd pid={} propose_addr={} tip_addr={}",
        ledgerd_child.id(),
        loaded.config.propose_addr,
        loaded.config.tip_addr
    )?;
    out.flush()?;

    if let Err(err) = wait_for_ledgerd_ready(
        &loaded.config.propose_addr,
        &mut ledgerd_child,
        LEDGERD_READY_TIMEOUT,
        stop,
    ) {
        children.push((ledgerd_spec.name, ledgerd_child));
        terminate_children(&mut children);
        return Err(err);
    }
    children.push((ledgerd_spec.name, ledgerd_child));

    for spec in iter {
        match spawn_daemon(exe, &spec) {
            Ok(child) => {
                writeln!(out, "started={} pid={}", spec.name, child.id())?;
                out.flush()?;
                children.push((spec.name, child));
            }
            Err(err) => {
                terminate_children(&mut children);
                return Err(err);
            }
        }
    }

    writeln!(out, "status=running press_ctrl_c_to_stop=true")?;
    out.flush()?;

    let mut supervisor_error: Option<CliError> = None;
    let mut swarm_completed_logged = false;

    while !stop.load(Ordering::Acquire) {
        for (name, child) in &mut children {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if *name == "swarm" && status.success() {
                        if !swarm_completed_logged {
                            writeln!(
                                out,
                                "completed=swarm status=0 (ledgerd and oracle remain active for Gate 5)"
                            )?;
                            out.flush()?;
                            swarm_completed_logged = true;
                        }
                        continue;
                    }
                    supervisor_error = Some(CliError::InvalidArgument(format!(
                        "daemon '{name}' exited unexpectedly with {status}"
                    )));
                    break;
                }
                Ok(None) => {}
                Err(err) => {
                    supervisor_error = Some(CliError::Io(err));
                    break;
                }
            }
        }
        if supervisor_error.is_some() {
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }

    terminate_children(&mut children);
    if let Some(err) = supervisor_error {
        return Err(err);
    }
    writeln!(out, "status=stopped")?;
    out.flush()?;
    Ok(())
}

fn spawn_daemon(exe: &Path, spec: &DaemonSpec) -> Result<Child, CliError> {
    Command::new(exe)
        .args(&spec.args)
        .spawn()
        .map_err(CliError::Io)
}

fn wait_for_ledgerd_ready(
    propose_addr: &str,
    ledgerd_child: &mut Child,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<(), CliError> {
    let deadline = Instant::now() + timeout;
    while !stop.load(Ordering::Acquire) {
        if let Some(status) = ledgerd_child.try_wait()? {
            return Err(CliError::InvalidArgument(format!(
                "ledgerd exited before becoming ready: {status}"
            )));
        }
        if let Ok(client) = LedgerClient::connect(propose_addr) {
            if client.get_state().is_ok() {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(CliError::InvalidArgument(format!(
                "timed out waiting for ledgerd at {propose_addr}"
            )));
        }
        thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

fn terminate_children(children: &mut [(&'static str, Child)]) {
    for (name, child) in children.iter_mut().rev() {
        match child.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(err) = child.kill() {
                    tracing::warn!(daemon = *name, error = %err, "failed to terminate daemon");
                }
                if let Err(err) = child.wait() {
                    tracing::warn!(daemon = *name, error = %err, "failed to reap daemon");
                }
            }
            Err(err) => {
                tracing::warn!(daemon = *name, error = %err, "failed to poll daemon status");
            }
        }
    }
}
