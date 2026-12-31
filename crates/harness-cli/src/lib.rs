//! Command-line interface for Ed25519 key management, 5-gate workflow submission,
//! and live `swarm-board` inspection.

pub mod board;
pub mod config;
pub mod crypto;
pub mod doctor;
pub mod events;
pub mod manifest;
pub mod models;
pub mod pregate;
pub mod registry;
pub mod supervisor;
#[cfg(test)]
mod tests;
pub mod traces;
pub mod tui;
pub mod wizard;
pub mod wrap;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use ledger_proto::{sign_block, AgentRole, BoardPostKind, Hash32, Tx};
use ledgerd::{LedgerClient, LedgerdError, ProposeResponse, TipSubscriber};
use swarm_runtime::{generate_ephemeral_keypair, SandboxMode, WorkerPreset};

use crate::board::{follow_tip_blocks, format_blob_preview, render_state_snapshot_with_blobs};
use crate::config::{
    discover_config, init_workspace, InitOptions, LoadedConfig, DEFAULT_PROPOSE_ADDR,
    DEFAULT_TIP_ADDR,
};
use crate::crypto::{
    decode_hex_32, encode_hex, generate_keypair_file, load_signing_key, load_signing_key_for_role,
    prompt_new_passphrase_tty, protect_plaintext_key_file,
};
use crate::doctor::{run_doctor, run_new_run};
use crate::events::{format_events_output, read_events, record_event, EventRecord, LogLevel};
use crate::manifest::{collect_hardened_spec_manifest, hash_spec_manifest, load_dag_file};
use crate::models::{discover_models_for_harness, format_models_list};
use crate::pregate::{
    load_typed_artifact, pregate_json_schema, render_summary_from_files,
    run_deterministic_pre_audit, PreAuditConfig,
};
use crate::registry::{
    derive_project_name, format_projects_table, install_local_binary, load_registry,
    resolve_axl_home, save_registry, ProjectEntry,
};
use crate::supervisor::{run_daemon, run_up, DaemonKind, UpOptions};
use crate::traces::{extract_traces_from_ledger_file, write_traces_jsonl};
use crate::tui::run_tui_with_filters;
use crate::wizard::run_guided_wizard;
use crate::wrap::{
    build_wrap_plan, detect_installed_harnesses, execute_wrap_plan, format_detected_harnesses,
    format_sessions_table, load_sessions, stop_session, HarnessKind, WrapOptions,
};

const DEFAULT_FOLLOW_POLL_MS: u64 = 250;

/// Structured errors returned by `harness-cli`.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] ledger_proto::ProtoError),
    #[error("ledger daemon error: {0}")]
    Ledgerd(#[from] LedgerdError),
    #[error("argument parse error: {0}")]
    ArgParse(String),
    #[error("OS entropy error: {0}")]
    Entropy(String),
    #[error("system clock error: {0}")]
    Clock(String),
    #[error("invalid hex for {field}: {reason}")]
    InvalidHex { field: String, reason: String },
    #[error("invalid specs directory {path}: {reason}")]
    InvalidSpecsDir { path: String, reason: String },
    #[error("invalid DAG: {0}")]
    InvalidDag(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("--follow requires --tip-addr")]
    MissingTipAddr,
    #[error("proposal rejected by ledgerd: {0}")]
    ProposalRejected(String),
    #[error("unexpected response from ledgerd: {0}")]
    UnexpectedResponse(String),
}

/// Cryptographic role for `keygen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyRole {
    Human,
    Auditor,
    Oracle,
    Coordinator,
}

impl KeyRole {
    /// Canonical lowercase label for display output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Auditor => "auditor",
            Self::Oracle => "oracle",
            Self::Coordinator => "coordinator",
        }
    }
}

/// Export format for `axiomledger export-evidence`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum EvidenceFormat {
    /// AxiomLedger structured compliance dossier (`axiomledger.compliance-evidence.v1`).
    #[default]
    Json,
    /// Standard `in-toto` v1 / SLSA Provenance v1 JSON statement.
    Slsa,
}

/// Top-level CLI parser for `axL` (compatible with legacy `axiomledger` binary name).
#[derive(Debug, Parser)]
#[command(
    name = "axL",
    version,
    about = "Unified axL / AxiomLedger CLI, multi-project guided wizard, wrapped agent launcher, and btm-style TUI"
)]
pub struct Cli {
    /// Optional explicit path to `.axiomledger/config.json` (auto-discovered by default).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Opt-in flag (CI/tests only) allowing unencrypted plaintext `human.key`/`auditor.key` to sign gates.
    #[arg(long, global = true, default_value_t = false)]
    pub allow_plaintext_key: bool,

    /// Subcommand to execute; when omitted, launches the zero-flag interactive guided wizard.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Oracle hook, fuel, and benchmark CLI options boxed inside [`Command::Up`].
#[derive(Debug, clap::Args)]
pub struct UpOracleArgs {
    /// Timeout in seconds for each oracle verification, hook, and benchmark subprocess.
    #[arg(long)]
    pub oracle_timeout_secs: Option<u64>,
    /// Explicit solver resource limit passed to `verus-oracle --rlimit`.
    #[arg(long)]
    pub oracle_rlimit: Option<u64>,
    /// Optional hidden holdout test command forwarded to `verus-oracle --holdout-cmd`.
    #[arg(long)]
    pub holdout_cmd: Option<String>,
    /// Arguments passed to `--holdout-cmd` (may be repeated).
    #[arg(long = "holdout-arg", allow_hyphen_values = true)]
    pub holdout_args: Vec<String>,
    /// Optional vacuity check command forwarded to `verus-oracle --vacuity-cmd`.
    #[arg(long)]
    pub vacuity_cmd: Option<String>,
    /// Arguments passed to `--vacuity-arg` (may be repeated).
    #[arg(long = "vacuity-arg", allow_hyphen_values = true)]
    pub vacuity_args: Vec<String>,
    /// Optional mutation test command forwarded to `verus-oracle --mutation-cmd`.
    #[arg(long)]
    pub mutation_cmd: Option<String>,
    /// Arguments passed to `--mutation-arg` (may be repeated).
    #[arg(long = "mutation-arg", allow_hyphen_values = true)]
    pub mutation_args: Vec<String>,
    /// Optional benchmark command emitting JSON metrics forwarded to `verus-oracle --bench-cmd`.
    #[arg(long)]
    pub bench_cmd: Option<String>,
    /// Arguments passed to `--bench-cmd` (may be repeated).
    #[arg(long = "bench-arg", allow_hyphen_values = true)]
    pub bench_args: Vec<String>,
}

/// Supported subcommands for workspace setup, daemon supervision, 5-gate transitions, and live inspection.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize `.axiomledger/` with ledger storage, external role keys, and `config.json`.
    Init {
        /// Project root directory where `.axiomledger/` is created (defaults to current directory).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Target Git repository path (defaults to the project root directory).
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Directory where private role keys are stored (defaults to OS user app-data outside the repo).
        #[arg(long)]
        keys_dir: Option<PathBuf>,
        /// `nng` address for `ledgerd`'s `Rep0` proposal socket.
        #[arg(long, default_value = DEFAULT_PROPOSE_ADDR)]
        propose_addr: String,
        /// `nng` address for `ledgerd`'s `Pub0` tip broadcast socket.
        #[arg(long, default_value = DEFAULT_TIP_ADDR)]
        tip_addr: String,
        /// Regenerate existing role key files if they already exist.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Opt-in flag (CI/tests only) to generate unencrypted plaintext `human.key`/`auditor.key`.
        #[arg(long, default_value_t = false)]
        unsafe_plaintext_keys: bool,
        /// Store role keys inside `<repo>/.axiomledger/keys` instead of OS app-data (for servers/CI).
        #[arg(long, default_value_t = false)]
        local: bool,
        /// Skip registering this project in the global `~/.axl/projects.json` registry.
        #[arg(long, default_value_t = false)]
        no_register: bool,
    },
    /// Start `ledgerd`, `verus-oracle`, and `swarm-runtime` as isolated child OS processes.
    Up {
        /// Built-in cross-platform worker preset (`codex`, `opencode`, `mock`).
        #[arg(long, value_enum)]
        worker: Option<WorkerPreset>,
        /// Number of concurrent workers in the pool.
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Custom worker executable when `--worker` is not set.
        #[arg(long)]
        worker_cmd: Option<String>,
        /// Arguments passed to `--worker-cmd` (may be repeated; supports `{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`, `{prompt}`).
        #[arg(long = "worker-arg", allow_hyphen_values = true)]
        worker_args: Vec<String>,
        /// Task lock lease duration in seconds (default 900 = 15 minutes; max 3600 = 1 hour).
        #[arg(long, default_value_t = 900)]
        lease_secs: u64,
        /// Optional OS sandbox wrapper for worker commands (`none`, `srt`, `bwrap`).
        #[arg(long, value_enum, default_value_t = SandboxMode::None)]
        sandbox: SandboxMode,
        /// Use deterministic CI mock verifier instead of invoking `cargo verus`.
        #[arg(long, default_value_t = false)]
        mock_verus: bool,
        /// Optional explicit path to the Verus or Cargo binary when `--mock-verus` is false.
        #[arg(long)]
        verus_bin: Option<PathBuf>,
        /// Pluggable compliance/test/security command run by the oracle in its fresh checkout (e.g. `cargo`, `pytest`, `dotnet`, `semgrep`).
        #[arg(long)]
        verify_cmd: Option<String>,
        /// Arguments passed to `--verify-cmd` (may be repeated).
        #[arg(long = "verify-arg", allow_hyphen_values = true)]
        verify_args: Vec<String>,
        #[command(flatten)]
        oracle: Box<UpOracleArgs>,
        /// Start only `ledgerd` and `verus-oracle` without spawning `swarm-runtime`.
        #[arg(long, default_value_t = false)]
        no_swarm: bool,
        /// Optional HTTP/HTTPS Control Plane UI & remote RPC bind address (e.g. `127.0.0.1:8080`).
        #[arg(long)]
        http_addr: Option<String>,
        /// Optional Bearer API token for Control Plane & remote RPC endpoints (also reads `AXIOMLEDGER_API_TOKEN`).
        #[arg(long)]
        api_token: Option<String>,
        /// PEM-encoded TLS server certificate chain (enables HTTPS on `--http-addr`).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// PEM-encoded TLS server private key.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Optional PEM-encoded client CA bundle (enables strict mutual TLS / mTLS).
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
        /// Optional wrapped LLM CLI for the Control Plane Assistant (defaults to the wrapped `--worker` / `--worker-cmd`).
        #[arg(long)]
        assistant_cmd: Option<String>,
        /// Arguments passed to `--assistant-cmd` (may be repeated; supports `{prompt}`).
        #[arg(long = "assistant-arg", allow_hyphen_values = true)]
        assistant_args: Vec<String>,
    },
    /// Run a single isolated daemon process (`ledgerd`, `oracle`, or `swarm`).
    Daemon {
        #[command(subcommand)]
        kind: DaemonKind,
    },
    /// Generate a new Ed25519 keypair using OS entropy and save the 32-byte hex seed.
    Keygen {
        #[arg(long, value_enum)]
        role: KeyRole,
        #[arg(long)]
        out: PathBuf,
    },
    /// Gate 1: Submit initial project intent and authorize role public keys.
    SubmitIntent {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        auditor_pubkey: Option<String>,
        #[arg(long)]
        oracle_pubkey: Option<String>,
        #[arg(long)]
        coordinator_pubkey: Option<String>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Gate 2: Record External Auditor blueprint validation report and draft spec manifest hash.
    AuditBlueprint {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        specs: PathBuf,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Gate 2 (rejection): Record External Auditor blueprint rejection report and return to revision.
    RejectBlueprint {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Gate 3: Freeze deterministic sorted BLAKE3 manifest of all files in `<specs>`.
    ConfirmBlueprint {
        #[arg(long)]
        specs: PathBuf,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Gate 4: Confirm task DAG from `<dag.json>` and enter AutonomousExecution.
    ConfirmDag {
        #[arg(long)]
        dag: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Inspect live workflow phase, DAG task locks, and swarm board posts (optionally tailing Pub0).
    SwarmBoard {
        #[arg(long)]
        propose_addr: Option<String>,
        #[arg(long)]
        tip_addr: Option<String>,
        #[arg(long, default_value_t = false)]
        follow: bool,
        #[arg(long)]
        max_events: Option<usize>,
    },
    /// Gate 5a: Record External Auditor final verification report and commit hash.
    VerifyWork {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        commit: String,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Gate 5a (rejection): Record External Auditor work rejection report and reopen DAG tasks.
    RejectWork {
        #[arg(long)]
        report: PathBuf,
        #[arg(long = "reopen", required = true)]
        reopen_tasks: Vec<String>,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Gate 5b: Seal the ledger at its current tip hash and anchor in meta.ledger.
    Seal {
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Sidecar mode: submit an externally produced commit for a DAG task to trigger oracle verification.
    SubmitCommit {
        #[arg(long)]
        task: String,
        #[arg(long)]
        commit: String,
        #[arg(long)]
        base_commit: Option<String>,
        #[arg(long)]
        handoff: Option<String>,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Export a self-contained compliance evidence dossier (`json` or `slsa`) from the signed ledger chain.
    ExportEvidence {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = EvidenceFormat::Json)]
        format: EvidenceFormat,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Read-only Block-0 replay of a sealed `.ledger` file into JSONL training traces.
    ExportTraces {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        blobs_dir: Option<PathBuf>,
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        include_unverified: bool,
    },
    /// Run deterministic CPU pre-audit checks across typed blueprint, specs, DAG, and optional audit files.
    PreAudit {
        #[arg(long)]
        blueprint: PathBuf,
        #[arg(long)]
        specs: PathBuf,
        #[arg(long)]
        dag: PathBuf,
        #[arg(long)]
        audit: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        summary_out: Option<PathBuf>,
        #[arg(long, default_value = "z3")]
        z3_bin: String,
        #[arg(long, default_value_t = 5000)]
        z3_timeout_ms: u64,
        #[arg(long, default_value_t = false)]
        require_z3: bool,
    },
    /// Render a one-page Markdown executive summary from typed pre-gate JSON/postcard artifacts.
    RenderSummary {
        #[arg(long)]
        blueprint: PathBuf,
        #[arg(long)]
        specs: PathBuf,
        #[arg(long)]
        dag: PathBuf,
        #[arg(long)]
        audit: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Emit JSON Schema (Draft 2020-12) for a pre-gate artifact (`blueprint`, `spec`, `dag`, or `audit`).
    PregateSchema {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Diagnose key isolation, frozen-spec drift, intent drift, stalled locks, and sealed status.
    Doctor {
        #[arg(long)]
        intent: Option<PathBuf>,
    },
    /// Human-signed mid-flight update to the project intent blob (preserving prior history).
    UpdateIntent {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Human-signed pause from AutonomousExecution back to AwaitingBlueprintAudit (preserving Completed tasks).
    AmendBlueprint {
        #[arg(long)]
        reason: String,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Human/Coordinator-signed governed update of non-completed, non-locked DAG tasks.
    UpdateDag {
        #[arg(long)]
        dag: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Force-expire a stalled task lock (Human/Coordinator) so it returns to Ready.
    UnlockTask {
        #[arg(long)]
        task: String,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Configure org governance policy (M-of-N auditor approvals, additional auditors, protected paths).
    SetPolicy {
        #[arg(long, default_value_t = 1)]
        required_auditors: u8,
        #[arg(long = "add-auditor")]
        additional_auditors: Vec<String>,
        #[arg(long = "protect-path")]
        protected_paths: Vec<String>,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        propose_addr: Option<String>,
    },
    /// Archive a sealed `active.ledger` to `<genesis_hash>.ledger` and prepare a fresh run.
    NewRun,
    /// Encrypt an existing plaintext `human.key` or `auditor.key` in-place with Argon2id + ChaCha20-Poly1305.
    ProtectKey {
        /// Path to the plaintext key file to encrypt in-place.
        #[arg(long)]
        key: PathBuf,
    },
    /// List registered multi-project workspaces from `~/.axl/projects.json`.
    Projects,
    /// Register a project directory in `~/.axl/projects.json`.
    Add {
        /// Project directory path (defaults to current directory).
        path: Option<PathBuf>,
        /// Optional friendly project name (defaults to directory name).
        #[arg(long)]
        name: Option<String>,
        /// Default agent preset saved for this project (`antigravity`, `codex`, `claude`, `opencode`, `sidecar`).
        #[arg(long)]
        agent: Option<String>,
        /// Default model label saved for this project.
        #[arg(long)]
        model: Option<String>,
    },
    /// Switch active project in `~/.axl/projects.json` (like `firebase use`), or list when omitted.
    Use {
        /// Registered project name or exact path.
        project: Option<String>,
    },
    /// Install a local per-repo copy of `axL` at `./.axl/bin/axL(.exe)` for servers/CI/air-gap bundles.
    Install {
        /// Perform a local per-repo installation inside `<dir>/.axl/bin/`.
        #[arg(long, default_value_t = true)]
        local: bool,
        /// Target repository directory (defaults to current directory).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show the guided next step for the active project based on live ledger state.
    Next {
        /// Optional project name or path to activate first.
        #[arg(long)]
        project: Option<String>,
        /// Print recommendation without prompting for stdin input.
        #[arg(long, default_value_t = false)]
        non_interactive: bool,
    },
    /// Launch a CLI or GUI agent wrapped with worktree isolation, GUI profile separation, and session tracking.
    Wrap {
        /// Project name override (defaults to active registered project or cwd name).
        #[arg(long)]
        project: Option<String>,
        /// Known harness preset (`antigravity`, `codex`, `claude`, `cursor`, `vscode`, `opencode`, `custom`).
        #[arg(long, value_enum, default_value_t = HarnessKind::Custom)]
        harness: HarnessKind,
        /// Optional model label recorded in session metadata and `AXIOMLEDGER_MODEL`.
        #[arg(long)]
        model: Option<String>,
        /// Working directory / git worktree path (defaults to current directory).
        #[arg(long)]
        worktree: Option<PathBuf>,
        /// Optional proxy URL injected via `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`.
        #[arg(long)]
        proxy_url: Option<String>,
        /// Optional explicit `--user-data-dir` for GUI harnesses (auto-isolated under `~/.axl/profiles/` by default).
        #[arg(long)]
        user_data_dir: Option<PathBuf>,
        /// Force isolated GUI `--user-data-dir` profile handling even for `custom` commands.
        #[arg(long, default_value_t = false)]
        gui: bool,
        /// Launch in the background and return immediately after recording the PID.
        #[arg(long, default_value_t = false)]
        detach: bool,
        /// Print the compiled launch plan without spawning the child process.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Environment variable name exempted from secret stripping (may be repeated).
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// Explicit command and arguments to run after `--`.
        #[arg(last = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Launch an auto-detected installed agent harness (or list detected tools when omitted).
    Launch {
        /// Harness to launch (`antigravity`, `codex`, `claude`, `cursor`, `vscode`, `opencode`).
        #[arg(value_enum)]
        harness: Option<HarnessKind>,
        /// Project name override.
        #[arg(long)]
        project: Option<String>,
        /// Optional model label.
        #[arg(long)]
        model: Option<String>,
        /// Working directory / git worktree path.
        #[arg(long)]
        worktree: Option<PathBuf>,
        /// Optional proxy URL.
        #[arg(long)]
        proxy_url: Option<String>,
        /// Launch detached in the background.
        #[arg(long, default_value_t = false)]
        detach: bool,
        /// Print launch plan without spawning.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// List active and recent wrapped agent sessions across all projects.
    #[command(alias = "sessions")]
    Ps,
    /// Stop a running wrapped session by ID.
    Stop {
        /// Session ID printed by `axL ps`.
        session: String,
    },
    /// List models actually available inside a specific harness (cloud CLI or local server).
    Models {
        /// Harness to query (`antigravity`, `codex`, `claude`, `opencode`, `ollama`, `lmstudio`, `vllm`).
        #[arg(long, value_enum, default_value_t = HarnessKind::Antigravity)]
        harness: HarnessKind,
        /// Optional endpoint override for local model servers (`ollama`, `lmstudio`, `vllm`).
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Remove a registered project entry from `~/.axl/projects.json`.
    Rm {
        /// Registered project name or exact path.
        project: String,
    },
    /// Show filtered cross-process event logs (`~/.axl/events.jsonl`) from CLI, agents, and daemons.
    Logs {
        /// Minimum log severity level (`debug`, `info`, `warn`, `error`).
        #[arg(long, value_enum, default_value_t = LogLevel::Info)]
        level: LogLevel,
        /// Optional source filter (`cli`, `tui`, `agent`, `daemon`, `oracle`, or `all`).
        #[arg(long)]
        source: Option<String>,
        /// Optional project name filter.
        #[arg(long)]
        project: Option<String>,
        /// Maximum number of recent matching entries to show.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Open the `btm`-style single-terminal dashboard combining velocity, pipeline, streams, and prompt.
    Tui {
        /// Render a single frame and exit (ideal for scripting/CI).
        #[arg(long, default_value_t = false)]
        once: bool,
        /// Disable ANSI truecolor escape codes.
        #[arg(long, default_value_t = false)]
        plain: bool,
        /// Minimum log severity level shown in `[5:Logs]` (`debug`, `info`, `warn`, `error`).
        #[arg(long, value_enum, default_value_t = LogLevel::Info)]
        log_level: LogLevel,
        /// Optional source filter for `[5:Logs]` (`cli`, `tui`, `agent`, `daemon`, `oracle`, or `all`).
        #[arg(long)]
        log_source: Option<String>,
    },
}

/// Entrypoint called by `src/main.rs` with a Ctrl+C shutdown flag.
pub fn run_from_args_with_stop(stop: &AtomicBool) -> ExitCode {
    init_tracing();
    // Never hold `io::stdout().lock()` across daemon/worker execution: background threads
    // writing via `tracing_subscriber` would deadlock against the main thread's reentrant lock.
    let mut stdout = io::stdout();
    match run_with_args_and_stop(std::env::args_os(), &mut stdout, stop) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Entrypoint using `std::env::args_os()` without a custom stop signal.
pub fn run_from_args() -> Result<(), CliError> {
    init_tracing();
    let mut stdout = io::stdout();
    run_with_args(std::env::args_os(), &mut stdout)
}

/// Parses `args`, executes the selected subcommand, and writes output to `out`.
pub fn run_with_args<I, T, W>(args: I, out: &mut W) -> Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    W: Write,
{
    let stop = AtomicBool::new(false);
    let code = run_with_args_and_stop(args, out, &stop)?;
    if code == ExitCode::SUCCESS {
        Ok(())
    } else {
        Err(CliError::InvalidArgument(
            "daemon exited with non-zero status".to_string(),
        ))
    }
}

/// Parses `args` and executes the selected subcommand with an explicit shutdown flag.
pub fn run_with_args_and_stop<I, T, W>(
    args: I,
    out: &mut W,
    stop: &AtomicBool,
) -> Result<ExitCode, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    W: Write,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            write!(out, "{err}")?;
            return Ok(ExitCode::SUCCESS);
        }
        Err(err) => return Err(CliError::ArgParse(err.to_string())),
    };

    let cwd = std::env::current_dir()?;
    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            let axl_home = resolve_axl_home();
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            run_guided_wizard(&axl_home, &cwd, None, false, &mut reader, out)?;
            return Ok(ExitCode::SUCCESS);
        }
    };

    if let Command::Daemon { kind } = command {
        return Ok(run_daemon(kind, stop));
    }

    let loaded_config = if matches!(
        command,
        Command::Init { .. }
            | Command::Keygen { .. }
            | Command::ProtectKey { .. }
            | Command::Projects
            | Command::Add { .. }
            | Command::Use { .. }
            | Command::Install { .. }
            | Command::Ps
            | Command::Stop { .. }
            | Command::Models { .. }
            | Command::Rm { .. }
            | Command::Logs { .. }
    ) {
        None
    } else if let Some(found) = discover_config(cli.config.as_deref(), &cwd)? {
        Some(found)
    } else {
        // Fall back to the active project registered in ~/.axl/projects.json (like `firebase use`).
        let registry = load_registry(&resolve_axl_home())?;
        match registry.active_project() {
            Some(entry) => match entry.config_path.as_deref() {
                Some(path) if path.is_file() => discover_config(Some(path), &entry.path)?,
                _ => discover_config(None, &entry.path)?,
            },
            None => None,
        }
    };

    execute_command_inner(
        command,
        loaded_config.as_ref(),
        cli.allow_plaintext_key,
        stop,
        out,
    )?;
    Ok(ExitCode::SUCCESS)
}

/// Executes a parsed [`Command`] without workspace config auto-discovery.
pub fn execute_command<W: Write>(command: Command, out: &mut W) -> Result<(), CliError> {
    let stop = AtomicBool::new(false);
    execute_command_inner(command, None, false, &stop, out)
}

fn require_propose_addr(
    explicit: Option<String>,
    cfg: Option<&LoadedConfig>,
) -> Result<String, CliError> {
    explicit
        .or_else(|| cfg.map(|c| c.config.propose_addr.clone()))
        .ok_or_else(|| {
            CliError::InvalidArgument(
                "missing --propose-addr (run 'axiomledger init' or pass --propose-addr)"
                    .to_string(),
            )
        })
}

fn require_key_path(
    explicit: Option<PathBuf>,
    cfg: Option<&LoadedConfig>,
    role: KeyRole,
) -> Result<PathBuf, CliError> {
    explicit
        .or_else(|| cfg.map(|c| c.key_path(role)))
        .ok_or_else(|| {
            CliError::InvalidArgument(format!(
                "missing --key for {} role (run 'axiomledger init' or pass --key)",
                role.as_str()
            ))
        })
}

fn require_role_pubkey(
    explicit: Option<String>,
    cfg: Option<&LoadedConfig>,
    role: KeyRole,
    flag: &str,
) -> Result<String, CliError> {
    explicit
        .or_else(|| cfg.map(|c| c.pubkey(role).to_string()))
        .ok_or_else(|| {
            CliError::InvalidArgument(format!(
                "missing {flag} (run 'axiomledger init' or pass {flag})"
            ))
        })
}

/// Executes a parsed [`Command`] using optional auto-discovered workspace config.
pub fn execute_command_with_config<W: Write>(
    command: Command,
    cfg: Option<&LoadedConfig>,
    stop: &AtomicBool,
    out: &mut W,
) -> Result<(), CliError> {
    execute_command_inner(command, cfg, false, stop, out)
}

fn execute_command_inner<W: Write>(
    command: Command,
    cfg: Option<&LoadedConfig>,
    allow_plaintext_key: bool,
    stop: &AtomicBool,
    out: &mut W,
) -> Result<(), CliError> {
    let axl_home = resolve_axl_home();
    execute_command_with_home(command, cfg, allow_plaintext_key, &axl_home, stop, out)
}

pub(crate) fn execute_command_with_home<W: Write>(
    command: Command,
    cfg: Option<&LoadedConfig>,
    allow_plaintext_key: bool,
    axl_home: &std::path::Path,
    stop: &AtomicBool,
    out: &mut W,
) -> Result<(), CliError> {
    let logged_action = command_log_name(&command);
    let project_label = cfg
        .and_then(|c| c.root_dir.file_name())
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned);
    if let Some(action) = logged_action {
        record_event(
            axl_home,
            &EventRecord::now(
                LogLevel::Info,
                "cli",
                project_label.clone(),
                action,
                "start",
                format!("started axL {action}"),
            ),
        );
    }
    let result = execute_command_dispatch(command, cfg, allow_plaintext_key, axl_home, stop, out);
    if let Some(action) = logged_action {
        match &result {
            Ok(()) => record_event(
                axl_home,
                &EventRecord::now(
                    LogLevel::Info,
                    "cli",
                    project_label,
                    action,
                    "ok",
                    format!("completed axL {action}"),
                ),
            ),
            Err(err) => record_event(
                axl_home,
                &EventRecord::now(
                    LogLevel::Error,
                    "cli",
                    project_label,
                    action,
                    "fail",
                    err.to_string(),
                ),
            ),
        }
    }
    result
}

fn command_log_name(command: &Command) -> Option<&'static str> {
    match command {
        Command::Init { .. } => Some("init"),
        Command::Up { .. } => Some("up"),
        Command::SubmitIntent { .. } => Some("submit-intent"),
        Command::AuditBlueprint { .. } => Some("audit-blueprint"),
        Command::RejectBlueprint { .. } => Some("reject-blueprint"),
        Command::ConfirmBlueprint { .. } => Some("confirm-blueprint"),
        Command::ConfirmDag { .. } => Some("confirm-dag"),
        Command::VerifyWork { .. } => Some("verify-work"),
        Command::RejectWork { .. } => Some("reject-work"),
        Command::Seal { .. } => Some("seal"),
        Command::SubmitCommit { .. } => Some("submit-commit"),
        Command::PreAudit { .. } => Some("pre-audit"),
        Command::ExportEvidence { .. } => Some("export-evidence"),
        Command::ExportTraces { .. } => Some("export-traces"),
        Command::UpdateIntent { .. } => Some("update-intent"),
        Command::AmendBlueprint { .. } => Some("amend-blueprint"),
        Command::UpdateDag { .. } => Some("update-dag"),
        Command::UnlockTask { .. } => Some("unlock-task"),
        Command::SetPolicy { .. } => Some("set-policy"),
        Command::NewRun => Some("new-run"),
        Command::Wrap { .. } => Some("wrap"),
        Command::Launch { .. } => Some("launch"),
        Command::Stop { .. } => Some("stop"),
        Command::Add { .. } => Some("add"),
        Command::Use { .. } => Some("use"),
        Command::Rm { .. } => Some("rm"),
        Command::Install { .. } => Some("install"),
        // Read-only / interactive commands skip recursive event logging.
        Command::Logs { .. }
        | Command::Tui { .. }
        | Command::Next { .. }
        | Command::Projects
        | Command::Ps
        | Command::Models { .. }
        | Command::SwarmBoard { .. }
        | Command::Doctor { .. }
        | Command::RenderSummary { .. }
        | Command::PregateSchema { .. }
        | Command::Daemon { .. }
        | Command::Keygen { .. }
        | Command::ProtectKey { .. } => None,
    }
}

fn execute_command_dispatch<W: Write>(
    command: Command,
    cfg: Option<&LoadedConfig>,
    allow_plaintext_key: bool,
    axl_home: &std::path::Path,
    stop: &AtomicBool,
    out: &mut W,
) -> Result<(), CliError> {
    match command {
        Command::Init {
            dir,
            repo,
            keys_dir,
            propose_addr,
            tip_addr,
            force,
            unsafe_plaintext_keys,
            local,
            no_register,
        } => {
            let root_dir = match dir {
                Some(path) => path,
                None => std::env::current_dir()?,
            };
            let repo_dir = repo.unwrap_or_else(|| root_dir.clone());
            let effective_keys_dir = if keys_dir.is_some() {
                keys_dir
            } else if local {
                Some(root_dir.join(".axiomledger").join("keys"))
            } else {
                None
            };
            let loaded = init_workspace(&InitOptions {
                root_dir: root_dir.clone(),
                repo: repo_dir,
                keys_dir: effective_keys_dir,
                propose_addr,
                tip_addr,
                force,
                human_passphrase: None,
                auditor_passphrase: None,
                unsafe_plaintext_keys,
            })?;
            if !no_register {
                let mut registry = load_registry(axl_home)?;
                let name = derive_project_name(&root_dir);
                let existing = registry
                    .projects
                    .iter()
                    .find(|p| p.name == name || p.path == root_dir)
                    .cloned();
                registry.upsert(
                    ProjectEntry {
                        name,
                        path: root_dir,
                        config_path: Some(loaded.config_path.clone()),
                        agent_preset: existing.as_ref().and_then(|e| e.agent_preset.clone()),
                        model: existing.as_ref().and_then(|e| e.model.clone()),
                        sandbox: existing
                            .as_ref()
                            .and_then(|e| e.sandbox.clone())
                            .or_else(|| Some("none".to_string())),
                        proxy_url: existing.as_ref().and_then(|e| e.proxy_url.clone()),
                        endpoint_url: existing.as_ref().and_then(|e| e.endpoint_url.clone()),
                    },
                    true,
                );
                save_registry(axl_home, &registry)?;
            }
            let keys_dir_display = loaded
                .keys_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            write_line(
                out,
                &format!(
                    "initialized={} keys_dir={} propose_addr={} tip_addr={} human_pubkey={}",
                    loaded.config_path.display(),
                    keys_dir_display,
                    loaded.config.propose_addr,
                    loaded.config.tip_addr,
                    loaded.pubkey(KeyRole::Human),
                ),
            )
        }
        Command::Up {
            worker,
            workers,
            worker_cmd,
            worker_args,
            lease_secs,
            sandbox,
            mock_verus,
            verus_bin,
            verify_cmd,
            verify_args,
            oracle,
            no_swarm,
            http_addr,
            api_token,
            tls_cert,
            tls_key,
            tls_client_ca,
            assistant_cmd,
            assistant_args,
        } => {
            let loaded = cfg.ok_or_else(|| {
                CliError::InvalidArgument(
                    "no .axiomledger/config.json found; run 'axiomledger init' first".to_string(),
                )
            })?;
            let exe = std::env::current_exe()?;
            let oracle = *oracle;
            let opts = UpOptions {
                worker,
                workers,
                worker_cmd,
                worker_args,
                lease_secs,
                sandbox,
                mock_verus,
                verus_bin,
                verify_cmd,
                verify_args,
                oracle_timeout_secs: oracle.oracle_timeout_secs,
                oracle_rlimit: oracle.oracle_rlimit,
                holdout_cmd: oracle.holdout_cmd,
                holdout_args: oracle.holdout_args,
                vacuity_cmd: oracle.vacuity_cmd,
                vacuity_args: oracle.vacuity_args,
                mutation_cmd: oracle.mutation_cmd,
                mutation_args: oracle.mutation_args,
                bench_cmd: oracle.bench_cmd,
                bench_args: oracle.bench_args,
                no_swarm,
                http_addr,
                api_token,
                tls_cert,
                tls_key,
                tls_client_ca,
                assistant_cmd,
                assistant_args,
            };
            run_up(&exe, loaded, &opts, stop, out)
        }
        Command::Daemon { kind } => {
            let code = run_daemon(kind, stop);
            if code == ExitCode::SUCCESS {
                Ok(())
            } else {
                Err(CliError::InvalidArgument(
                    "daemon exited with non-zero status".to_string(),
                ))
            }
        }
        Command::Keygen { role, out: path } => {
            let result = generate_keypair_file(role, &path)?;
            tracing::info!(role = role.as_str(), path = %path.display(), "generated ed25519 keypair");
            write_line(
                out,
                &format!(
                    "role={} out={} pubkey={} agent_uuid={}",
                    result.role.as_str(),
                    path.display(),
                    encode_hex(&result.pubkey),
                    encode_hex(&result.agent_uuid)
                ),
            )
        }
        Command::SubmitIntent {
            file,
            key,
            auditor_pubkey,
            oracle_pubkey,
            coordinator_pubkey,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let auditor_pubkey =
                require_role_pubkey(auditor_pubkey, cfg, KeyRole::Auditor, "--auditor-pubkey")?;
            let oracle_pubkey =
                require_role_pubkey(oracle_pubkey, cfg, KeyRole::Oracle, "--oracle-pubkey")?;
            let coordinator_pubkey = require_role_pubkey(
                coordinator_pubkey,
                cfg,
                KeyRole::Coordinator,
                "--coordinator-pubkey",
            )?;

            let instructions_bytes = fs::read(&file)?;
            let external_auditor_pubkey = decode_hex_32("auditor_pubkey", &auditor_pubkey)?;
            let oracle_pubkey = decode_hex_32("oracle_pubkey", &oracle_pubkey)?;
            let coordinator_pubkey = decode_hex_32("coordinator_pubkey", &coordinator_pubkey)?;
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let client = LedgerClient::connect(&propose_addr)?;
            let instructions_hash = client.put_blob(&instructions_bytes)?;
            let (height, block_hash) =
                propose_tx_with_client(&client, &signing_key, |_tip_hash| Tx::IntentSubmitted {
                    instructions_hash,
                    external_auditor_pubkey,
                    oracle_pubkey,
                    coordinator_pubkey,
                })?;
            write_line(
                out,
                &format!(
                    "committed=IntentSubmitted height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::AuditBlueprint {
            report,
            specs,
            repo_root,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Auditor)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let effective_repo_root = repo_root.or_else(|| cfg.map(LoadedConfig::repo_path));

            let report_bytes = fs::read(&report)?;
            let manifest = collect_hardened_spec_manifest(&specs, effective_repo_root.as_deref())?;
            let draft_spec_manifest_hash = hash_spec_manifest(&manifest);
            let signing_key =
                load_signing_key_for_role(KeyRole::Auditor, &key, allow_plaintext_key)?;

            let client = LedgerClient::connect(&propose_addr)?;
            let audit_report_hash = client.put_blob(&report_bytes)?;
            let (height, block_hash) =
                propose_tx_with_client(&client, &signing_key, |_tip_hash| {
                    Tx::BlueprintValidated {
                        draft_spec_manifest_hash,
                        audit_report_hash,
                    }
                })?;
            write_line(
                out,
                &format!(
                    "committed=BlueprintValidated height={height} block_hash={} files={}",
                    encode_hex(&block_hash),
                    manifest.len()
                ),
            )
        }
        Command::RejectBlueprint {
            report,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Auditor)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;

            let report_bytes = fs::read(&report)?;
            let signing_key =
                load_signing_key_for_role(KeyRole::Auditor, &key, allow_plaintext_key)?;

            let client = LedgerClient::connect(&propose_addr)?;
            let audit_report_hash = client.put_blob(&report_bytes)?;
            let (height, block_hash) =
                propose_tx_with_client(&client, &signing_key, |_tip_hash| Tx::BlueprintRejected {
                    audit_report_hash,
                })?;
            write_line(
                out,
                &format!(
                    "committed=BlueprintRejected height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::ConfirmBlueprint {
            specs,
            repo_root,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let effective_repo_root = repo_root.or_else(|| cfg.map(LoadedConfig::repo_path));

            let frozen_spec_manifest =
                collect_hardened_spec_manifest(&specs, effective_repo_root.as_deref())?;
            let file_count = frozen_spec_manifest.len();
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let (height, block_hash) = propose_tx(&propose_addr, &signing_key, |_tip_hash| {
                Tx::BlueprintConfirmed {
                    frozen_spec_manifest,
                }
            })?;
            write_line(
                out,
                &format!(
                    "committed=BlueprintConfirmed height={height} block_hash={} files={file_count}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::ConfirmDag {
            dag,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;

            let tasks = load_dag_file(&dag)?;
            let task_count = tasks.len();
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let (height, block_hash) = propose_tx(&propose_addr, &signing_key, |_tip_hash| {
                Tx::DagConfirmed { tasks }
            })?;
            write_line(
                out,
                &format!(
                    "committed=DagConfirmed height={height} block_hash={} tasks={task_count}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::SwarmBoard {
            propose_addr,
            tip_addr,
            follow,
            max_events,
        } => {
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let tip_addr = tip_addr.or_else(|| cfg.map(|c| c.config.tip_addr.clone()));

            let client = LedgerClient::connect(&propose_addr)?;
            let snapshot = extract_state_snapshot(client.get_state()?)?;
            let blob_previews = resolve_board_blobs(&client, &snapshot.swarm_board);
            let rendered = render_state_snapshot_with_blobs(
                snapshot.phase,
                snapshot.height,
                &snapshot.tip_hash,
                &snapshot.tasks,
                &snapshot.swarm_board,
                &blob_previews,
            );
            write!(out, "{rendered}")?;
            out.flush()?;

            if follow {
                let tip_endpoint = tip_addr.ok_or(CliError::MissingTipAddr)?;
                let subscriber = TipSubscriber::connect(&tip_endpoint)?;
                let _count = follow_tip_blocks(
                    &subscriber,
                    out,
                    Duration::from_millis(DEFAULT_FOLLOW_POLL_MS),
                    max_events,
                )?;
            }
            Ok(())
        }
        Command::VerifyWork {
            report,
            commit,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Auditor)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;

            let commit_trimmed = commit.trim();
            if commit_trimmed.is_empty() {
                return Err(CliError::InvalidArgument(
                    "--commit must not be empty".to_string(),
                ));
            }
            let report_bytes = fs::read(&report)?;
            let signing_key =
                load_signing_key_for_role(KeyRole::Auditor, &key, allow_plaintext_key)?;
            let final_commit_hash = commit_trimmed.to_string();

            let client = LedgerClient::connect(&propose_addr)?;
            let test_report_hash = client.put_blob(&report_bytes)?;
            let (height, block_hash) =
                propose_tx_with_client(&client, &signing_key, |_tip_hash| Tx::WorkVerified {
                    final_commit_hash,
                    test_report_hash,
                })?;
            write_line(
                out,
                &format!(
                    "committed=WorkVerified height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::RejectWork {
            report,
            reopen_tasks,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Auditor)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;

            let mut normalized_tasks = Vec::with_capacity(reopen_tasks.len());
            for task_id in reopen_tasks {
                let trimmed = task_id.trim();
                if trimmed.is_empty() {
                    return Err(CliError::InvalidArgument(
                        "--reopen task id must not be empty".to_string(),
                    ));
                }
                normalized_tasks.push(trimmed.to_string());
            }
            let report_bytes = fs::read(&report)?;
            let signing_key =
                load_signing_key_for_role(KeyRole::Auditor, &key, allow_plaintext_key)?;
            let reopened_summary = normalized_tasks.join(",");

            let client = LedgerClient::connect(&propose_addr)?;
            let test_report_hash = client.put_blob(&report_bytes)?;
            let (height, block_hash) =
                propose_tx_with_client(&client, &signing_key, |_tip_hash| Tx::WorkRejected {
                    test_report_hash,
                    reopen_tasks: normalized_tasks,
                })?;
            write_line(
                out,
                &format!(
                    "committed=WorkRejected height={height} block_hash={} reopened={reopened_summary}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::Seal { key, propose_addr } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;

            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;
            let (height, block_hash) = propose_tx(&propose_addr, &signing_key, |tip_hash| {
                Tx::BlueprintSealed {
                    final_tip_hash: tip_hash,
                }
            })?;
            write_line(
                out,
                &format!(
                    "committed=BlueprintSealed height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::SubmitCommit {
            task,
            commit,
            base_commit,
            handoff,
            key,
            propose_addr,
        } => {
            let task_trimmed = task.trim();
            let commit_trimmed = commit.trim();
            if task_trimmed.is_empty() || commit_trimmed.is_empty() {
                return Err(CliError::InvalidArgument(
                    "--task and --commit must not be empty".to_string(),
                ));
            }
            let coord_key_path = require_key_path(key, cfg, KeyRole::Coordinator)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let coord_key = load_signing_key(&coord_key_path)?;
            let worker_key = generate_ephemeral_keypair().map_err(|err| {
                CliError::Entropy(format!("failed to generate sidecar worker key: {err}"))
            })?;

            let client = LedgerClient::connect(&propose_addr)?;
            propose_tx_with_client(&client, &coord_key, |_| Tx::AgentRegister {
                worker_pubkey: worker_key.verifying_key().to_bytes(),
                role: AgentRole::Worker,
                model_tier: "sidecar-external".to_string(),
            })?;

            let lease_until_ns = current_timestamp_ns()?.saturating_add(900_000_000_000);
            propose_tx_with_client(&client, &worker_key, |_| Tx::LockClaim {
                task_id: task_trimmed.to_string(),
                lease_until_ns,
            })?;

            if let Some(note) = handoff {
                let payload_hash = client.put_blob(note.as_bytes())?;
                propose_tx_with_client(&client, &worker_key, |_| Tx::BoardPost {
                    task_id: task_trimmed.to_string(),
                    kind: BoardPostKind::Handoff,
                    payload_hash,
                })?;
            }

            let base_commit_hash = base_commit.unwrap_or_else(|| format!("{commit_trimmed}~1"));
            let (height, block_hash) =
                propose_tx_with_client(&client, &worker_key, |_| Tx::ProofCandidate {
                    task_id: task_trimmed.to_string(),
                    base_commit_hash,
                    git_commit_hash: commit_trimmed.to_string(),
                })?;
            write_line(
                out,
                &format!(
                    "committed=ProofCandidate task={task_trimmed} commit={commit_trimmed} height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::ExportEvidence {
            out: evidence_path,
            format,
            propose_addr,
        } => {
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let client = LedgerClient::connect(&propose_addr)?;
            let state_resp = client.get_state()?;
            let blocks = client.get_blocks(0)?;

            let evidence = match format {
                EvidenceFormat::Json => build_compliance_evidence_json(state_resp, &blocks)?,
                EvidenceFormat::Slsa => build_slsa_provenance_json(state_resp, &blocks)?,
            };
            if let Some(parent) = evidence_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&evidence_path, format!("{evidence}\n"))?;
            write_line(
                out,
                &format!(
                    "exported={} format={:?} blocks={}",
                    evidence_path.display(),
                    format,
                    blocks.len()
                ),
            )
        }
        Command::ExportTraces {
            ledger,
            out: trace_path,
            blobs_dir,
            repo,
            include_unverified,
        } => {
            let rows = extract_traces_from_ledger_file(
                &ledger,
                blobs_dir.as_deref(),
                repo.as_deref(),
                include_unverified,
            )?;
            if let Some(parent) = trace_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut buf = Vec::new();
            write_traces_jsonl(&rows, &mut buf)?;
            fs::write(&trace_path, buf)?;
            write_line(
                out,
                &format!(
                    "exported_traces={} rows={}",
                    trace_path.display(),
                    rows.len()
                ),
            )
        }
        Command::PreAudit {
            blueprint,
            specs,
            dag,
            audit,
            out: report_out,
            summary_out,
            z3_bin,
            z3_timeout_ms,
            require_z3,
        } => {
            let bp = load_typed_artifact(&blueprint)?;
            let mod_specs: Vec<ledger_proto::ModuleSpec> = load_typed_artifact(&specs)?;
            let ext_dag = load_typed_artifact(&dag)?;
            let existing_audit: Option<ledger_proto::AuditReport> = match audit.as_deref() {
                Some(path) => Some(load_typed_artifact(path)?),
                None => None,
            };
            let report = run_deterministic_pre_audit(
                &bp,
                &mod_specs,
                &ext_dag,
                existing_audit.as_ref(),
                &PreAuditConfig {
                    z3_bin,
                    z3_timeout_ms,
                    require_z3,
                },
            )?;
            let report_json = serde_json::to_string_pretty(&report)?;
            if let Some(path) = report_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&path, format!("{report_json}\n"))?;
            }
            if let Some(path) = summary_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let md = ledger_core::render_executive_summary(&bp, &mod_specs, &ext_dag, &report);
                fs::write(&path, md)?;
            }
            write_line(out, &format!("pre_audit_verdict={:?}", report.verdict))?;
            if report.verdict == ledger_proto::AuditVerdict::Reject {
                return Err(CliError::InvalidArgument(format!(
                    "pre-audit rejected: {}",
                    report.deterministic_checks.messages.join("; ")
                )));
            }
            Ok(())
        }
        Command::RenderSummary {
            blueprint,
            specs,
            dag,
            audit,
            out: summary_out,
        } => {
            let md = render_summary_from_files(&blueprint, &specs, &dag, &audit)?;
            if let Some(path) = summary_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&path, &md)?;
                write_line(out, &format!("rendered_summary={}", path.display()))
            } else {
                write_line(out, md.trim_end())
            }
        }
        Command::PregateSchema {
            kind,
            out: schema_out,
        } => {
            let schema = pregate_json_schema(&kind)?;
            let json = serde_json::to_string_pretty(&schema)?;
            if let Some(path) = schema_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&path, format!("{json}\n"))?;
                write_line(out, &format!("wrote_schema={} kind={kind}", path.display()))
            } else {
                write_line(out, &json)
            }
        }
        Command::Doctor { intent } => {
            let loaded = cfg.ok_or_else(|| {
                CliError::InvalidArgument(
                    "no .axiomledger/config.json found; run 'axiomledger init' first".to_string(),
                )
            })?;
            let default_intent = loaded.repo_path().join("intent.md");
            let intent_ref = intent.as_deref().or(Some(default_intent.as_path()));
            run_doctor(loaded, intent_ref, out)
        }
        Command::UpdateIntent {
            file,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let bytes = fs::read(&file)?;
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let client = LedgerClient::connect(&propose_addr)?;
            let instructions_hash = client.put_blob(&bytes)?;
            let (height, block_hash) = propose_tx_with_client(&client, &signing_key, |_| {
                Tx::IntentUpdated { instructions_hash }
            })?;
            write_line(
                out,
                &format!(
                    "committed=IntentUpdated height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::AmendBlueprint {
            reason,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let client = LedgerClient::connect(&propose_addr)?;
            let reason_hash = client.put_blob(reason.as_bytes())?;
            let (height, block_hash) = propose_tx_with_client(&client, &signing_key, |_| {
                Tx::BlueprintRevisionRequested { reason_hash }
            })?;
            write_line(
                out,
                &format!(
                    "committed=BlueprintRevisionRequested height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::UpdateDag {
            dag,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let tasks = load_dag_file(&dag)?;
            let task_count = tasks.len();
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let (height, block_hash) =
                propose_tx(&propose_addr, &signing_key, |_| Tx::DagAmended { tasks })?;
            write_line(
                out,
                &format!(
                    "committed=DagAmended height={height} block_hash={} tasks={task_count}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::UnlockTask {
            task,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;

            let (height, block_hash) =
                propose_tx(&propose_addr, &signing_key, |_| Tx::LeaseExpire {
                    task_id: task.clone(),
                })?;
            write_line(
                out,
                &format!(
                    "committed=LeaseExpire task={task} height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::SetPolicy {
            required_auditors,
            additional_auditors,
            protected_paths,
            key,
            propose_addr,
        } => {
            let key = require_key_path(key, cfg, KeyRole::Human)?;
            let propose_addr = require_propose_addr(propose_addr, cfg)?;
            let signing_key = load_signing_key_for_role(KeyRole::Human, &key, allow_plaintext_key)?;
            let mut parsed_auditors = Vec::with_capacity(additional_auditors.len());
            for hex_pk in &additional_auditors {
                parsed_auditors.push(decode_hex_32("add_auditor", hex_pk)?);
            }
            let (height, block_hash) =
                propose_tx(&propose_addr, &signing_key, |_| Tx::OrgPolicySet {
                    required_auditor_approvals: required_auditors,
                    additional_auditor_pubkeys: parsed_auditors,
                    protected_paths,
                })?;
            write_line(
                out,
                &format!(
                    "committed=OrgPolicySet required_auditors={required_auditors} height={height} block_hash={}",
                    encode_hex(&block_hash)
                ),
            )
        }
        Command::NewRun => {
            let loaded = cfg.ok_or_else(|| {
                CliError::InvalidArgument(
                    "no .axiomledger/config.json found; run 'axiomledger init' first".to_string(),
                )
            })?;
            run_new_run(loaded, out)
        }
        Command::ProtectKey { key } => {
            let pass = prompt_new_passphrase_tty("signing")?;
            protect_key_and_report(&key, &pass, out)
        }
        Command::Projects => {
            let registry = load_registry(axl_home)?;
            write!(out, "{}", format_projects_table(&registry))?;
            Ok(())
        }
        Command::Add {
            path,
            name,
            agent,
            model,
        } => {
            let root_dir = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            let discovered = discover_config(None, &root_dir)?;
            let project_name = name.unwrap_or_else(|| derive_project_name(&root_dir));
            let mut registry = load_registry(axl_home)?;
            let saved_name = registry.upsert(
                ProjectEntry {
                    name: project_name,
                    path: root_dir.clone(),
                    config_path: discovered.map(|c| c.config_path),
                    agent_preset: agent,
                    model,
                    sandbox: Some("none".to_string()),
                    proxy_url: None,
                    endpoint_url: None,
                },
                true,
            );
            save_registry(axl_home, &registry)?;
            write_line(
                out,
                &format!("registered={saved_name} path={}", root_dir.display()),
            )
        }
        Command::Use { project } => {
            let mut registry = load_registry(axl_home)?;
            match project {
                None => {
                    write!(out, "{}", format_projects_table(&registry))?;
                    Ok(())
                }
                Some(selector) => {
                    let entry = registry.set_active(&selector)?.clone();
                    save_registry(axl_home, &registry)?;
                    write_line(
                        out,
                        &format!("active={} path={}", entry.name, entry.path.display()),
                    )
                }
            }
        }
        Command::Install { local, dir } => {
            if !local {
                return Err(CliError::InvalidArgument(
                    "global install uses `cargo install --path crates/harness-cli`; pass --local for per-repo install".to_string(),
                ));
            }
            let target_dir = match dir {
                Some(d) => d,
                None => std::env::current_dir()?,
            };
            let exe = std::env::current_exe()?;
            let dest = install_local_binary(&exe, &target_dir)?;
            write_line(out, &format!("installed_local={}", dest.display()))
        }
        Command::Next {
            project,
            non_interactive,
        } => {
            let cwd = std::env::current_dir()?;
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            run_guided_wizard(
                axl_home,
                &cwd,
                project.as_deref(),
                non_interactive,
                &mut reader,
                out,
            )
        }
        Command::Wrap {
            project,
            harness,
            model,
            worktree,
            proxy_url,
            user_data_dir,
            gui,
            detach,
            dry_run,
            allow_env,
            command,
        } => run_wrap_from_cli(
            axl_home,
            cfg,
            WrapOptions {
                project_name: resolve_wrap_project(project, worktree.as_deref(), axl_home)?,
                harness,
                model,
                worktree: match worktree {
                    Some(w) => w,
                    None => std::env::current_dir()?,
                },
                proxy_url,
                user_data_dir,
                force_gui: gui,
                detach,
                dry_run,
                allow_env,
                command,
            },
            out,
        ),
        Command::Launch {
            harness,
            project,
            model,
            worktree,
            proxy_url,
            detach,
            dry_run,
        } => {
            let Some(kind) = harness else {
                let detected = detect_installed_harnesses(std::env::var_os("PATH").as_deref());
                writeln!(out, "Installed harnesses:")?;
                write!(out, "{}", format_detected_harnesses(&detected))?;
                return Ok(());
            };
            run_wrap_from_cli(
                axl_home,
                cfg,
                WrapOptions {
                    project_name: resolve_wrap_project(project, worktree.as_deref(), axl_home)?,
                    harness: kind,
                    model,
                    worktree: match worktree {
                        Some(w) => w,
                        None => std::env::current_dir()?,
                    },
                    proxy_url,
                    user_data_dir: None,
                    force_gui: kind.is_gui(),
                    detach,
                    dry_run,
                    allow_env: Vec::new(),
                    command: Vec::new(),
                },
                out,
            )
        }
        Command::Ps => {
            let sessions = load_sessions(axl_home)?;
            write!(out, "{}", format_sessions_table(&sessions))?;
            Ok(())
        }
        Command::Stop { session } => {
            let stopped = stop_session(axl_home, &session)?;
            write_line(
                out,
                &format!("stopped={} status={}", stopped.id, stopped.status),
            )
        }
        Command::Models { harness, endpoint } => {
            let result = discover_models_for_harness(
                harness,
                endpoint.as_deref(),
                std::env::var_os("PATH").as_deref(),
            );
            write!(out, "{}", format_models_list(&result))?;
            Ok(())
        }
        Command::Rm { project } => {
            let mut registry = load_registry(axl_home)?;
            let removed = registry.remove(&project)?;
            save_registry(axl_home, &registry)?;
            write_line(out, &format!("removed={}", removed.name))
        }
        Command::Logs {
            level,
            source,
            project,
            limit,
        } => {
            let items = read_events(
                axl_home,
                level,
                source.as_deref(),
                project.as_deref(),
                limit,
            );
            write!(out, "{}", format_events_output(&items))?;
            Ok(())
        }
        Command::Tui {
            once,
            plain,
            log_level,
            log_source,
        } => {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            run_tui_with_filters(
                axl_home,
                cfg,
                once,
                plain,
                allow_plaintext_key,
                log_level,
                log_source,
                &mut reader,
                out,
            )
        }
    }
}

fn resolve_wrap_project(
    explicit: Option<String>,
    worktree: Option<&std::path::Path>,
    axl_home: &std::path::Path,
) -> Result<String, CliError> {
    if let Some(name) = explicit {
        return Ok(name);
    }
    if let Some(active) = load_registry(axl_home)?.active_project() {
        return Ok(active.name.clone());
    }
    let fallback_dir = match worktree {
        Some(w) => w.to_path_buf(),
        None => std::env::current_dir()?,
    };
    Ok(derive_project_name(&fallback_dir))
}

fn run_wrap_from_cli<W: Write>(
    axl_home: &std::path::Path,
    cfg: Option<&LoadedConfig>,
    opts: WrapOptions,
    out: &mut W,
) -> Result<(), CliError> {
    let plan = build_wrap_plan(&opts, axl_home, cfg, std::env::var_os("PATH").as_deref())?;
    let entry = execute_wrap_plan(&opts, &plan, axl_home)?;
    write_line(
        out,
        &format!(
            "session={} status={} harness={} project={} cmd={}",
            entry.id, entry.status, entry.harness, entry.project, entry.command
        ),
    )
}

struct StateView {
    phase: ledger_core::WorkflowPhase,
    height: u64,
    tip_hash: Hash32,
    tasks: Vec<ledger_core::TaskState>,
    swarm_board: Vec<ledger_core::BoardEntry>,
}

fn extract_state_snapshot(response: ProposeResponse) -> Result<StateView, CliError> {
    match response {
        ProposeResponse::StateSnapshot {
            phase,
            height,
            tip_hash,
            tasks,
            swarm_board,
            ..
        } => Ok(StateView {
            phase,
            height,
            tip_hash,
            tasks,
            swarm_board,
        }),
        other => Err(CliError::UnexpectedResponse(format!("{other:?}"))),
    }
}

fn extract_ack(response: ProposeResponse) -> Result<(u64, Hash32), CliError> {
    match response {
        ProposeResponse::Ack { height, block_hash } => {
            tracing::info!(height, block_hash = %encode_hex(&block_hash), "block committed");
            Ok((height, block_hash))
        }
        ProposeResponse::Rejected { reason } => Err(CliError::ProposalRejected(reason)),
        other => Err(CliError::UnexpectedResponse(format!("{other:?}"))),
    }
}

fn resolve_board_blobs(
    client: &LedgerClient,
    swarm_board: &[ledger_core::BoardEntry],
) -> BTreeMap<Hash32, String> {
    let mut previews = BTreeMap::new();
    for entry in swarm_board {
        if previews.contains_key(&entry.payload_hash) {
            continue;
        }
        match client.get_blob(entry.payload_hash) {
            Ok(bytes) => {
                if let Some(preview) = format_blob_preview(&bytes) {
                    previews.insert(entry.payload_hash, preview);
                }
            }
            Err(err) => {
                tracing::debug!(
                    payload_hash = %encode_hex(&entry.payload_hash),
                    error = %err,
                    "board payload blob unavailable"
                );
            }
        }
    }
    previews
}

fn propose_tx<F>(
    propose_addr: &str,
    signing_key: &ledger_proto::SigningKey,
    build_tx: F,
) -> Result<(u64, Hash32), CliError>
where
    F: FnOnce(Hash32) -> Tx,
{
    let client = LedgerClient::connect(propose_addr)?;
    propose_tx_with_client(&client, signing_key, build_tx)
}

fn propose_tx_with_client<F>(
    client: &LedgerClient,
    signing_key: &ledger_proto::SigningKey,
    build_tx: F,
) -> Result<(u64, Hash32), CliError>
where
    F: FnOnce(Hash32) -> Tx,
{
    let snapshot = extract_state_snapshot(client.get_state()?)?;

    let timestamp_ns = current_timestamp_ns()?;
    let tx = build_tx(snapshot.tip_hash);
    let block = sign_block(
        signing_key,
        snapshot.height,
        snapshot.tip_hash,
        timestamp_ns,
        tx,
    )?;

    extract_ack(client.propose_block(snapshot.tip_hash, block)?)
}

pub(crate) fn protect_key_and_report<W: Write>(
    key: &std::path::Path,
    passphrase: &str,
    out: &mut W,
) -> Result<(), CliError> {
    let pubkey = protect_plaintext_key_file(key, passphrase)?;
    write_line(
        out,
        &format!(
            "protected={} pubkey={} cipher=argon2id+chacha20poly1305",
            key.display(),
            encode_hex(&pubkey)
        ),
    )
}

fn write_line<W: Write>(out: &mut W, line: &str) -> Result<(), CliError> {
    writeln!(out, "{line}")?;
    Ok(())
}

fn current_timestamp_ns() -> Result<i64, CliError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| CliError::Clock(err.to_string()))?;
    i64::try_from(duration.as_nanos()).map_err(|err| CliError::Clock(err.to_string()))
}

fn build_compliance_evidence_json(
    state_resp: ProposeResponse,
    blocks: &[ledger_proto::Block],
) -> Result<String, CliError> {
    let ProposeResponse::StateSnapshot {
        phase,
        height,
        tip_hash,
        genesis_block_hash,
        blueprint_manifest_hash,
        frozen_spec_manifest,
        tasks,
        swarm_board,
    } = state_resp
    else {
        return Err(CliError::UnexpectedResponse(format!("{state_resp:?}")));
    };

    let frozen_specs: Vec<serde_json::Value> = frozen_spec_manifest
        .iter()
        .map(|f| {
            serde_json::json!({
                "path": f.path,
                "blake3": encode_hex(&f.blake3),
            })
        })
        .collect();

    let task_entries: Vec<serde_json::Value> = tasks
        .iter()
        .map(|t| {
            serde_json::json!({
                "id": t.id,
                "target_module": t.target_module,
                "depends_on": t.depends_on,
                "status": format!("{:?}", t.status),
                "retry_count": t.retry_count,
                "pending_commit": t.pending_commit,
            })
        })
        .collect();

    let board_entries: Vec<serde_json::Value> = swarm_board
        .iter()
        .map(|b| {
            serde_json::json!({
                "height": b.height,
                "timestamp_ns": b.timestamp_ns,
                "signer_uuid": encode_hex(&b.signer_uuid),
                "task_id": b.task_id,
                "kind": format!("{:?}", b.kind),
                "payload_hash": encode_hex(&b.payload_hash),
            })
        })
        .collect();

    let block_entries: Vec<serde_json::Value> = blocks
        .iter()
        .map(|b| {
            serde_json::json!({
                "height": b.header.height,
                "prev_hash": encode_hex(&b.header.prev_hash),
                "timestamp_ns": b.header.timestamp_ns,
                "signer_uuid": encode_hex(&b.header.signer_uuid),
                "signer_pubkey": encode_hex(&b.header.signer_pubkey),
                "tx": format!("{:?}", b.tx),
                "signature": encode_hex(&b.signature),
            })
        })
        .collect();

    let payload = serde_json::json!({
        "schema": "axiomledger.compliance-evidence.v1",
        "phase": format!("{phase:?}"),
        "height": height,
        "tip_hash": encode_hex(&tip_hash),
        "genesis_block_hash": genesis_block_hash.map(|h| encode_hex(&h)),
        "blueprint_manifest_hash": blueprint_manifest_hash.map(|h| encode_hex(&h)),
        "frozen_spec_manifest": frozen_specs,
        "tasks": task_entries,
        "swarm_board": board_entries,
        "blocks": block_entries,
    });
    Ok(serde_json::to_string_pretty(&payload)?)
}

fn build_slsa_provenance_json(
    state_resp: ProposeResponse,
    blocks: &[ledger_proto::Block],
) -> Result<String, CliError> {
    let ProposeResponse::StateSnapshot {
        phase,
        height,
        tip_hash,
        genesis_block_hash,
        blueprint_manifest_hash,
        frozen_spec_manifest,
        tasks,
        ..
    } = state_resp
    else {
        return Err(CliError::UnexpectedResponse(format!("{state_resp:?}")));
    };

    let signers: Vec<String> = {
        let mut unique = std::collections::BTreeSet::new();
        for b in blocks {
            unique.insert(encode_hex(&b.header.signer_pubkey));
        }
        unique.into_iter().collect()
    };

    let mut subjects: Vec<serde_json::Value> = frozen_spec_manifest
        .iter()
        .map(|f| {
            serde_json::json!({
                "name": f.path,
                "digest": { "blake3": encode_hex(&f.blake3) }
            })
        })
        .collect();
    for b in blocks {
        if let Tx::WorkVerified {
            final_commit_hash, ..
        } = &b.tx
        {
            subjects.push(serde_json::json!({
                "name": format!("git:commit:{final_commit_hash}"),
                "digest": { "sha1": final_commit_hash }
            }));
        }
    }

    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://axiomledger.dev/5-gate-ledger/v1",
                "externalParameters": {
                    "phase": format!("{phase:?}"),
                    "height": height,
                    "genesisBlockHash": genesis_block_hash.map(|h| encode_hex(&h)),
                    "blueprintManifestHash": blueprint_manifest_hash.map(|h| encode_hex(&h)),
                    "taskCount": tasks.len(),
                }
            },
            "runDetails": {
                "builder": {
                    "id": format!("https://axiomledger.dev/axiomledger@{}", env!("CARGO_PKG_VERSION"))
                },
                "metadata": {
                    "invocationId": encode_hex(&tip_hash),
                    "blockCount": blocks.len(),
                    "signerPubkeys": signers,
                }
            }
        }
    });
    Ok(serde_json::to_string_pretty(&statement)?)
}

fn init_tracing() {
    if let Err(err) = tracing_subscriber::fmt().with_target(false).try_init() {
        tracing::debug!(error = %err, "tracing subscriber already initialized");
    }
}
