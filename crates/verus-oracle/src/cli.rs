//! Command-line argument parsing, signing key loading, and daemon entrypoint for `verus-oracle`.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::Parser;
use ledger_proto::SigningKey;

use crate::audit::DEFAULT_VERIFY_TIMEOUT_SECS;
use crate::daemon::OracleDaemon;
use crate::error::OracleError;
use crate::hooks::VerificationHooks;
use crate::pipeline::OracleConfig;

/// Fresh-context Verus verification oracle daemon (`@verifier`).
#[derive(Debug, Parser)]
#[command(
    name = "verus-oracle",
    about = "Fresh-context Verus verification oracle daemon for verus-harness"
)]
pub struct CliArgs {
    /// Path to the local Git repository containing candidate commits.
    #[arg(long)]
    pub repo: PathBuf,

    /// `nng` address for `ledgerd`'s `Rep0` proposal socket.
    #[arg(long)]
    pub propose_addr: String,

    /// `nng` address for `ledgerd`'s `Pub0` tip broadcast socket.
    #[arg(long)]
    pub tip_addr: String,

    /// Path to the 32-byte hex-encoded Ed25519 seed file for `ORACLE_KEY`.
    #[arg(long)]
    pub key: PathBuf,

    /// Use deterministic CI mock scanner instead of invoking `cargo verus`.
    #[arg(long, default_value_t = false)]
    pub mock_verus: bool,

    /// Optional explicit path to the Verus or Cargo binary when `--mock-verus` is false.
    #[arg(long)]
    pub verus_bin: Option<PathBuf>,

    /// Pluggable compliance/test/security command executed in the fresh checkout (e.g. `cargo`, `pytest`, `dotnet`, `semgrep`).
    #[arg(long)]
    pub verify_cmd: Option<String>,

    /// Arguments passed to `--verify-cmd` (may be repeated).
    #[arg(long = "verify-arg", allow_hyphen_values = true)]
    pub verify_args: Vec<String>,

    /// Timeout in seconds applied to each verification, hook, and benchmark subprocess.
    #[arg(long, default_value_t = DEFAULT_VERIFY_TIMEOUT_SECS)]
    pub timeout_secs: u64,

    /// Explicit solver resource limit forwarded to Verus (`--rlimit`) or exposed as `AXIOM_SOLVER_RLIMIT`.
    #[arg(long)]
    pub rlimit: Option<u64>,

    /// Optional hidden holdout test command executed after primary verification passes.
    #[arg(long)]
    pub holdout_cmd: Option<String>,

    /// Arguments passed to `--holdout-cmd` (may be repeated).
    #[arg(long = "holdout-arg", allow_hyphen_values = true)]
    pub holdout_args: Vec<String>,

    /// Optional precondition vacuity check command executed after primary verification passes.
    #[arg(long)]
    pub vacuity_cmd: Option<String>,

    /// Arguments passed to `--vacuity-cmd` (may be repeated).
    #[arg(long = "vacuity-arg", allow_hyphen_values = true)]
    pub vacuity_args: Vec<String>,

    /// Optional mutation test command executed after primary verification passes.
    #[arg(long)]
    pub mutation_cmd: Option<String>,

    /// Arguments passed to `--mutation-cmd` (may be repeated).
    #[arg(long = "mutation-arg", allow_hyphen_values = true)]
    pub mutation_args: Vec<String>,

    /// Optional deterministic benchmark command emitting JSON metrics (`cycles`, `allocations`, `wall_ms`).
    #[arg(long)]
    pub bench_cmd: Option<String>,

    /// Arguments passed to `--bench-cmd` (may be repeated).
    #[arg(long = "bench-arg", allow_hyphen_values = true)]
    pub bench_args: Vec<String>,
}

impl CliArgs {
    /// Converts parsed CLI arguments into a validated [`OracleConfig`].
    pub fn into_config(self) -> Result<OracleConfig, OracleError> {
        if self.timeout_secs == 0 {
            return Err(OracleError::CliArgs(
                "--timeout-secs must be greater than zero".to_string(),
            ));
        }
        if self.rlimit == Some(0) {
            return Err(OracleError::CliArgs(
                "--rlimit must be greater than zero".to_string(),
            ));
        }
        let oracle_signing_key = load_signing_key(&self.key)?;
        Ok(OracleConfig {
            repo_path: self.repo,
            propose_addr: self.propose_addr,
            tip_addr: self.tip_addr,
            oracle_signing_key,
            mock_verus: self.mock_verus,
            verus_bin: self.verus_bin,
            verify_cmd: self.verify_cmd,
            verify_args: self.verify_args,
            timeout_secs: self.timeout_secs,
            rlimit: self.rlimit,
            hooks: VerificationHooks {
                holdout: self.holdout_cmd.map(|cmd| (cmd, self.holdout_args)),
                vacuity: self.vacuity_cmd.map(|cmd| (cmd, self.vacuity_args)),
                mutation: self.mutation_cmd.map(|cmd| (cmd, self.mutation_args)),
            },
            bench_cmd: self.bench_cmd,
            bench_args: self.bench_args,
        })
    }
}

/// Loads an Ed25519 [`SigningKey`] from a 64-character hex seed file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, OracleError> {
    let contents = fs::read_to_string(path)?;
    let trimmed = contents.trim();
    if trimmed.len() != 64 {
        return Err(OracleError::InvalidHexKey(format!(
            "expected 64 hex characters, got {}",
            trimmed.len()
        )));
    }

    let bytes = trimmed.as_bytes();
    let mut seed = [0u8; 32];
    for (idx, slot) in seed.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn decode_hex_nibble(byte: u8) -> Result<u8, OracleError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(OracleError::InvalidHexKey(format!(
            "invalid hex byte: 0x{other:02x}"
        ))),
    }
}

/// Parses CLI arguments from an explicit iterator into an [`OracleConfig`].
pub fn parse_config_from<I, T>(args: I) -> Result<OracleConfig, OracleError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = CliArgs::try_parse_from(args).map_err(|err| OracleError::CliArgs(err.to_string()))?;
    cli.into_config()
}

/// Runs `verus-oracle` with explicit CLI arguments until `stop` becomes true.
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
            tracing::error!(error = %err, "invalid verus-oracle arguments");
            return ExitCode::FAILURE;
        }
    };

    let config = match cli.into_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "invalid verus-oracle configuration");
            return ExitCode::FAILURE;
        }
    };

    let handle = match OracleDaemon::start(config) {
        Ok(handle) => handle,
        Err(err) => {
            tracing::error!(error = %err, "failed to start verus-oracle daemon");
            return ExitCode::FAILURE;
        }
    };

    while !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(25));
    }

    if let Err(err) = handle.shutdown() {
        tracing::error!(error = %err, "failed to shut down verus-oracle cleanly");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Entrypoint for the `verus-oracle` binary.
pub fn run_from_args() -> ExitCode {
    run_with_args(std::env::args_os(), &AtomicBool::new(false))
}
