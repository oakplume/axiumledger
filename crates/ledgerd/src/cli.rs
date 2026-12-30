//! Command-line argument parsing and daemon entrypoint for `ledgerd`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::Parser;
use ledger_proto::PubKey32;

use crate::assistant::AssistantConfig;
use crate::error::LedgerdError;
use crate::http::HttpServerConfig;
use crate::server::{SequencerConfig, SequencerServer};

/// Single-writer sequencer daemon for `verus-harness`.
#[derive(Debug, Parser)]
#[command(name = "ledgerd", about = "Single-writer append-only ledger sequencer")]
pub struct CliArgs {
    /// Path to the active `<blueprint_hash>.ledger` file.
    #[arg(long)]
    pub ledger: PathBuf,

    /// Path to the `meta.ledger` file for sealed blueprint anchors.
    #[arg(long)]
    pub meta_ledger: PathBuf,

    /// Optional directory for the content-addressed BLAKE3 blob store (defaults to `<ledger_dir>/blobs`).
    #[arg(long)]
    pub blobs_dir: Option<PathBuf>,

    /// 64-character hex-encoded Ed25519 public key for HUMAN_ROOT_KEY.
    #[arg(long)]
    pub human_root_pubkey: String,

    /// `nng` address for the `Rep0` proposal socket (e.g. `ipc://...` or `tcp://127.0.0.1:...`).
    #[arg(long)]
    pub propose_addr: String,

    /// `nng` address for the `Pub0` tip broadcast socket.
    #[arg(long)]
    pub tip_addr: String,

    /// Maximum allowed wall-clock skew in seconds for proposed blocks (0 disables skew checks).
    #[arg(long, default_value_t = 300)]
    pub max_clock_skew_secs: u64,

    /// Optional HTTP/HTTPS bind address for the Control Plane UI, query API, SSE stream, and remote RPC (e.g. `0.0.0.0:8443`).
    #[arg(long)]
    pub http_addr: Option<String>,

    /// Optional Bearer API token required for `/api/*` and `/metrics` endpoints (also reads `AXIOMLEDGER_API_TOKEN`).
    #[arg(long)]
    pub api_token: Option<String>,

    /// PEM-encoded TLS server certificate chain (enables HTTPS on `--http-addr`).
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// PEM-encoded TLS server private key.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// Optional PEM-encoded client CA bundle (enables strict mutual TLS / mTLS).
    #[arg(long)]
    pub tls_client_ca: Option<PathBuf>,

    /// Optional wrapped LLM CLI executable for the Control Plane Assistant (`POST /api/v1/assistant`).
    #[arg(long)]
    pub assistant_cmd: Option<String>,

    /// Arguments passed to `--assistant-cmd` (may be repeated; supports `{prompt}`).
    #[arg(long = "assistant-arg", allow_hyphen_values = true)]
    pub assistant_args: Vec<String>,

    /// Enforce air-gap network policy on `propose_addr`, `tip_addr`, and `http_addr`.
    #[arg(long, default_value_t = false)]
    pub airgap: bool,

    /// Additional internal hostnames allowlisted when `--airgap` is enabled (may be repeated).
    #[arg(long = "allow-host")]
    pub allow_hosts: Vec<String>,

    /// Optional 64-hex Ed25519 public key enabling `axsess.` OAuth 2.1 / OIDC session verification.
    #[arg(long)]
    pub session_issuer_pubkey: Option<String>,

    /// Expected `aud` claim for `axsess.` session tokens.
    #[arg(long, default_value = "axiomledger-local")]
    pub session_aud: String,
}

impl CliArgs {
    /// Converts parsed CLI arguments into a validated [`SequencerConfig`].
    pub fn into_config(self) -> Result<SequencerConfig, LedgerdError> {
        if self.airgap {
            crate::airgap::validate_airgap_endpoint(&self.propose_addr, &self.allow_hosts)?;
            crate::airgap::validate_airgap_endpoint(&self.tip_addr, &self.allow_hosts)?;
            if let Some(addr) = self.http_addr.as_deref() {
                crate::airgap::validate_airgap_endpoint(addr, &self.allow_hosts)?;
            }
        }
        let session_issuer_pubkey = match self.session_issuer_pubkey.as_deref() {
            Some(hex) => Some(parse_hex_pubkey(hex)?),
            None => None,
        };
        let human_root_pubkey = parse_hex_pubkey(&self.human_root_pubkey)?;
        let max_clock_skew_ns = if self.max_clock_skew_secs == 0 {
            None
        } else {
            Some(
                i64::try_from(self.max_clock_skew_secs)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000_000_000),
            )
        };
        let api_token = self
            .api_token
            .or_else(|| std::env::var("AXIOMLEDGER_API_TOKEN").ok());
        let assistant = self.assistant_cmd.map(|cmd| AssistantConfig {
            cmd,
            args: self.assistant_args,
        });
        let http = self.http_addr.map(|bind_addr| HttpServerConfig {
            bind_addr,
            api_token,
            session_issuer_pubkey,
            session_aud: self.session_aud,
            tls_cert: self.tls_cert,
            tls_key: self.tls_key,
            tls_client_ca: self.tls_client_ca,
            assistant,
        });
        Ok(SequencerConfig {
            ledger_path: self.ledger,
            meta_ledger_path: self.meta_ledger,
            blobs_dir: self.blobs_dir,
            human_root_pubkey,
            propose_addr: self.propose_addr,
            tip_addr: self.tip_addr,
            max_clock_skew_ns,
            http,
        })
    }
}

/// Parses a 64-character hexadecimal string into a 32-byte Ed25519 public key.
pub fn parse_hex_pubkey(hex: &str) -> Result<PubKey32, LedgerdError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(LedgerdError::InvalidHexKey(format!(
            "expected 64 hex characters, got {}",
            trimmed.len()
        )));
    }

    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, LedgerdError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(LedgerdError::InvalidHexKey(format!(
            "invalid hex byte: 0x{other:02x}"
        ))),
    }
}

/// Parses CLI arguments from an explicit iterator into a [`SequencerConfig`].
pub fn parse_config_from<I, T>(args: I) -> Result<SequencerConfig, LedgerdError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = CliArgs::try_parse_from(args)
        .map_err(|err| LedgerdError::InvalidHexKey(err.to_string()))?;
    cli.into_config()
}

/// Runs `ledgerd` with explicit CLI arguments until `stop` becomes true.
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
            tracing::error!(error = %err, "invalid ledgerd arguments");
            return ExitCode::FAILURE;
        }
    };

    let config = match cli.into_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "invalid ledgerd configuration");
            return ExitCode::FAILURE;
        }
    };

    let handle = match SequencerServer::start(config) {
        Ok(handle) => handle,
        Err(err) => {
            tracing::error!(error = %err, "failed to start ledgerd sequencer");
            return ExitCode::FAILURE;
        }
    };

    while !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(25));
    }

    if let Err(err) = handle.shutdown() {
        tracing::error!(error = %err, "failed to shut down ledgerd cleanly");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Entrypoint for the `ledgerd` binary.
pub fn run_from_args() -> ExitCode {
    run_with_args(std::env::args_os(), &AtomicBool::new(false))
}
