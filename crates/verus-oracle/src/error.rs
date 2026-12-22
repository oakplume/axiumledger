//! Structured error types for `verus-oracle`.

use std::io;

use ledger_proto::ProtoError;
use ledgerd::LedgerdError;

/// Errors returned by `verus-oracle` verification, git checkout, IPC, and CLI operations.
#[derive(Debug, thiserror::Error)]
pub enum OracleError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("ledger daemon error: {0}")]
    Ledgerd(#[from] LedgerdError),

    #[error("invalid CLI arguments: {0}")]
    CliArgs(String),

    #[error("invalid hex signing key: {0}")]
    InvalidHexKey(String),

    #[error("git command failed: {0}")]
    Git(String),

    #[error("verus execution failed to start: {0}")]
    VerusExec(String),

    #[error("system clock error: {0}")]
    Clock(String),

    #[error("unexpected response from ledgerd: {0}")]
    UnexpectedResponse(String),

    #[error("verdict proposal rejected by ledgerd: {0}")]
    ProposalRejected(String),

    #[error("verdict submission exceeded CAS retry limit after {attempts} attempts")]
    CasRetriesExhausted { attempts: usize },

    #[error("oracle background thread panicked")]
    ThreadJoin,
}
