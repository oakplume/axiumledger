//! Error types for the `ledgerd` sequencer daemon and client library.

use std::io;

use ledger_core::RejectReason;
use ledger_proto::ProtoError;
use thiserror::Error;

/// Structured errors returned by `ledgerd` server, client, and storage operations.
#[derive(Debug, Error)]
pub enum LedgerdError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("ledger replay failed at block height {height}: {reason}")]
    ReplayFailed { height: u64, reason: RejectReason },

    #[error("RPC serialization error: {0}")]
    Serialization(String),

    #[error("IPC transport error: {0}")]
    Transport(String),

    #[error("corrupted meta.ledger frame at offset {offset}: expected CRC32 {expected:#010x}, got {actual:#010x}")]
    CorruptedMetaFrame {
        offset: u64,
        expected: u32,
        actual: u32,
    },

    #[error("meta.ledger frame too large: {len} bytes")]
    MetaFrameTooLarge { len: usize },

    #[error("unexpected RPC response: {0}")]
    UnexpectedResponse(String),

    #[error("invalid hex key: {0}")]
    InvalidHexKey(String),

    #[error("blob not found: {hash}")]
    BlobNotFound { hash: String },

    #[error("corrupted blob: expected BLAKE3 {expected}, got {actual}")]
    CorruptedBlob { expected: String, actual: String },

    #[error("blob size {size} bytes exceeds maximum allowed {max} bytes")]
    BlobTooLarge { size: usize, max: usize },

    #[error("sequencer thread failed to join")]
    ThreadJoin,
}

impl From<nng::Error> for LedgerdError {
    fn from(err: nng::Error) -> Self {
        Self::Transport(err.to_string())
    }
}

impl From<postcard::Error> for LedgerdError {
    fn from(err: postcard::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}
