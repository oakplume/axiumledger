//! Error types for `ledger-proto`.

use thiserror::Error;

/// Errors produced during block serialization, cryptographic verification, or log framing.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Postcard binary encoding failed.
    #[error("block encoding failed: {0}")]
    Encode(postcard::Error),

    /// Postcard binary decoding failed.
    #[error("block decoding failed: {0}")]
    Decode(postcard::Error),

    /// Decoded block had unexpected trailing bytes.
    #[error("unexpected trailing bytes after decoded block: {remaining}")]
    TrailingBytes { remaining: usize },

    /// `header.signer_uuid` did not match `BLAKE3(header.signer_pubkey)[0..16]`.
    #[error("signer uuid does not match signer public key")]
    SignerUuidMismatch,

    /// `header.signer_pubkey` is not a valid Ed25519 public key.
    #[error("invalid ed25519 public key")]
    InvalidPublicKey,

    /// Ed25519 signature verification failed.
    #[error("invalid ed25519 signature")]
    InvalidSignature,

    /// Encoded frame payload exceeded `u32::MAX` bytes.
    #[error("frame payload length {len} exceeds u32::MAX")]
    FrameTooLarge { len: usize },

    /// CRC32 mismatch on a complete frame inside the ledger log.
    #[error("corrupted frame at byte offset {offset}: expected crc32 {expected:#010x}, got {actual:#010x}")]
    CorruptedFrame {
        offset: u64,
        expected: u32,
        actual: u32,
    },

    /// Underlying filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
