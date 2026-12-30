//! Append-only binary log framing with CRC32 verification and crash-tail recovery.
//!
//! Each frame on disk has the layout:
//! `[u32 LE payload_len][u32 LE crc32][payload bytes]`

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::crypto::{
    decode_block, decode_versioned_block, encode_versioned_block, verify_block_signature,
};
use crate::error::ProtoError;
use crate::types::{Block, VersionedBlock};

const FRAME_HEADER_LEN: usize = 8;

/// Outcome of reading and recovering a CRC32-framed ledger file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// All valid blocks recovered from the file in order.
    pub blocks: Vec<Block>,
    /// Number of incomplete trailing bytes detected at EOF (0 if the file ended on a clean frame boundary).
    pub truncated_tail_bytes: u64,
    /// True when an incomplete EOF tail could not be truncated due to `PermissionDenied` (e.g., `chattr +a`).
    pub truncation_deferred: bool,
}

/// Append-only writer for CRC32-framed ledger files.
pub struct FrameWriter {
    file: File,
}

impl FrameWriter {
    /// Opens or creates a ledger file in append mode.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProtoError> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { file })
    }

    /// Encodes `block` as [`VersionedBlock::V1`], writes its CRC32-protected frame, and flushes data with `sync_data()`.
    pub fn append_block(&mut self, block: &Block) -> Result<(), ProtoError> {
        let payload = encode_versioned_block(&VersionedBlock::V1(block.clone()))?;
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| ProtoError::FrameTooLarge { len: payload.len() })?;
        let checksum = crc32fast::hash(&payload);

        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
        frame.extend_from_slice(&payload_len.to_le_bytes());
        frame.extend_from_slice(&checksum.to_le_bytes());
        frame.extend_from_slice(&payload);

        self.file.write_all(&frame)?;
        self.file.sync_data()?;
        Ok(())
    }
}

/// Reader and crash-recovery handler for CRC32-framed ledger files.
pub struct FrameReader;

impl FrameReader {
    /// Reads all valid blocks from `path` and returns a [`RecoveryReport`].
    ///
    /// If the file ends with an incomplete header or truncated payload (e.g., after a crash mid-write),
    /// truncation is attempted. If truncation fails with `PermissionDenied` (such as on Linux `chattr +a`
    /// append-only files), `truncation_deferred` is set to `true` and all preceding valid blocks are returned.
    /// Any CRC32 mismatch on a complete frame returns [`ProtoError::CorruptedFrame`].
    pub fn read_all_with_report(path: impl AsRef<Path>) -> Result<RecoveryReport, ProtoError> {
        Self::read_frames(path.as_ref(), true)
    }

    /// Reads all valid blocks strictly read-only without truncating or opening for write.
    pub fn read_all_readonly(path: impl AsRef<Path>) -> Result<Vec<Block>, ProtoError> {
        Ok(Self::read_frames(path.as_ref(), false)?.blocks)
    }

    fn read_frames(path: &Path, allow_truncate: bool) -> Result<RecoveryReport, ProtoError> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();

        let mut blocks = Vec::new();
        let mut offset: u64 = 0;
        let mut truncated_tail_bytes: u64 = 0;
        let mut truncation_deferred = false;

        while offset < file_len {
            let remaining = file_len - offset;
            if remaining < FRAME_HEADER_LEN as u64 {
                truncated_tail_bytes = remaining;
                truncation_deferred = if allow_truncate {
                    try_truncate_tail(path, offset)?
                } else {
                    true
                };
                break;
            }

            let mut header = [0u8; FRAME_HEADER_LEN];
            file.read_exact(&mut header)?;

            let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
            let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

            let frame_total_len = FRAME_HEADER_LEN as u64 + u64::from(payload_len);
            if remaining < frame_total_len {
                truncated_tail_bytes = remaining;
                truncation_deferred = if allow_truncate {
                    try_truncate_tail(path, offset)?
                } else {
                    true
                };
                break;
            }

            let mut payload = vec![0u8; payload_len as usize];
            file.read_exact(&mut payload)?;

            let actual_crc = crc32fast::hash(&payload);
            if actual_crc != expected_crc {
                return Err(ProtoError::CorruptedFrame {
                    offset,
                    expected: expected_crc,
                    actual: actual_crc,
                });
            }

            let block = decode_frame_payload(&payload)?;
            blocks.push(block);
            offset += frame_total_len;
        }

        Ok(RecoveryReport {
            blocks,
            truncated_tail_bytes,
            truncation_deferred,
        })
    }

    /// Reads all valid blocks from `path`, recovering any incomplete EOF tail.
    pub fn read_all_and_recover(path: impl AsRef<Path>) -> Result<Vec<Block>, ProtoError> {
        Ok(Self::read_all_with_report(path)?.blocks)
    }
}

fn decode_frame_payload(payload: &[u8]) -> Result<Block, ProtoError> {
    if let Ok(versioned) = decode_versioned_block(payload) {
        let block = versioned.into_block();
        if verify_block_signature(&block).is_ok() {
            return Ok(block);
        }
        // A legacy height-0 block starts with 0x00 (matching VersionedBlock::V1's discriminant)
        // and can occasionally parse as a shifted VersionedBlock; disambiguate via Ed25519 signature.
        if let Ok(legacy) = decode_block(payload) {
            if verify_block_signature(&legacy).is_ok() {
                return Ok(legacy);
            }
        }
        return Ok(block);
    }
    decode_block(payload)
}

fn try_truncate_tail(path: &Path, valid_len: u64) -> Result<bool, ProtoError> {
    let res = OpenOptions::new().write(true).open(path).and_then(|file| {
        file.set_len(valid_len)?;
        file.sync_data()
    });
    match res {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(true),
        Err(err) => Err(ProtoError::Io(err)),
    }
}
