//! Append-only binary log framing with CRC32 verification and crash-tail recovery.
//!
//! Each frame on disk has the layout:
//! `[u32 LE payload_len][u32 LE crc32][payload bytes]`

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::crypto::{decode_block, encode_block};
use crate::error::ProtoError;
use crate::types::Block;

const FRAME_HEADER_LEN: usize = 8;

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

    /// Encodes `block`, writes its CRC32-protected frame, and flushes data with `sync_data()`.
    pub fn append_block(&mut self, block: &Block) -> Result<(), ProtoError> {
        let payload = encode_block(block)?;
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
    /// Reads all valid blocks from `path`.
    ///
    /// If the file ends with an incomplete header or truncated payload (e.g., after a crash mid-write),
    /// the incomplete tail is truncated cleanly and synced to disk, returning all preceding valid blocks.
    /// Any CRC32 mismatch on a complete frame returns [`ProtoError::CorruptedFrame`].
    pub fn read_all_and_recover(path: impl AsRef<Path>) -> Result<Vec<Block>, ProtoError> {
        let path = path.as_ref();
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();

        let mut blocks = Vec::new();
        let mut offset: u64 = 0;

        while offset < file_len {
            let remaining = file_len - offset;
            if remaining < FRAME_HEADER_LEN as u64 {
                truncate_tail(path, offset)?;
                break;
            }

            let mut header = [0u8; FRAME_HEADER_LEN];
            file.read_exact(&mut header)?;

            let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
            let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

            let frame_total_len = FRAME_HEADER_LEN as u64 + u64::from(payload_len);
            if remaining < frame_total_len {
                truncate_tail(path, offset)?;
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

            let block = decode_block(&payload)?;
            blocks.push(block);
            offset += frame_total_len;
        }

        Ok(blocks)
    }
}

fn truncate_tail(path: &Path, valid_len: u64) -> Result<(), ProtoError> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(valid_len)?;
    file.sync_data()?;
    Ok(())
}
