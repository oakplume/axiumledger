//! Append-only CRC32-framed `meta.ledger` storage for sealed blueprint anchors.
//!
//! Frame layout matches `ledger-proto`:
//! `[u32 LE payload_len][u32 LE crc32][postcard MetaAnchor bytes]`

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use ledger_proto::Hash32;
use serde::{Deserialize, Serialize};

use crate::error::LedgerdError;

const META_FRAME_HEADER_LEN: usize = 8;

/// Immutable anchor appended to `meta.ledger` when a blueprint reaches `BlueprintSealed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaAnchor {
    pub genesis_hash: Hash32,
    pub blueprint_manifest_hash: Hash32,
    pub final_tip_hash: Hash32,
    pub sealed_at_ns: i64,
}

/// Encodes a 32-byte BLAKE3 hash as a 64-character lowercase hexadecimal string.
pub(crate) fn hex_encode_hash(hash: &Hash32) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in hash {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Returns the canonical ledger filename `<genesis_hash_hex>.ledger`.
pub fn genesis_ledger_filename(genesis_hash: &Hash32) -> String {
    format!("{}.ledger", hex_encode_hash(genesis_hash))
}

/// Appends a CRC32-framed [`MetaAnchor`] to `path` and flushes with `sync_data()`.
pub(crate) fn append_meta_anchor(path: &Path, anchor: &MetaAnchor) -> Result<(), LedgerdError> {
    let payload = postcard::to_allocvec(anchor)?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| LedgerdError::MetaFrameTooLarge { len: payload.len() })?;
    let checksum = crc32fast::hash(&payload);

    let mut frame = Vec::with_capacity(META_FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&checksum.to_le_bytes());
    frame.extend_from_slice(&payload);

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&frame)?;
    file.sync_data()?;
    Ok(())
}

/// Reads all CRC32-framed [`MetaAnchor`] records from `path`.
///
/// Truncates any incomplete EOF tail left by a crash mid-write and rejects
/// mid-file CRC32 corruption with [`LedgerdError::CorruptedMetaFrame`].
pub fn read_meta_anchors(path: &Path) -> Result<Vec<MetaAnchor>, LedgerdError> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();

    let mut anchors = Vec::new();
    let mut offset: u64 = 0;

    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < META_FRAME_HEADER_LEN as u64 {
            truncate_meta_tail(path, offset)?;
            break;
        }

        let mut header = [0u8; META_FRAME_HEADER_LEN];
        file.read_exact(&mut header)?;

        let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

        let frame_total_len = META_FRAME_HEADER_LEN as u64 + u64::from(payload_len);
        if remaining < frame_total_len {
            truncate_meta_tail(path, offset)?;
            break;
        }

        let mut payload = vec![0u8; payload_len as usize];
        file.read_exact(&mut payload)?;

        let actual_crc = crc32fast::hash(&payload);
        if actual_crc != expected_crc {
            return Err(LedgerdError::CorruptedMetaFrame {
                offset,
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let (anchor, rest) = postcard::take_from_bytes::<MetaAnchor>(&payload)?;
        if !rest.is_empty() {
            return Err(LedgerdError::Serialization(format!(
                "trailing {} bytes in MetaAnchor frame",
                rest.len()
            )));
        }

        anchors.push(anchor);
        offset += frame_total_len;
    }

    Ok(anchors)
}

fn truncate_meta_tail(path: &Path, valid_len: u64) -> Result<(), LedgerdError> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(valid_len)?;
    file.sync_data()?;
    Ok(())
}
