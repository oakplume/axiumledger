//! Hard `--airgap` endpoint enforcement and cryptographic Read-Replica block synchronization.

use std::net::IpAddr;
use std::path::Path;

use ledger_core::{apply_block, LedgerState};
use ledger_proto::{FrameReader, FrameWriter, PubKey32};

use crate::client::LedgerClient;
use crate::error::LedgerdError;

/// Validates that `endpoint` stays strictly within local IPC, loopback, RFC1918 private networks,
/// or an explicit internal allowlist when `--airgap` enforcement is active.
pub fn validate_airgap_endpoint(
    endpoint: &str,
    allowed_hosts: &[String],
) -> Result<(), LedgerdError> {
    let trimmed = endpoint.trim();
    if trimmed.starts_with("ipc://") || trimmed.starts_with("inproc://") {
        return Ok(());
    }

    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or("");
    let host_only = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };

    if host_only.eq_ignore_ascii_case("localhost")
        || allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host_only))
    {
        return Ok(());
    }

    if let Ok(ip) = host_only.parse::<IpAddr>() {
        let is_private = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        if is_private {
            return Ok(());
        }
    }

    Err(LedgerdError::Transport(format!(
        "airgap violation: endpoint '{trimmed}' resolves outside local/RFC1918/allowlisted networks"
    )))
}

/// Synchronizes a local read-replica `.ledger` file from a primary `ledgerd` node.
///
/// Every downloaded block is cryptographically verified (Ed25519 signature, BLAKE3 `prev_hash`,
/// and full `ledger_core::apply_block` state-machine validation) before being durably appended.
pub fn sync_replica_from_primary(
    primary: &LedgerClient,
    local_ledger_path: &Path,
    human_root_pubkey: PubKey32,
) -> Result<usize, LedgerdError> {
    let existing = if local_ledger_path.is_file() {
        FrameReader::read_all_and_recover(local_ledger_path)?
    } else {
        Vec::new()
    };

    let mut state = LedgerState::new(human_root_pubkey);
    for blk in &existing {
        apply_block(&mut state, blk)
            .map_err(|err| LedgerdError::Transport(format!("local replica corrupt: {err}")))?;
    }

    let remote_blocks = primary.get_blocks(state.height)?;
    if remote_blocks.is_empty() {
        return Ok(0);
    }

    let mut writer = FrameWriter::open(local_ledger_path)?;
    let mut appended = 0usize;
    for blk in &remote_blocks {
        apply_block(&mut state, blk).map_err(|err| {
            LedgerdError::Transport(format!(
                "primary block at height {} failed replica verification: {err}",
                blk.header.height
            ))
        })?;
        writer.append_block(blk)?;
        appended += 1;
    }

    Ok(appended)
}
