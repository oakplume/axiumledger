//! Shared `ledgerd` state-snapshot helpers, CAS proposal retry, and Ed25519 key utilities.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ledger_core::{BoardEntry, TaskState, WorkflowPhase};
use ledger_proto::{sign_block, Block, FileHash, Hash32, SigningKey, Tx};
use ledgerd::{LedgerClient, LedgerdError, ProposeResponse};

use crate::error::SwarmError;

pub(crate) const DEFAULT_CAS_RETRIES: usize = 32;

/// Deterministic snapshot of `ledgerd` state returned by `GetState`.
#[derive(Clone)]
pub struct StateSnapshot {
    pub phase: WorkflowPhase,
    pub height: u64,
    pub tip_hash: Hash32,
    pub genesis_block_hash: Option<Hash32>,
    pub blueprint_manifest_hash: Option<Hash32>,
    pub tasks: Vec<TaskState>,
    pub swarm_board: Vec<BoardEntry>,
    pub frozen_spec_manifest: Vec<FileHash>,
}

/// Outcome of a CAS-guarded transaction proposal attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum CasOutcome {
    Committed { height: u64, block_hash: Hash32 },
    Skipped,
    Rejected(String),
}

/// Fetches the current [`StateSnapshot`] from `ledgerd`.
pub fn fetch_state_snapshot(client: &LedgerClient) -> Result<StateSnapshot, SwarmError> {
    extract_state_snapshot(client.get_state()?)
}

/// Extracts a [`StateSnapshot`] from a [`ProposeResponse`].
pub fn extract_state_snapshot(response: ProposeResponse) -> Result<StateSnapshot, SwarmError> {
    match response {
        ProposeResponse::StateSnapshot {
            phase,
            height,
            tip_hash,
            genesis_block_hash,
            blueprint_manifest_hash,
            tasks,
            swarm_board,
            frozen_spec_manifest,
        } => Ok(StateSnapshot {
            phase,
            height,
            tip_hash,
            genesis_block_hash,
            blueprint_manifest_hash,
            tasks,
            swarm_board,
            frozen_spec_manifest,
        }),
        other => Err(SwarmError::UnexpectedResponse(format!("{other:?}"))),
    }
}

/// Returns `true` when `reason` indicates an optimistic CAS tip conflict that should be retried.
pub(crate) fn is_cas_conflict(reason: &str) -> bool {
    reason.contains("CAS prev_hash mismatch") || reason.contains("prev_hash mismatch")
}

/// Submits a signed transaction built from the latest [`StateSnapshot`], retrying on CAS conflict.
pub(crate) fn propose_tx_with_cas<FBuild>(
    client: &LedgerClient,
    signing_key: &SigningKey,
    max_retries: usize,
    build_tx: FBuild,
) -> Result<CasOutcome, SwarmError>
where
    FBuild: FnMut(&StateSnapshot, i64) -> Option<Tx>,
{
    propose_tx_with_ops(
        signing_key,
        max_retries,
        || client.get_state(),
        |prev_hash, block| client.propose_block(prev_hash, block),
        build_tx,
    )
}

/// Injectable CAS proposal helper used by both production RPC paths and unit tests.
pub(crate) fn propose_tx_with_ops<FState, FPropose, FBuild>(
    signing_key: &SigningKey,
    max_retries: usize,
    mut get_state: FState,
    mut propose_block: FPropose,
    mut build_tx: FBuild,
) -> Result<CasOutcome, SwarmError>
where
    FState: FnMut() -> Result<ProposeResponse, LedgerdError>,
    FPropose: FnMut(Hash32, Block) -> Result<ProposeResponse, LedgerdError>,
    FBuild: FnMut(&StateSnapshot, i64) -> Option<Tx>,
{
    for attempt in 0..max_retries {
        let snapshot = extract_state_snapshot(get_state()?)?;
        let now_ns = current_timestamp_ns()?;

        let Some(tx) = build_tx(&snapshot, now_ns) else {
            return Ok(CasOutcome::Skipped);
        };

        let block = sign_block(signing_key, snapshot.height, snapshot.tip_hash, now_ns, tx)?;
        match propose_block(snapshot.tip_hash, block)? {
            ProposeResponse::Ack { height, block_hash } => {
                return Ok(CasOutcome::Committed { height, block_hash });
            }
            ProposeResponse::Rejected { reason } if is_cas_conflict(&reason) => {
                tracing::debug!(attempt = attempt + 1, reason, "CAS conflict; retrying");
            }
            ProposeResponse::Rejected { reason } => {
                return Ok(CasOutcome::Rejected(reason));
            }
            other => {
                return Err(SwarmError::UnexpectedResponse(format!("{other:?}")));
            }
        }
    }

    Err(SwarmError::CasRetriesExhausted {
        attempts: max_retries,
    })
}

/// Returns current UNIX epoch time in nanoseconds.
pub fn current_timestamp_ns() -> Result<i64, SwarmError> {
    timestamp_ns_from_system_time(SystemTime::now())
}

pub(crate) fn timestamp_ns_from_system_time(now: SystemTime) -> Result<i64, SwarmError> {
    let duration = now
        .duration_since(UNIX_EPOCH)
        .map_err(|err| SwarmError::Clock(err.to_string()))?;
    i64::try_from(duration.as_nanos()).map_err(|err| SwarmError::Clock(err.to_string()))
}

/// Generates a fresh ephemeral Ed25519 [`SigningKey`] using OS entropy via `getrandom`.
pub fn generate_ephemeral_keypair() -> Result<SigningKey, SwarmError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| SwarmError::Entropy(err.to_string()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Loads an Ed25519 [`SigningKey`] from a 64-character hex seed file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, SwarmError> {
    let contents = fs::read_to_string(path)?;
    let trimmed = contents.trim();
    if trimmed.len() != 64 {
        return Err(SwarmError::InvalidHexKey(format!(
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

fn decode_hex_nibble(byte: u8) -> Result<u8, SwarmError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(SwarmError::InvalidHexKey(format!(
            "invalid hex byte: 0x{other:02x}"
        ))),
    }
}
