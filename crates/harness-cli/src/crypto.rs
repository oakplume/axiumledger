//! Ed25519 key generation, key file loading, and hex encoding helpers.

use std::fs;
use std::path::Path;

use ledger_proto::{agent_uuid_from_pubkey, AgentUuid, PubKey32, SigningKey};

use crate::{CliError, KeyRole};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Public identity metadata produced when generating a new Ed25519 keypair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenOutput {
    pub role: KeyRole,
    pub pubkey: PubKey32,
    pub agent_uuid: AgentUuid,
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into a fixed 32-byte array.
pub fn decode_hex_32(label: &str, hex_str: &str) -> Result<[u8; 32], CliError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidHex {
            field: label.to_string(),
            reason: format!("expected 64 hex chars, got {}", trimmed.len()),
        });
    }

    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(label, bytes[idx * 2])?;
        let lo = decode_nibble(label, bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(label: &str, byte: u8) -> Result<u8, CliError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CliError::InvalidHex {
            field: label.to_string(),
            reason: format!("invalid hex byte 0x{byte:02x}"),
        }),
    }
}

/// Generates a fresh Ed25519 keypair from OS entropy and writes the 32-byte hex seed to `out_path`.
pub fn generate_keypair_file(role: KeyRole, out_path: &Path) -> Result<KeygenOutput, CliError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| CliError::Entropy(err.to_string()))?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let seed_hex = format!("{}\n", encode_hex(&seed));
    fs::write(out_path, seed_hex)?;

    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    let agent_uuid = agent_uuid_from_pubkey(&pubkey);

    Ok(KeygenOutput {
        role,
        pubkey,
        agent_uuid,
    })
}

/// Loads an Ed25519 [`SigningKey`] from a 32-byte hex seed file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    let contents = fs::read_to_string(path)?;
    let seed = decode_hex_32("signing_key", &contents)?;
    Ok(SigningKey::from_bytes(&seed))
}
