//! Short-lived, audience-scoped Ed25519 OAuth 2.1 / OIDC session tokens (ADR-0002).
//!
//! Format: `axsess.<json_payload_hex>.<ed25519_sig_hex>`
//! Enforces strict signature validation, instance audience (`aud`) binding (preventing
//! cross-instance token replay), and short-lived expiration (`exp`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ledger_proto::PubKey32;
use serde::{Deserialize, Serialize};

use crate::error::LedgerdError;
use crate::query::encode_hex;

const SESSION_PREFIX: &str = "axsess.";
const SESSION_DOMAIN: &[u8] = b"axiomledger:session:v1:";

/// Verified identity and least-privilege claims carried inside a short-lived session token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: String,
    pub org_id: String,
    pub aud: String,
    pub role: String,
    pub permissions: Vec<String>,
    pub iat: u64,
    pub exp: u64,
}

/// Signs `claims` into an `axsess.<payload_hex>.<sig_hex>` bearer token.
pub fn sign_session_token(
    claims: &SessionClaims,
    issuer_key: &SigningKey,
) -> Result<String, LedgerdError> {
    if claims.aud.trim().is_empty() || claims.sub.trim().is_empty() || claims.exp <= claims.iat {
        return Err(LedgerdError::Transport(
            "invalid session claims: sub, aud, and exp > iat are required".to_string(),
        ));
    }
    let payload = serde_json::to_vec(claims)
        .map_err(|err| LedgerdError::Transport(format!("session serialize failed: {err}")))?;
    let digest = session_signing_digest(&payload);
    let sig: Signature = issuer_key.sign(&digest);
    Ok(format!(
        "{SESSION_PREFIX}{}.{}",
        encode_hex(&payload),
        encode_hex(&sig.to_bytes())
    ))
}

/// Verifies an `axsess.` token against `issuer_pubkey`, `expected_aud`, and `now_secs`.
pub fn verify_session_token(
    token: &str,
    issuer_pubkey: &PubKey32,
    expected_aud: &str,
    now_secs: u64,
) -> Result<SessionClaims, LedgerdError> {
    let body = token
        .trim()
        .strip_prefix(SESSION_PREFIX)
        .ok_or_else(|| LedgerdError::Transport("missing axsess. session prefix".to_string()))?;
    let (payload_hex, sig_hex) = body
        .split_once('.')
        .ok_or_else(|| LedgerdError::Transport("malformed session token".to_string()))?;

    let payload = decode_hex(payload_hex)?;
    let sig_bytes = decode_hex(sig_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LedgerdError::Transport("invalid session signature length".to_string()))?;

    let vk = VerifyingKey::from_bytes(issuer_pubkey)
        .map_err(|_| LedgerdError::Transport("invalid session issuer public key".to_string()))?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = session_signing_digest(&payload);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| LedgerdError::Transport("invalid session token signature".to_string()))?;

    let claims: SessionClaims = serde_json::from_slice(&payload)
        .map_err(|err| LedgerdError::Transport(format!("invalid session claims JSON: {err}")))?;

    if claims.aud != expected_aud {
        return Err(LedgerdError::Transport(format!(
            "session audience mismatch: expected '{expected_aud}', got '{}'",
            claims.aud
        )));
    }
    if now_secs >= claims.exp {
        return Err(LedgerdError::Transport("session token expired".to_string()));
    }
    Ok(claims)
}

fn session_signing_digest(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SESSION_DOMAIN);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, LedgerdError> {
    if !hex.len().is_multiple_of(2) {
        return Err(LedgerdError::Transport(
            "odd-length hex in session token".to_string(),
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        let h = nibble(hi)?;
        let l = nibble(lo)?;
        out.push((h << 4) | l);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, LedgerdError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(LedgerdError::Transport(
            "invalid hex byte in session token".to_string(),
        )),
    }
}
