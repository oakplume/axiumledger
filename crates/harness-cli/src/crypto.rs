//! Ed25519 key generation, Argon2id + ChaCha20-Poly1305 at-rest key encryption,
//! OS-console TTY passphrase prompting, and hex encoding helpers.

use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ledger_proto::{agent_uuid_from_pubkey, AgentUuid, PubKey32, SigningKey};
use zeroize::Zeroizing;

use crate::{CliError, KeyRole};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const ENCRYPTED_KEY_PREFIX: &str = "AXIOMLEDGER-ENC-KEY-V1:";
const KEY_AEAD_AAD: &[u8] = b"axiomledger-key-v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MIN_PASSPHRASE_LEN: usize = 12;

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

/// Decodes an even-length hexadecimal string into bytes.
pub fn decode_hex_bytes(label: &str, hex_str: &str) -> Result<Vec<u8>, CliError> {
    let trimmed = hex_str.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(CliError::InvalidHex {
            field: label.to_string(),
            reason: format!("expected even number of hex chars, got {}", trimmed.len()),
        });
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(label, hi_b)?;
        let lo = decode_nibble(label, lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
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

/// Returns `true` if `contents` uses AxiomLedger's Argon2id + ChaCha20-Poly1305 encrypted key format.
pub fn is_encrypted_key_content(contents: &str) -> bool {
    contents.trim_start().starts_with(ENCRYPTED_KEY_PREFIX)
}

/// Returns `true` if the key file at `path` is encrypted at rest.
pub fn is_encrypted_key_file(path: &Path) -> Result<bool, CliError> {
    let contents = fs::read_to_string(path)?;
    Ok(is_encrypted_key_content(&contents))
}

fn derive_key_from_passphrase(
    passphrase: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CliError> {
    if passphrase.is_empty() {
        return Err(CliError::InvalidArgument(
            "key encryption passphrase must not be empty".to_string(),
        ));
    }
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|err| CliError::InvalidArgument(format!("argon2 params error: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|err| CliError::InvalidArgument(format!("argon2 key derivation failed: {err}")))?;
    Ok(key)
}

/// Encrypts a 32-byte Ed25519 seed with Argon2id + ChaCha20-Poly1305 into an ASCII envelope.
pub fn encrypt_seed_with_passphrase(seed: &[u8; 32], passphrase: &str) -> Result<String, CliError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|err| CliError::Entropy(err.to_string()))?;
    getrandom::fill(&mut nonce_bytes).map_err(|err| CliError::Entropy(err.to_string()))?;

    let derived = derive_key_from_passphrase(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new((&*derived).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: seed.as_slice(),
                aad: KEY_AEAD_AAD,
            },
        )
        .map_err(|_| CliError::InvalidArgument("failed to encrypt signing key".to_string()))?;

    Ok(format!(
        "{ENCRYPTED_KEY_PREFIX}{}:{}:{}\n",
        encode_hex(&salt),
        encode_hex(&nonce_bytes),
        encode_hex(&ciphertext),
    ))
}

/// Decrypts an `AXIOMLEDGER-ENC-KEY-V1:` envelope using `passphrase`.
pub fn decrypt_seed_with_passphrase(
    contents: &str,
    passphrase: &str,
) -> Result<[u8; 32], CliError> {
    let body = contents
        .trim()
        .strip_prefix(ENCRYPTED_KEY_PREFIX)
        .ok_or_else(|| {
            CliError::InvalidArgument("file is not an encrypted AxiomLedger key".to_string())
        })?;
    let parts: Vec<&str> = body.split(':').collect();
    if parts.len() != 3 {
        return Err(CliError::InvalidArgument(
            "malformed encrypted key envelope".to_string(),
        ));
    }

    let salt = decode_hex_bytes("key_salt", parts[0])?;
    let nonce_bytes = decode_hex_bytes("key_nonce", parts[1])?;
    let ciphertext = decode_hex_bytes("key_ciphertext", parts[2])?;
    if salt.len() != SALT_LEN || nonce_bytes.len() != NONCE_LEN {
        return Err(CliError::InvalidArgument(
            "invalid encrypted key salt or nonce length".to_string(),
        ));
    }

    let derived = derive_key_from_passphrase(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new((&*derived).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: KEY_AEAD_AAD,
                },
            )
            .map_err(|_| {
                CliError::InvalidArgument(
                    "failed to decrypt key: incorrect passphrase or corrupted key file".to_string(),
                )
            })?,
    );

    if plaintext.len() != 32 {
        return Err(CliError::InvalidArgument(
            "decrypted key seed has invalid length".to_string(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plaintext);
    Ok(seed)
}

/// Prompts for a passphrase directly from the OS console TTY (`CONIN$` on Windows, `/dev/tty` on Unix).
pub fn prompt_passphrase_tty(prompt: &str) -> Result<String, CliError> {
    rpassword::prompt_password(prompt).map_err(|err| {
        CliError::InvalidArgument(format!(
            "interactive console TTY required to unlock signing key ({err}); agents cannot pipe passphrases over stdin"
        ))
    })
}

/// Prompts twice using `prompt_fn` to confirm a new encryption passphrase.
pub fn prompt_new_passphrase_with(
    role_label: &str,
    prompt_fn: &mut dyn FnMut(&str) -> Result<String, CliError>,
) -> Result<String, CliError> {
    let first = prompt_fn(&format!(
        "Enter new passphrase for {role_label} key (min {MIN_PASSPHRASE_LEN} chars, human approval required): "
    ))?;
    if first.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(CliError::InvalidArgument(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} characters (OWASP ASVS V2.1.1)"
        )));
    }
    let second = prompt_fn(&format!("Confirm passphrase for {role_label} key: "))?;
    if first != second {
        return Err(CliError::InvalidArgument(
            "passphrases did not match".to_string(),
        ));
    }
    Ok(first)
}

/// Prompts twice on the OS console TTY to confirm a new encryption passphrase.
pub fn prompt_new_passphrase_tty(role_label: &str) -> Result<String, CliError> {
    prompt_new_passphrase_with(role_label, &mut prompt_passphrase_tty)
}

/// Generates a fresh Ed25519 keypair from OS entropy and writes the 32-byte hex seed to `out_path`.
pub fn generate_keypair_file(role: KeyRole, out_path: &Path) -> Result<KeygenOutput, CliError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|err| CliError::Entropy(err.to_string()))?;

    write_key_file(out_path, &format!("{}\n", encode_hex(&*seed)))?;
    Ok(keygen_output_from_seed(role, &seed))
}

/// Generates a fresh Ed25519 keypair and writes it encrypted at rest with `passphrase`.
pub fn generate_encrypted_keypair_file(
    role: KeyRole,
    out_path: &Path,
    passphrase: &str,
) -> Result<KeygenOutput, CliError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|err| CliError::Entropy(err.to_string()))?;

    let envelope = encrypt_seed_with_passphrase(&seed, passphrase)?;
    write_key_file(out_path, &envelope)?;
    Ok(keygen_output_from_seed(role, &seed))
}

/// Upgrades an existing plaintext key file in-place to an Argon2id + ChaCha20-Poly1305 encrypted key.
pub fn protect_plaintext_key_file(path: &Path, passphrase: &str) -> Result<PubKey32, CliError> {
    let contents = fs::read_to_string(path)?;
    if is_encrypted_key_content(&contents) {
        return Err(CliError::InvalidArgument(format!(
            "key file {} is already encrypted",
            path.display()
        )));
    }
    let seed = Zeroizing::new(decode_hex_32("signing_key", &contents)?);
    let envelope = encrypt_seed_with_passphrase(&seed, passphrase)?;
    write_key_file(path, &envelope)?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

fn write_key_file(out_path: &Path, content: &str) -> Result<(), CliError> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(out_path)?;
        file.write_all(content.as_bytes())?;
        fs::set_permissions(out_path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(out_path, content)?;
    }
    Ok(())
}

fn keygen_output_from_seed(role: KeyRole, seed: &[u8; 32]) -> KeygenOutput {
    let signing_key = SigningKey::from_bytes(seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    let agent_uuid = agent_uuid_from_pubkey(&pubkey);
    KeygenOutput {
        role,
        pubkey,
        agent_uuid,
    }
}

/// Loads an Ed25519 [`SigningKey`] from a plaintext 32-byte hex seed file.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    let contents = Zeroizing::new(fs::read_to_string(path)?);
    let seed = Zeroizing::new(decode_hex_32("signing_key", &contents)?);
    Ok(SigningKey::from_bytes(&seed))
}

/// Loads an Ed25519 [`SigningKey`] from either an encrypted or plaintext key file using an explicit passphrase.
pub fn load_signing_key_with_passphrase(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<SigningKey, CliError> {
    let contents = Zeroizing::new(fs::read_to_string(path)?);
    if is_encrypted_key_content(&contents) {
        let pass = passphrase.ok_or_else(|| {
            CliError::InvalidArgument(format!(
                "encrypted key {} requires a passphrase",
                path.display()
            ))
        })?;
        let seed = Zeroizing::new(decrypt_seed_with_passphrase(&contents, pass)?);
        Ok(SigningKey::from_bytes(&seed))
    } else {
        let seed = Zeroizing::new(decode_hex_32("signing_key", &contents)?);
        Ok(SigningKey::from_bytes(&seed))
    }
}

/// Loads an Ed25519 [`SigningKey`] enforcing human/auditor at-rest encryption using `prompt_fn`.
pub fn load_signing_key_for_role_with(
    role: KeyRole,
    path: &Path,
    allow_plaintext_human: bool,
    prompt_fn: &mut dyn FnMut(&str) -> Result<String, CliError>,
) -> Result<SigningKey, CliError> {
    let contents = Zeroizing::new(fs::read_to_string(path)?);
    if is_encrypted_key_content(&contents) {
        let pass = Zeroizing::new(prompt_fn(&format!(
            "Unlock {} signing key ({}): ",
            role.as_str(),
            path.display()
        ))?);
        let seed = Zeroizing::new(decrypt_seed_with_passphrase(&contents, &pass)?);
        return Ok(SigningKey::from_bytes(&seed));
    }

    if matches!(role, KeyRole::Human | KeyRole::Auditor) && !allow_plaintext_human {
        return Err(CliError::InvalidArgument(format!(
            "refusing to sign {} gate with unencrypted plaintext key ({}); run `axiomledger protect-key --key {}` or re-run `axiomledger init` (or pass --allow-plaintext-key for CI only)",
            role.as_str(),
            path.display(),
            path.display(),
        )));
    }

    let seed = Zeroizing::new(decode_hex_32("signing_key", &contents)?);
    Ok(SigningKey::from_bytes(&seed))
}

/// Loads an Ed25519 [`SigningKey`] enforcing human/auditor at-rest encryption and interactive TTY unlock.
///
/// Plaintext `Human` and `Auditor` keys are rejected by default so an AI agent sharing the OS user
/// account cannot silently sign human gates without interactive human confirmation.
pub fn load_signing_key_for_role(
    role: KeyRole,
    path: &Path,
    allow_plaintext_human: bool,
) -> Result<SigningKey, CliError> {
    load_signing_key_for_role_with(
        role,
        path,
        allow_plaintext_human,
        &mut prompt_passphrase_tty,
    )
}
