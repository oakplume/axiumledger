//! Canonical serialization, BLAKE3 hashing, and Ed25519 signing/verification helpers.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::error::ProtoError;
use crate::types::{
    AgentUuid, Block, BlockHeader, Hash32, PubKey32, Signature64, Tx, VersionedBlock,
};

/// Pluggable Ed25519 block signing abstraction supporting local keys, hardware tokens,
/// SSH agents, OIDC short-lived certs, and cloud KMS/HSM signers.
pub trait BlockSigner {
    /// Returns the 32-byte Ed25519 public key corresponding to this signer.
    fn pubkey(&self) -> PubKey32;
    /// Signs a 32-byte canonical BLAKE3 block signing digest.
    fn sign_digest(&self, digest: &Hash32) -> Result<Signature64, ProtoError>;
}

/// In-memory Ed25519 signer backed by a local [`SigningKey`].
pub struct LocalKeySigner<'a> {
    signing_key: &'a SigningKey,
}

impl<'a> LocalKeySigner<'a> {
    /// Wraps `signing_key` as a [`BlockSigner`].
    pub const fn new(signing_key: &'a SigningKey) -> Self {
        Self { signing_key }
    }
}

impl BlockSigner for LocalKeySigner<'_> {
    fn pubkey(&self) -> PubKey32 {
        self.signing_key.verifying_key().to_bytes()
    }

    fn sign_digest(&self, digest: &Hash32) -> Result<Signature64, ProtoError> {
        Ok(self.signing_key.sign(digest).to_bytes())
    }
}

/// Derives the 16-byte agent identifier as `BLAKE3(pubkey)[0..16]`.
pub fn agent_uuid_from_pubkey(pubkey: &PubKey32) -> AgentUuid {
    let digest = blake3::hash(pubkey);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest.as_bytes()[..16]);
    uuid
}

/// Computes the canonical BLAKE3 digest over `(header, tx)` that is signed by Ed25519.
pub fn signing_digest(header: &BlockHeader, tx: &Tx) -> Result<Hash32, ProtoError> {
    let encoded = postcard::to_allocvec(&(header, tx)).map_err(ProtoError::Encode)?;
    Ok(*blake3::hash(&encoded).as_bytes())
}

/// Constructs and signs a [`Block`] using any [`BlockSigner`] implementation.
pub fn sign_block_with_signer(
    signer: &dyn BlockSigner,
    height: u64,
    prev_hash: Hash32,
    timestamp_ns: i64,
    tx: Tx,
) -> Result<Block, ProtoError> {
    let signer_pubkey = signer.pubkey();
    let signer_uuid = agent_uuid_from_pubkey(&signer_pubkey);
    let header = BlockHeader {
        height,
        prev_hash,
        timestamp_ns,
        signer_uuid,
        signer_pubkey,
    };
    let digest = signing_digest(&header, &tx)?;
    let signature = signer.sign_digest(&digest)?;
    Ok(Block {
        header,
        tx,
        signature,
    })
}

/// Constructs and signs a [`Block`] with the given Ed25519 [`SigningKey`].
pub fn sign_block(
    signing_key: &SigningKey,
    height: u64,
    prev_hash: Hash32,
    timestamp_ns: i64,
    tx: Tx,
) -> Result<Block, ProtoError> {
    let signer = LocalKeySigner::new(signing_key);
    sign_block_with_signer(&signer, height, prev_hash, timestamp_ns, tx)
}

/// Verifies both `signer_uuid == agent_uuid_from_pubkey(&signer_pubkey)` and the strict Ed25519 signature.
pub fn verify_block_signature(block: &Block) -> Result<(), ProtoError> {
    let expected_uuid = agent_uuid_from_pubkey(&block.header.signer_pubkey);
    if block.header.signer_uuid != expected_uuid {
        return Err(ProtoError::SignerUuidMismatch);
    }

    let verifying_key = VerifyingKey::from_bytes(&block.header.signer_pubkey)
        .map_err(|_| ProtoError::InvalidPublicKey)?;
    let digest = signing_digest(&block.header, &block.tx)?;
    let signature = Signature::from_bytes(&block.signature);

    verifying_key
        .verify_strict(&digest, &signature)
        .map_err(|_| ProtoError::InvalidSignature)
}

/// Encodes a [`Block`] into its canonical postcard binary representation.
pub fn encode_block(block: &Block) -> Result<Vec<u8>, ProtoError> {
    postcard::to_allocvec(block).map_err(ProtoError::Encode)
}

/// Decodes a [`Block`] from canonical postcard bytes, rejecting trailing unconsumed data.
pub fn decode_block(bytes: &[u8]) -> Result<Block, ProtoError> {
    let (block, remaining) =
        postcard::take_from_bytes::<Block>(bytes).map_err(ProtoError::Decode)?;
    if !remaining.is_empty() {
        return Err(ProtoError::TrailingBytes {
            remaining: remaining.len(),
        });
    }
    Ok(block)
}

/// Encodes a [`VersionedBlock`] into its canonical postcard binary representation.
pub fn encode_versioned_block(block: &VersionedBlock) -> Result<Vec<u8>, ProtoError> {
    postcard::to_allocvec(block).map_err(ProtoError::Encode)
}

/// Decodes a [`VersionedBlock`] from canonical postcard bytes, rejecting trailing unconsumed data.
pub fn decode_versioned_block(bytes: &[u8]) -> Result<VersionedBlock, ProtoError> {
    let (block, remaining) =
        postcard::take_from_bytes::<VersionedBlock>(bytes).map_err(ProtoError::Decode)?;
    if !remaining.is_empty() {
        return Err(ProtoError::TrailingBytes {
            remaining: remaining.len(),
        });
    }
    Ok(block)
}

/// Computes the canonical BLAKE3 hash of a signed [`Block`].
pub fn block_hash(block: &Block) -> Result<Hash32, ProtoError> {
    let encoded = encode_block(block)?;
    Ok(*blake3::hash(&encoded).as_bytes())
}
