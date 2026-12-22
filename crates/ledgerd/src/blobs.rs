//! Content-addressed BLAKE3 blob store for gate reports, instructions, and board payloads.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ledger_proto::Hash32;

use crate::error::LedgerdError;
use crate::meta::hex_encode_hash;

/// Maximum permitted payload size for a single blob stored via `PutBlob` (16 MiB).
pub const MAX_BLOB_SIZE_BYTES: usize = 16 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Local filesystem content-addressed blob store keyed by lowercase BLAKE3 hex digests.
#[derive(Debug, Clone)]
pub struct BlobStore {
    dir: PathBuf,
}

impl BlobStore {
    /// Opens or creates a blob store directory at `dir`.
    pub fn open(dir: PathBuf) -> Result<Self, LedgerdError> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Atomically and idempotently stores `data` under `<dir>/<blake3_hex>`, returning its BLAKE3 hash.
    pub fn put(&self, data: &[u8]) -> Result<Hash32, LedgerdError> {
        if data.len() > MAX_BLOB_SIZE_BYTES {
            return Err(LedgerdError::BlobTooLarge {
                size: data.len(),
                max: MAX_BLOB_SIZE_BYTES,
            });
        }
        let hash: Hash32 = *blake3::hash(data).as_bytes();
        let hex = hex_encode_hash(&hash);
        let target_path = self.dir.join(&hex);

        if target_path.exists() {
            return Ok(hash);
        }

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .dir
            .join(format!(".tmp-{hex}-{}-{seq}", std::process::id()));

        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            file.write_all(data)?;
            file.sync_data()?;
        }

        finalize_temp_blob(&tmp_path, &target_path)?;
        Ok(hash)
    }

    /// Reads the blob for `hash` and verifies its BLAKE3 digest matches `hash`.
    pub fn get(&self, hash: &Hash32) -> Result<Vec<u8>, LedgerdError> {
        let hex = hex_encode_hash(hash);
        let path = self.dir.join(&hex);

        let data = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(LedgerdError::BlobNotFound { hash: hex });
            }
            Err(err) => return Err(LedgerdError::Io(err)),
        };

        let actual: Hash32 = *blake3::hash(&data).as_bytes();
        if actual != *hash {
            return Err(LedgerdError::CorruptedBlob {
                expected: hex,
                actual: hex_encode_hash(&actual),
            });
        }

        Ok(data)
    }
}

pub(crate) fn finalize_temp_blob(tmp_path: &Path, target_path: &Path) -> Result<(), LedgerdError> {
    if let Err(err) = fs::rename(tmp_path, target_path) {
        if let Err(rm_err) = fs::remove_file(tmp_path) {
            tracing::warn!(path = %tmp_path.display(), error = %rm_err, "temp blob cleanup failed");
        }
        if target_path.exists() {
            return Ok(());
        }
        return Err(LedgerdError::Io(err));
    }
    Ok(())
}
