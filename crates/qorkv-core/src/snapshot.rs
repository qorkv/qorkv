use crate::CoreError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SNAPSHOT_MAGIC: &[u8; 8] = b"QORSNP02";
const MAX_SNAPSHOT_UNCOMPRESSED: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub tenant_id: u32,
    pub key: String,
    pub value: Vec<u8>,
    pub expires_at_ms: Option<u64>,
}

/// Atomic, LZ4-compressed, checksummed point-in-time snapshot store (RDB-style fast boot).
pub struct SnapshotStore {
    dir: PathBuf,
}

impl SnapshotStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn snapshot_path(&self) -> PathBuf {
        self.dir.join("qorkv_snapshot.qks")
    }

    /// Writes entries atomically via unique temp file + sync_all + rename with SHA-256 integrity.
    pub fn write(&self, entries: &[SnapshotEntry]) -> Result<usize, CoreError> {
        fs::create_dir_all(&self.dir)?;
        let raw = rmp_serde::to_vec(entries).map_err(|e| CoreError::Codec(e.to_string()))?;
        let compressed = lz4_flex::compress(&raw);
        let digest = Sha256::digest(&compressed);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = self
            .dir
            .join(format!("qorkv_snapshot.{}.{nonce}.tmp", std::process::id()));
        let final_path = self.snapshot_path();

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(SNAPSHOT_MAGIC)?;
        file.write_all(&digest)?;
        file.write_all(&(raw.len() as u32).to_be_bytes())?;
        file.write_all(&compressed)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, &final_path)?;
        Ok(44 + compressed.len())
    }

    /// Loads and verifies the SHA-256 checksummed snapshot if present on disk.
    pub fn load(&self) -> Result<Vec<SnapshotEntry>, CoreError> {
        let path = self.snapshot_path();
        if !Path::new(&path).exists() {
            return Ok(Vec::new());
        }
        let mut data = Vec::new();
        File::open(&path)?.read_to_end(&mut data)?;
        if data.len() < 44 || &data[..8] != SNAPSHOT_MAGIC {
            return Err(CoreError::Codec("invalid snapshot header".to_string()));
        }
        let expected_hash = &data[8..40];
        let orig_len = u32::from_be_bytes(
            data[40..44]
                .try_into()
                .map_err(|_| CoreError::Codec("truncated snapshot length".to_string()))?,
        ) as usize;
        if orig_len > MAX_SNAPSHOT_UNCOMPRESSED {
            return Err(CoreError::Codec(
                "snapshot uncompressed size exceeds safety limit".to_string(),
            ));
        }
        let compressed = &data[44..];
        let actual_hash = Sha256::digest(compressed);
        if actual_hash.as_slice() != expected_hash {
            return Err(CoreError::Crypto(
                "snapshot SHA-256 mismatch (possible corruption or tampering)".to_string(),
            ));
        }
        let raw = lz4_flex::decompress(compressed, orig_len)
            .map_err(|e| CoreError::Codec(e.to_string()))?;
        rmp_serde::from_slice(&raw).map_err(|e| CoreError::Codec(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn snapshot_roundtrip_and_corruption_detection() {
        let dir = tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().to_path_buf());

        let entries = vec![
            SnapshotEntry {
                tenant_id: 1,
                key: "cache:k1".to_string(),
                value: b"payload-one-".repeat(20),
                expires_at_ms: None,
            },
            SnapshotEntry {
                tenant_id: 2,
                key: "cache:k2".to_string(),
                value: b"payload-two".to_vec(),
                expires_at_ms: Some(9_999_999_999_999),
            },
        ];

        let bytes = store.write(&entries).unwrap();
        assert!(bytes > 20);
        assert_eq!(store.load().unwrap(), entries);

        // Corrupt a byte in the compressed payload and verify checksum catches it
        let mut raw = fs::read(store.snapshot_path()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(store.snapshot_path(), raw).unwrap();
        assert!(store.load().is_err());
    }
}
