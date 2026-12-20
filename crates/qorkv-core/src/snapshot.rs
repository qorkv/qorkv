use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const SNAPSHOT_MAGIC: &[u8; 8] = b"QORSNP01";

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
        self.dir.join("qorkv_snapshot.nlks")
    }

    /// Writes entries atomically via temp file + sync_all + rename so crashes never corrupt the previous snapshot.
    pub fn write(&self, entries: &[SnapshotEntry]) -> Result<usize, CoreError> {
        fs::create_dir_all(&self.dir)?;
        let raw = rmp_serde::to_vec(entries).map_err(|e| CoreError::Codec(e.to_string()))?;
        let compressed = lz4_flex::compress(&raw);
        let checksum = fnv1a_64(&compressed);

        let tmp_path = self.dir.join("qorkv_snapshot.tmp");
        let final_path = self.snapshot_path();

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(SNAPSHOT_MAGIC)?;
        file.write_all(&checksum.to_be_bytes())?;
        file.write_all(&(raw.len() as u32).to_be_bytes())?;
        file.write_all(&compressed)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, &final_path)?;
        Ok(20 + compressed.len())
    }

    /// Loads and verifies the checksummed snapshot if present on disk.
    pub fn load(&self) -> Result<Vec<SnapshotEntry>, CoreError> {
        let path = self.snapshot_path();
        if !Path::new(&path).exists() {
            return Ok(Vec::new());
        }
        let mut data = Vec::new();
        File::open(&path)?.read_to_end(&mut data)?;
        if data.len() < 20 || &data[..8] != SNAPSHOT_MAGIC {
            return Err(CoreError::Codec("invalid snapshot header".to_string()));
        }
        let expected_csum = u64::from_be_bytes(
            data[8..16]
                .try_into()
                .map_err(|_| CoreError::Codec("truncated snapshot checksum".to_string()))?,
        );
        let orig_len = u32::from_be_bytes(
            data[16..20]
                .try_into()
                .map_err(|_| CoreError::Codec("truncated snapshot length".to_string()))?,
        ) as usize;
        let compressed = &data[20..];
        if fnv1a_64(compressed) != expected_csum {
            return Err(CoreError::Crypto(
                "snapshot checksum mismatch (possible corruption or tampering)".to_string(),
            ));
        }
        let raw = lz4_flex::decompress(compressed, orig_len)
            .map_err(|e| CoreError::Codec(e.to_string()))?;
        rmp_serde::from_slice(&raw).map_err(|e| CoreError::Codec(e.to_string()))
    }
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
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
