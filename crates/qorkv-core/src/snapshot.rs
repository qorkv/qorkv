use crate::CoreError;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SNAPSHOT_MAGIC_V2: &[u8; 8] = b"QORSNP02";
const SNAPSHOT_MAGIC_V3: &[u8; 8] = b"QORSNP03";
const MAX_SNAPSHOT_UNCOMPRESSED: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub tenant_id: u32,
    pub key: String,
    pub value: Vec<u8>,
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum SnapshotRecord {
    Plain(SnapshotEntry),
    Encrypted {
        tenant_id: u32,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
}

fn derive_snap_key(master: &[u8; 32], tenant_id: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"qorkv-snap-kdf-v1");
    hasher.update(tenant_id.to_be_bytes());
    hasher.update(master);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Atomic, LZ4-compressed, SHA-256 checksummed point-in-time snapshot store
/// with per-tenant AES-256-GCM encryption at rest.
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

    pub fn write(&self, entries: &[SnapshotEntry]) -> Result<usize, CoreError> {
        self.write_with_keys(entries, |_| None)
    }

    /// Writes entries atomically via unique temp file + sync_all + rename with SHA-256 integrity
    /// and per-tenant AES-256-GCM encryption when `key_lookup(tenant_id)` returns `Some(key)`.
    pub fn write_with_keys<F>(
        &self,
        entries: &[SnapshotEntry],
        key_lookup: F,
    ) -> Result<usize, CoreError>
    where
        F: Fn(u32) -> Option<[u8; 32]>,
    {
        fs::create_dir_all(&self.dir)?;
        let mut records = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Some(master) = key_lookup(entry.tenant_id) {
                let subkey = derive_snap_key(&master, entry.tenant_id);
                let cipher = Aes256Gcm::new_from_slice(&subkey)
                    .map_err(|e| CoreError::Crypto(e.to_string()))?;
                let plain =
                    rmp_serde::to_vec(entry).map_err(|e| CoreError::Codec(e.to_string()))?;
                let mut nonce_bytes = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut nonce_bytes);
                let ciphertext = cipher
                    .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_slice())
                    .map_err(|e| CoreError::Crypto(e.to_string()))?;
                records.push(SnapshotRecord::Encrypted {
                    tenant_id: entry.tenant_id,
                    nonce: nonce_bytes,
                    ciphertext,
                });
            } else {
                records.push(SnapshotRecord::Plain(entry.clone()));
            }
        }

        let raw = rmp_serde::to_vec(&records).map_err(|e| CoreError::Codec(e.to_string()))?;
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
        file.write_all(SNAPSHOT_MAGIC_V3)?;
        file.write_all(&digest)?;
        file.write_all(&(raw.len() as u32).to_be_bytes())?;
        file.write_all(&compressed)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, &final_path)?;
        Ok(44 + compressed.len())
    }

    pub fn load(&self) -> Result<Vec<SnapshotEntry>, CoreError> {
        self.load_with_keys(|_| None)
    }

    /// Loads and verifies the SHA-256 checksummed snapshot, decrypting encrypted tenant entries.
    pub fn load_with_keys<F>(&self, key_lookup: F) -> Result<Vec<SnapshotEntry>, CoreError>
    where
        F: Fn(u32) -> Option<[u8; 32]>,
    {
        let path = self.snapshot_path();
        if !Path::new(&path).exists() {
            return Ok(Vec::new());
        }
        let mut data = Vec::new();
        File::open(&path)?.read_to_end(&mut data)?;
        if data.len() < 44 {
            return Err(CoreError::Codec("invalid snapshot header".to_string()));
        }
        let magic = &data[..8];
        if magic != SNAPSHOT_MAGIC_V2 && magic != SNAPSHOT_MAGIC_V3 {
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

        if magic == SNAPSHOT_MAGIC_V2 {
            return rmp_serde::from_slice(&raw).map_err(|e| CoreError::Codec(e.to_string()));
        }

        let records: Vec<SnapshotRecord> =
            rmp_serde::from_slice(&raw).map_err(|e| CoreError::Codec(e.to_string()))?;
        let mut out = Vec::with_capacity(records.len());
        for rec in records {
            match rec {
                SnapshotRecord::Plain(e) => out.push(e),
                SnapshotRecord::Encrypted {
                    tenant_id,
                    nonce,
                    ciphertext,
                } => {
                    if let Some(master) = key_lookup(tenant_id) {
                        let subkey = derive_snap_key(&master, tenant_id);
                        let cipher = Aes256Gcm::new_from_slice(&subkey)
                            .map_err(|e| CoreError::Crypto(e.to_string()))?;
                        let plain = cipher
                            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
                            .map_err(|e| CoreError::Crypto(e.to_string()))?;
                        let entry: SnapshotEntry = rmp_serde::from_slice(&plain)
                            .map_err(|e| CoreError::Codec(e.to_string()))?;
                        out.push(entry);
                    }
                }
            }
        }
        Ok(out)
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

        let mut raw = fs::read(store.snapshot_path()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(store.snapshot_path(), raw).unwrap();
        assert!(store.load().is_err());
    }

    #[test]
    fn encrypted_snapshot_protects_secret_values_at_rest() {
        let dir = tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().to_path_buf());
        let key = [0x99u8; 32];

        let entries = vec![SnapshotEntry {
            tenant_id: 5,
            key: "pii:customer_1".to_string(),
            value: b"TOP_SECRET_RECORD_XYZ".to_vec(),
            expires_at_ms: None,
        }];

        store
            .write_with_keys(&entries, |tid| if tid == 5 { Some(key) } else { None })
            .unwrap();

        let disk_bytes = fs::read(store.snapshot_path()).unwrap();
        let as_str = String::from_utf8_lossy(&disk_bytes);
        assert!(!as_str.contains("TOP_SECRET_RECORD_XYZ"));
        assert!(!as_str.contains("pii:customer_1"));

        let loaded = store
            .load_with_keys(|tid| if tid == 5 { Some(key) } else { None })
            .unwrap();
        assert_eq!(loaded, entries);
    }
}
