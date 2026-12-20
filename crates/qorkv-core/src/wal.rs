use crate::CoreError;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WalOp {
    Set {
        tenant_id: u32,
        key: String,
        value: Vec<u8>,
        expires_at_ms: Option<u64>,
    },
    Del {
        tenant_id: u32,
        key: String,
    },
    FlushTenant {
        tenant_id: u32,
    },
}

impl WalOp {
    pub fn tenant_id(&self) -> u32 {
        match self {
            WalOp::Set { tenant_id, .. }
            | WalOp::Del { tenant_id, .. }
            | WalOp::FlushTenant { tenant_id } => *tenant_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WalRecord {
    Plain(WalOp),
    Encrypted {
        tenant_id: u32,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
}

fn derive_wal_key(master: &[u8; 32], tenant_id: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"qorkv-wal-kdf-v1");
    hasher.update(tenant_id.to_be_bytes());
    hasher.update(master);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Crash-safe append-only Write-Ahead Log framed with [4B len][32B SHA-256][MessagePack payload].
/// Supports per-tenant AES-256-GCM encryption at rest when a tenant encryption key is provided.
pub struct WriteAheadLog {
    path: PathBuf,
    file: Mutex<File>,
}

impl WriteAheadLog {
    pub fn open(dir: PathBuf) -> Result<Self, CoreError> {
        fs::create_dir_all(&dir)?;
        let path = dir.join("qorkv.wal");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            file: Mutex::new(file),
        })
    }

    pub fn append(&self, op: &WalOp) -> Result<(), CoreError> {
        self.append_with_key(op, None)
    }

    pub fn append_with_key(&self, op: &WalOp, key: Option<[u8; 32]>) -> Result<(), CoreError> {
        let record = if let Some(master) = key {
            let tid = op.tenant_id();
            let subkey = derive_wal_key(&master, tid);
            let cipher =
                Aes256Gcm::new_from_slice(&subkey).map_err(|e| CoreError::Crypto(e.to_string()))?;
            let plain = rmp_serde::to_vec(op).map_err(|e| CoreError::Codec(e.to_string()))?;
            let mut nonce_bytes = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut nonce_bytes);
            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_slice())
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
            WalRecord::Encrypted {
                tenant_id: tid,
                nonce: nonce_bytes,
                ciphertext,
            }
        } else {
            WalRecord::Plain(op.clone())
        };

        let payload = rmp_serde::to_vec(&record).map_err(|e| CoreError::Codec(e.to_string()))?;
        let digest = Sha256::digest(&payload);
        let mut frame = Vec::with_capacity(36 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&digest);
        frame.extend_from_slice(&payload);

        let mut guard = self
            .file
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("wal mutex poisoned")))?;
        guard.write_all(&frame)?;
        Ok(())
    }

    /// Replays all valid framed WAL records (plain only; use `replay_with_keys` for encrypted tenants).
    pub fn replay(&self) -> Result<Vec<WalOp>, CoreError> {
        self.replay_with_keys(|_| None)
    }

    /// Replays all valid framed WAL records, decrypting encrypted tenant records via `key_lookup`.
    pub fn replay_with_keys<F>(&self, key_lookup: F) -> Result<Vec<WalOp>, CoreError>
    where
        F: Fn(u32) -> Option<[u8; 32]>,
    {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(CoreError::Io(e)),
        };

        let mut reader = BufReader::new(file);
        let mut ops = Vec::new();
        let mut header = [0u8; 36];

        loop {
            match reader.read_exact(&mut header) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(CoreError::Io(e)),
            }

            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let expected_hash = &header[4..36];
            if len > 32 * 1024 * 1024 {
                break; // Guard against corrupt length
            }

            let mut payload = vec![0u8; len];
            if reader.read_exact(&mut payload).is_err() {
                break; // Torn tail on crash — ignore incomplete final record
            }
            let actual_hash = Sha256::digest(&payload);
            if actual_hash.as_slice() != expected_hash {
                break; // Corrupted or tampered WAL record
            }

            if let Ok(rec) = rmp_serde::from_slice::<WalRecord>(&payload) {
                match rec {
                    WalRecord::Plain(op) => ops.push(op),
                    WalRecord::Encrypted {
                        tenant_id,
                        nonce,
                        ciphertext,
                    } => {
                        if let Some(master) = key_lookup(tenant_id) {
                            let subkey = derive_wal_key(&master, tenant_id);
                            if let Ok(cipher) = Aes256Gcm::new_from_slice(&subkey) {
                                if let Ok(plain) =
                                    cipher.decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
                                {
                                    if let Ok(op) = rmp_serde::from_slice::<WalOp>(&plain) {
                                        ops.push(op);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if let Ok(legacy_op) = rmp_serde::from_slice::<WalOp>(&payload) {
                ops.push(legacy_op);
            }
        }

        Ok(ops)
    }

    /// Truncates the WAL cleanly after an atomic point-in-time snapshot has been fsynced.
    pub fn truncate(&self) -> Result<(), CoreError> {
        let mut guard = self
            .file
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("wal mutex poisoned")))?;
        *guard = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn wal_appends_and_replays_cleanly_ignoring_torn_tail() {
        let dir = tempdir().unwrap();
        let wal = WriteAheadLog::open(dir.path().to_path_buf()).unwrap();

        let op1 = WalOp::Set {
            tenant_id: 1,
            key: "item:42".to_string(),
            value: b"249.90".to_vec(),
            expires_at_ms: None,
        };
        let op2 = WalOp::Del {
            tenant_id: 1,
            key: "old_key".to_string(),
        };
        wal.append(&op1).unwrap();
        wal.append(&op2).unwrap();

        // Simulate torn crash bytes at end of WAL
        {
            let mut f = OpenOptions::new().append(true).open(&wal.path).unwrap();
            f.write_all(&[0, 0, 0, 50, 1, 2, 3]).unwrap();
        }

        let replayed = wal.replay().unwrap();
        assert_eq!(replayed, vec![op1, op2]);
    }

    #[test]
    fn encrypted_wal_hides_plaintext_on_disk_and_replays_with_key() {
        let dir = tempdir().unwrap();
        let wal = WriteAheadLog::open(dir.path().to_path_buf()).unwrap();
        let key = [0x42u8; 32];

        let op = WalOp::Set {
            tenant_id: 7,
            key: "vault:secret".to_string(),
            value: b"SUPER_CONFIDENTIAL_TOKEN_9988".to_vec(),
            expires_at_ms: None,
        };
        wal.append_with_key(&op, Some(key)).unwrap();

        // Raw WAL bytes on disk must NOT contain the plaintext secret
        let raw = fs::read(&wal.path).unwrap();
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(!raw_str.contains("SUPER_CONFIDENTIAL_TOKEN_9988"));
        assert!(!raw_str.contains("vault:secret"));

        // Replaying with the tenant key restores the exact record
        let replayed = wal
            .replay_with_keys(|tid| if tid == 7 { Some(key) } else { None })
            .unwrap();
        assert_eq!(replayed, vec![op]);
    }
}
