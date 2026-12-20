use crate::CoreError;
use serde::{Deserialize, Serialize};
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

/// Crash-safe append-only Write-Ahead Log framed with [4B len][4B checksum][MessagePack payload].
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
        let payload = rmp_serde::to_vec(op).map_err(|e| CoreError::Codec(e.to_string()))?;
        let checksum = fnv1a_32(&payload);
        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&checksum.to_be_bytes());
        frame.extend_from_slice(&payload);

        let mut guard = self
            .file
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("wal mutex poisoned")))?;
        guard.write_all(&frame)?;
        Ok(())
    }

    /// Replays all valid framed WAL records, stopping gracefully if the tail was torn on crash.
    pub fn replay(&self) -> Result<Vec<WalOp>, CoreError> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(CoreError::Io(e)),
        };

        let mut reader = BufReader::new(file);
        let mut ops = Vec::new();
        let mut header = [0u8; 8];

        loop {
            match reader.read_exact(&mut header) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(CoreError::Io(e)),
            }

            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let expected_csum = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            if len > 32 * 1024 * 1024 {
                break; // Guard against corrupt length
            }

            let mut payload = vec![0u8; len];
            if reader.read_exact(&mut payload).is_err() {
                break; // Torn tail on crash — ignore incomplete final record
            }
            if fnv1a_32(&payload) != expected_csum {
                break; // Corrupted tail record
            }

            if let Ok(op) = rmp_serde::from_slice::<WalOp>(&payload) {
                ops.push(op);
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

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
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
}
