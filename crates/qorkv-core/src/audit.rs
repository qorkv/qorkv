use crate::CoreError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts_ms: u64,
    pub tenant_id: u32,
    pub username: String,
    pub action: String,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Tamper-evident hash-chained JSONL security audit log (inspired by Vault / CT logs).
/// Any modification or deletion of a historical line breaks `verify_chain()`.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<(File, String)>,
}

impl AuditLog {
    pub fn open(dir: PathBuf) -> Result<Self, CoreError> {
        fs::create_dir_all(&dir)?;
        let path = dir.join("qorkv_audit.jsonl");

        // Recover last hash if log already exists
        let mut last_hash = "0".repeat(64);
        if let Ok(existing) = File::open(&path) {
            for line in BufReader::new(existing).lines().map_while(Result::ok) {
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(&line) {
                    last_hash = ev.entry_hash;
                }
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            state: Mutex::new((file, last_hash)),
        })
    }

    pub fn record(
        &self,
        tenant_id: u32,
        username: &str,
        action: &str,
        outcome: &str,
    ) -> Result<(), CoreError> {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let username_s: String = username.chars().take(64).collect();
        let action_s: String = action.chars().take(64).collect();
        let outcome_s: String = outcome.chars().take(128).collect();

        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("audit mutex poisoned")))?;
        let prev_hash = guard.1.clone();
        let entry_hash = compute_chain_hash(
            ts_ms,
            tenant_id,
            &username_s,
            &action_s,
            &outcome_s,
            &prev_hash,
        );

        let ev = AuditEvent {
            ts_ms,
            tenant_id,
            username: username_s,
            action: action_s,
            outcome: outcome_s,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };

        let line = serde_json::to_string(&ev).map_err(|e| CoreError::Codec(e.to_string()))?;
        writeln!(guard.0, "{line}")?;
        guard.0.flush()?;
        guard.1 = entry_hash;
        Ok(())
    }

    /// Verifies the SHA-256 cryptographic integrity of every line in the audit log.
    pub fn verify_chain(&self) -> Result<(bool, usize), CoreError> {
        // Hold state lock during verification to prevent concurrent partial-line reads
        let _guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("audit mutex poisoned")))?;
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((true, 0)),
            Err(e) => return Err(CoreError::Io(e)),
        };

        let mut expected_prev = "0".repeat(64);
        let mut count = 0usize;

        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<AuditEvent>(&line) else {
                return Ok((false, count));
            };
            if ev.prev_hash != expected_prev {
                return Ok((false, count));
            }
            let recomputed = compute_chain_hash(
                ev.ts_ms,
                ev.tenant_id,
                &ev.username,
                &ev.action,
                &ev.outcome,
                &ev.prev_hash,
            );
            if ev.entry_hash != recomputed {
                return Ok((false, count));
            }
            expected_prev = ev.entry_hash;
            count += 1;
        }

        Ok((true, count))
    }
}

fn compute_chain_hash(
    ts_ms: u64,
    tenant_id: u32,
    username: &str,
    action: &str,
    outcome: &str,
    prev_hash: &str,
) -> String {
    // Canonical JSON encoding prevents delimiter-ambiguity spoofing
    let canonical =
        serde_json::json!([ts_ms, tenant_id, username, action, outcome, prev_hash]).to_string();
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn audit_log_chain_verifies_and_detects_tampering() {
        let dir = tempdir().unwrap();
        let log = AuditLog::open(dir.path().to_path_buf()).unwrap();
        log.record(1, "admin", "AUTH", "OK").unwrap();
        log.record(1, "app_worker", "FLUSHDB", "NOPERM").unwrap();

        assert_eq!(log.verify_chain().unwrap(), (true, 2));

        // Tamper with the log file
        let p = dir.path().join("qorkv_audit.jsonl");
        let corrupted = fs::read_to_string(&p).unwrap().replace("NOPERM", "OK");
        fs::write(&p, corrupted).unwrap();

        assert!(!log.verify_chain().unwrap().0);
    }
}
