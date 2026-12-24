use crate::CoreError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Portable, SHA-256 verified backup manifest ready for S3 / Cloudflare R2 / MinIO PITR archiving.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub label: String,
    pub created_at_ms: u64,
    pub keys_count: usize,
    pub snapshot_bytes: usize,
    pub snapshot_sha256: String,
    pub wal_offset: u64,
    pub archive_path: String,
}

pub fn create_backup_manifest(
    disk_dir: &Path,
    label: &str,
    keys_count: usize,
    wal_offset: u64,
) -> Result<BackupManifest, CoreError> {
    let safe_label: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
    if safe_label.is_empty() {
        return Err(CoreError::Codec("invalid backup label".into()));
    }

    let snap_src = disk_dir.join("qorkv.snapshot");
    let snap_bytes = if snap_src.exists() {
        fs::read(&snap_src)?
    } else {
        Vec::new()
    };

    let mut hasher = Sha256::new();
    hasher.update(&snap_bytes);
    let sha_hex = format!("{:x}", hasher.finalize());

    let backups_dir = disk_dir.join("backups");
    fs::create_dir_all(&backups_dir)?;

    let archive_file = backups_dir.join(format!("{safe_label}.qsnap"));
    fs::write(&archive_file, &snap_bytes)?;

    let created_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let manifest = BackupManifest {
        label: safe_label.clone(),
        created_at_ms,
        keys_count,
        snapshot_bytes: snap_bytes.len(),
        snapshot_sha256: sha_hex,
        wal_offset,
        archive_path: archive_file.to_string_lossy().into_owned(),
    };

    let manifest_path = backups_dir.join(format!("{safe_label}.qbak.json"));
    let json_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| CoreError::Codec(e.to_string()))?;
    fs::write(&manifest_path, json_bytes)?;

    Ok(manifest)
}

pub fn list_backups(disk_dir: &Path) -> Result<Vec<BackupManifest>, CoreError> {
    let backups_dir = disk_dir.join("backups");
    if !backups_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&backups_dir)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".qbak.json"))
        {
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(m) = serde_json::from_slice::<BackupManifest>(&bytes) {
                    out.push(m);
                }
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
    Ok(out)
}

pub fn verify_backup(disk_dir: &Path, label: &str) -> Result<(bool, BackupManifest), CoreError> {
    let safe_label: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(64)
        .collect();
    let backups_dir = disk_dir.join("backups");
    let manifest_path = backups_dir.join(format!("{safe_label}.qbak.json"));
    let bytes = fs::read(&manifest_path)?;
    let manifest: BackupManifest =
        serde_json::from_slice(&bytes).map_err(|e| CoreError::Codec(e.to_string()))?;

    let archive_path = PathBuf::from(&manifest.archive_path);
    let data = fs::read(&archive_path)?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    let actual = format!("{:x}", hasher.finalize());

    Ok((actual == manifest.snapshot_sha256, manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_manifest_creation_listing_and_sha256_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("qorkv_backup_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("qorkv.snapshot"),
            b"encrypted-lz4-snapshot-payload",
        )
        .unwrap();

        let m = create_backup_manifest(&dir, "nightly_2026_12_24", 4200, 9912).unwrap();
        assert_eq!(m.keys_count, 4200);
        assert_eq!(m.wal_offset, 9912);

        let all = list_backups(&dir).unwrap();
        assert_eq!(all.len(), 1);

        let (valid, _) = verify_backup(&dir, "nightly_2026_12_24").unwrap();
        assert!(valid);

        // Tamper with archive bytes -> SHA-256 verification must fail
        fs::write(&m.archive_path, b"tampered-bytes").unwrap();
        let (valid_after, _) = verify_backup(&dir, "nightly_2026_12_24").unwrap();
        assert!(!valid_after);

        let _ = fs::remove_dir_all(&dir);
    }
}
