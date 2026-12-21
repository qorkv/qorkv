use crate::value::DiskPointer;
use crate::CoreError;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Mutex;

const NONCE_LEN: usize = 12;
/// Kangaroo-inspired 64 KiB batch write-buffer threshold to minimize NVMe write amplification (WAF).
const WRITE_BATCH_FLUSH_BYTES: usize = 64 * 1024;

/// Zero-unsafe key wrapper that wipes raw key bytes on Drop.
struct ZeroizingKey([u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Derives a cryptographically domain-separated 256-bit subkey per `(tenant_id, file_id)`
/// using SHA-256 to isolate slab encryption generations and bound AES-GCM nonce wear-out.
fn derive_slab_subkey(master: &[u8; 32], tenant_id: u32, file_id: u32) -> ZeroizingKey {
    let mut hasher = Sha256::new();
    hasher.update(b"qorkv-slab-kdf-v2");
    hasher.update(tenant_id.to_be_bytes());
    hasher.update(file_id.to_be_bytes());
    hasher.update(master);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    ZeroizingKey(out)
}

struct SlabState {
    file: File,
    file_id: u32,
    file_len: u64,
    write_buf: Vec<u8>,
    master_key: Option<ZeroizingKey>,
    active_cipher: Option<Aes256Gcm>,
}

impl SlabState {
    fn flush_write_buf(&mut self) -> Result<(), CoreError> {
        if self.write_buf.is_empty() {
            return Ok(());
        }
        self.file.seek(SeekFrom::Start(self.file_len))?;
        self.file.write_all(&self.write_buf)?;
        self.file_len += self.write_buf.len() as u64;
        self.write_buf.clear();
        Ok(())
    }
}

impl Drop for SlabState {
    fn drop(&mut self) {
        let _ = self.flush_write_buf();
    }
}

/// Append-only warm disk slab with domain-separated AES-256-GCM encryption, live compaction,
/// and zero-downtime key rotation (`rekey`).
pub struct WarmDiskSlab {
    dir: PathBuf,
    tenant_id: u32,
    state: Mutex<SlabState>,
}

impl WarmDiskSlab {
    pub fn new(
        dir: PathBuf,
        tenant_id: u32,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("tenant_{tenant_id}_slab_0.qorkv"));
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;

        let file_len = file.metadata()?.len();
        let master_key = encryption_key.map(ZeroizingKey);
        let active_cipher = Self::cipher_for(master_key.as_ref(), tenant_id, 0)?;

        Ok(Self {
            dir,
            tenant_id,
            state: Mutex::new(SlabState {
                file,
                file_id: 0,
                file_len,
                write_buf: Vec::with_capacity(WRITE_BATCH_FLUSH_BYTES),
                master_key,
                active_cipher,
            }),
        })
    }

    fn cipher_for(
        master_key: Option<&ZeroizingKey>,
        tenant_id: u32,
        file_id: u32,
    ) -> Result<Option<Aes256Gcm>, CoreError> {
        let Some(mk) = master_key else {
            return Ok(None);
        };
        let subkey = derive_slab_subkey(&mk.0, tenant_id, file_id);
        let cipher =
            Aes256Gcm::new_from_slice(&subkey.0).map_err(|e| CoreError::Crypto(e.to_string()))?;
        Ok(Some(cipher))
    }

    pub fn master_key_bytes(&self) -> Option<[u8; 32]> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.master_key.as_ref().map(|k| k.0))
    }

    pub fn write(
        &self,
        payload: &[u8],
        orig_len: u32,
        compressed: bool,
    ) -> Result<DiskPointer, CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("disk slab mutex poisoned")))?;
        let file_id = guard.file_id;
        let (to_write, encrypted) = if let Some(ref cipher) = guard.active_cipher {
            let mut nonce_bytes = [0u8; NONCE_LEN];
            rand::thread_rng().fill_bytes(&mut nonce_bytes);
            let nonce = Nonce::from_slice(&nonce_bytes);
            let ciphertext = cipher
                .encrypt(nonce, payload)
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
            let mut framed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
            framed.extend_from_slice(&nonce_bytes);
            framed.extend_from_slice(&ciphertext);
            (framed, true)
        } else {
            (payload.to_vec(), false)
        };

        let offset = guard.file_len + guard.write_buf.len() as u64;
        guard.write_buf.extend_from_slice(&to_write);
        if guard.file_len == 0 || guard.write_buf.len() >= WRITE_BATCH_FLUSH_BYTES {
            guard.flush_write_buf()?;
        }

        Ok(DiskPointer {
            file_id,
            offset,
            len: to_write.len() as u32,
            orig_len,
            compressed,
            encrypted,
        })
    }

    pub fn read(&self, ptr: &DiskPointer) -> Result<Vec<u8>, CoreError> {
        let mut raw = vec![0u8; ptr.len as usize];
        let cipher = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::Io(std::io::Error::other("disk slab mutex poisoned")))?;
            if ptr.file_id != guard.file_id {
                return Err(CoreError::Io(std::io::Error::other(
                    "stale disk slab pointer (generation mismatch)",
                )));
            }
            if ptr.offset >= guard.file_len {
                let rel = (ptr.offset - guard.file_len) as usize;
                let end = rel.saturating_add(ptr.len as usize);
                if end > guard.write_buf.len() {
                    return Err(CoreError::Io(std::io::Error::other(
                        "warm slab buffer read out of bounds",
                    )));
                }
                raw.copy_from_slice(&guard.write_buf[rel..end]);
            } else {
                guard.file.seek(SeekFrom::Start(ptr.offset))?;
                guard.file.read_exact(&mut raw)?;
            }
            if ptr.encrypted {
                let cipher = if ptr.file_id == guard.file_id {
                    guard.active_cipher.clone()
                } else {
                    Self::cipher_for(guard.master_key.as_ref(), self.tenant_id, ptr.file_id)?
                };
                Some(
                    cipher
                        .ok_or_else(|| CoreError::Crypto("missing decryption key".to_string()))?,
                )
            } else {
                None
            }
        };

        let plain = if let Some(cipher) = cipher {
            if raw.len() < NONCE_LEN {
                return Err(CoreError::Crypto("truncated ciphertext".to_string()));
            }
            let nonce = Nonce::from_slice(&raw[..NONCE_LEN]);
            cipher
                .decrypt(nonce, &raw[NONCE_LEN..])
                .map_err(|e| CoreError::Crypto(e.to_string()))?
        } else {
            raw
        };

        if ptr.compressed {
            lz4_flex::decompress(&plain, ptr.orig_len as usize)
                .map_err(|e| CoreError::Codec(e.to_string()))
        } else {
            Ok(plain)
        }
    }

    /// Rewrites live pointers into a fresh compacted slab file and removes the old slab file.
    pub fn compact(
        &self,
        live_ptrs: &[DiskPointer],
    ) -> Result<(Vec<DiskPointer>, usize), CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("disk slab mutex poisoned")))?;
        guard.flush_write_buf()?;
        let old_file_id = guard.file_id;
        let new_file_id = old_file_id.wrapping_add(1);
        let new_path = self.dir.join(format!(
            "tenant_{}_slab_{}.qorkv",
            self.tenant_id, new_file_id
        ));
        let mut new_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&new_path)?;

        let mut new_ptrs = Vec::with_capacity(live_ptrs.len());
        let mut total_bytes = 0usize;

        let new_cipher = Self::cipher_for(guard.master_key.as_ref(), self.tenant_id, new_file_id)?;
        for ptr in live_ptrs {
            let mut raw = vec![0u8; ptr.len as usize];
            guard.file.seek(SeekFrom::Start(ptr.offset))?;
            guard.file.read_exact(&mut raw)?;

            // Re-encrypt under the new slab generation's derived subkey when encrypted
            let out_bytes = if ptr.encrypted {
                let old_cipher =
                    Self::cipher_for(guard.master_key.as_ref(), self.tenant_id, ptr.file_id)?
                        .ok_or_else(|| CoreError::Crypto("missing decryption key".to_string()))?;
                let nc = new_cipher
                    .as_ref()
                    .ok_or_else(|| CoreError::Crypto("missing new slab cipher".to_string()))?;
                if raw.len() < NONCE_LEN {
                    return Err(CoreError::Crypto("truncated ciphertext".to_string()));
                }
                let plain = old_cipher
                    .decrypt(Nonce::from_slice(&raw[..NONCE_LEN]), &raw[NONCE_LEN..])
                    .map_err(|e| CoreError::Crypto(e.to_string()))?;
                let mut new_nonce = [0u8; NONCE_LEN];
                rand::thread_rng().fill_bytes(&mut new_nonce);
                let ct = nc
                    .encrypt(Nonce::from_slice(&new_nonce), plain.as_slice())
                    .map_err(|e| CoreError::Crypto(e.to_string()))?;
                let mut framed = Vec::with_capacity(NONCE_LEN + ct.len());
                framed.extend_from_slice(&new_nonce);
                framed.extend_from_slice(&ct);
                framed
            } else {
                raw
            };

            let new_offset = new_file.seek(SeekFrom::End(0))?;
            new_file.write_all(&out_bytes)?;
            total_bytes += out_bytes.len();
            new_ptrs.push(DiskPointer {
                file_id: new_file_id,
                offset: new_offset,
                len: out_bytes.len() as u32,
                orig_len: ptr.orig_len,
                compressed: ptr.compressed,
                encrypted: ptr.encrypted,
            });
        }

        new_file.sync_all()?;
        let old_path = self.dir.join(format!(
            "tenant_{}_slab_{}.qorkv",
            self.tenant_id, old_file_id
        ));
        guard.file = new_file;
        guard.file_id = new_file_id;
        guard.file_len = total_bytes as u64;
        guard.write_buf.clear();
        guard.active_cipher = new_cipher;
        let _ = fs::remove_file(old_path);

        Ok((new_ptrs, total_bytes))
    }

    /// Live zero-downtime AES-256-GCM key rotation (`QOR.REKEY`).
    /// Re-encrypts all live pointers into a new slab generation under the new derived subkey,
    /// swaps the active master key (zeroizing the old key on Drop), and removes the old slab file.
    pub fn rekey(
        &self,
        new_key: [u8; 32],
        live_ptrs: &[DiskPointer],
    ) -> Result<(Vec<DiskPointer>, usize), CoreError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("disk slab mutex poisoned")))?;
        guard.flush_write_buf()?;
        let old_file_id = guard.file_id;
        let new_file_id = old_file_id.wrapping_add(1);
        let new_path = self.dir.join(format!(
            "tenant_{}_slab_{}.qorkv",
            self.tenant_id, new_file_id
        ));
        let mut new_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&new_path)?;

        let new_master = ZeroizingKey(new_key);
        let new_cipher = Self::cipher_for(Some(&new_master), self.tenant_id, new_file_id)?
            .ok_or_else(|| {
                CoreError::Crypto("failed to initialize new rekey cipher".to_string())
            })?;

        let mut new_ptrs = Vec::with_capacity(live_ptrs.len());
        let mut total_bytes = 0usize;

        for ptr in live_ptrs {
            let mut raw = vec![0u8; ptr.len as usize];
            guard.file.seek(SeekFrom::Start(ptr.offset))?;
            guard.file.read_exact(&mut raw)?;

            let plain = if ptr.encrypted {
                let old_cipher =
                    Self::cipher_for(guard.master_key.as_ref(), self.tenant_id, ptr.file_id)?
                        .ok_or_else(|| {
                            CoreError::Crypto("missing old decryption key".to_string())
                        })?;
                if raw.len() < NONCE_LEN {
                    return Err(CoreError::Crypto("truncated ciphertext".to_string()));
                }
                old_cipher
                    .decrypt(Nonce::from_slice(&raw[..NONCE_LEN]), &raw[NONCE_LEN..])
                    .map_err(|e| CoreError::Crypto(e.to_string()))?
            } else {
                raw
            };

            let mut new_nonce = [0u8; NONCE_LEN];
            rand::thread_rng().fill_bytes(&mut new_nonce);
            let ct = new_cipher
                .encrypt(Nonce::from_slice(&new_nonce), plain.as_slice())
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
            let mut framed = Vec::with_capacity(NONCE_LEN + ct.len());
            framed.extend_from_slice(&new_nonce);
            framed.extend_from_slice(&ct);

            let new_offset = new_file.seek(SeekFrom::End(0))?;
            new_file.write_all(&framed)?;
            total_bytes += framed.len();
            new_ptrs.push(DiskPointer {
                file_id: new_file_id,
                offset: new_offset,
                len: framed.len() as u32,
                orig_len: ptr.orig_len,
                compressed: ptr.compressed,
                encrypted: true,
            });
        }

        new_file.sync_all()?;
        let old_path = self.dir.join(format!(
            "tenant_{}_slab_{}.qorkv",
            self.tenant_id, old_file_id
        ));
        guard.file = new_file;
        guard.file_id = new_file_id;
        guard.file_len = total_bytes as u64;
        guard.write_buf.clear();
        // Swapping drops and zeroizes the previous ZeroizingKey
        guard.master_key = Some(new_master);
        guard.active_cipher = Some(new_cipher);
        let _ = fs::remove_file(old_path);

        Ok((new_ptrs, total_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn plain_and_compressed_disk_slab_roundtrip() {
        let dir = tempdir().unwrap();
        let slab = WarmDiskSlab::new(dir.path().to_path_buf(), 1, None).unwrap();

        let original = b"acme-product-payload-".repeat(40);
        let compressed = lz4_flex::compress(&original);
        let ptr = slab
            .write(&compressed, original.len() as u32, true)
            .unwrap();

        assert!(ptr.compressed);
        assert!(!ptr.encrypted);
        assert_eq!(slab.read(&ptr).unwrap(), original);
    }

    #[test]
    fn encrypted_aes256_gcm_disk_slab_roundtrip_and_compaction() {
        let dir = tempdir().unwrap();
        let key = [0x42u8; 32];
        let slab = WarmDiskSlab::new(dir.path().to_path_buf(), 2, Some(key)).unwrap();

        let dead = b"dead-entry-will-be-dropped";
        let _dead_ptr = slab.write(dead, dead.len() as u32, false).unwrap();

        let live = b"pci-safe-session-metadata-value";
        let live_ptr = slab.write(live, live.len() as u32, false).unwrap();

        let (compacted, bytes) = slab.compact(&[live_ptr]).unwrap();
        assert_eq!(compacted.len(), 1);
        assert_eq!(compacted[0].file_id, 1);
        assert!(bytes < (dead.len() + live.len() + 64));
        assert_eq!(slab.read(&compacted[0]).unwrap(), live);
    }
}
