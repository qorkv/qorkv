//! Zero-Lua Atomic Distributed Locks with Monotonic Fencing Tokens (`#![forbid(unsafe_code)]`).
//!
//! Solves split-brain / stale-owner race conditions (flash-sale last-item stock deduction,
//! double-invoice prevention, cron mutual exclusion) in a single atomic command without Lua:
//! - `QOR.LOCK.ACQUIRE <resource> <owner> <ttl_ms>` -> `[1, fencing_token, ttl_ms]` or `[0, 0, remaining_ms]`
//! - `QOR.LOCK.RENEW <resource> <owner> <ttl_ms>`   -> `1` or `0`
//! - `QOR.LOCK.RELEASE <resource> <owner>`          -> `1` or `0`
//! - `QOR.LOCK.INFO <resource>`                     -> `[owner, fencing_token, remaining_ms]` or `Nil`

use hashbrown::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_LOCKS_PER_TENANT: usize = 65_536;

#[derive(Debug, Clone)]
struct LockEntry {
    owner: String,
    fencing_token: u64,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockAcquireResult {
    pub acquired: bool,
    pub fencing_token: u64,
    pub ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockInfo {
    pub owner: String,
    pub fencing_token: u64,
    pub remaining_ms: u64,
}

pub struct DistributedLockStore {
    locks: HashMap<String, LockEntry>,
    next_token: AtomicU64,
}

impl Default for DistributedLockStore {
    fn default() -> Self {
        Self {
            locks: HashMap::new(),
            next_token: AtomicU64::new(1),
        }
    }
}

impl DistributedLockStore {
    pub fn acquire(
        &mut self,
        resource: &str,
        owner: &str,
        ttl_ms: u64,
        now_ms: u64,
    ) -> LockAcquireResult {
        let clamped_ttl = ttl_ms.clamp(50, 86_400_000);
        if let Some(existing) = self.locks.get_mut(resource) {
            if existing.expires_at_ms > now_ms {
                if existing.owner == owner {
                    // Re-entrant renewal by same owner keeps its fencing token
                    existing.expires_at_ms = now_ms.saturating_add(clamped_ttl);
                    return LockAcquireResult {
                        acquired: true,
                        fencing_token: existing.fencing_token,
                        ttl_ms: clamped_ttl,
                    };
                }
                return LockAcquireResult {
                    acquired: false,
                    fencing_token: 0,
                    ttl_ms: existing.expires_at_ms.saturating_sub(now_ms),
                };
            }
        }

        if self.locks.len() >= MAX_LOCKS_PER_TENANT {
            self.locks.retain(|_, v| v.expires_at_ms > now_ms);
            if self.locks.len() >= MAX_LOCKS_PER_TENANT {
                return LockAcquireResult {
                    acquired: false,
                    fencing_token: 0,
                    ttl_ms: 0,
                };
            }
        }

        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        self.locks.insert(
            resource.to_string(),
            LockEntry {
                owner: owner.to_string(),
                fencing_token: token,
                expires_at_ms: now_ms.saturating_add(clamped_ttl),
            },
        );
        LockAcquireResult {
            acquired: true,
            fencing_token: token,
            ttl_ms: clamped_ttl,
        }
    }

    pub fn renew(&mut self, resource: &str, owner: &str, ttl_ms: u64, now_ms: u64) -> bool {
        let clamped_ttl = ttl_ms.clamp(50, 86_400_000);
        if let Some(existing) = self.locks.get_mut(resource) {
            if existing.expires_at_ms > now_ms && existing.owner == owner {
                existing.expires_at_ms = now_ms.saturating_add(clamped_ttl);
                return true;
            }
        }
        false
    }

    pub fn release(&mut self, resource: &str, owner: &str, now_ms: u64) -> bool {
        if let Some(existing) = self.locks.get(resource) {
            if existing.expires_at_ms > now_ms && existing.owner == owner {
                self.locks.remove(resource);
                return true;
            }
        }
        false
    }

    pub fn info(&self, resource: &str, now_ms: u64) -> Option<LockInfo> {
        let existing = self.locks.get(resource)?;
        if existing.expires_at_ms <= now_ms {
            return None;
        }
        Some(LockInfo {
            owner: existing.owner.clone(),
            fencing_token: existing.fencing_token,
            remaining_ms: existing.expires_at_ms.saturating_sub(now_ms),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fencing_lock_prevents_stale_owner_release_and_increments_tokens() {
        let mut store = DistributedLockStore::default();
        let r1 = store.acquire("sku:999:stock", "worker-A", 5_000, 1_000);
        assert!(r1.acquired);
        assert_eq!(r1.fencing_token, 1);

        // Worker-B cannot steal active lock
        let r2 = store.acquire("sku:999:stock", "worker-B", 5_000, 2_000);
        assert!(!r2.acquired);
        assert_eq!(r2.ttl_ms, 4_000);

        // Worker-B cannot release Worker-A's lock
        assert!(!store.release("sku:999:stock", "worker-B", 2_000));

        // After TTL expires (t=7000), Worker-B acquires with monotonic fencing_token = 2
        let r3 = store.acquire("sku:999:stock", "worker-B", 5_000, 7_000);
        assert!(r3.acquired);
        assert_eq!(r3.fencing_token, 2);

        // Stale Worker-A cannot renew or release Worker-B's lock
        assert!(!store.renew("sku:999:stock", "worker-A", 5_000, 7_500));
        assert!(!store.release("sku:999:stock", "worker-A", 7_500));
        assert!(store.release("sku:999:stock", "worker-B", 7_500));
        assert!(store.info("sku:999:stock", 7_600).is_none());
    }
}
