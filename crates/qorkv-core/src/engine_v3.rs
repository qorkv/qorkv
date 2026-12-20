use crate::engine::{sub_saturating, Entry, QorkvEngine};
use crate::security::TenantId;
use crate::value::CompactValue;
use crate::CoreError;
use hashbrown::HashSet;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};

impl QorkvEngine {
    // -------------------------------------------------------------------------
    // LIST (LPUSH, RPUSH, LPOP, RPOP, LRANGE, LLEN)
    // -------------------------------------------------------------------------

    pub fn lpush(
        &self,
        tenant: TenantId,
        key: &str,
        values: &[Vec<u8>],
    ) -> Result<usize, CoreError> {
        self.list_push(tenant, key, values, true)
    }

    pub fn rpush(
        &self,
        tenant: TenantId,
        key: &str,
        values: &[Vec<u8>],
    ) -> Result<usize, CoreError> {
        self.list_push(tenant, key, values, false)
    }

    fn list_push(
        &self,
        tenant: TenantId,
        key: &str,
        values: &[Vec<u8>],
        left: bool,
    ) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let idx = self.shard_index(tenant, key);
        let tick = self.next_tick();

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let entry = shard.entries.entry(lookup).or_insert_with(|| {
            rt.keys.fetch_add(1, Ordering::Relaxed);
            Entry {
                value: CompactValue::List(VecDeque::new()),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        let old_ram = entry.ram_bytes;
        let len = match &mut entry.value {
            CompactValue::List(deque) => {
                for v in values {
                    let cv = CompactValue::from_bytes(v);
                    if left {
                        deque.push_front(cv);
                    } else {
                        deque.push_back(cv);
                    }
                }
                deque.len()
            }
            _ => return Err(CoreError::WrongType { expected: "list" }),
        };

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        Ok(len)
    }

    pub fn lpop(&self, tenant: TenantId, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        self.list_pop(tenant, key, true)
    }

    pub fn rpop(&self, tenant: TenantId, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        self.list_pop(tenant, key, false)
    }

    fn list_pop(
        &self,
        tenant: TenantId,
        key: &str,
        left: bool,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let idx = self.shard_index(tenant, key);

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get_mut(&lookup) else {
            return Ok(None);
        };

        let old_ram = entry.ram_bytes;
        let popped = match &mut entry.value {
            CompactValue::List(deque) => {
                if left {
                    deque.pop_front()
                } else {
                    deque.pop_back()
                }
            }
            _ => return Err(CoreError::WrongType { expected: "list" }),
        };

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);

        match popped {
            Some(v) => Ok(Some(v.to_bytes()?)),
            None => Ok(None),
        }
    }

    pub fn lrange(
        &self,
        tenant: TenantId,
        key: &str,
        start: isize,
        stop: isize,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get(&lookup) else {
            return Ok(Vec::new());
        };
        let CompactValue::List(deque) = &entry.value else {
            return Err(CoreError::WrongType { expected: "list" });
        };

        let len = deque.len() as isize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let s = if start < 0 {
            (len + start).max(0)
        } else {
            start
        } as usize;
        let e = if stop < 0 {
            len + stop
        } else {
            stop.min(len - 1)
        };
        if e < 0 || s > e as usize || s >= deque.len() {
            return Ok(Vec::new());
        }

        let mut out = Vec::with_capacity((e as usize) - s + 1);
        for item in deque.iter().take(e as usize + 1).skip(s) {
            out.push(item.to_bytes()?);
        }
        Ok(out)
    }

    pub fn llen(&self, tenant: TenantId, key: &str) -> Result<usize, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        match shard.entries.get(&lookup) {
            None => Ok(0),
            Some(entry) => match &entry.value {
                CompactValue::List(d) => Ok(d.len()),
                _ => Err(CoreError::WrongType { expected: "list" }),
            },
        }
    }

    // -------------------------------------------------------------------------
    // SET (SADD, SREM, SMEMBERS, SISMEMBER, SCARD)
    // -------------------------------------------------------------------------

    pub fn sadd(&self, tenant: TenantId, key: &str, members: &[String]) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let idx = self.shard_index(tenant, key);
        let tick = self.next_tick();

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let entry = shard.entries.entry(lookup).or_insert_with(|| {
            rt.keys.fetch_add(1, Ordering::Relaxed);
            Entry {
                value: CompactValue::Set(HashSet::new()),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        let old_ram = entry.ram_bytes;
        let mut added = 0u64;
        match &mut entry.value {
            CompactValue::Set(set) => {
                for m in members {
                    if set.insert(Box::<str>::from(m.as_str())) {
                        added += 1;
                    }
                }
            }
            _ => return Err(CoreError::WrongType { expected: "set" }),
        }

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        Ok(added)
    }

    pub fn srem(&self, tenant: TenantId, key: &str, members: &[String]) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let idx = self.shard_index(tenant, key);
        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get_mut(&lookup) else {
            return Ok(0);
        };

        let old_ram = entry.ram_bytes;
        let mut removed = 0u64;
        match &mut entry.value {
            CompactValue::Set(set) => {
                for m in members {
                    if set.remove(m.as_str()) {
                        removed += 1;
                    }
                }
            }
            _ => return Err(CoreError::WrongType { expected: "set" }),
        }

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        Ok(removed)
    }

    pub fn smembers(&self, tenant: TenantId, key: &str) -> Result<Vec<String>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get(&lookup) else {
            return Ok(Vec::new());
        };
        match &entry.value {
            CompactValue::Set(set) => {
                let mut out: Vec<String> = set.iter().map(|s| s.to_string()).collect();
                out.sort();
                Ok(out)
            }
            _ => Err(CoreError::WrongType { expected: "set" }),
        }
    }

    pub fn sismember(&self, tenant: TenantId, key: &str, member: &str) -> Result<bool, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get(&lookup) else {
            return Ok(false);
        };
        match &entry.value {
            CompactValue::Set(set) => Ok(set.contains(member)),
            _ => Err(CoreError::WrongType { expected: "set" }),
        }
    }

    pub fn scard(&self, tenant: TenantId, key: &str) -> Result<usize, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        match shard.entries.get(&lookup) {
            None => Ok(0),
            Some(entry) => match &entry.value {
                CompactValue::Set(set) => Ok(set.len()),
                _ => Err(CoreError::WrongType { expected: "set" }),
            },
        }
    }

    // -------------------------------------------------------------------------
    // HYPERLOGLOG (PFADD, PFCOUNT)
    // -------------------------------------------------------------------------

    pub fn pfadd(&self, tenant: TenantId, key: &str, items: &[Vec<u8>]) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let idx = self.shard_index(tenant, key);
        let tick = self.next_tick();

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let entry = shard.entries.entry(lookup).or_insert_with(|| {
            rt.keys.fetch_add(1, Ordering::Relaxed);
            Entry {
                value: CompactValue::HyperLogLog(Box::default()),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        let old_ram = entry.ram_bytes;
        let mut changed = false;
        match &mut entry.value {
            CompactValue::HyperLogLog(hll) => {
                for item in items {
                    if hll.add(item) {
                        changed = true;
                    }
                }
            }
            _ => return Err(CoreError::WrongType { expected: "hll" }),
        }

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        Ok(changed)
    }

    pub fn pfcount(&self, tenant: TenantId, key: &str) -> Result<u64, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        match shard.entries.get(&lookup) {
            None => Ok(0),
            Some(entry) => match &entry.value {
                CompactValue::HyperLogLog(hll) => Ok(hll.count()),
                _ => Err(CoreError::WrongType { expected: "hll" }),
            },
        }
    }

    // -------------------------------------------------------------------------
    // CURSOR SCAN (Valkey / Redis compatible SCAN cursor [MATCH pattern] [COUNT n])
    // -------------------------------------------------------------------------

    pub fn scan_cursor(
        &self,
        tenant: TenantId,
        cursor: usize,
        pattern: Option<&str>,
        count: usize,
    ) -> Result<(usize, Vec<String>), CoreError> {
        let _ = self.tenant_rt(tenant)?;
        let page_size = count.clamp(1, 500);
        let now = Self::now_ms();
        let prefix = pattern.map(|p| p.trim_end_matches('*')).unwrap_or("");

        let mut all_keys = Vec::new();
        for shard_lock in &self.shards {
            let shard = shard_lock
                .read()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            for ((t, k), entry) in &shard.entries {
                if *t != tenant {
                    continue;
                }
                if let Some(exp) = entry.expires_at_ms {
                    if exp <= now {
                        continue;
                    }
                }
                if prefix.is_empty() || k.starts_with(prefix) {
                    all_keys.push(k.to_string());
                }
            }
        }
        all_keys.sort();

        if cursor >= all_keys.len() {
            return Ok((0, Vec::new()));
        }
        let end = (cursor + page_size).min(all_keys.len());
        let next_cursor = if end >= all_keys.len() { 0 } else { end };
        Ok((next_cursor, all_keys[cursor..end].to_vec()))
    }

    /// Segcache-inspired O(expired_buckets) proactive TTL sweep for a tenant.
    pub fn sweep_expired_buckets(&self, tenant: TenantId) -> Result<u64, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let now = Self::now_ms();
        let candidates = match rt.ttl_buckets.lock() {
            Ok(mut tb) => tb.drain_expired(now),
            Err(_) => return Ok(0),
        };
        let mut swept = 0u64;
        for key in candidates {
            let idx = self.shard_index(tenant, &key);
            let mut shard = self.shards[idx]
                .write()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            let lookup = (tenant, key);
            let should_remove = shard
                .entries
                .get(&lookup)
                .and_then(|e| e.expires_at_ms)
                .map(|exp| exp <= now)
                .unwrap_or(false);
            if should_remove {
                if let Some(removed) = shard.entries.remove(&lookup) {
                    sub_saturating(&rt.ram_bytes, removed.ram_bytes);
                    sub_saturating(&rt.keys, 1);
                    swept += 1;
                }
            }
        }
        Ok(swept)
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::{EngineConfig, QorkvEngine};
    use crate::security::{TenantConfig, TenantId};
    use tempfile::tempdir;

    #[test]
    fn list_set_hll_and_cursor_scan_work_end_to_end() {
        let dir = tempdir().unwrap();
        let eng = QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.path().to_path_buf(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "tok".to_string(),
                ram_limit_bytes: 16 * 1024 * 1024,
                disk_limit_bytes: 32 * 1024 * 1024,
                max_qps: 100_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap();

        // LIST FIFO queue (RPUSH + LPOP)
        assert_eq!(
            eng.rpush(
                TenantId(1),
                "queue:jobs",
                &[b"job1".to_vec(), b"job2".to_vec()]
            )
            .unwrap(),
            2
        );
        assert_eq!(eng.llen(TenantId(1), "queue:jobs").unwrap(), 2);
        assert_eq!(
            eng.lpop(TenantId(1), "queue:jobs").unwrap().unwrap(),
            b"job1"
        );
        assert_eq!(
            eng.rpop(TenantId(1), "queue:jobs").unwrap().unwrap(),
            b"job2"
        );

        // SET
        assert_eq!(
            eng.sadd(
                TenantId(1),
                "tags:1",
                &["rust".into(), "kv".into(), "rust".into()]
            )
            .unwrap(),
            2
        );
        assert!(eng.sismember(TenantId(1), "tags:1", "rust").unwrap());
        assert_eq!(eng.scard(TenantId(1), "tags:1").unwrap(), 2);
        assert_eq!(eng.srem(TenantId(1), "tags:1", &["kv".into()]).unwrap(), 1);

        // HyperLogLog
        for i in 0..500 {
            eng.pfadd(TenantId(1), "hll:daily", &[format!("u:{i}").into_bytes()])
                .unwrap();
        }
        let est = eng.pfcount(TenantId(1), "hll:daily").unwrap();
        assert!((470..=530).contains(&est));

        // Cursor SCAN
        let (next, page) = eng.scan_cursor(TenantId(1), 0, Some("tags:*"), 10).unwrap();
        assert_eq!(next, 0);
        assert_eq!(page, vec!["tags:1".to_string()]);
    }
}
