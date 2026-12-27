use crate::admission::TinyLfuSketch;
use crate::audit::AuditLog;
use crate::cluster::ClusterState;
use crate::disk_slab::WarmDiskSlab;
use crate::doc_query::DocStore;
use crate::metrics::HotKeyDetector;
use crate::queue::{JobQueueStore, QueueJob};
use crate::ratelimit::SlidingWindowRateLimiter;
use crate::replication::{ReplEvent, ReplicationLog};
use crate::s3fifo::S3Fifo;
use crate::search::SearchStore;
use crate::security::{AuthRegistry, TenantConfig, TenantId};
use crate::snapshot::{SnapshotEntry, SnapshotStore};
use crate::streams::StreamStore;
use crate::timeseries::TimeSeriesStore;
use crate::topics::TopicStore;
use crate::ttl_buckets::TtlBucketIndex;
use crate::value::CompactValue;
use crate::vector::VectorStore;
use crate::wal::{WalOp, WriteAheadLog};
use crate::work_stealing::{
    StealOutcome, WorkStealingPool, WorkStealingQueueStore, WorkStealingStats,
};
use crate::CoreError;
use hashbrown::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_SHARDS: usize = 64;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub shards: usize,
    pub disk_dir: PathBuf,
    pub tenants: Vec<TenantConfig>,
    pub enable_wal: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TenantMemoryStats {
    pub ram_bytes: usize,
    pub disk_bytes: usize,
    pub ram_limit_bytes: usize,
    pub disk_limit_bytes: usize,
    pub keys: usize,
    pub spilled_keys: u64,
    pub promoted_keys: u64,
}

#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) value: CompactValue,
    pub(crate) expires_at_ms: Option<u64>,
    pub(crate) last_access_tick: u64,
    pub(crate) ram_bytes: usize,
    /// Lock-free 2-bit S3-FIFO access frequency counter (0..=3), incremented on read hits without write lock.
    pub(crate) freq: AtomicU8,
}

pub(crate) type HashFieldTtlMap = HashMap<(Box<str>, Box<str>), u64>;

pub(crate) struct Shard {
    pub(crate) entries: HashMap<(TenantId, Box<str>), Entry>,
}

/// Zero-allocation borrowed lookup key for `HashMap<(TenantId, Box<str>), Entry>` via `hashbrown::Equivalent`.
#[derive(Hash)]
pub(crate) struct KeyRef<'a>(pub(crate) TenantId, pub(crate) &'a str);

impl hashbrown::Equivalent<(TenantId, Box<str>)> for KeyRef<'_> {
    #[inline]
    fn equivalent(&self, key: &(TenantId, Box<str>)) -> bool {
        self.0 == key.0 && self.1 == &*key.1
    }
}

pub(crate) struct TenantRuntime {
    pub(crate) name: String,
    pub(crate) ram_bytes: AtomicUsize,
    pub(crate) disk_bytes: AtomicUsize,
    pub(crate) keys: AtomicUsize,
    pub(crate) spilled_keys: AtomicU64,
    pub(crate) promoted_keys: AtomicU64,
    pub(crate) ops_total: AtomicU64,
    pub(crate) ram_limit_bytes: usize,
    pub(crate) disk_limit_bytes: usize,
    pub(crate) slab: WarmDiskSlab,
    pub(crate) hot_keys: HotKeyDetector,
    pub(crate) eviction: Mutex<S3Fifo>,
    pub(crate) ttl_buckets: Mutex<TtlBucketIndex>,
    pub(crate) sketch: Mutex<TinyLfuSketch>,
    pub(crate) docs: RwLock<DocStore>,
    pub(crate) vectors: RwLock<VectorStore>,
    pub(crate) search: RwLock<SearchStore>,
    pub(crate) rate_limiter: Mutex<SlidingWindowRateLimiter>,
    pub(crate) queues: Mutex<JobQueueStore>,
    pub(crate) ws_queues: Mutex<WorkStealingQueueStore>,
    pub(crate) streams: Mutex<StreamStore>,
    pub(crate) topics: Mutex<TopicStore>,
    pub(crate) timeseries: Mutex<TimeSeriesStore>,
    pub(crate) hnsw: RwLock<HashMap<String, crate::hnsw::HnswIndex>>,
    pub(crate) functions: RwLock<crate::functions::FunctionRegistry>,
    pub(crate) semantic: RwLock<crate::semantic_cache::SemanticCacheStore>,
    pub(crate) geo: RwLock<crate::geo::GeoStore>,
    pub(crate) locks: Mutex<crate::locks::DistributedLockStore>,
    pub(crate) slowlog: Mutex<crate::slowlog::SlowLog>,
    pub(crate) agent_memory: RwLock<crate::agent_memory::AgentMemoryStore>,
    pub(crate) path_hash: RwLock<crate::path_hash::PathHashStore>,
    pub(crate) hash_rings: RwLock<crate::hash_ring::HashRingStore>,
    /// Optional per-field TTL map for Redis 8 / Valkey 9 `HEXPIRE` / `HSETEX` / `HGETEX`.
    /// Only checked when `has_hash_field_ttls` is true (zero overhead on standard hashes).
    pub(crate) hash_field_ttls: RwLock<HashFieldTtlMap>,
    pub(crate) has_hash_field_ttls: AtomicBool,
}

pub struct QorkvEngine {
    pub(crate) shards: Vec<RwLock<Shard>>,
    pub(crate) hasher_builder: hashbrown::DefaultHashBuilder,
    pub(crate) auth: AuthRegistry,
    pub(crate) tenants: HashMap<TenantId, TenantRuntime>,
    pub(crate) clock_tick: AtomicU64,
    pub(crate) wal: Option<WriteAheadLog>,
    pub(crate) snapshot: SnapshotStore,
    pub(crate) audit: Option<AuditLog>,
    pub(crate) repl_log: ReplicationLog,
    pub(crate) read_only: AtomicBool,
    pub(crate) replica_offset: AtomicU64,
    pub(crate) disk_dir: PathBuf,
    pub(crate) cluster: RwLock<ClusterState>,
    pub(crate) security_mode: AtomicU8,
}

impl QorkvEngine {
    pub fn new(config: EngineConfig) -> Result<Self, CoreError> {
        let shard_count = config.shards.max(1);
        let mut shards = Vec::with_capacity(shard_count);
        for _ in 0..shard_count {
            shards.push(RwLock::new(Shard {
                entries: HashMap::new(),
            }));
        }

        let mut tenants = HashMap::new();
        for t in &config.tenants {
            let tid = TenantId(t.id);
            let key = t.parsed_encryption_key()?;
            let slab = WarmDiskSlab::new(config.disk_dir.clone(), t.id, key)?;
            tenants.insert(
                tid,
                TenantRuntime {
                    name: t.name.clone(),
                    ram_bytes: AtomicUsize::new(0),
                    disk_bytes: AtomicUsize::new(0),
                    keys: AtomicUsize::new(0),
                    spilled_keys: AtomicU64::new(0),
                    promoted_keys: AtomicU64::new(0),
                    ops_total: AtomicU64::new(0),
                    ram_limit_bytes: t.ram_limit_bytes,
                    disk_limit_bytes: t.disk_limit_bytes,
                    slab,
                    hot_keys: HotKeyDetector::new(),
                    eviction: Mutex::new(S3Fifo::with_capacity((t.ram_limit_bytes / 256).max(64))),
                    ttl_buckets: Mutex::new(TtlBucketIndex::new()),
                    sketch: Mutex::new(TinyLfuSketch::new()),
                    docs: RwLock::new(DocStore::default()),
                    vectors: RwLock::new(VectorStore::default()),
                    search: RwLock::new(SearchStore::default()),
                    rate_limiter: Mutex::new(SlidingWindowRateLimiter::default()),
                    queues: Mutex::new(JobQueueStore::default()),
                    ws_queues: Mutex::new(WorkStealingQueueStore::default()),
                    streams: Mutex::new(StreamStore::default()),
                    topics: Mutex::new(TopicStore::default()),
                    timeseries: Mutex::new(TimeSeriesStore::default()),
                    hnsw: RwLock::new(HashMap::new()),
                    functions: RwLock::new(crate::functions::FunctionRegistry::default()),
                    semantic: RwLock::new(crate::semantic_cache::SemanticCacheStore::default()),
                    geo: RwLock::new(crate::geo::GeoStore::default()),
                    locks: Mutex::new(crate::locks::DistributedLockStore::default()),
                    slowlog: Mutex::new(crate::slowlog::SlowLog::default()),
                    agent_memory: RwLock::new(crate::agent_memory::AgentMemoryStore::default()),
                    path_hash: RwLock::new(crate::path_hash::PathHashStore::default()),
                    hash_rings: RwLock::new(crate::hash_ring::HashRingStore::default()),
                    hash_field_ttls: RwLock::new(HashMap::new()),
                    has_hash_field_ttls: AtomicBool::new(false),
                },
            );
        }

        let disk_dir = config.disk_dir.clone();
        let audit = AuditLog::open(config.disk_dir.clone()).ok();
        let snapshot = SnapshotStore::new(config.disk_dir.clone());
        let wal = if config.enable_wal {
            Some(WriteAheadLog::open(config.disk_dir)?)
        } else {
            None
        };

        let engine = Self {
            shards,
            hasher_builder: hashbrown::DefaultHashBuilder::default(),
            auth: AuthRegistry::new(config.tenants),
            tenants,
            clock_tick: AtomicU64::new(1),
            wal,
            snapshot,
            audit,
            repl_log: ReplicationLog::default(),
            read_only: AtomicBool::new(false),
            replica_offset: AtomicU64::new(0),
            disk_dir,
            cluster: RwLock::new(ClusterState::default()),
            security_mode: AtomicU8::new(crate::security::SecurityMode::ZeroTrust.as_u8()),
        };

        engine.load_snapshot_if_present()?;
        engine.replay_wal_if_enabled()?;
        Ok(engine)
    }

    fn tenant_encryption_key(&self, tid: u32) -> Option<[u8; 32]> {
        self.tenants
            .get(&TenantId(tid))
            .and_then(|rt| rt.slab.master_key_bytes())
    }

    fn load_snapshot_if_present(&self) -> Result<(), CoreError> {
        let now = Self::now_ms();
        for item in self
            .snapshot
            .load_with_keys(|tid| self.tenant_encryption_key(tid))?
        {
            if is_expired(item.expires_at_ms, now) {
                continue;
            }
            let ttl_ms = item.expires_at_ms.map(|e| e.saturating_sub(now));
            let _ = self.set_internal(
                TenantId(item.tenant_id),
                &item.key,
                &item.value,
                ttl_ms,
                false,
                false,
            );
        }
        Ok(())
    }

    /// Saves a point-in-time LZ4-compressed checksummed snapshot across all tenants
    /// and truncates the WAL (if enabled) so subsequent restarts boot in milliseconds.
    pub fn save_snapshot(&self) -> Result<(usize, usize), CoreError> {
        let now = Self::now_ms();
        let mut items = Vec::new();
        for shard_lock in &self.shards {
            let shard = shard_lock
                .read()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            for ((tenant, key), entry) in &shard.entries {
                if is_expired(entry.expires_at_ms, now) {
                    continue;
                }
                let bytes = match &entry.value {
                    CompactValue::WarmDisk(ptr) => {
                        if let Ok(rt) = self.tenant_rt(*tenant) {
                            rt.slab.read(ptr).ok()
                        } else {
                            None
                        }
                    }
                    CompactValue::Inline { .. }
                    | CompactValue::Raw(_)
                    | CompactValue::Compressed { .. } => entry.value.to_bytes().ok(),
                    _ => None,
                };
                if let Some(value) = bytes {
                    items.push(SnapshotEntry {
                        tenant_id: tenant.0,
                        key: key.to_string(),
                        value,
                        expires_at_ms: entry.expires_at_ms,
                    });
                }
            }
        }
        let count = items.len();
        let disk_bytes = self
            .snapshot
            .write_with_keys(&items, |tid| self.tenant_encryption_key(tid))?;
        if let Some(wal) = &self.wal {
            wal.truncate()?;
        }
        Ok((count, disk_bytes))
    }

    fn replay_wal_if_enabled(&self) -> Result<(), CoreError> {
        let Some(wal) = &self.wal else {
            return Ok(());
        };
        let now = Self::now_ms();
        for op in wal.replay_with_keys(|tid| self.tenant_encryption_key(tid))? {
            match op {
                WalOp::Set {
                    tenant_id,
                    key,
                    value,
                    expires_at_ms,
                } => {
                    if is_expired(expires_at_ms, now) {
                        continue;
                    }
                    let ttl_ms = expires_at_ms.map(|e| e.saturating_sub(now));
                    let _ =
                        self.set_internal(TenantId(tenant_id), &key, &value, ttl_ms, false, false);
                }
                WalOp::Del { tenant_id, key } => {
                    let _ = self.del_internal(TenantId(tenant_id), &[key], false);
                }
                WalOp::FlushTenant { tenant_id } => {
                    let _ = self.flush_tenant_internal(TenantId(tenant_id), false);
                }
            }
        }
        Ok(())
    }

    pub fn auth(&self) -> &AuthRegistry {
        &self.auth
    }

    pub fn tenant_ids(&self) -> Vec<TenantId> {
        self.tenants.keys().copied().collect()
    }

    pub fn tenant_id_by_name(&self, name: &str) -> Option<TenantId> {
        self.tenants
            .iter()
            .find(|(_, rt)| rt.name.eq_ignore_ascii_case(name))
            .map(|(tid, _)| *tid)
    }

    pub fn tenant_name(&self, tid: TenantId) -> Option<&str> {
        self.tenants.get(&tid).map(|rt| rt.name.as_str())
    }

    pub fn set_security_mode(&self, mode: crate::security::SecurityMode) {
        self.security_mode.store(mode.as_u8(), Ordering::Relaxed);
        self.auth
            .set_rate_limit_enabled(mode == crate::security::SecurityMode::ZeroTrust);
    }

    #[inline]
    pub fn security_mode(&self) -> crate::security::SecurityMode {
        crate::security::SecurityMode::from_u8(self.security_mode.load(Ordering::Relaxed))
    }

    /// Returns an auto-bound admin principal for the default tenant when running in
    /// `SecurityMode::FastSingle`, or `None` in `ZeroTrust` / `Acl` modes.
    pub fn default_fast_single_principal(&self) -> Option<crate::security::AuthPrincipal> {
        if self.security_mode() != crate::security::SecurityMode::FastSingle {
            return None;
        }
        let tid = self.auth.default_tenant()?;
        Some(crate::security::AuthPrincipal {
            tenant: tid,
            username: "fast_single".to_string(),
            role: crate::security::Role::Admin,
            allowed_prefixes: Vec::new(),
        })
    }

    pub fn audit_record(&self, tenant_id: u32, username: &str, action: &str, outcome: &str) {
        if self.security_mode() != crate::security::SecurityMode::ZeroTrust {
            return;
        }
        if let Some(audit) = &self.audit {
            let _ = audit.record(tenant_id, username, action, outcome);
        }
    }

    pub fn audit_verify(&self) -> Result<(bool, usize), CoreError> {
        match &self.audit {
            Some(audit) => audit.verify_chain(),
            None => Ok((true, 0)),
        }
    }

    pub fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::SeqCst);
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::SeqCst)
    }

    pub(crate) fn ensure_writable(&self) -> Result<(), CoreError> {
        if self.is_read_only() {
            return Err(CoreError::ReadOnly);
        }
        Ok(())
    }

    /// Strict tenant-scoped replication pull (prevents cross-tenant data exfiltration).
    pub fn repl_pull_for_tenant(
        &self,
        tenant: TenantId,
        offset: u64,
        limit: usize,
    ) -> (u64, Vec<ReplEvent>) {
        let events = self.repl_log.since_for_tenant(tenant.0, offset, limit);
        let new_offset = events.last().map(|e| e.seq).unwrap_or(offset);
        (new_offset, events)
    }

    pub fn repl_pull(&self, offset: u64, limit: usize) -> (u64, Vec<ReplEvent>) {
        let events = self.repl_log.since(offset, limit);
        let new_offset = events.last().map(|e| e.seq).unwrap_or(offset);
        (new_offset, events)
    }

    pub fn repl_info(&self) -> String {
        let role = if self.is_read_only() {
            "replica"
        } else {
            "primary"
        };
        let offset = if self.is_read_only() {
            self.replica_offset.load(Ordering::SeqCst)
        } else {
            self.repl_log.current_offset()
        };
        format!(
            "role:{role}\r\nrepl_offset:{offset}\r\nrepl_backlog_len:{}\r\n",
            self.repl_log.backlog_len()
        )
    }

    pub fn apply_repl_event(&self, event: &ReplEvent) -> Result<(), CoreError> {
        let now = Self::now_ms();
        match &event.op {
            WalOp::Set {
                tenant_id,
                key,
                value,
                expires_at_ms,
            } => {
                if !is_expired(*expires_at_ms, now) {
                    let ttl_ms = expires_at_ms.map(|e| e.saturating_sub(now));
                    let _ =
                        self.set_internal(TenantId(*tenant_id), key, value, ttl_ms, false, false)?;
                }
            }
            WalOp::Del { tenant_id, key } => {
                let _ =
                    self.del_internal(TenantId(*tenant_id), std::slice::from_ref(key), false)?;
            }
            WalOp::FlushTenant { tenant_id } => {
                let _ = self.flush_tenant_internal(TenantId(*tenant_id), false)?;
            }
        }
        self.replica_offset.store(event.seq, Ordering::SeqCst);
        Ok(())
    }

    #[inline]
    pub(crate) fn shard_index(&self, tenant: TenantId, key: &str) -> usize {
        let mut hasher = self.hasher_builder.build_hasher();
        tenant.hash(&mut hasher);
        key.hash(&mut hasher);
        let h = hasher.finish() as usize;
        let len = self.shards.len();
        if len.is_power_of_two() {
            h & (len - 1)
        } else {
            h % len
        }
    }

    pub(crate) fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub(crate) fn next_tick(&self) -> u64 {
        self.clock_tick.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn tenant_rt(&self, tenant: TenantId) -> Result<&TenantRuntime, CoreError> {
        self.tenants
            .get(&tenant)
            .ok_or_else(|| CoreError::Unauthorized("unknown tenant".to_string()))
    }

    pub fn set(
        &self,
        tenant: TenantId,
        key: &str,
        value: &[u8],
        ttl_ms: Option<u64>,
        nx: bool,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.set_internal(tenant, key, value, ttl_ms, nx, true)
    }

    fn set_internal(
        &self,
        tenant: TenantId,
        key: &str,
        value: &[u8],
        ttl_ms: Option<u64>,
        nx: bool,
        record_wal: bool,
    ) -> Result<bool, CoreError> {
        if record_wal {
            self.auth.check_rate_limit(tenant)?;
        }
        let rt = self.tenant_rt(tenant)?;
        let ops = rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let fast_single = self.security_mode() == crate::security::SecurityMode::FastSingle;
        if !fast_single && (ops & 15) == 0 {
            rt.hot_keys.record_size(key, value.len());
        }

        let compact = CompactValue::from_bytes(value);
        let new_ram = key.len() + compact.ram_bytes() + std::mem::size_of::<Entry>();
        let now = if ttl_ms.is_some() || nx {
            Self::now_ms()
        } else {
            0
        };
        let expires_at_ms = ttl_ms.map(|ms| now.saturating_add(ms));
        let tick = self.next_tick();

        let idx = self.shard_index(tenant, key);
        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;

        let key_ref = KeyRef(tenant, key);
        let is_new_key = if let Some(existing) = shard.entries.get_mut(&key_ref) {
            if nx && !is_expired(existing.expires_at_ms, now) {
                return Ok(false);
            }
            sub_saturating(&rt.ram_bytes, existing.ram_bytes);
            existing.value = compact;
            existing.expires_at_ms = expires_at_ms;
            existing.last_access_tick = tick;
            existing.ram_bytes = new_ram;
            existing.freq.store(0, Ordering::Relaxed);
            false
        } else {
            shard.entries.insert(
                (tenant, Box::<str>::from(key)),
                Entry {
                    value: compact,
                    expires_at_ms,
                    last_access_tick: tick,
                    ram_bytes: new_ram,
                    freq: AtomicU8::new(0),
                },
            );
            rt.keys.fetch_add(1, Ordering::Relaxed);
            true
        };
        let current_ram = rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed) + new_ram;
        drop(shard);

        if is_new_key {
            if let Ok(mut ev) = rt.eviction.lock() {
                ev.on_insert(Box::<str>::from(key));
            }
        }
        if (ops & 3) == 0 {
            if let Ok(mut sk) = rt.sketch.try_lock() {
                sk.increment(key);
            }
        }
        if let Some(exp) = expires_at_ms {
            if let Ok(mut tb) = rt.ttl_buckets.lock() {
                tb.track(Box::<str>::from(key), exp);
            }
        }

        if record_wal && (!fast_single || self.wal.is_some()) {
            let op = WalOp::Set {
                tenant_id: tenant.0,
                key: key.to_string(),
                value: value.to_vec(),
                expires_at_ms,
            };
            if let Some(wal) = &self.wal {
                wal.append_with_key(&op, self.tenant_encryption_key(tenant.0))?;
            }
            self.repl_log.append(op);
        }

        // Soft watermark 80%: transparently spill cold entries for THIS tenant only to WarmDiskSlab
        let soft_watermark = (rt.ram_limit_bytes / 10).saturating_mul(8);
        if rt.ram_limit_bytes > 0 && current_ram > soft_watermark {
            self.spill_cold_entries(tenant, rt, soft_watermark)?;
        }

        Ok(true)
    }

    /// Zero-allocation hot-path `GET` directly invoking `on_hit(&[u8])` while holding the shard
    /// read lock for inline/raw values (0 `Box<str>` alloc, 0 `Vec<u8>` alloc, 0 clock syscall
    /// when `expires_at_ms == None`).
    pub fn get_with<R, F>(
        &self,
        tenant: TenantId,
        key: &str,
        on_hit: F,
    ) -> Result<Option<R>, CoreError>
    where
        F: FnOnce(&[u8]) -> R,
    {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let ops = rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let fast_single = self.security_mode() == crate::security::SecurityMode::FastSingle;
        if !fast_single && (ops & 15) == 0 {
            rt.hot_keys.record_access(key);
        }
        let idx = self.shard_index(tenant, key);
        let key_ref = KeyRef(tenant, key);

        // Fast read path: 0 heap allocations on inline/raw hits, 0 clock syscall when no TTL
        {
            let shard = self.shards[idx]
                .read()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            if let Some(entry) = shard.entries.get(&key_ref) {
                let expired = match entry.expires_at_ms {
                    Some(exp) => exp <= Self::now_ms(),
                    None => false,
                };
                if !expired && !entry.value.is_warm_disk() {
                    let cur = entry.freq.load(Ordering::Relaxed);
                    if cur < 3 {
                        entry.freq.store(cur + 1, Ordering::Relaxed);
                    }
                    if !fast_single && (ops & 7) == 0 {
                        if let Ok(mut sk) = rt.sketch.try_lock() {
                            sk.increment(key);
                        }
                    }
                    if let Some(slice) = entry.value.as_raw_slice() {
                        return Ok(Some(on_hit(slice)));
                    }
                    let owned = entry.value.to_bytes()?;
                    return Ok(Some(on_hit(&owned)));
                }
            } else {
                return Ok(None);
            }
        }

        // Write path for lazy expiration or warm-disk promote-on-read
        let now = Self::now_ms();
        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let (is_exp, disk_ptr) = match shard.entries.get(&key_ref) {
            None => return Ok(None),
            Some(entry) => {
                if is_expired(entry.expires_at_ms, now) {
                    (true, None)
                } else if let CompactValue::WarmDisk(ptr) = &entry.value {
                    (false, Some(ptr.clone()))
                } else if let Some(slice) = entry.value.as_raw_slice() {
                    return Ok(Some(on_hit(slice)));
                } else {
                    let owned = entry.value.to_bytes()?;
                    return Ok(Some(on_hit(&owned)));
                }
            }
        };

        if is_exp {
            if let Some(removed) = shard.entries.remove(&key_ref) {
                sub_saturating(&rt.ram_bytes, removed.ram_bytes);
                sub_saturating(&rt.keys, 1);
            }
            return Ok(None);
        }

        if let Some(ptr) = disk_ptr {
            let bytes = rt.slab.read(&ptr)?;
            let promoted = CompactValue::from_bytes(&bytes);
            let promoted_ram = key.len() + promoted.ram_bytes() + std::mem::size_of::<Entry>();
            if let Some(entry) = shard.entries.get_mut(&key_ref) {
                let old_ram = entry.ram_bytes;
                entry.value = promoted;
                entry.ram_bytes = promoted_ram;
                entry.last_access_tick = self.next_tick();
                sub_saturating(&rt.ram_bytes, old_ram);
                rt.ram_bytes.fetch_add(promoted_ram, Ordering::Relaxed);
                rt.promoted_keys.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(Some(on_hit(&bytes)));
        }

        Ok(None)
    }

    pub fn get(&self, tenant: TenantId, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        self.get_with(tenant, key, |slice| slice.to_vec())
    }

    pub fn del(&self, tenant: TenantId, keys: &[String]) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.del_internal(tenant, keys, true)
    }

    fn del_internal(
        &self,
        tenant: TenantId,
        keys: &[String],
        record_wal: bool,
    ) -> Result<u64, CoreError> {
        if record_wal {
            self.auth.check_rate_limit(tenant)?;
        }
        let rt = self.tenant_rt(tenant)?;
        let mut deleted = 0u64;

        for key in keys {
            let idx = self.shard_index(tenant, key);
            let mut shard = self.shards[idx]
                .write()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            let lookup = (tenant, Box::<str>::from(key.as_str()));
            if let Some(removed) = shard.entries.remove(&lookup) {
                sub_saturating(&rt.ram_bytes, removed.ram_bytes);
                sub_saturating(&rt.keys, 1);
                deleted += 1;
                drop(shard);
                if record_wal {
                    let op = WalOp::Del {
                        tenant_id: tenant.0,
                        key: key.clone(),
                    };
                    if let Some(wal) = &self.wal {
                        wal.append_with_key(&op, self.tenant_encryption_key(tenant.0))?;
                    }
                    self.repl_log.append(op);
                }
            }
        }

        Ok(deleted)
    }

    pub fn exists(&self, tenant: TenantId, key: &str) -> Result<bool, CoreError> {
        Ok(self.get(tenant, key)?.is_some())
    }

    pub fn expire(&self, tenant: TenantId, key: &str, ttl_ms: u64) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        if let Some(entry) = shard.entries.get_mut(&lookup) {
            if !is_expired(entry.expires_at_ms, Self::now_ms()) {
                entry.expires_at_ms = Some(Self::now_ms().saturating_add(ttl_ms));
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn ttl_seconds(&self, tenant: TenantId, key: &str) -> Result<i64, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let now = Self::now_ms();
        match shard.entries.get(&lookup) {
            None => Ok(-2),
            Some(entry) => match entry.expires_at_ms {
                None => Ok(-1),
                Some(exp) if exp <= now => Ok(-2),
                Some(exp) => Ok(((exp - now) / 1000) as i64),
            },
        }
    }

    pub fn incr(&self, tenant: TenantId, key: &str, by: i64) -> Result<i64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let idx = self.shard_index(tenant, key);
        let now = Self::now_ms();
        let tick = self.next_tick();

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));

        let current: i64 = match shard.entries.get(&lookup) {
            Some(entry) if !is_expired(entry.expires_at_ms, now) => {
                let bytes = match &entry.value {
                    CompactValue::WarmDisk(ptr) => rt.slab.read(ptr)?,
                    other => other.to_bytes()?,
                };
                std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or(CoreError::NotInteger)?
            }
            _ => 0,
        };

        let next = current.saturating_add(by);
        let next_bytes = next.to_string().into_bytes();
        let compact = CompactValue::from_bytes(&next_bytes);
        let new_ram = key.len() + compact.ram_bytes() + std::mem::size_of::<Entry>();

        let existing_ttl = shard.entries.get(&lookup).and_then(|e| {
            if is_expired(e.expires_at_ms, now) {
                None
            } else {
                e.expires_at_ms
            }
        });

        if let Some(old) = shard.entries.insert(
            lookup,
            Entry {
                value: compact,
                expires_at_ms: existing_ttl,
                last_access_tick: tick,
                ram_bytes: new_ram,
                freq: AtomicU8::new(0),
            },
        ) {
            sub_saturating(&rt.ram_bytes, old.ram_bytes);
        } else {
            rt.keys.fetch_add(1, Ordering::Relaxed);
        }
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);

        Ok(next)
    }

    pub fn mget(
        &self,
        tenant: TenantId,
        keys: &[String],
    ) -> Result<Vec<Option<Vec<u8>>>, CoreError> {
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            out.push(self.get(tenant, k)?);
        }
        Ok(out)
    }

    pub fn hset(
        &self,
        tenant: TenantId,
        key: &str,
        field: &str,
        value: &[u8],
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let idx = self.shard_index(tenant, key);
        let now = Self::now_ms();
        let tick = self.next_tick();

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));

        let entry = shard.entries.entry(lookup).or_insert_with(|| {
            rt.keys.fetch_add(1, Ordering::Relaxed);
            Entry {
                value: CompactValue::Hash(HashMap::new()),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        if is_expired(entry.expires_at_ms, now) {
            entry.value = CompactValue::Hash(HashMap::new());
            entry.expires_at_ms = None;
        }

        let old_ram = entry.ram_bytes;
        let is_new = match &mut entry.value {
            CompactValue::Hash(map) => map
                .insert(Box::<str>::from(field), CompactValue::from_bytes(value))
                .is_none(),
            _ => return Err(CoreError::WrongType { expected: "hash" }),
        };

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);

        Ok(if is_new { 1 } else { 0 })
    }

    pub fn hget(
        &self,
        tenant: TenantId,
        key: &str,
        field: &str,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        if rt.has_hash_field_ttls.load(Ordering::Relaxed) {
            if let Ok(ttls) = rt.hash_field_ttls.read() {
                if let Some(&exp) = ttls.get(&(Box::<str>::from(key), Box::<str>::from(field))) {
                    if exp <= Self::now_ms() {
                        return Ok(None);
                    }
                }
            }
        }
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let key_ref = KeyRef(tenant, key);
        let Some(entry) = shard.entries.get(&key_ref) else {
            return Ok(None);
        };
        if entry.expires_at_ms.is_some() && is_expired(entry.expires_at_ms, Self::now_ms()) {
            return Ok(None);
        }
        match &entry.value {
            CompactValue::Hash(map) => match map.get(field) {
                Some(v) => Ok(Some(v.to_bytes()?)),
                None => Ok(None),
            },
            _ => Err(CoreError::WrongType { expected: "hash" }),
        }
    }

    /// Redis 8 / Valkey 9 `HEXPIRE key seconds FIELDS field [field ...]`:
    /// Returns per-field status codes (`1` = TTL set, `-2` = field/key missing).
    pub fn hexpire(
        &self,
        tenant: TenantId,
        key: &str,
        ttl_secs: u64,
        fields: &[String],
    ) -> Result<Vec<i64>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let now = Self::now_ms();
        let exp = now.saturating_add(ttl_secs.saturating_mul(1000));
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let key_ref = KeyRef(tenant, key);
        let Some(entry) = shard.entries.get(&key_ref) else {
            return Ok(vec![-2; fields.len()]);
        };
        if is_expired(entry.expires_at_ms, now) {
            return Ok(vec![-2; fields.len()]);
        }
        let CompactValue::Hash(map) = &entry.value else {
            return Err(CoreError::WrongType { expected: "hash" });
        };

        let mut results = Vec::with_capacity(fields.len());
        let mut ttls = rt
            .hash_field_ttls
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_field_ttls lock poisoned")))?;
        for f in fields {
            if map.contains_key(f.as_str()) {
                ttls.insert((Box::<str>::from(key), Box::<str>::from(f.as_str())), exp);
                rt.has_hash_field_ttls.store(true, Ordering::Relaxed);
                results.push(1);
            } else {
                results.push(-2);
            }
        }
        Ok(results)
    }

    /// Redis 8 / Valkey 9 `HTTL key FIELDS field [field ...]`:
    /// Returns remaining TTL in seconds (`-1` = no field TTL, `-2` = missing/expired).
    pub fn httl(
        &self,
        tenant: TenantId,
        key: &str,
        fields: &[String],
    ) -> Result<Vec<i64>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let now = Self::now_ms();
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let key_ref = KeyRef(tenant, key);
        let Some(entry) = shard.entries.get(&key_ref) else {
            return Ok(vec![-2; fields.len()]);
        };
        if is_expired(entry.expires_at_ms, now) {
            return Ok(vec![-2; fields.len()]);
        }
        let CompactValue::Hash(map) = &entry.value else {
            return Err(CoreError::WrongType { expected: "hash" });
        };
        let ttls = rt
            .hash_field_ttls
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_field_ttls lock poisoned")))?;
        let mut results = Vec::with_capacity(fields.len());
        for f in fields {
            if !map.contains_key(f.as_str()) {
                results.push(-2);
                continue;
            }
            match ttls.get(&(Box::<str>::from(key), Box::<str>::from(f.as_str()))) {
                Some(&exp) if exp <= now => results.push(-2),
                Some(&exp) => results.push(((exp - now) / 1000) as i64),
                None => results.push(-1),
            }
        }
        Ok(results)
    }

    /// Redis 8 `HSETEX key EX seconds field value [field value ...]`:
    /// Atomically sets hash fields and attaches a per-field expiration.
    pub fn hsetex(
        &self,
        tenant: TenantId,
        key: &str,
        ttl_secs: u64,
        pairs: &[(String, Vec<u8>)],
    ) -> Result<u64, CoreError> {
        let mut added = 0u64;
        let mut field_names = Vec::with_capacity(pairs.len());
        for (f, v) in pairs {
            added += self.hset(tenant, key, f, v)?;
            field_names.push(f.clone());
        }
        let _ = self.hexpire(tenant, key, ttl_secs, &field_names)?;
        Ok(added)
    }

    /// Redis 8 `HGETEX key [EX seconds | PERSIST] FIELDS field [field ...]`:
    /// Reads field values and optionally updates or removes their field TTL atomically.
    pub fn hgetex(
        &self,
        tenant: TenantId,
        key: &str,
        ttl_secs: Option<u64>,
        persist: bool,
        fields: &[String],
    ) -> Result<Vec<Option<Vec<u8>>>, CoreError> {
        let mut out = Vec::with_capacity(fields.len());
        for f in fields {
            out.push(self.hget(tenant, key, f)?);
        }
        if let Some(secs) = ttl_secs {
            let _ = self.hexpire(tenant, key, secs, fields)?;
        } else if persist {
            let rt = self.tenant_rt(tenant)?;
            if let Ok(mut ttls) = rt.hash_field_ttls.write() {
                for f in fields {
                    ttls.remove(&(Box::<str>::from(key), Box::<str>::from(f.as_str())));
                }
            }
        }
        Ok(out)
    }

    /// Redis 8 `HGETDEL key FIELDS field [field ...]`:
    /// Atomically reads and deletes the requested hash fields (one-time OTP / token consumption).
    pub fn hgetdel(
        &self,
        tenant: TenantId,
        key: &str,
        fields: &[String],
    ) -> Result<Vec<Option<Vec<u8>>>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let now = Self::now_ms();
        let idx = self.shard_index(tenant, key);
        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let key_ref = KeyRef(tenant, key);
        let Some(entry) = shard.entries.get_mut(&key_ref) else {
            return Ok(vec![None; fields.len()]);
        };
        if is_expired(entry.expires_at_ms, now) {
            return Ok(vec![None; fields.len()]);
        }
        let old_ram = entry.ram_bytes;
        let CompactValue::Hash(map) = &mut entry.value else {
            return Err(CoreError::WrongType { expected: "hash" });
        };
        let mut ttls = rt
            .hash_field_ttls
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_field_ttls lock poisoned")))?;
        let mut out = Vec::with_capacity(fields.len());
        for f in fields {
            let expired = ttls
                .remove(&(Box::<str>::from(key), Box::<str>::from(f.as_str())))
                .is_some_and(|exp| exp <= now);
            match map.remove(f.as_str()) {
                Some(v) if !expired => out.push(Some(v.to_bytes()?)),
                _ => out.push(None),
            }
        }
        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        Ok(out)
    }

    /// Redis-compatible `MEMORY USAGE <key>`: returns exact RAM bytes occupied by `key`.
    pub fn memory_usage(&self, tenant: TenantId, key: &str) -> Result<Option<usize>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let key_ref = KeyRef(tenant, key);
        let Some(entry) = shard.entries.get(&key_ref) else {
            return Ok(None);
        };
        if entry.expires_at_ms.is_some() && is_expired(entry.expires_at_ms, Self::now_ms()) {
            return Ok(None);
        }
        Ok(Some(entry.ram_bytes))
    }

    pub fn lock_acquire(
        &self,
        tenant: TenantId,
        resource: &str,
        owner: &str,
        ttl_ms: u64,
    ) -> Result<crate::locks::LockAcquireResult, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .locks
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("locks store poisoned")))?;
        Ok(store.acquire(resource, owner, ttl_ms, Self::now_ms()))
    }

    pub fn lock_renew(
        &self,
        tenant: TenantId,
        resource: &str,
        owner: &str,
        ttl_ms: u64,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .locks
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("locks store poisoned")))?;
        Ok(store.renew(resource, owner, ttl_ms, Self::now_ms()))
    }

    pub fn lock_release(
        &self,
        tenant: TenantId,
        resource: &str,
        owner: &str,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .locks
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("locks store poisoned")))?;
        Ok(store.release(resource, owner, Self::now_ms()))
    }

    pub fn lock_info(
        &self,
        tenant: TenantId,
        resource: &str,
    ) -> Result<Option<crate::locks::LockInfo>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .locks
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("locks store poisoned")))?;
        Ok(store.info(resource, Self::now_ms()))
    }

    pub fn slowlog_record(&self, tenant: TenantId, duration_us: u64, command: &str) {
        if let Ok(rt) = self.tenant_rt(tenant) {
            if let Ok(mut sl) = rt.slowlog.lock() {
                sl.maybe_record(duration_us, command, Self::now_ms() / 1000);
            }
        }
    }

    pub fn slowlog_get(
        &self,
        tenant: TenantId,
        count: usize,
    ) -> Result<Vec<crate::slowlog::SlowLogEntry>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let sl = rt
            .slowlog
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("slowlog lock poisoned")))?;
        Ok(sl.get(count))
    }

    pub fn slowlog_len(&self, tenant: TenantId) -> Result<usize, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let sl = rt
            .slowlog
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("slowlog lock poisoned")))?;
        Ok(sl.len())
    }

    pub fn slowlog_reset(&self, tenant: TenantId) -> Result<(), CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let mut sl = rt
            .slowlog
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("slowlog lock poisoned")))?;
        sl.reset();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mem_add(
        &self,
        tenant: TenantId,
        agent_id: &str,
        kind: &str,
        content: String,
        tags: Vec<String>,
        raw_vec: Option<&[f32]>,
        ttl_secs: Option<u64>,
    ) -> Result<String, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .agent_memory
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("agent_memory lock poisoned")))?;
        store.add(
            agent_id,
            kind,
            content,
            tags,
            raw_vec,
            ttl_secs,
            Self::now_ms(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mem_recall(
        &self,
        tenant: TenantId,
        agent_id: &str,
        query: &str,
        limit: usize,
        kind_filter: Option<&str>,
        tag_filter: Option<&str>,
    ) -> Result<Vec<crate::agent_memory::MemoryView>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .agent_memory
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("agent_memory lock poisoned")))?;
        store.recall(
            agent_id,
            query,
            limit,
            kind_filter,
            tag_filter,
            Self::now_ms(),
        )
    }

    pub fn mem_supersede(
        &self,
        tenant: TenantId,
        agent_id: &str,
        old_id: &str,
        new_content: String,
        raw_vec: Option<&[f32]>,
    ) -> Result<String, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .agent_memory
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("agent_memory lock poisoned")))?;
        store.supersede(agent_id, old_id, new_content, raw_vec, Self::now_ms())
    }

    pub fn mem_timeline(
        &self,
        tenant: TenantId,
        agent_id: &str,
        limit: usize,
        include_superseded: bool,
    ) -> Result<Vec<crate::agent_memory::MemoryView>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .agent_memory
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("agent_memory lock poisoned")))?;
        Ok(store.timeline(agent_id, limit, include_superseded, Self::now_ms()))
    }

    pub fn mem_forget(
        &self,
        tenant: TenantId,
        agent_id: &str,
        mem_id: &str,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .agent_memory
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("agent_memory lock poisoned")))?;
        Ok(store.forget(agent_id, mem_id))
    }

    pub fn path_set(
        &self,
        tenant: TenantId,
        ns: &str,
        path: &str,
        value: Vec<u8>,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .path_hash
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("path_hash lock poisoned")))?;
        store.set(ns, path, value)
    }

    pub fn path_match(
        &self,
        tenant: TenantId,
        ns: &str,
        query_path: &str,
    ) -> Result<Option<(String, Vec<u8>)>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .path_hash
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("path_hash lock poisoned")))?;
        Ok(store.longest_match(ns, query_path))
    }

    pub fn path_prefix(
        &self,
        tenant: TenantId,
        ns: &str,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .path_hash
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("path_hash lock poisoned")))?;
        Ok(store.prefix_search(ns, prefix, limit))
    }

    pub fn path_del(&self, tenant: TenantId, ns: &str, path: &str) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .path_hash
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("path_hash lock poisoned")))?;
        Ok(store.del(ns, path))
    }

    pub fn ring_add(
        &self,
        tenant: TenantId,
        ring_name: &str,
        node_id: &str,
        weight: u32,
        vnodes: u32,
        zone: Option<String>,
    ) -> Result<u32, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .hash_rings
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_rings lock poisoned")))?;
        Ok(store.add_node(tenant, ring_name, node_id, weight, vnodes, zone))
    }

    pub fn ring_remove(
        &self,
        tenant: TenantId,
        ring_name: &str,
        node_id: &str,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .hash_rings
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_rings lock poisoned")))?;
        Ok(store.remove_node(tenant, ring_name, node_id))
    }

    pub fn ring_route(
        &self,
        tenant: TenantId,
        ring_name: &str,
        key: &str,
        replicas: usize,
        algo: crate::hash_ring::RingAlgorithm,
        rack_aware: bool,
    ) -> Result<Vec<String>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .hash_rings
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_rings lock poisoned")))?;
        Ok(store.route(tenant, ring_name, key, replicas, algo, rack_aware))
    }

    pub fn ring_nodes(
        &self,
        tenant: TenantId,
        ring_name: &str,
    ) -> Result<Vec<crate::hash_ring::RingNodeInfo>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .hash_rings
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("hash_rings lock poisoned")))?;
        Ok(store.nodes(tenant, ring_name))
    }

    pub fn hgetall(
        &self,
        tenant: TenantId,
        key: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get(&lookup) else {
            return Ok(Vec::new());
        };
        if is_expired(entry.expires_at_ms, Self::now_ms()) {
            return Ok(Vec::new());
        }
        match &entry.value {
            CompactValue::Hash(map) => {
                let mut out = Vec::with_capacity(map.len());
                for (k, v) in map {
                    out.push((k.to_string(), v.to_bytes()?));
                }
                Ok(out)
            }
            _ => Err(CoreError::WrongType { expected: "hash" }),
        }
    }

    pub fn hincrby(
        &self,
        tenant: TenantId,
        key: &str,
        field: &str,
        by: i64,
    ) -> Result<i64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let idx = self.shard_index(tenant, key);
        let now = Self::now_ms();
        let tick = self.next_tick();

        let mut shard = self.shards[idx]
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));

        let entry = shard.entries.entry(lookup).or_insert_with(|| {
            rt.keys.fetch_add(1, Ordering::Relaxed);
            Entry {
                value: CompactValue::Hash(HashMap::new()),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        if is_expired(entry.expires_at_ms, now) {
            entry.value = CompactValue::Hash(HashMap::new());
            entry.expires_at_ms = None;
        }

        let old_ram = entry.ram_bytes;
        let next = match &mut entry.value {
            CompactValue::Hash(map) => {
                let cur: i64 = match map.get(field) {
                    Some(v) => {
                        let b = v.to_bytes()?;
                        std::str::from_utf8(&b)
                            .ok()
                            .and_then(|s| s.parse::<i64>().ok())
                            .ok_or(CoreError::NotInteger)?
                    }
                    None => 0,
                };
                let updated = cur.saturating_add(by);
                map.insert(
                    Box::<str>::from(field),
                    CompactValue::from_bytes(updated.to_string().as_bytes()),
                );
                updated
            }
            _ => return Err(CoreError::WrongType { expected: "hash" }),
        };

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);

        Ok(next)
    }

    /// Tenant-isolated FLUSHDB: physically cannot touch any other tenant's keys.
    pub fn flush_tenant(&self, tenant: TenantId) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.flush_tenant_internal(tenant, true)
    }

    fn flush_tenant_internal(&self, tenant: TenantId, record_wal: bool) -> Result<u64, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let mut removed = 0u64;

        for shard_lock in &self.shards {
            let mut shard = shard_lock
                .write()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            let before = shard.entries.len();
            shard.entries.retain(|(t, _), _| *t != tenant);
            removed += (before - shard.entries.len()) as u64;
        }

        rt.ram_bytes.store(0, Ordering::Relaxed);
        rt.keys.store(0, Ordering::Relaxed);
        if let Ok(mut ev) = rt.eviction.lock() {
            ev.clear();
        }
        if let Ok(mut tb) = rt.ttl_buckets.lock() {
            tb.clear();
        }
        if let Ok(mut docs) = rt.docs.write() {
            docs.clear();
        }
        if let Ok(mut vecs) = rt.vectors.write() {
            vecs.clear();
        }
        if let Ok(mut rl) = rt.rate_limiter.lock() {
            rl.clear();
        }
        if let Ok(mut q) = rt.queues.lock() {
            q.clear();
        }

        if record_wal {
            let op = WalOp::FlushTenant {
                tenant_id: tenant.0,
            };
            if let Some(wal) = &self.wal {
                wal.append_with_key(&op, self.tenant_encryption_key(tenant.0))?;
            }
            self.repl_log.append(op);
        }

        Ok(removed)
    }

    pub fn queue_wpush(
        &self,
        tenant: TenantId,
        pool: &str,
        worker_lane: &str,
        payload: Vec<u8>,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .ws_queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("ws_queue lock poisoned")))?;
        q.wpush(pool, worker_lane, payload)
    }

    pub fn queue_steal(
        &self,
        tenant: TenantId,
        pool: &str,
        worker_lane: &str,
        visibility_timeout_ms: u64,
    ) -> Result<Option<StealOutcome>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .ws_queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("ws_queue lock poisoned")))?;
        Ok(q.steal(pool, worker_lane, visibility_timeout_ms))
    }

    pub fn queue_wack(&self, tenant: TenantId, pool: &str, job_id: u64) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .ws_queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("ws_queue lock poisoned")))?;
        Ok(q.wack(pool, job_id))
    }

    pub fn queue_wstats(&self, tenant: TenantId, pool: &str) -> Result<String, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let q = rt
            .ws_queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("ws_queue lock poisoned")))?;
        Ok(q.wstats_json(pool))
    }

    /// Scans matching keys across all shards in parallel using the pure-Rust Work-Stealing CPU Pool.
    /// Dynamically balances skewed shard distributions without a central work queue lock.
    pub fn scan_prefix_work_stealing(
        &self,
        tenant: TenantId,
        prefix: &str,
        limit: usize,
    ) -> Result<(Vec<String>, WorkStealingStats), CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let shard_indices: Vec<usize> = (0..self.shards.len()).collect();
        let pool = WorkStealingPool::auto();
        let now = Self::now_ms();
        let (per_shard, stats) = pool.execute_all(shard_indices, |idx| {
            let mut matched = Vec::new();
            if let Ok(shard) = self.shards[idx].read() {
                for ((tid, key), entry) in shard.entries.iter() {
                    let expired = entry.expires_at_ms.is_some_and(|exp| exp <= now);
                    if *tid == tenant && !expired && key.starts_with(prefix) {
                        matched.push(key.to_string());
                    }
                }
            }
            matched
        });
        let mut out = Vec::new();
        for mut v in per_shard {
            out.append(&mut v);
            if out.len() >= limit {
                out.truncate(limit);
                break;
            }
        }
        Ok((out, stats))
    }

    pub fn queue_push(
        &self,
        tenant: TenantId,
        queue: &str,
        payload: Vec<u8>,
        delay_ms: u64,
        max_retries: u32,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("queue lock poisoned")))?;
        q.push(queue, payload, delay_ms, max_retries)
    }

    pub fn queue_pop(
        &self,
        tenant: TenantId,
        queue: &str,
        visibility_timeout_ms: u64,
    ) -> Result<Option<QueueJob>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("queue lock poisoned")))?;
        Ok(q.pop(queue, visibility_timeout_ms))
    }

    pub fn queue_ack(&self, tenant: TenantId, queue: &str, job_id: u64) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("queue lock poisoned")))?;
        Ok(q.ack(queue, job_id))
    }

    pub fn queue_nack(
        &self,
        tenant: TenantId,
        queue: &str,
        job_id: u64,
    ) -> Result<Option<&'static str>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut q = rt
            .queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("queue lock poisoned")))?;
        Ok(q.nack(queue, job_id))
    }

    pub fn queue_info(
        &self,
        tenant: TenantId,
        queue: &str,
    ) -> Result<(usize, usize, usize, usize), CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let q = rt
            .queues
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("queue lock poisoned")))?;
        Ok(q.info(queue))
    }

    pub fn memory_stats(&self, tenant: TenantId) -> Result<TenantMemoryStats, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        Ok(TenantMemoryStats {
            ram_bytes: rt.ram_bytes.load(Ordering::Relaxed),
            disk_bytes: rt.disk_bytes.load(Ordering::Relaxed),
            ram_limit_bytes: rt.ram_limit_bytes,
            disk_limit_bytes: rt.disk_limit_bytes,
            keys: rt.keys.load(Ordering::Relaxed),
            spilled_keys: rt.spilled_keys.load(Ordering::Relaxed),
            promoted_keys: rt.promoted_keys.load(Ordering::Relaxed),
        })
    }

    pub fn info(&self, tenant: TenantId) -> Result<String, CoreError> {
        let stats = self.memory_stats(tenant)?;
        Ok(format!(
            "# QorKV\r\nengine:qorkv-rust\r\nshards:{}\r\ntenant_id:{}\r\nkeys:{}\r\nused_ram_bytes:{}\r\nram_limit_bytes:{}\r\nused_disk_bytes:{}\r\nspilled_keys:{}\r\npromoted_keys:{}\r\n",
            self.shards.len(),
            tenant.0,
            stats.keys,
            stats.ram_bytes,
            stats.ram_limit_bytes,
            stats.disk_bytes,
            stats.spilled_keys,
            stats.promoted_keys
        ))
    }

    /// S3-FIFO (SOSP 2023) O(1) cold-victim spill selector:
    /// Quickly demotes one-hit wonders from Small queue to WarmDiskSlab while protecting hot keys in Main.
    fn spill_cold_entries(
        &self,
        tenant: TenantId,
        rt: &TenantRuntime,
        target_ram: usize,
    ) -> Result<(), CoreError> {
        let now = Self::now_ms();
        let mut spilled_this_pass = 0usize;

        while rt.ram_bytes.load(Ordering::Relaxed) > target_ram && spilled_this_pass < 64 {
            let victim = {
                let Ok(mut ev) = rt.eviction.lock() else {
                    break;
                };
                ev.select_victim(|k, is_small| {
                    let idx = self.shard_index(tenant, k);
                    let shard = self.shards[idx].read().ok()?;
                    let entry = shard.entries.get(&(tenant, Box::<str>::from(k)))?;
                    if is_expired(entry.expires_at_ms, now)
                        || !matches!(
                            entry.value,
                            CompactValue::Raw(_) | CompactValue::Compressed { .. }
                        )
                    {
                        return None;
                    }
                    let mut cur = entry.freq.load(Ordering::Relaxed);
                    if cur == 0 {
                        // Consult W-TinyLFU sketch to protect historically hot keys from premature spill
                        if let Ok(sk) = rt.sketch.try_lock() {
                            if sk.estimate(k) >= 4 {
                                cur = 1;
                            }
                        }
                    }
                    if is_small {
                        entry.freq.store(0, Ordering::Relaxed);
                    } else if cur > 0 {
                        entry.freq.store(cur - 1, Ordering::Relaxed);
                    }
                    Some(cur)
                })
            };

            let Some(k) = victim else {
                break;
            };

            let idx = self.shard_index(tenant, &k);
            let mut shard = self.shards[idx]
                .write()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            let lookup = (tenant, k.clone());
            if let Some(entry) = shard.entries.get_mut(&lookup) {
                let (payload, orig_len, compressed) = match &entry.value {
                    CompactValue::Raw(b) => (b.as_ref(), b.len() as u32, false),
                    CompactValue::Compressed { data, orig_len } => (data.as_ref(), *orig_len, true),
                    _ => continue,
                };

                let cur_disk = rt.disk_bytes.load(Ordering::Relaxed);
                if rt.disk_limit_bytes > 0 && cur_disk + payload.len() > rt.disk_limit_bytes {
                    continue;
                }

                let ptr = rt.slab.write(payload, orig_len, compressed)?;
                let disk_written = ptr.len as usize;
                let old_ram = entry.ram_bytes;
                entry.value = CompactValue::WarmDisk(ptr);
                entry.ram_bytes = k.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
                sub_saturating(&rt.ram_bytes, old_ram);
                rt.ram_bytes.fetch_add(entry.ram_bytes, Ordering::Relaxed);
                rt.disk_bytes.fetch_add(disk_written, Ordering::Relaxed);
                rt.spilled_keys.fetch_add(1, Ordering::Relaxed);
                spilled_this_pass += 1;
            }
        }
        Ok(())
    }
}

fn is_expired(expires_at_ms: Option<u64>, now_ms: u64) -> bool {
    matches!(expires_at_ms, Some(exp) if exp <= now_ms)
}

#[allow(deprecated)]
pub(crate) fn sub_saturating(atom: &AtomicUsize, val: usize) {
    let _ = atom.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_sub(val))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;

    fn test_engine(ram_limit_a: usize, encrypt_a: bool) -> (QorkvEngine, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let engine = QorkvEngine::new(EngineConfig {
            shards: 16,
            disk_dir: dir.path().to_path_buf(),
            enable_wal: false,
            tenants: vec![
                TenantConfig {
                    id: 1,
                    name: "tenant_a".to_string(),
                    token: "secret-token-demo1".to_string(),
                    ram_limit_bytes: ram_limit_a,
                    disk_limit_bytes: 64 * 1024 * 1024,
                    max_qps: 100_000,
                    encrypt_at_rest: encrypt_a,
                    encryption_key_hex: if encrypt_a {
                        Some("11".repeat(32))
                    } else {
                        None
                    },
                    users: vec![],
                },
                TenantConfig {
                    id: 2,
                    name: "tenant_b".to_string(),
                    token: "secret-token-demo2".to_string(),
                    ram_limit_bytes: 16 * 1024 * 1024,
                    disk_limit_bytes: 64 * 1024 * 1024,
                    max_qps: 100_000,
                    encrypt_at_rest: false,
                    encryption_key_hex: None,
                    users: vec![],
                },
            ],
        })
        .unwrap();
        (engine, dir)
    }

    #[test]
    fn zero_trust_auth_and_tenant_isolation() {
        let (engine, _dir) = test_engine(16 * 1024 * 1024, false);

        assert_eq!(
            engine
                .auth()
                .authenticate(Some("tenant_a"), "secret-token-demo1")
                .unwrap(),
            TenantId(1)
        );
        assert!(engine
            .auth()
            .authenticate(Some("tenant_a"), "wrong")
            .is_err());

        engine
            .set(TenantId(1), "item:42", b"199.90", None, false)
            .unwrap();
        engine
            .set(TenantId(2), "item:42", b"299.90", None, false)
            .unwrap();

        assert_eq!(
            engine.get(TenantId(1), "item:42").unwrap().unwrap(),
            b"199.90"
        );
        assert_eq!(
            engine.get(TenantId(2), "item:42").unwrap().unwrap(),
            b"299.90"
        );

        // Tenant 1 FLUSHDB must NOT affect Tenant 2
        engine.flush_tenant(TenantId(1)).unwrap();
        assert!(engine.get(TenantId(1), "item:42").unwrap().is_none());
        assert_eq!(
            engine.get(TenantId(2), "item:42").unwrap().unwrap(),
            b"299.90"
        );
    }

    #[test]
    fn hybrid_spill_to_encrypted_disk_and_promote_on_read() {
        // Tiny 4KB RAM limit on tenant 1 to trigger spill-to-disk immediately
        let (engine, _dir) = test_engine(4096, true);
        let payload = b"acme-encrypted-hybrid-catalog-item-".repeat(20);

        for i in 0..25 {
            engine
                .set(TenantId(1), &format!("item:{i}"), &payload, None, false)
                .unwrap();
        }
        engine
            .set(TenantId(2), "untouched", b"ok", None, false)
            .unwrap();

        let stats_before = engine.memory_stats(TenantId(1)).unwrap();
        assert!(
            stats_before.spilled_keys > 0,
            "expected cold keys to spill to warm disk"
        );
        assert!(stats_before.disk_bytes > 0);

        // Reading a spilled key must decrypt, return exact bytes, and promote back to RAM
        assert_eq!(engine.get(TenantId(1), "item:0").unwrap().unwrap(), payload);
        let stats_after = engine.memory_stats(TenantId(1)).unwrap();
        assert!(stats_after.promoted_keys >= 1);

        // Tenant 2 completely unaffected
        assert_eq!(
            engine.get(TenantId(2), "untouched").unwrap().unwrap(),
            b"ok"
        );
    }

    #[test]
    fn concurrent_incr_hincrby_and_set_nx_are_atomic() {
        let (engine, _dir) = test_engine(16 * 1024 * 1024, false);
        let engine = Arc::new(engine);
        let mut handles = Vec::new();
        let nx_winners = Arc::new(AtomicUsize::new(0));

        for _ in 0..8 {
            let e = Arc::clone(&engine);
            let w = Arc::clone(&nx_winners);
            handles.push(std::thread::spawn(move || {
                if e.set(TenantId(1), "lock:stock:42", b"1", Some(10_000), true)
                    .unwrap()
                {
                    w.fetch_add(1, Ordering::Relaxed);
                }
                for _ in 0..100 {
                    e.incr(TenantId(1), "counter", 1).unwrap();
                    e.hincrby(TenantId(1), "epochs", "pricing", 1).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(nx_winners.load(Ordering::Relaxed), 1);
        assert_eq!(engine.get(TenantId(1), "counter").unwrap().unwrap(), b"800");
        assert_eq!(
            engine
                .hget(TenantId(1), "epochs", "pricing")
                .unwrap()
                .unwrap(),
            b"800"
        );
    }
}
