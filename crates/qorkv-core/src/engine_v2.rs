use crate::bloom::BloomFilter;
use crate::engine::{Entry, QorkvEngine};
use crate::metrics::HotKeySnapshot;
use crate::security::TenantId;
use crate::value::CompactValue;
use crate::CoreError;
use hashbrown::HashMap;
use serde::Serialize;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Serialize)]
pub struct KeySummary {
    pub key: String,
    pub kind: &'static str,
    pub ram_bytes: usize,
    pub ttl_secs: Option<i64>,
    pub on_disk: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TenantOverview {
    pub tenant_id: u32,
    pub tenant_name: String,
    pub keys: usize,
    pub ram_bytes: usize,
    pub ram_limit_bytes: usize,
    pub disk_bytes: usize,
    pub disk_limit_bytes: usize,
    pub ops_total: u64,
    pub spilled_keys: u64,
    pub promoted_keys: u64,
    pub top_hot_keys: Vec<(String, u64)>,
    pub big_keys: Vec<(String, usize)>,
}

impl QorkvEngine {
    /// Sorted Set ZADD: adds or updates (member, score). Returns 1 if new member, 0 if updated.
    pub fn zadd(
        &self,
        tenant: TenantId,
        key: &str,
        score: f64,
        member: &str,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        if !score.is_finite() {
            return Err(CoreError::Codec("ZADD score must be finite".to_string()));
        }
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
                value: CompactValue::ZSet(HashMap::new()),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        let old_ram = entry.ram_bytes;
        let is_new = match &mut entry.value {
            CompactValue::ZSet(map) => map.insert(Box::<str>::from(member), score).is_none(),
            _ => return Err(CoreError::WrongType { expected: "zset" }),
        };

        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        crate::engine::sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);

        Ok(if is_new { 1 } else { 0 })
    }

    /// Sorted Set ZRANGE (0-based inclusive start..=stop, supports negative indices like -1).
    pub fn zrange(
        &self,
        tenant: TenantId,
        key: &str,
        start: isize,
        stop: isize,
    ) -> Result<Vec<(String, f64)>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get(&lookup) else {
            return Ok(Vec::new());
        };
        let CompactValue::ZSet(map) = &entry.value else {
            return Err(CoreError::WrongType { expected: "zset" });
        };

        let mut pairs: Vec<(String, f64)> = map.iter().map(|(m, &s)| (m.to_string(), s)).collect();
        pairs.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        let len = pairs.len() as isize;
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
        if e < 0 || s > e as usize || s >= pairs.len() {
            return Ok(Vec::new());
        }
        Ok(pairs[s..=(e as usize)].to_vec())
    }

    pub fn zscore(
        &self,
        tenant: TenantId,
        key: &str,
        member: &str,
    ) -> Result<Option<f64>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let idx = self.shard_index(tenant, key);
        let shard = self.shards[idx]
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
        let lookup = (tenant, Box::<str>::from(key));
        let Some(entry) = shard.entries.get(&lookup) else {
            return Ok(None);
        };
        match &entry.value {
            CompactValue::ZSet(map) => Ok(map.get(member).copied()),
            _ => Err(CoreError::WrongType { expected: "zset" }),
        }
    }

    pub fn zrem(&self, tenant: TenantId, key: &str, member: &str) -> Result<u64, CoreError> {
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
        let removed = match &mut entry.value {
            CompactValue::ZSet(map) => map.remove(member).is_some(),
            _ => return Err(CoreError::WrongType { expected: "zset" }),
        };
        if removed {
            let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
            entry.ram_bytes = new_ram;
            crate::engine::sub_saturating(&rt.ram_bytes, old_ram);
            rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        }
        Ok(if removed { 1 } else { 0 })
    }

    /// Built-in Bloom Filter BF.ADD (creates filter automatically with 10k capacity, 1% FP).
    pub fn bf_add(&self, tenant: TenantId, key: &str, item: &[u8]) -> Result<bool, CoreError> {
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
                value: CompactValue::Bloom(Box::new(BloomFilter::with_capacity(10_000, 0.01))),
                expires_at_ms: None,
                last_access_tick: tick,
                ram_bytes: 0,
                freq: AtomicU8::new(0),
            }
        });

        let old_ram = entry.ram_bytes;
        let added = match &mut entry.value {
            CompactValue::Bloom(bf) => bf.insert(item),
            _ => return Err(CoreError::WrongType { expected: "bloom" }),
        };
        let new_ram = key.len() + entry.value.ram_bytes() + std::mem::size_of::<Entry>();
        entry.ram_bytes = new_ram;
        entry.last_access_tick = tick;
        crate::engine::sub_saturating(&rt.ram_bytes, old_ram);
        rt.ram_bytes.fetch_add(new_ram, Ordering::Relaxed);
        Ok(added)
    }

    pub fn bf_exists(&self, tenant: TenantId, key: &str, item: &[u8]) -> Result<bool, CoreError> {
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
            CompactValue::Bloom(bf) => Ok(bf.contains(item)),
            _ => Err(CoreError::WrongType { expected: "bloom" }),
        }
    }

    /// Native atomic QOR.EPOCH.BUMP (single command, zero Lua required).
    pub fn epoch_bump(&self, tenant: TenantId, scope: &str) -> Result<i64, CoreError> {
        self.hincrby(tenant, "__qor_epochs", scope, 1)
    }

    /// Native atomic QOR.IDEMPOTENT: claims key with value if absent (returns (true, value)),
    /// or returns existing value (false, existing_value) without overwriting.
    pub fn idempotent_claim(
        &self,
        tenant: TenantId,
        key: &str,
        value: &[u8],
        ttl_ms: u64,
    ) -> Result<(bool, Vec<u8>), CoreError> {
        let full = format!("__qor_idem:{key}");
        if self.set(tenant, &full, value, Some(ttl_ms), true)? {
            return Ok((true, value.to_vec()));
        }
        let existing = self.get(tenant, &full)?.unwrap_or_else(|| value.to_vec());
        Ok((false, existing))
    }

    pub fn doc_put(
        &self,
        tenant: TenantId,
        collection: &str,
        id: &str,
        json_bytes: &[u8],
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut docs = rt
            .docs
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("doc store lock poisoned")))?;
        docs.put(collection, id, json_bytes)
    }

    pub fn doc_del(&self, tenant: TenantId, collection: &str, id: &str) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut docs = rt
            .docs
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("doc store lock poisoned")))?;
        Ok(docs.delete(collection, id))
    }

    pub fn index_create(
        &self,
        tenant: TenantId,
        collection: &str,
        field: &str,
    ) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut docs = rt
            .docs
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("doc store lock poisoned")))?;
        Ok(docs.create_index(collection, field))
    }

    pub fn doc_query(&self, tenant: TenantId, sql: &str) -> Result<Vec<u8>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let docs = rt
            .docs
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("doc store lock poisoned")))?;
        docs.query(sql)
    }

    pub fn rate_limit(
        &self,
        tenant: TenantId,
        key: &str,
        limit: u64,
        window_ms: u64,
    ) -> Result<(bool, u64, u64), CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let now = Self::now_ms();
        let mut rl = rt
            .rate_limiter
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("rate limiter lock poisoned")))?;
        Ok(rl.check(key, limit, window_ms, now))
    }

    pub fn vec_set(
        &self,
        tenant: TenantId,
        index: &str,
        id: &str,
        raw_vector: &str,
        meta_json: Option<&[u8]>,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let parsed = crate::vector::parse_vector(raw_vector)?;
        let mut store = rt
            .vectors
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("vector store lock poisoned")))?;
        store.set(index, id, &parsed, meta_json)
    }

    pub fn vec_del(&self, tenant: TenantId, index: &str, id: &str) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .vectors
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("vector store lock poisoned")))?;
        Ok(store.delete(index, id))
    }

    pub fn vec_search(
        &self,
        tenant: TenantId,
        index: &str,
        raw_query: &str,
        top_k: usize,
    ) -> Result<Vec<u8>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let query = crate::vector::parse_vector(raw_query)?;
        let store = rt
            .vectors
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("vector store lock poisoned")))?;
        let matches = store.search(index, &query, top_k)?;
        serde_json::to_vec(&matches).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn vec_info(&self, tenant: TenantId, index: &str) -> Result<(usize, usize), CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .vectors
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("vector store lock poisoned")))?;
        Ok(store.info(index))
    }

    pub fn ft_add(
        &self,
        tenant: TenantId,
        index: &str,
        id: &str,
        json_bytes: &[u8],
    ) -> Result<(), CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .search
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("search store lock poisoned")))?;
        store.add_doc(index, id, json_bytes)
    }

    pub fn ft_del(&self, tenant: TenantId, index: &str, id: &str) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .search
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("search store lock poisoned")))?;
        Ok(store.del_doc(index, id))
    }

    pub fn ft_search(
        &self,
        tenant: TenantId,
        index: &str,
        query: &str,
        opts: &crate::search::SearchOptions,
    ) -> Result<Vec<u8>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let store = rt
            .search
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("search store lock poisoned")))?;
        let resp = store.search(index, query, opts);
        serde_json::to_vec(&resp).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn ft_hybrid(
        &self,
        tenant: TenantId,
        index: &str,
        query: &str,
        vec_index: &str,
        raw_vector: &str,
        opts: &crate::search::SearchOptions,
    ) -> Result<Vec<u8>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let parsed_vec = crate::vector::parse_vector(raw_vector)?;
        let top_k = if opts.limit == 0 {
            50
        } else {
            (opts.limit * 4).clamp(20, 200)
        };
        let v_hits = {
            let vstore = rt
                .vectors
                .read()
                .map_err(|_| CoreError::Io(std::io::Error::other("vector store lock poisoned")))?;
            vstore.search(vec_index, &parsed_vec, top_k)?
        };
        let store = rt
            .search
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("search store lock poisoned")))?;
        let resp = store.hybrid_search(index, query, opts, &v_hits);
        serde_json::to_vec(&resp).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn ft_suggest(
        &self,
        tenant: TenantId,
        index: &str,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<String>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let store = rt
            .search
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("search store lock poisoned")))?;
        Ok(store.suggest(index, prefix, limit))
    }

    pub fn ft_info(&self, tenant: TenantId, index: &str) -> Result<(usize, usize), CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .search
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("search store lock poisoned")))?;
        Ok(store.info(index))
    }

    pub fn xadd(
        &self,
        tenant: TenantId,
        stream: &str,
        raw_id: &str,
        fields: Vec<(String, Vec<u8>)>,
        maxlen: Option<usize>,
    ) -> Result<String, CoreError> {
        self.xadd_with_idempotency(tenant, stream, raw_id, fields, maxlen, None)
    }

    pub fn xadd_with_idempotency(
        &self,
        tenant: TenantId,
        stream: &str,
        raw_id: &str,
        fields: Vec<(String, Vec<u8>)>,
        maxlen: Option<usize>,
        idempotency: Option<(&str, u64)>,
    ) -> Result<String, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xadd_with_idempotency(stream, raw_id, fields, maxlen, idempotency)
    }

    pub fn xtrim(
        &self,
        tenant: TenantId,
        stream: &str,
        strategy: crate::streams::TrimStrategy,
    ) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        Ok(store.xtrim(stream, strategy))
    }

    pub fn xdel(&self, tenant: TenantId, stream: &str, ids: &[String]) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        Ok(store.xdel(stream, ids))
    }

    pub fn xpending_summary(
        &self,
        tenant: TenantId,
        stream: &str,
        group: &str,
    ) -> Result<crate::streams::PendingSummary, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xpending_summary(stream, group)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn xpending_detail(
        &self,
        tenant: TenantId,
        stream: &str,
        group: &str,
        start: &str,
        end: &str,
        count: usize,
        consumer: Option<&str>,
    ) -> Result<Vec<crate::streams::PendingDetail>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xpending_detail(stream, group, start, end, count, consumer)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn xautoclaim(
        &self,
        tenant: TenantId,
        stream: &str,
        group: &str,
        consumer: &str,
        min_idle_ms: u64,
        start: &str,
        count: Option<usize>,
        max_delivery: Option<u64>,
        dlq_stream: Option<&str>,
        backoff_base_ms: Option<u64>,
    ) -> Result<crate::streams::AutoClaimResult, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xautoclaim(
            stream,
            group,
            consumer,
            min_idle_ms,
            start,
            count,
            max_delivery,
            dlq_stream,
            backoff_base_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn xclaim(
        &self,
        tenant: TenantId,
        stream: &str,
        group: &str,
        consumer: &str,
        min_idle_ms: u64,
        ids: &[String],
        force: bool,
        retry_count: Option<u64>,
    ) -> Result<Vec<crate::streams::StreamEntry>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xclaim(
            stream,
            group,
            consumer,
            min_idle_ms,
            ids,
            force,
            retry_count,
        )
    }

    pub fn xlen(&self, tenant: TenantId, stream: &str) -> Result<usize, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        Ok(store.xlen(stream))
    }

    pub fn xrange(
        &self,
        tenant: TenantId,
        stream: &str,
        start: &str,
        end: &str,
        count: Option<usize>,
    ) -> Result<Vec<crate::streams::StreamEntry>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xrange(stream, start, end, count)
    }

    pub fn xread(
        &self,
        tenant: TenantId,
        streams: &[(String, String)],
        count: Option<usize>,
    ) -> Result<Vec<(String, Vec<crate::streams::StreamEntry>)>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xread(streams, count)
    }

    pub fn xgroup_create(
        &self,
        tenant: TenantId,
        stream: &str,
        group: &str,
        start_id: &str,
    ) -> Result<(), CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xgroup_create(stream, group, start_id)
    }

    pub fn xreadgroup(
        &self,
        tenant: TenantId,
        group: &str,
        consumer: &str,
        streams: &[(String, String)],
        count: Option<usize>,
    ) -> Result<Vec<(String, Vec<crate::streams::StreamEntry>)>, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xreadgroup(group, consumer, streams, count)
    }

    pub fn xack(
        &self,
        tenant: TenantId,
        stream: &str,
        group: &str,
        ids: &[String],
    ) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let mut store = rt
            .streams
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("stream store lock poisoned")))?;
        store.xack(stream, group, ids)
    }

    pub fn ts_add(
        &self,
        tenant: TenantId,
        key: &str,
        ts_ms: Option<u64>,
        value: f64,
        retention_ms: Option<u64>,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let mut store = rt
            .timeseries
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("timeseries store lock poisoned")))?;
        store.add(key, ts_ms, value, retention_ms)
    }

    pub fn ts_get(
        &self,
        tenant: TenantId,
        key: &str,
    ) -> Result<Option<crate::timeseries::TsSample>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .timeseries
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("timeseries store lock poisoned")))?;
        Ok(store.get_latest(key))
    }

    pub fn ts_range(
        &self,
        tenant: TenantId,
        key: &str,
        from_ms: u64,
        to_ms: u64,
        agg: Option<(crate::timeseries::TsAgg, u64)>,
    ) -> Result<Vec<crate::timeseries::TsSample>, CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        rt.ops_total.fetch_add(1, Ordering::Relaxed);
        let store = rt
            .timeseries
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("timeseries store lock poisoned")))?;
        Ok(store.range(key, from_ms, to_ms, agg))
    }

    pub fn ts_info(&self, tenant: TenantId, key: &str) -> Result<(usize, u64), CoreError> {
        self.auth.check_rate_limit(tenant)?;
        let rt = self.tenant_rt(tenant)?;
        let store = rt
            .timeseries
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("timeseries store lock poisoned")))?;
        Ok(store.info(key))
    }

    pub fn cluster_info(&self) -> Result<String, CoreError> {
        let c = self
            .cluster
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("cluster lock poisoned")))?;
        Ok(format!(
            "cluster_state:ok\r\ncluster_slots_assigned:{}\r\ncluster_slots_ok:{}\r\ncluster_known_nodes:{}\r\ncluster_current_term:{}\r\ncluster_role:{:?}\r\n",
            c.assigned_slot_count(),
            c.assigned_slot_count(),
            c.ha.cluster_peers,
            c.ha.current_term,
            c.ha.role
        ))
    }

    pub fn cluster_slots_json(&self) -> Result<Vec<u8>, CoreError> {
        let c = self
            .cluster
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("cluster lock poisoned")))?;
        let ranges: Vec<_> = c.ranges.values().cloned().collect();
        serde_json::to_vec(&ranges).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn cluster_assign_slots(
        &self,
        node_id: String,
        addr: String,
        start: u16,
        end: u16,
    ) -> Result<bool, CoreError> {
        let mut c = self
            .cluster
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("cluster lock poisoned")))?;
        Ok(c.assign_slots(node_id, addr, start, end))
    }

    pub fn cluster_route(&self, key: &str) -> Result<Result<u16, (u16, String)>, CoreError> {
        let c = self
            .cluster
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("cluster lock poisoned")))?;
        Ok(c.route_key(key))
    }

    pub fn ha_status_json(&self) -> Result<Vec<u8>, CoreError> {
        let c = self
            .cluster
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("cluster lock poisoned")))?;
        serde_json::to_vec(&c.ha).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn ha_elect(&self, votes: usize, total_nodes: usize) -> Result<Vec<u8>, CoreError> {
        let mut c = self
            .cluster
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("cluster lock poisoned")))?;
        let won = c.ha.elect(votes, total_nodes);
        serde_json::to_vec(&serde_json::json!({
            "elected": won,
            "role": c.ha.role,
            "term": c.ha.current_term,
            "quorum": c.ha.quorum()
        }))
        .map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn backup_create(&self, label: &str) -> Result<Vec<u8>, CoreError> {
        let (keys_saved, _) = self.save_snapshot()?;
        let wal_offset = self.repl_log.current_offset();
        let manifest =
            crate::backup::create_backup_manifest(&self.disk_dir, label, keys_saved, wal_offset)?;
        serde_json::to_vec(&manifest).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn backup_list(&self) -> Result<Vec<u8>, CoreError> {
        let list = crate::backup::list_backups(&self.disk_dir)?;
        serde_json::to_vec(&list).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn backup_verify(&self, label: &str) -> Result<Vec<u8>, CoreError> {
        let (valid, manifest) = crate::backup::verify_backup(&self.disk_dir, label)?;
        serde_json::to_vec(&serde_json::json!({
            "valid": valid,
            "manifest": manifest
        }))
        .map_err(|e| CoreError::Codec(e.to_string()))
    }

    // ---- v2.1.0: Pure-Rust HNSW O(log N) ANN Vector Index ----

    pub fn hnsw_add(
        &self,
        tenant: TenantId,
        index: &str,
        id: &str,
        vec: &[f32],
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut map = rt
            .hnsw
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("hnsw lock poisoned")))?;
        let idx = match map.get_mut(index) {
            Some(i) => i,
            None => {
                let created = crate::hnsw::HnswIndex::new(vec.len())?;
                map.insert(index.to_string(), created);
                map.get_mut(index)
                    .ok_or_else(|| CoreError::Codec("hnsw init failed".into()))?
            }
        };
        idx.insert(id, vec)
    }

    pub fn hnsw_search(
        &self,
        tenant: TenantId,
        index: &str,
        query: &[f32],
        k: usize,
        ef: Option<usize>,
    ) -> Result<Vec<u8>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let map = rt
            .hnsw
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("hnsw lock poisoned")))?;
        let Some(idx) = map.get(index) else {
            return Ok(b"[]".to_vec());
        };
        let matches = idx.search(query, k, ef)?;
        serde_json::to_vec(&matches).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn hnsw_del(&self, tenant: TenantId, index: &str, id: &str) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut map = rt
            .hnsw
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("hnsw lock poisoned")))?;
        Ok(map.get_mut(index).map(|i| i.delete(id)).unwrap_or(false))
    }

    pub fn hnsw_info(&self, tenant: TenantId, index: &str) -> Result<Vec<u8>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let map = rt
            .hnsw
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("hnsw lock poisoned")))?;
        match map.get(index) {
            Some(i) => serde_json::to_vec(&i.stats()).map_err(|e| CoreError::Codec(e.to_string())),
            None => Ok(b"{}".to_vec()),
        }
    }

    // ---- v2.1.0: Sandboxed Atomic Server-Side Functions (Redis Lua Alternative) ----

    pub fn fn_register(&self, tenant: TenantId, spec_json: &[u8]) -> Result<(), CoreError> {
        self.ensure_writable()?;
        let spec: crate::functions::FunctionSpec = serde_json::from_slice(spec_json)
            .map_err(|e| CoreError::Codec(format!("invalid function JSON: {e}")))?;
        let rt = self.tenant_rt(tenant)?;
        let mut reg = rt
            .functions
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("functions lock poisoned")))?;
        reg.register(spec)
    }

    pub fn fn_list(&self, tenant: TenantId) -> Result<Vec<String>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let reg = rt
            .functions
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("functions lock poisoned")))?;
        Ok(reg.list())
    }

    pub fn fn_del(&self, tenant: TenantId, name: &str) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut reg = rt
            .functions
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("functions lock poisoned")))?;
        Ok(reg.delete(name))
    }

    pub fn fn_call(
        &self,
        tenant: TenantId,
        name: &str,
        args: &[String],
    ) -> Result<Vec<u8>, CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let reg = rt
            .functions
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("functions lock poisoned")))?;
        let mut ctx = (self, tenant);
        let res = reg.execute(
            name,
            args,
            &mut ctx,
            |(eng, tid), k| {
                eng.get(*tid, k)
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
            },
            |(eng, tid), k, v| {
                let _ = eng.set(*tid, k, v.as_bytes(), None, false);
            },
        )?;
        serde_json::to_vec(&res).map_err(|e| CoreError::Codec(e.to_string()))
    }

    // ---- v2.2.0: Semantic LLM Cache, GeoSpatial & Native JSONPath ----

    pub fn semantic_set(
        &self,
        tenant: TenantId,
        id: &str,
        vec: &[f32],
        response: String,
        ttl_ms: Option<u64>,
    ) -> Result<(), CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut sc = rt
            .semantic
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("semantic lock poisoned")))?;
        sc.set(id, vec, response, ttl_ms, Self::now_ms())
    }

    pub fn semantic_get(
        &self,
        tenant: TenantId,
        query: &[f32],
        threshold: f32,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let sc = rt
            .semantic
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("semantic lock poisoned")))?;
        match sc.get(query, threshold, Self::now_ms())? {
            Some(hit) => serde_json::to_vec(&hit)
                .map(Some)
                .map_err(|e| CoreError::Codec(e.to_string())),
            None => Ok(None),
        }
    }

    pub fn geo_add(
        &self,
        tenant: TenantId,
        key: &str,
        lon: f64,
        lat: f64,
        member: &str,
    ) -> Result<bool, CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut g = rt
            .geo
            .write()
            .map_err(|_| CoreError::Io(std::io::Error::other("geo lock poisoned")))?;
        g.add(key, lon, lat, member)
    }

    pub fn geo_dist(
        &self,
        tenant: TenantId,
        key: &str,
        m1: &str,
        m2: &str,
    ) -> Result<Option<f64>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let g = rt
            .geo
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("geo lock poisoned")))?;
        Ok(g.dist_km(key, m1, m2))
    }

    pub fn geo_search(
        &self,
        tenant: TenantId,
        key: &str,
        lon: f64,
        lat: f64,
        radius_km: f64,
        limit: usize,
    ) -> Result<Vec<u8>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let g = rt
            .geo
            .read()
            .map_err(|_| CoreError::Io(std::io::Error::other("geo lock poisoned")))?;
        let hits = g.search_radius(key, lon, lat, radius_km, limit)?;
        serde_json::to_vec(&hits).map_err(|e| CoreError::Codec(e.to_string()))
    }

    pub fn json_set_path(
        &self,
        tenant: TenantId,
        key: &str,
        path: &str,
        value_json: &[u8],
    ) -> Result<(), CoreError> {
        self.ensure_writable()?;
        let existing = self.get(tenant, key)?;
        let updated = crate::json_path::json_set(existing.as_deref(), path, value_json)?;
        self.set(tenant, key, &updated, None, false)?;
        Ok(())
    }

    pub fn json_get_path(
        &self,
        tenant: TenantId,
        key: &str,
        path: &str,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let Some(existing) = self.get(tenant, key)? else {
            return Ok(None);
        };
        crate::json_path::json_get(&existing, path)
    }

    pub fn json_numincrby_path(
        &self,
        tenant: TenantId,
        key: &str,
        path: &str,
        delta: f64,
    ) -> Result<f64, CoreError> {
        self.ensure_writable()?;
        let existing = self
            .get(tenant, key)?
            .ok_or_else(|| CoreError::Codec("key not found".into()))?;
        let (updated, next) = crate::json_path::json_numincrby(&existing, path, delta)?;
        self.set(tenant, key, &updated, None, false)?;
        Ok(next)
    }

    // -------------------------------------------------------------------------
    // EMBEDDED KAFKA-STYLE PARTITIONED EVENT TOPICS (QOR.TOPIC.*)
    // -------------------------------------------------------------------------

    pub fn topic_create(
        &self,
        tenant: TenantId,
        topic: &str,
        partitions: u32,
        retention_max: usize,
    ) -> Result<(u32, usize), CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut guard = rt
            .topics
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("topic lock poisoned")))?;
        Ok(guard.create(topic, partitions, retention_max))
    }

    pub fn topic_produce(
        &self,
        tenant: TenantId,
        topic: &str,
        key: Option<&str>,
        payload: Vec<u8>,
        default_partitions: u32,
    ) -> Result<(u32, u64), CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut guard = rt
            .topics
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("topic lock poisoned")))?;
        Ok(guard.produce(topic, key, payload, default_partitions))
    }

    pub fn topic_consume(
        &self,
        tenant: TenantId,
        topic: &str,
        group: &str,
        partition: u32,
        count: usize,
    ) -> Result<Vec<crate::topics::TopicRecord>, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let mut guard = rt
            .topics
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("topic lock poisoned")))?;
        guard
            .consume(topic, group, partition, count)
            .map_err(CoreError::Codec)
    }

    pub fn topic_seek(
        &self,
        tenant: TenantId,
        topic: &str,
        group: &str,
        partition: u32,
        offset: u64,
    ) -> Result<u64, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let mut guard = rt
            .topics
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("topic lock poisoned")))?;
        guard
            .seek(topic, group, partition, offset)
            .map_err(CoreError::Codec)
    }

    pub fn topic_dlq(
        &self,
        tenant: TenantId,
        topic: &str,
        group: &str,
        partition: u32,
        offset: u64,
        reason: &str,
    ) -> Result<(u32, u64), CoreError> {
        self.ensure_writable()?;
        let rt = self.tenant_rt(tenant)?;
        let mut guard = rt
            .topics
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("topic lock poisoned")))?;
        guard
            .route_to_dlq(topic, group, partition, offset, reason)
            .map_err(CoreError::Codec)
    }

    pub fn topic_info(
        &self,
        tenant: TenantId,
        topic: &str,
    ) -> Result<serde_json::Value, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let guard = rt
            .topics
            .lock()
            .map_err(|_| CoreError::Io(std::io::Error::other("topic lock poisoned")))?;
        Ok(guard.info(topic))
    }

    /// Rewrites live WarmDisk pointers for a tenant into a compacted slab file, reclaiming dead space.
    pub fn compact_tenant_disk(&self, tenant: TenantId) -> Result<(usize, usize), CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let mut live_refs: Vec<(usize, Box<str>, crate::value::DiskPointer)> = Vec::new();

        for (shard_idx, shard_lock) in self.shards.iter().enumerate() {
            let shard = shard_lock
                .read()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            for ((t, k), entry) in &shard.entries {
                if *t == tenant {
                    if let CompactValue::WarmDisk(ptr) = &entry.value {
                        live_refs.push((shard_idx, k.clone(), ptr.clone()));
                    }
                }
            }
        }

        let ptrs: Vec<_> = live_refs.iter().map(|(_, _, p)| p.clone()).collect();
        let (new_ptrs, new_disk_bytes) = rt.slab.compact(&ptrs)?;

        for ((shard_idx, k, _), new_ptr) in live_refs.into_iter().zip(new_ptrs) {
            let mut shard = self.shards[shard_idx]
                .write()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            if let Some(entry) = shard.entries.get_mut(&(tenant, k)) {
                if entry.value.is_warm_disk() {
                    entry.value = CompactValue::WarmDisk(new_ptr);
                }
            }
        }

        let live_count = ptrs.len();
        rt.disk_bytes.store(new_disk_bytes, Ordering::Relaxed);
        Ok((live_count, new_disk_bytes))
    }

    /// Live zero-downtime AES-256-GCM key rotation (`QOR.REKEY`) for a tenant's WarmDiskSlab.
    pub fn rekey_tenant(
        &self,
        tenant: TenantId,
        new_key_hex: &str,
    ) -> Result<(usize, usize), CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let hex_str = new_key_hex.trim();
        if hex_str.len() != 64 {
            return Err(CoreError::Crypto(
                "encryption key must be 32 bytes (64 hex chars)".to_string(),
            ));
        }
        let mut new_key = [0u8; 32];
        for (i, slot) in new_key.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
                .map_err(|_| CoreError::Crypto("invalid hex encryption key".to_string()))?;
        }

        let mut live_refs: Vec<(usize, Box<str>, crate::value::DiskPointer)> = Vec::new();
        for (shard_idx, shard_lock) in self.shards.iter().enumerate() {
            let shard = shard_lock
                .read()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            for ((t, k), entry) in &shard.entries {
                if *t == tenant {
                    if let CompactValue::WarmDisk(ptr) = &entry.value {
                        live_refs.push((shard_idx, k.clone(), ptr.clone()));
                    }
                }
            }
        }

        let ptrs: Vec<_> = live_refs.iter().map(|(_, _, p)| p.clone()).collect();
        let (new_ptrs, new_disk_bytes) = rt.slab.rekey(new_key, &ptrs)?;

        for ((shard_idx, k, _), new_ptr) in live_refs.into_iter().zip(new_ptrs) {
            let mut shard = self.shards[shard_idx]
                .write()
                .map_err(|_| CoreError::Io(std::io::Error::other("shard lock poisoned")))?;
            if let Some(entry) = shard.entries.get_mut(&(tenant, k)) {
                if entry.value.is_warm_disk() {
                    entry.value = CompactValue::WarmDisk(new_ptr);
                }
            }
        }

        let live_count = ptrs.len();
        rt.disk_bytes.store(new_disk_bytes, Ordering::Relaxed);
        Ok((live_count, new_disk_bytes))
    }

    pub fn hot_keys(&self, tenant: TenantId, top_n: usize) -> Result<HotKeySnapshot, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        Ok(rt.hot_keys.snapshot(top_n))
    }

    /// Bounded, tenant-isolated key scan for QorKV Studio Key Explorer (max 200 keys per page).
    pub fn scan_keys(
        &self,
        tenant: TenantId,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<KeySummary>, CoreError> {
        let _ = self.tenant_rt(tenant)?;
        let cap = limit.clamp(1, 200);
        let now = Self::now_ms();
        let mut results = Vec::new();

        for shard_lock in &self.shards {
            if results.len() >= cap {
                break;
            }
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
                if !prefix.is_empty() && !k.starts_with(prefix) {
                    continue;
                }
                let kind = match &entry.value {
                    CompactValue::Inline { .. } => "inline",
                    CompactValue::Raw(_) => "raw",
                    CompactValue::Compressed { .. } => "lz4",
                    CompactValue::WarmDisk(_) => "warm_disk",
                    CompactValue::Hash(_) => "hash",
                    CompactValue::ZSet(_) => "zset",
                    CompactValue::Bloom(_) => "bloom",
                    CompactValue::List(_) => "list",
                    CompactValue::Set(_) => "set",
                    CompactValue::HyperLogLog(_) => "hll",
                };
                let ttl_secs = entry
                    .expires_at_ms
                    .map(|exp| ((exp.saturating_sub(now)) / 1000) as i64);
                results.push(KeySummary {
                    key: k.to_string(),
                    kind,
                    ram_bytes: entry.ram_bytes,
                    ttl_secs,
                    on_disk: entry.value.is_warm_disk(),
                });
                if results.len() >= cap {
                    break;
                }
            }
        }

        results.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(results)
    }

    pub fn tenant_overview(&self, tenant: TenantId) -> Result<TenantOverview, CoreError> {
        let rt = self.tenant_rt(tenant)?;
        let snap = rt.hot_keys.snapshot(15);
        Ok(TenantOverview {
            tenant_id: tenant.0,
            tenant_name: rt.name.clone(),
            keys: rt.keys.load(Ordering::Relaxed),
            ram_bytes: rt.ram_bytes.load(Ordering::Relaxed),
            ram_limit_bytes: rt.ram_limit_bytes,
            disk_bytes: rt.disk_bytes.load(Ordering::Relaxed),
            disk_limit_bytes: rt.disk_limit_bytes,
            ops_total: rt.ops_total.load(Ordering::Relaxed),
            spilled_keys: rt.spilled_keys.load(Ordering::Relaxed),
            promoted_keys: rt.promoted_keys.load(Ordering::Relaxed),
            top_hot_keys: snap.top_hot_keys,
            big_keys: snap.big_keys,
        })
    }

    /// Renders tenant-scoped Prometheus metrics (prevents cross-tenant enumeration via QOR.METRICS).
    pub fn prometheus_metrics_for_tenant(&self, tenant: TenantId) -> String {
        let mut out = String::from(
            "# HELP qorkv_tenant_ram_bytes Current hot RAM used by tenant\n\
             # TYPE qorkv_tenant_ram_bytes gauge\n\
             # HELP qorkv_tenant_disk_bytes Current warm disk slab bytes used by tenant\n\
             # TYPE qorkv_tenant_disk_bytes gauge\n\
             # HELP qorkv_tenant_keys Total live keys per tenant\n\
             # TYPE qorkv_tenant_keys gauge\n\
             # HELP qorkv_tenant_ops_total Total operations processed per tenant\n\
             # TYPE qorkv_tenant_ops_total counter\n",
        );
        if let Some(rt) = self.tenants.get(&tenant) {
            let name = rt
                .name
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "");
            out.push_str(&format!(
                "qorkv_tenant_ram_bytes{{tenant=\"{name}\"}} {}\n\
                 qorkv_tenant_disk_bytes{{tenant=\"{name}\"}} {}\n\
                 qorkv_tenant_keys{{tenant=\"{name}\"}} {}\n\
                 qorkv_tenant_ops_total{{tenant=\"{name}\"}} {}\n",
                rt.ram_bytes.load(Ordering::Relaxed),
                rt.disk_bytes.load(Ordering::Relaxed),
                rt.keys.load(Ordering::Relaxed),
                rt.ops_total.load(Ordering::Relaxed),
            ));
        }
        out
    }

    /// Renders Prometheus text exposition metrics across all configured tenants.
    pub fn prometheus_metrics(&self) -> String {
        let mut out = String::from(
            "# HELP qorkv_tenant_ram_bytes Current hot RAM used by tenant\n\
             # TYPE qorkv_tenant_ram_bytes gauge\n\
             # HELP qorkv_tenant_disk_bytes Current warm disk slab bytes used by tenant\n\
             # TYPE qorkv_tenant_disk_bytes gauge\n\
             # HELP qorkv_tenant_keys Total live keys per tenant\n\
             # TYPE qorkv_tenant_keys gauge\n\
             # HELP qorkv_tenant_ops_total Total operations processed per tenant\n\
             # TYPE qorkv_tenant_ops_total counter\n\
             # HELP qorkv_tenant_spilled_keys_total Total cold keys spilled to warm disk\n\
             # TYPE qorkv_tenant_spilled_keys_total counter\n\
             # HELP qorkv_tenant_promoted_keys_total Total warm disk keys promoted back to RAM\n\
             # TYPE qorkv_tenant_promoted_keys_total counter\n",
        );

        for rt in self.tenants.values() {
            let name = &rt.name;
            out.push_str(&format!(
                "qorkv_tenant_ram_bytes{{tenant=\"{name}\"}} {}\n",
                rt.ram_bytes.load(Ordering::Relaxed)
            ));
            out.push_str(&format!(
                "qorkv_tenant_disk_bytes{{tenant=\"{name}\"}} {}\n",
                rt.disk_bytes.load(Ordering::Relaxed)
            ));
            out.push_str(&format!(
                "qorkv_tenant_keys{{tenant=\"{name}\"}} {}\n",
                rt.keys.load(Ordering::Relaxed)
            ));
            out.push_str(&format!(
                "qorkv_tenant_ops_total{{tenant=\"{name}\"}} {}\n",
                rt.ops_total.load(Ordering::Relaxed)
            ));
            out.push_str(&format!(
                "qorkv_tenant_spilled_keys_total{{tenant=\"{name}\"}} {}\n",
                rt.spilled_keys.load(Ordering::Relaxed)
            ));
            out.push_str(&format!(
                "qorkv_tenant_promoted_keys_total{{tenant=\"{name}\"}} {}\n",
                rt.promoted_keys.load(Ordering::Relaxed)
            ));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::{EngineConfig, QorkvEngine};
    use crate::security::{TenantConfig, TenantId};
    use tempfile::tempdir;

    fn v2_engine(dir: std::path::PathBuf, enable_wal: bool, ram_limit: usize) -> QorkvEngine {
        QorkvEngine::new(EngineConfig {
            shards: 16,
            disk_dir: dir,
            enable_wal,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "tok1".to_string(),
                ram_limit_bytes: ram_limit,
                disk_limit_bytes: 32 * 1024 * 1024,
                max_qps: 100_000,
                encrypt_at_rest: true,
                encryption_key_hex: Some("22".repeat(32)),
                users: vec![],
            }],
        })
        .unwrap()
    }

    #[test]
    fn wal_crash_recovery_restores_live_keys_after_restart() {
        let dir = tempdir().unwrap();
        {
            let eng = v2_engine(dir.path().to_path_buf(), true, 16 * 1024 * 1024);
            eng.set(TenantId(1), "item:42", b"399.90", None, false)
                .unwrap();
            eng.set(TenantId(1), "temp", b"gone", None, false).unwrap();
            eng.del(TenantId(1), &["temp".to_string()]).unwrap();
        }
        // Re-open engine from disk WAL
        let recovered = v2_engine(dir.path().to_path_buf(), true, 16 * 1024 * 1024);
        assert_eq!(
            recovered.get(TenantId(1), "item:42").unwrap().unwrap(),
            b"399.90"
        );
        assert!(recovered.get(TenantId(1), "temp").unwrap().is_none());
    }

    #[test]
    fn zset_bloom_native_epoch_idempotent_and_prometheus_metrics() {
        let dir = tempdir().unwrap();
        let eng = v2_engine(dir.path().to_path_buf(), false, 16 * 1024 * 1024);

        // ZSET
        eng.zadd(TenantId(1), "leaderboard", 120.0, "prod:1")
            .unwrap();
        eng.zadd(TenantId(1), "leaderboard", 45.0, "prod:2")
            .unwrap();
        eng.zadd(TenantId(1), "leaderboard", 300.0, "prod:3")
            .unwrap();
        let top = eng.zrange(TenantId(1), "leaderboard", 0, -1).unwrap();
        assert_eq!(top[0].0, "prod:2");
        assert_eq!(top[2].0, "prod:3");
        assert_eq!(
            eng.zscore(TenantId(1), "leaderboard", "prod:1").unwrap(),
            Some(120.0)
        );

        // Bloom Filter
        assert!(!eng.bf_exists(TenantId(1), "seen_ids", b"YAZ2026").unwrap());
        assert!(eng.bf_add(TenantId(1), "seen_ids", b"YAZ2026").unwrap());
        assert!(eng.bf_exists(TenantId(1), "seen_ids", b"YAZ2026").unwrap());

        // Native Epoch & Idempotent
        assert_eq!(eng.epoch_bump(TenantId(1), "pricing").unwrap(), 1);
        assert_eq!(eng.epoch_bump(TenantId(1), "pricing").unwrap(), 2);
        let (claimed1, v1) = eng
            .idempotent_claim(TenantId(1), "tx99", b"paid", 60_000)
            .unwrap();
        let (claimed2, v2) = eng
            .idempotent_claim(TenantId(1), "tx99", b"dup", 60_000)
            .unwrap();
        assert!(claimed1);
        assert!(!claimed2);
        assert_eq!(v1, b"paid");
        assert_eq!(v2, b"paid");

        // Prometheus metrics
        let prom = eng.prometheus_metrics();
        assert!(prom.contains("qorkv_tenant_ram_bytes{tenant=\"tenant_a\"}"));
        assert!(prom.contains("qorkv_tenant_ops_total{tenant=\"tenant_a\"}"));
    }

    #[test]
    fn disk_compaction_reclaims_dead_warm_slab_bytes() {
        let dir = tempdir().unwrap();
        let eng = v2_engine(dir.path().to_path_buf(), false, 4096);
        let payload = b"acme-compact-test-payload-".repeat(25);
        for i in 0..40 {
            eng.set(TenantId(1), &format!("k:{i}"), &payload, None, false)
                .unwrap();
        }
        // Delete some of the earliest spilled keys while leaving newer spilled keys live
        for i in 0..10 {
            eng.del(TenantId(1), &[format!("k:{i}")]).unwrap();
        }
        let before = eng.memory_stats(TenantId(1)).unwrap().disk_bytes;
        let (live_count, after) = eng.compact_tenant_disk(TenantId(1)).unwrap();
        assert!(live_count > 0);
        assert!(after < before);
        assert_eq!(eng.get(TenantId(1), "k:39").unwrap().unwrap(), payload);
    }

    #[test]
    fn live_aes256_gcm_rekey_preserves_spilled_data() {
        let dir = tempdir().unwrap();
        let eng = v2_engine(dir.path().to_path_buf(), false, 4096);
        let payload = b"zero-downtime-rekey-payload-".repeat(25);
        for i in 0..35 {
            eng.set(TenantId(1), &format!("rk:{i}"), &payload, None, false)
                .unwrap();
        }
        let new_hex = "99".repeat(32);
        let (rekeyed, disk_bytes) = eng.rekey_tenant(TenantId(1), &new_hex).unwrap();
        assert!(rekeyed > 0);
        assert!(disk_bytes > 0);
        // Spilled and hot keys must remain readable under the rotated key
        for i in 0..35 {
            assert_eq!(
                eng.get(TenantId(1), &format!("rk:{i}")).unwrap().unwrap(),
                payload
            );
        }
    }

    #[test]
    fn snapshot_plus_wal_hybrid_recovery_restores_pre_and_post_snapshot_keys() {
        let dir = tempdir().unwrap();
        {
            let eng = v2_engine(dir.path().to_path_buf(), true, 16 * 1024 * 1024);
            eng.set(TenantId(1), "snap:1", b"before-snapshot", None, false)
                .unwrap();
            let (saved_keys, saved_bytes) = eng.save_snapshot().unwrap();
            assert_eq!(saved_keys, 1);
            assert!(saved_bytes > 20);
            // Post-snapshot write goes only to fresh truncated WAL
            eng.set(TenantId(1), "wal:2", b"after-snapshot", None, false)
                .unwrap();
        }
        // Re-open engine: loads snapshot first, then replays post-snapshot WAL delta
        let recovered = v2_engine(dir.path().to_path_buf(), true, 16 * 1024 * 1024);
        assert_eq!(
            recovered.get(TenantId(1), "snap:1").unwrap().unwrap(),
            b"before-snapshot"
        );
        assert_eq!(
            recovered.get(TenantId(1), "wal:2").unwrap().unwrap(),
            b"after-snapshot"
        );
    }
}
