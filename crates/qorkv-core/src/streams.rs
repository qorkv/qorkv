use crate::CoreError;
use hashbrown::{HashMap, HashSet};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum per-tenant RAM budget for streams (32 MiB).
const MAX_STREAM_BYTES_PER_TENANT: usize = 32 * 1024 * 1024;
/// Maximum number of cached idempotency keys per stream before opportunistic pruning.
const MAX_IDEMPOTENCY_KEYS_PER_STREAM: usize = 100_000;
/// Default idempotency TTL in seconds (1 hour).
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 3600;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId {
    pub ms: u64,
    pub seq: u64,
}

impl StreamId {
    pub const MIN: Self = Self { ms: 0, seq: 0 };
    pub const MAX: Self = Self {
        ms: u64::MAX,
        seq: u64::MAX,
    };

    pub fn format(&self) -> String {
        format!("{}-{}", self.ms, self.seq)
    }

    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw == "-" || raw == "0" || raw == "0-0" {
            return Ok(Self::MIN);
        }
        if raw == "+" {
            return Ok(Self::MAX);
        }
        if let Some((a, b)) = raw.split_once('-') {
            let ms = a
                .parse::<u64>()
                .map_err(|_| CoreError::Codec(format!("invalid stream id ms: {raw}")))?;
            let seq = b
                .parse::<u64>()
                .map_err(|_| CoreError::Codec(format!("invalid stream id seq: {raw}")))?;
            Ok(Self { ms, seq })
        } else {
            let ms = raw
                .parse::<u64>()
                .map_err(|_| CoreError::Codec(format!("invalid stream id: {raw}")))?;
            Ok(Self { ms, seq: 0 })
        }
    }
}

#[derive(Debug, Clone)]
pub struct StreamEntry {
    pub id: StreamId,
    pub fields: Vec<(String, Vec<u8>)>,
    approx_bytes: usize,
}

/// Metadata tracked for each unacknowledged message in a consumer group's PEL.
#[derive(Debug, Clone)]
pub struct PendingEntry {
    pub consumer: String,
    pub delivered_at_ms: u64,
    pub delivery_count: u64,
}

/// Summary response for `XPENDING key group`.
#[derive(Debug, Clone, Default)]
pub struct PendingSummary {
    pub total: usize,
    pub min_id: Option<String>,
    pub max_id: Option<String>,
    pub consumers: Vec<(String, usize)>,
}

/// Detailed row response for `XPENDING key group start end count [consumer]`.
#[derive(Debug, Clone)]
pub struct PendingDetail {
    pub id: String,
    pub consumer: String,
    pub idle_ms: u64,
    pub delivery_count: u64,
}

/// Result of `XAUTOCLAIM` including claimed entries, orphan deleted IDs, and DLQ'd IDs.
#[derive(Debug, Clone, Default)]
pub struct AutoClaimResult {
    pub next_start_id: String,
    pub entries: Vec<StreamEntry>,
    pub deleted_ids: Vec<String>,
    pub dead_lettered_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum TrimStrategy {
    MaxLen(usize),
    MinId(StreamId),
}

#[derive(Debug, Default)]
struct ConsumerGroup {
    last_delivered: StreamId,
    /// Pending Entries List (PEL): entry id -> delivery metadata
    pending: HashMap<StreamId, PendingEntry>,
}

#[derive(Debug, Default)]
struct StreamData {
    entries: VecDeque<StreamEntry>,
    last_id: StreamId,
    groups: HashMap<String, ConsumerGroup>,
    /// Atomic idempotency map: client idempotency key -> (assigned_stream_id, expires_at_ms)
    idempotency: HashMap<String, (String, u64)>,
}

/// Per-tenant Redis-compatible Streams & Consumer Group store (DB-Bridge / CDC / Event Bus).
#[derive(Debug, Default)]
pub struct StreamStore {
    streams: HashMap<String, StreamData>,
    used_bytes: usize,
}

impl StreamStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn xadd(
        &mut self,
        stream: &str,
        raw_id: &str,
        fields: Vec<(String, Vec<u8>)>,
        maxlen: Option<usize>,
    ) -> Result<String, CoreError> {
        self.xadd_with_idempotency(stream, raw_id, fields, maxlen, None)
    }

    /// Appends an entry to a stream with optional atomic idempotency deduplication
    /// (`idempotency = Some((idemp_key, ttl_secs))`).
    ///
    /// If `idemp_key` was already recorded and has not expired, no duplicate entry is appended
    /// and the original StreamId is returned atomically.
    pub fn xadd_with_idempotency(
        &mut self,
        stream: &str,
        raw_id: &str,
        fields: Vec<(String, Vec<u8>)>,
        maxlen: Option<usize>,
        idempotency: Option<(&str, u64)>,
    ) -> Result<String, CoreError> {
        if fields.is_empty() {
            return Err(CoreError::Codec(
                "XADD requires at least one field/value pair".into(),
            ));
        }

        let now_ms = now_epoch_ms();

        if let Some((idemp_key, _)) = idempotency {
            if let Some(data) = self.streams.get_mut(stream) {
                if let Some((existing_id, expires_at)) = data.idempotency.get(idemp_key) {
                    if *expires_at > now_ms {
                        return Ok(existing_id.clone());
                    }
                    data.idempotency.remove(idemp_key);
                }
            }
        }

        let entry_bytes: usize = 64
            + fields
                .iter()
                .map(|(k, v)| k.len() + v.len() + 24)
                .sum::<usize>();

        if self.used_bytes.saturating_add(entry_bytes) > MAX_STREAM_BYTES_PER_TENANT {
            return Err(CoreError::QuotaExceeded);
        }

        let data = self.streams.entry(stream.to_string()).or_default();
        let next_id = if raw_id == "*" {
            if now_ms > data.last_id.ms {
                StreamId { ms: now_ms, seq: 0 }
            } else {
                StreamId {
                    ms: data.last_id.ms,
                    seq: data.last_id.seq.saturating_add(1),
                }
            }
        } else {
            let parsed = StreamId::parse(raw_id)?;
            if parsed <= data.last_id && !data.entries.is_empty() {
                return Err(CoreError::Codec(
                    "The ID specified in XADD is equal or smaller than the target stream top item"
                        .into(),
                ));
            }
            parsed
        };

        data.last_id = next_id;
        data.entries.push_back(StreamEntry {
            id: next_id,
            fields,
            approx_bytes: entry_bytes,
        });
        self.used_bytes = self.used_bytes.saturating_add(entry_bytes);

        if let Some(cap) = maxlen {
            let limit = cap.max(1);
            while data.entries.len() > limit {
                if let Some(old) = data.entries.pop_front() {
                    self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes);
                }
            }
        }

        let formatted = next_id.format();

        if let Some((idemp_key, ttl_secs)) = idempotency {
            if data.idempotency.len() >= MAX_IDEMPOTENCY_KEYS_PER_STREAM {
                data.idempotency.retain(|_, (_, exp)| *exp > now_ms);
            }
            let ttl_ms = ttl_secs.max(1).saturating_mul(1000);
            data.idempotency.insert(
                idemp_key.to_string(),
                (formatted.clone(), now_ms.saturating_add(ttl_ms)),
            );
        }

        Ok(formatted)
    }

    pub fn xlen(&self, stream: &str) -> usize {
        self.streams
            .get(stream)
            .map(|d| d.entries.len())
            .unwrap_or(0)
    }

    pub fn xtrim(&mut self, stream: &str, strategy: TrimStrategy) -> usize {
        let Some(data) = self.streams.get_mut(stream) else {
            return 0;
        };
        let mut evicted = 0usize;
        match strategy {
            TrimStrategy::MaxLen(cap) => {
                while data.entries.len() > cap {
                    if let Some(old) = data.entries.pop_front() {
                        self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes);
                        evicted += 1;
                    }
                }
            }
            TrimStrategy::MinId(min_id) => {
                while let Some(front) = data.entries.front() {
                    if front.id < min_id {
                        if let Some(old) = data.entries.pop_front() {
                            self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes);
                            evicted += 1;
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        evicted
    }

    pub fn xdel(&mut self, stream: &str, ids: &[String]) -> usize {
        let Some(data) = self.streams.get_mut(stream) else {
            return 0;
        };
        let targets: HashSet<StreamId> = ids
            .iter()
            .filter_map(|raw| StreamId::parse(raw).ok())
            .collect();
        if targets.is_empty() {
            return 0;
        }
        let mut deleted = 0usize;
        let mut i = 0;
        while i < data.entries.len() {
            if targets.contains(&data.entries[i].id) {
                if let Some(old) = data.entries.remove(i) {
                    self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes);
                    deleted += 1;
                }
            } else {
                i += 1;
            }
        }
        deleted
    }

    pub fn xrange(
        &self,
        stream: &str,
        start: &str,
        end: &str,
        count: Option<usize>,
    ) -> Result<Vec<StreamEntry>, CoreError> {
        let Some(data) = self.streams.get(stream) else {
            return Ok(Vec::new());
        };
        let lo = StreamId::parse(start)?;
        let hi = StreamId::parse(end)?;
        let lim = count.unwrap_or(100).min(1000);
        Ok(data
            .entries
            .iter()
            .filter(|e| e.id >= lo && e.id <= hi)
            .take(lim)
            .cloned()
            .collect())
    }

    pub fn xread(
        &self,
        streams: &[(String, String)],
        count: Option<usize>,
    ) -> Result<Vec<(String, Vec<StreamEntry>)>, CoreError> {
        let lim = count.unwrap_or(100).min(1000);
        let mut out = Vec::new();
        for (name, after_raw) in streams {
            let Some(data) = self.streams.get(name) else {
                continue;
            };
            let after = if after_raw == "$" {
                data.last_id
            } else {
                StreamId::parse(after_raw)?
            };
            let items: Vec<StreamEntry> = data
                .entries
                .iter()
                .filter(|e| e.id > after)
                .take(lim)
                .cloned()
                .collect();
            if !items.is_empty() {
                out.push((name.clone(), items));
            }
        }
        Ok(out)
    }

    pub fn xgroup_create(
        &mut self,
        stream: &str,
        group: &str,
        start_id: &str,
    ) -> Result<(), CoreError> {
        let data = self.streams.entry(stream.to_string()).or_default();
        if data.groups.contains_key(group) {
            return Err(CoreError::Codec(format!(
                "BUSYGROUP Consumer Group name '{group}' already exists"
            )));
        }
        let last_delivered = if start_id == "$" {
            data.last_id
        } else {
            StreamId::parse(start_id)?
        };
        data.groups.insert(
            group.to_string(),
            ConsumerGroup {
                last_delivered,
                pending: HashMap::new(),
            },
        );
        Ok(())
    }

    pub fn xreadgroup(
        &mut self,
        group: &str,
        consumer: &str,
        streams: &[(String, String)],
        count: Option<usize>,
    ) -> Result<Vec<(String, Vec<StreamEntry>)>, CoreError> {
        let lim = count.unwrap_or(100).min(1000);
        let now_ms = now_epoch_ms();
        let mut out = Vec::new();
        for (name, id_spec) in streams {
            let Some(data) = self.streams.get_mut(name) else {
                continue;
            };
            let Some(grp) = data.groups.get_mut(group) else {
                return Err(CoreError::Codec(format!(
                    "NOGROUP No such consumer group '{group}' for key '{name}'"
                )));
            };

            let items: Vec<StreamEntry> = if id_spec == ">" {
                let mut delivered = Vec::new();
                for entry in &data.entries {
                    if entry.id > grp.last_delivered {
                        delivered.push(entry.clone());
                        grp.last_delivered = entry.id;
                        grp.pending.insert(
                            entry.id,
                            PendingEntry {
                                consumer: consumer.to_string(),
                                delivered_at_ms: now_ms,
                                delivery_count: 1,
                            },
                        );
                        if delivered.len() >= lim {
                            break;
                        }
                    }
                }
                delivered
            } else {
                let after = StreamId::parse(id_spec)?;
                let pending_ids: HashSet<StreamId> = grp
                    .pending
                    .iter()
                    .filter(|(id, pe)| pe.consumer == consumer && **id >= after)
                    .map(|(id, _)| *id)
                    .collect();
                data.entries
                    .iter()
                    .filter(|e| pending_ids.contains(&e.id))
                    .take(lim)
                    .cloned()
                    .collect()
            };

            if !items.is_empty() {
                out.push((name.clone(), items));
            }
        }
        Ok(out)
    }

    pub fn xack(&mut self, stream: &str, group: &str, ids: &[String]) -> Result<usize, CoreError> {
        let Some(data) = self.streams.get_mut(stream) else {
            return Ok(0);
        };
        let Some(grp) = data.groups.get_mut(group) else {
            return Ok(0);
        };
        let mut acked = 0;
        for raw in ids {
            if let Ok(id) = StreamId::parse(raw) {
                if grp.pending.remove(&id).is_some() {
                    acked += 1;
                }
            }
        }
        Ok(acked)
    }

    /// `XPENDING key group` — summary of unacknowledged messages in the PEL.
    pub fn xpending_summary(&self, stream: &str, group: &str) -> Result<PendingSummary, CoreError> {
        let Some(data) = self.streams.get(stream) else {
            return Err(CoreError::Codec(format!(
                "NOGROUP No such key '{stream}' or consumer group '{group}'"
            )));
        };
        let Some(grp) = data.groups.get(group) else {
            return Err(CoreError::Codec(format!(
                "NOGROUP No such consumer group '{group}' for key '{stream}'"
            )));
        };

        if grp.pending.is_empty() {
            return Ok(PendingSummary::default());
        }

        let mut min_id: Option<StreamId> = None;
        let mut max_id: Option<StreamId> = None;
        let mut by_consumer: HashMap<&str, usize> = HashMap::new();

        for (id, pe) in &grp.pending {
            min_id = Some(match min_id {
                Some(cur) => cur.min(*id),
                None => *id,
            });
            max_id = Some(match max_id {
                Some(cur) => cur.max(*id),
                None => *id,
            });
            *by_consumer.entry(pe.consumer.as_str()).or_insert(0) += 1;
        }

        let mut consumers: Vec<(String, usize)> = by_consumer
            .into_iter()
            .map(|(c, n)| (c.to_string(), n))
            .collect();
        consumers.sort_by(|a, b| a.0.cmp(&b.0));

        Ok(PendingSummary {
            total: grp.pending.len(),
            min_id: min_id.map(|id| id.format()),
            max_id: max_id.map(|id| id.format()),
            consumers,
        })
    }

    /// `XPENDING key group start end count [consumer]` — detailed PEL listing.
    pub fn xpending_detail(
        &self,
        stream: &str,
        group: &str,
        start: &str,
        end: &str,
        count: usize,
        consumer: Option<&str>,
    ) -> Result<Vec<PendingDetail>, CoreError> {
        let Some(data) = self.streams.get(stream) else {
            return Err(CoreError::Codec(format!(
                "NOGROUP No such key '{stream}' or consumer group '{group}'"
            )));
        };
        let Some(grp) = data.groups.get(group) else {
            return Err(CoreError::Codec(format!(
                "NOGROUP No such consumer group '{group}' for key '{stream}'"
            )));
        };

        let lo = StreamId::parse(start)?;
        let hi = StreamId::parse(end)?;
        let lim = count.min(1000);
        let now_ms = now_epoch_ms();

        let mut rows: Vec<(StreamId, &PendingEntry)> = grp
            .pending
            .iter()
            .filter(|(id, pe)| {
                **id >= lo && **id <= hi && consumer.is_none_or(|c| pe.consumer == c)
            })
            .map(|(id, pe)| (*id, pe))
            .collect();
        rows.sort_by_key(|(id, _)| *id);

        Ok(rows
            .into_iter()
            .take(lim)
            .map(|(id, pe)| PendingDetail {
                id: id.format(),
                consumer: pe.consumer.clone(),
                idle_ms: now_ms.saturating_sub(pe.delivered_at_ms),
                delivery_count: pe.delivery_count,
            })
            .collect())
    }

    /// `XAUTOCLAIM key group consumer min-idle-time start [COUNT count] [MAXDELIVERY n [DLQ stream]]`
    ///
    /// Automatically transfers stalled PEL entries whose idle time >= `min_idle_ms` to `consumer`.
    /// When `max_delivery` is set and an entry has already been delivered `>= max_delivery` times,
    /// it is automatically routed to `dlq_stream` (default `<stream>:dlq`) and removed from PEL
    /// to prevent poison-message crash loops.
    #[allow(clippy::too_many_arguments)]
    pub fn xautoclaim(
        &mut self,
        stream: &str,
        group: &str,
        consumer: &str,
        min_idle_ms: u64,
        start: &str,
        count: Option<usize>,
        max_delivery: Option<u64>,
        dlq_stream: Option<&str>,
        backoff_base_ms: Option<u64>,
    ) -> Result<AutoClaimResult, CoreError> {
        let start_id = StreamId::parse(start)?;
        let lim = count.unwrap_or(100).clamp(1, 1000);
        let now_ms = now_epoch_ms();

        let (claimed, deleted_ids, dlq_payloads, next_start_id) = {
            let Some(data) = self.streams.get_mut(stream) else {
                return Err(CoreError::Codec(format!(
                    "NOGROUP No such key '{stream}' or consumer group '{group}'"
                )));
            };
            let Some(grp) = data.groups.get_mut(group) else {
                return Err(CoreError::Codec(format!(
                    "NOGROUP No such consumer group '{group}' for key '{stream}'"
                )));
            };

            let mut candidate_ids: Vec<StreamId> = grp
                .pending
                .keys()
                .copied()
                .filter(|id| *id >= start_id)
                .collect();
            candidate_ids.sort();

            let mut claimed = Vec::new();
            let mut deleted_ids = Vec::new();
            let mut dlq_payloads: Vec<(StreamId, StreamEntry, u64)> = Vec::new();
            let mut next_cursor: Option<StreamId> = None;

            for (idx, id) in candidate_ids.iter().enumerate() {
                if claimed.len() + dlq_payloads.len() >= lim {
                    next_cursor = Some(*id);
                    break;
                }
                let Some(pe) = grp.pending.get(id) else {
                    continue;
                };
                let idle = now_ms.saturating_sub(pe.delivered_at_ms);
                let required_idle = if let Some(base) = backoff_base_ms {
                    let shift = pe.delivery_count.saturating_sub(1).min(16) as u32;
                    let exp_backoff = base.saturating_mul(1u64 << shift).min(3_600_000);
                    min_idle_ms.max(exp_backoff)
                } else {
                    min_idle_ms
                };
                if idle < required_idle {
                    continue;
                }

                // Locate the underlying stream entry
                let entry_opt = data.entries.iter().find(|e| e.id == *id).cloned();
                let Some(entry) = entry_opt else {
                    // Entry was trimmed/deleted from stream: purge orphan PEL entry
                    grp.pending.remove(id);
                    deleted_ids.push(id.format());
                    continue;
                };

                // Poison-message guard: route to DLQ if delivery_count >= max_delivery
                if let Some(max_del) = max_delivery {
                    if max_del > 0 && pe.delivery_count >= max_del {
                        let deliveries = pe.delivery_count;
                        grp.pending.remove(id);
                        dlq_payloads.push((*id, entry, deliveries));
                        if idx + 1 < candidate_ids.len()
                            && claimed.len() + dlq_payloads.len() >= lim
                        {
                            next_cursor = Some(candidate_ids[idx + 1]);
                            break;
                        }
                        continue;
                    }
                }

                if let Some(pe_mut) = grp.pending.get_mut(id) {
                    pe_mut.consumer = consumer.to_string();
                    pe_mut.delivered_at_ms = now_ms;
                    pe_mut.delivery_count = pe_mut.delivery_count.saturating_add(1);
                }
                claimed.push(entry);
            }

            let next_str = next_cursor
                .map(|id| id.format())
                .unwrap_or_else(|| "0-0".to_string());
            (claimed, deleted_ids, dlq_payloads, next_str)
        };

        let mut dead_lettered_ids = Vec::with_capacity(dlq_payloads.len());
        if !dlq_payloads.is_empty() {
            let target_dlq = dlq_stream
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{stream}:dlq"));
            for (orig_id, mut entry, deliveries) in dlq_payloads {
                let orig_str = orig_id.format();
                entry
                    .fields
                    .push(("_dlq_source".to_string(), stream.as_bytes().to_vec()));
                entry
                    .fields
                    .push(("_dlq_group".to_string(), group.as_bytes().to_vec()));
                entry
                    .fields
                    .push(("_dlq_original_id".to_string(), orig_str.as_bytes().to_vec()));
                entry.fields.push((
                    "_dlq_deliveries".to_string(),
                    deliveries.to_string().into_bytes(),
                ));
                let _ = self.xadd(&target_dlq, "*", entry.fields, Some(100_000));
                dead_lettered_ids.push(orig_str);
            }
        }

        Ok(AutoClaimResult {
            next_start_id,
            entries: claimed,
            deleted_ids,
            dead_lettered_ids,
        })
    }

    /// `XCLAIM key group consumer min-idle-time id [id ...] [FORCE] [RETRYCOUNT n]`
    #[allow(clippy::too_many_arguments)]
    pub fn xclaim(
        &mut self,
        stream: &str,
        group: &str,
        consumer: &str,
        min_idle_ms: u64,
        ids: &[String],
        force: bool,
        retry_count: Option<u64>,
    ) -> Result<Vec<StreamEntry>, CoreError> {
        let Some(data) = self.streams.get_mut(stream) else {
            return Err(CoreError::Codec(format!(
                "NOGROUP No such key '{stream}' or consumer group '{group}'"
            )));
        };
        let Some(grp) = data.groups.get_mut(group) else {
            return Err(CoreError::Codec(format!(
                "NOGROUP No such consumer group '{group}' for key '{stream}'"
            )));
        };

        let now_ms = now_epoch_ms();
        let mut claimed = Vec::new();

        for raw in ids {
            let id = StreamId::parse(raw)?;
            let Some(entry) = data.entries.iter().find(|e| e.id == id).cloned() else {
                continue;
            };
            if let Some(pe) = grp.pending.get_mut(&id) {
                let idle = now_ms.saturating_sub(pe.delivered_at_ms);
                if idle >= min_idle_ms {
                    pe.consumer = consumer.to_string();
                    pe.delivered_at_ms = now_ms;
                    pe.delivery_count =
                        retry_count.unwrap_or_else(|| pe.delivery_count.saturating_add(1));
                    claimed.push(entry);
                }
            } else if force {
                grp.pending.insert(
                    id,
                    PendingEntry {
                        consumer: consumer.to_string(),
                        delivered_at_ms: now_ms,
                        delivery_count: retry_count.unwrap_or(1),
                    },
                );
                claimed.push(entry);
            }
        }

        Ok(claimed)
    }

    /// Test helper: backdate a PEL entry's `delivered_at_ms` to deterministically test idle timeouts.
    #[cfg(test)]
    fn backdate_pending_for_test(&mut self, stream: &str, group: &str, id: &str, age_ms: u64) {
        if let Some(data) = self.streams.get_mut(stream) {
            if let Some(grp) = data.groups.get_mut(group) {
                if let Ok(parsed) = StreamId::parse(id) {
                    if let Some(pe) = grp.pending.get_mut(&parsed) {
                        pe.delivered_at_ms = now_epoch_ms().saturating_sub(age_ms);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_xadd_xrange_consumer_group_and_xack_work_end_to_end() {
        let mut store = StreamStore::new();
        let id1 = store
            .xadd(
                "orders:events",
                "*",
                vec![
                    ("order_id".into(), b"1001".to_vec()),
                    ("event".into(), b"paid".to_vec()),
                ],
                Some(1000),
            )
            .unwrap();
        let id2 = store
            .xadd(
                "orders:events",
                "*",
                vec![
                    ("order_id".into(), b"1002".to_vec()),
                    ("event".into(), b"shipped".to_vec()),
                ],
                Some(1000),
            )
            .unwrap();

        assert_eq!(store.xlen("orders:events"), 2);
        let range = store.xrange("orders:events", "-", "+", Some(10)).unwrap();
        assert_eq!(range.len(), 2);
        assert_eq!(range[0].id.format(), id1);

        // Consumer Group DB-Bridge workflow: read undelivered '>' -> write to MySQL -> XACK
        store
            .xgroup_create("orders:events", "db-writer", "0")
            .unwrap();
        let batch = store
            .xreadgroup(
                "db-writer",
                "worker-1",
                &[("orders:events".into(), ">".into())],
                Some(10),
            )
            .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].1.len(), 2);

        // Second '>' read returns empty because both are already delivered to PEL
        let batch2 = store
            .xreadgroup(
                "db-writer",
                "worker-1",
                &[("orders:events".into(), ">".into())],
                Some(10),
            )
            .unwrap();
        assert!(batch2.is_empty());

        // Acknowledge both events
        let acked = store
            .xack("orders:events", "db-writer", &[id1, id2])
            .unwrap();
        assert_eq!(acked, 2);
    }

    #[test]
    fn worker_crash_recovery_xpending_xautoclaim_and_dlq() {
        let mut store = StreamStore::new();
        let p1 = store
            .xadd(
                "payments:webhooks",
                "*",
                vec![
                    ("payment_id".into(), b"pay_001".to_vec()),
                    ("amount".into(), b"149.90".to_vec()),
                ],
                None,
            )
            .unwrap();
        let p2 = store
            .xadd(
                "payments:webhooks",
                "*",
                vec![
                    ("payment_id".into(), b"pay_poison".to_vec()),
                    ("amount".into(), b"invalid".to_vec()),
                ],
                None,
            )
            .unwrap();

        store
            .xgroup_create("payments:webhooks", "billing-workers", "0")
            .unwrap();

        // worker-1 reads both payment webhooks, then crashes before XACK
        let batch = store
            .xreadgroup(
                "billing-workers",
                "worker-1",
                &[("payments:webhooks".into(), ">".into())],
                Some(10),
            )
            .unwrap();
        assert_eq!(batch[0].1.len(), 2);

        // XPENDING summary shows 2 unacknowledged payments held by worker-1
        let summary = store
            .xpending_summary("payments:webhooks", "billing-workers")
            .unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.consumers, vec![("worker-1".to_string(), 2)]);

        // Simulate 10 seconds elapsed without ACK
        store.backdate_pending_for_test("payments:webhooks", "billing-workers", &p1, 10_000);
        store.backdate_pending_for_test("payments:webhooks", "billing-workers", &p2, 10_000);

        let details = store
            .xpending_detail(
                "payments:webhooks",
                "billing-workers",
                "-",
                "+",
                10,
                Some("worker-1"),
            )
            .unwrap();
        assert_eq!(details.len(), 2);
        assert!(details[0].idle_ms >= 10_000);
        assert_eq!(details[0].delivery_count, 1);

        // Healthy worker-2 runs XAUTOCLAIM (min_idle=5000ms) and takes over both payments
        let claimed = store
            .xautoclaim(
                "payments:webhooks",
                "billing-workers",
                "worker-2",
                5_000,
                "0-0",
                Some(10),
                Some(3),
                None,
                None,
            )
            .unwrap();
        assert_eq!(claimed.entries.len(), 2);
        assert!(claimed.dead_lettered_ids.is_empty());

        // worker-2 successfully processes & ACKs p1, but crashes on p2 (delivery_count is now 2)
        assert_eq!(
            store
                .xack("payments:webhooks", "billing-workers", &[p1])
                .unwrap(),
            1
        );

        // Exponential backoff test: delivery_count=2 with BACKOFF 6000ms requires 12,000ms idle
        store.backdate_pending_for_test("payments:webhooks", "billing-workers", &p2, 10_000);
        let skipped_backoff = store
            .xautoclaim(
                "payments:webhooks",
                "billing-workers",
                "worker-3",
                5_000,
                "0-0",
                Some(10),
                Some(3),
                None,
                Some(6_000),
            )
            .unwrap();
        assert!(
            skipped_backoff.entries.is_empty(),
            "exponential backoff (12s) must defer claim when idle is only 10s"
        );

        // Delivery 3: after 13s idle, worker-3 reclaims p2 and crashes again
        store.backdate_pending_for_test("payments:webhooks", "billing-workers", &p2, 13_000);
        let claimed2 = store
            .xautoclaim(
                "payments:webhooks",
                "billing-workers",
                "worker-3",
                5_000,
                "0-0",
                Some(10),
                Some(3),
                None,
                Some(6_000),
            )
            .unwrap();
        assert_eq!(claimed2.entries.len(), 1);
        assert_eq!(claimed2.entries[0].id.format(), p2);

        // Delivery count is now 3 >= max_delivery(3): next XAUTOCLAIM routes poison message to DLQ
        store.backdate_pending_for_test("payments:webhooks", "billing-workers", &p2, 10_000);
        let dlq_res = store
            .xautoclaim(
                "payments:webhooks",
                "billing-workers",
                "worker-4",
                5_000,
                "0-0",
                Some(10),
                Some(3),
                None,
                None,
            )
            .unwrap();
        assert!(dlq_res.entries.is_empty());
        assert_eq!(dlq_res.dead_lettered_ids, vec![p2]);

        // Original PEL is now clean and payments:webhooks:dlq holds the quarantined event
        let summary_after = store
            .xpending_summary("payments:webhooks", "billing-workers")
            .unwrap();
        assert_eq!(summary_after.total, 0);
        assert_eq!(store.xlen("payments:webhooks:dlq"), 1);
    }

    #[test]
    fn xadd_idempotency_deduplicates_webhooks_and_xtrim_xdel_reclaim_bytes() {
        let mut store = StreamStore::new();
        let id1 = store
            .xadd_with_idempotency(
                "payments",
                "*",
                vec![("event_id".into(), b"evt_999".to_vec())],
                None,
                Some(("evt_999", 3600)),
            )
            .unwrap();
        // Duplicate webhook retry returns exact same StreamId without appending a second entry
        let id_dup = store
            .xadd_with_idempotency(
                "payments",
                "*",
                vec![("event_id".into(), b"evt_999".to_vec())],
                None,
                Some(("evt_999", 3600)),
            )
            .unwrap();
        assert_eq!(id1, id_dup);
        assert_eq!(store.xlen("payments"), 1);

        let id2 = store
            .xadd(
                "payments",
                "*",
                vec![("event_id".into(), b"evt_1000".to_vec())],
                None,
            )
            .unwrap();
        let id3 = store
            .xadd(
                "payments",
                "*",
                vec![("event_id".into(), b"evt_1001".to_vec())],
                None,
            )
            .unwrap();
        assert_eq!(store.xlen("payments"), 3);

        // XDEL removes id2
        assert_eq!(store.xdel("payments", &[id2]), 1);
        assert_eq!(store.xlen("payments"), 2);

        // XTRIM MAXLEN 1 keeps only id3
        assert_eq!(store.xtrim("payments", TrimStrategy::MaxLen(1)), 1);
        assert_eq!(store.xlen("payments"), 1);
        let rem = store.xrange("payments", "-", "+", Some(10)).unwrap();
        assert_eq!(rem[0].id.format(), id3);
    }
}
