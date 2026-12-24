use crate::CoreError;
use hashbrown::{HashMap, HashSet};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum per-tenant RAM budget for streams (32 MiB).
const MAX_STREAM_BYTES_PER_TENANT: usize = 32 * 1024 * 1024;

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

#[derive(Debug, Default)]
struct ConsumerGroup {
    last_delivered: StreamId,
    /// Pending Entries List (PEL): entry id -> consumer name
    pending: HashMap<StreamId, String>,
}

#[derive(Debug, Default)]
struct StreamData {
    entries: VecDeque<StreamEntry>,
    last_id: StreamId,
    groups: HashMap<String, ConsumerGroup>,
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
        if fields.is_empty() {
            return Err(CoreError::Codec(
                "XADD requires at least one field/value pair".into(),
            ));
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
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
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

        Ok(next_id.format())
    }

    pub fn xlen(&self, stream: &str) -> usize {
        self.streams
            .get(stream)
            .map(|d| d.entries.len())
            .unwrap_or(0)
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
                        grp.pending.insert(entry.id, consumer.to_string());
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
                    .filter(|(id, c)| c.as_str() == consumer && **id >= after)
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
}
