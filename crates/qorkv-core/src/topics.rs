#![forbid(unsafe_code)]

//! Embedded Kafka-Style Partitioned Durable Event Topics (`QOR.TOPIC.*`).
//!
//! Designed for single-binary hybrid workloads (< 1M products/traffic) so applications get:
//! - Deterministic `partition_key` -> `partition_id` routing (strict FIFO order per entity/order/user)
//! - Independent Consumer Group offsets with `SEEK` (time-travel replay from offset 0 or any point)
//! - Bounded per-partition retention + built-in Dead-Letter Topic (`<topic>.dlq`) routing
//! - Zero JVM, zero ZooKeeper/KRaft, zero Debezium — integrates directly with MySQL & PostgreSQL Proxy CDC.

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_PARTITIONS: u32 = 4;
pub const MAX_PARTITIONS: u32 = 64;
pub const DEFAULT_RETENTION_MAX: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicRecord {
    pub partition: u32,
    pub offset: u64,
    pub timestamp_ms: u64,
    pub key: Option<String>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default)]
struct PartitionLog {
    next_offset: u64,
    records: VecDeque<TopicRecord>,
}

#[derive(Debug)]
struct TopicState {
    partitions: Vec<PartitionLog>,
    retention_max: usize,
    rr_counter: u64,
    /// `(group_name, partition_id) -> next_offset_to_read`
    group_offsets: HashMap<(String, u32), u64>,
}

impl TopicState {
    fn new(partition_count: u32, retention_max: usize) -> Self {
        let n = partition_count.clamp(1, MAX_PARTITIONS) as usize;
        let mut partitions = Vec::with_capacity(n);
        for _ in 0..n {
            partitions.push(PartitionLog::default());
        }
        Self {
            partitions,
            retention_max: retention_max.max(16),
            rr_counter: 0,
            group_offsets: HashMap::new(),
        }
    }

    fn pick_partition(&mut self, key: Option<&str>) -> u32 {
        let n = self.partitions.len() as u64;
        if let Some(k) = key.filter(|s| !s.is_empty()) {
            (fnv1a_64(k.as_bytes()) % n) as u32
        } else {
            let p = (self.rr_counter % n) as u32;
            self.rr_counter = self.rr_counter.wrapping_add(1);
            p
        }
    }
}

#[derive(Debug, Default)]
pub struct TopicStore {
    topics: HashMap<String, TopicState>,
}

impl TopicStore {
    pub fn create(&mut self, topic: &str, partitions: u32, retention_max: usize) -> (u32, usize) {
        let entry = self
            .topics
            .entry(topic.to_string())
            .or_insert_with(|| TopicState::new(partitions, retention_max));
        (entry.partitions.len() as u32, entry.retention_max)
    }

    pub fn produce(
        &mut self,
        topic: &str,
        key: Option<&str>,
        payload: Vec<u8>,
        default_partitions: u32,
    ) -> (u32, u64) {
        let state = self
            .topics
            .entry(topic.to_string())
            .or_insert_with(|| TopicState::new(default_partitions, DEFAULT_RETENTION_MAX));
        let pid = state.pick_partition(key);
        let part = &mut state.partitions[pid as usize];
        let offset = part.next_offset;
        part.next_offset = part.next_offset.saturating_add(1);

        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        part.records.push_back(TopicRecord {
            partition: pid,
            offset,
            timestamp_ms: ts_ms,
            key: key.filter(|s| !s.is_empty()).map(ToString::to_string),
            payload,
        });
        while part.records.len() > state.retention_max {
            part.records.pop_front();
        }
        (pid, offset)
    }

    /// Reads up to `count` records from `(topic, partition)` for `group` starting at the group's
    /// committed offset, and advances the group's offset past the returned batch.
    pub fn consume(
        &mut self,
        topic: &str,
        group: &str,
        partition: u32,
        count: usize,
    ) -> Result<Vec<TopicRecord>, String> {
        let Some(state) = self.topics.get_mut(topic) else {
            return Ok(Vec::new());
        };
        let Some(part) = state.partitions.get(partition as usize) else {
            return Err(format!(
                "partition {partition} out of range (topic '{topic}' has {} partitions)",
                state.partitions.len()
            ));
        };

        let key = (group.to_string(), partition);
        let cur_offset = *state.group_offsets.get(&key).unwrap_or(&0);
        let limit = count.clamp(1, 1000);
        let mut out = Vec::new();
        let mut next_offset = cur_offset;

        for rec in &part.records {
            if rec.offset >= cur_offset {
                out.push(rec.clone());
                next_offset = rec.offset.saturating_add(1);
                if out.len() >= limit {
                    break;
                }
            }
        }
        if !out.is_empty() {
            state.group_offsets.insert(key, next_offset);
        }
        Ok(out)
    }

    /// Kafka-style `SEEK`: resets a consumer group's offset on a partition to `offset` (e.g. `0` for replay).
    pub fn seek(
        &mut self,
        topic: &str,
        group: &str,
        partition: u32,
        offset: u64,
    ) -> Result<u64, String> {
        let Some(state) = self.topics.get_mut(topic) else {
            return Err(format!("topic '{topic}' not found"));
        };
        if (partition as usize) >= state.partitions.len() {
            return Err(format!(
                "partition {partition} out of range (topic '{topic}' has {} partitions)",
                state.partitions.len()
            ));
        }
        let clamped = offset.min(state.partitions[partition as usize].next_offset);
        state
            .group_offsets
            .insert((group.to_string(), partition), clamped);
        Ok(clamped)
    }

    /// Routes a failed record at `(topic, partition, offset)` to `<topic>.dlq` with failure metadata.
    pub fn route_to_dlq(
        &mut self,
        topic: &str,
        group: &str,
        partition: u32,
        offset: u64,
        reason: &str,
    ) -> Result<(u32, u64), String> {
        let orig = self
            .topics
            .get(topic)
            .and_then(|s| s.partitions.get(partition as usize))
            .and_then(|p| p.records.iter().find(|r| r.offset == offset))
            .cloned()
            .ok_or_else(|| format!("record {topic}[{partition}]@{offset} not found"))?;

        let dlq_topic = format!("{topic}.dlq");
        let envelope = json!({
            "source_topic": topic,
            "source_partition": partition,
            "source_offset": offset,
            "consumer_group": group,
            "reason": reason,
            "key": orig.key,
            "payload": String::from_utf8_lossy(&orig.payload),
        })
        .to_string()
        .into_bytes();

        Ok(self.produce(&dlq_topic, orig.key.as_deref(), envelope, 1))
    }

    pub fn info(&self, topic: &str) -> Value {
        let Some(state) = self.topics.get(topic) else {
            return json!({ "exists": false, "topic": topic });
        };
        let parts: Vec<Value> = state
            .partitions
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let low = p.records.front().map(|r| r.offset).unwrap_or(p.next_offset);
                json!({
                    "partition": idx,
                    "retained": p.records.len(),
                    "low_watermark": low,
                    "high_watermark": p.next_offset,
                })
            })
            .collect();

        let mut groups: HashMap<&str, Vec<Value>> = HashMap::new();
        for ((g, p), off) in &state.group_offsets {
            let high = state.partitions[*p as usize].next_offset;
            let lag = high.saturating_sub(*off);
            groups.entry(g.as_str()).or_default().push(json!({
                "partition": p,
                "offset": off,
                "lag": lag,
            }));
        }

        let total_retained: usize = state.partitions.iter().map(|p| p.records.len()).sum();
        json!({
            "exists": true,
            "topic": topic,
            "partition_count": state.partitions.len(),
            "retention_max_per_partition": state.retention_max,
            "total_retained": total_retained,
            "partitions": parts,
            "consumer_groups": groups,
        })
    }
}

/// Deterministic FNV-1a 64-bit hash for `partition_key -> partition_id` routing.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitioned_topics_preserve_key_order_support_replay_and_dlq() {
        let mut store = TopicStore::default();
        assert_eq!(store.create("orders", 4, 100), (4, 100));

        // Same partition_key ("order-42") must always map to the same partition in FIFO order
        let (p1, o1) = store.produce("orders", Some("order-42"), b"created".to_vec(), 4);
        let (p2, o2) = store.produce("orders", Some("order-42"), b"paid".to_vec(), 4);
        assert_eq!(p1, p2);
        assert_eq!(o1, 0);
        assert_eq!(o2, 1);

        // Two independent consumer groups read the same partition independently
        let batch_a = store.consume("orders", "billing", p1, 10).unwrap();
        assert_eq!(batch_a.len(), 2);
        assert_eq!(batch_a[0].payload, b"created");
        assert_eq!(batch_a[1].payload, b"paid");

        // Second consume for "billing" returns empty (offset is at 2)
        assert!(store
            .consume("orders", "billing", p1, 10)
            .unwrap()
            .is_empty());

        // "analytics" group has not consumed yet -> reads both
        let batch_b = store.consume("orders", "analytics", p1, 10).unwrap();
        assert_eq!(batch_b.len(), 2);

        // SEEK 0 replays the partition from the beginning for "billing"
        assert_eq!(store.seek("orders", "billing", p1, 0).unwrap(), 0);
        let replayed = store.consume("orders", "billing", p1, 1).unwrap();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].offset, 0);

        // Route failed event to DLQ
        let (dlq_p, dlq_o) = store
            .route_to_dlq("orders", "billing", p1, 1, "gateway_timeout")
            .unwrap();
        assert_eq!(dlq_p, 0);
        assert_eq!(dlq_o, 0);
        let dlq_items = store.consume("orders.dlq", "ops", 0, 5).unwrap();
        assert_eq!(dlq_items.len(), 1);
        assert!(String::from_utf8_lossy(&dlq_items[0].payload).contains("gateway_timeout"));
    }
}
