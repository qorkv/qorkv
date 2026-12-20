use crate::wal::WalOp;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const DEFAULT_BACKLOG_CAPACITY: usize = 65_536;
const MAX_BACKLOG_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplEvent {
    pub seq: u64,
    pub op: WalOp,
}

impl ReplEvent {
    fn approx_bytes(&self) -> usize {
        match &self.op {
            WalOp::Set { key, value, .. } => 64 + key.len() + value.len(),
            WalOp::Del { key, .. } => 48 + key.len(),
            WalOp::FlushTenant { .. } => 32,
        }
    }
}

/// Bounded in-memory replication backlog ring buffer (capped by both entry count and 32 MiB byte budget).
pub struct ReplicationLog {
    capacity: usize,
    next_seq: AtomicU64,
    entries: Mutex<(VecDeque<ReplEvent>, usize)>,
}

impl Default for ReplicationLog {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_BACKLOG_CAPACITY)
    }
}

impl ReplicationLog {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            next_seq: AtomicU64::new(0),
            entries: Mutex::new((VecDeque::with_capacity(capacity.min(4096)), 0)),
        }
    }

    pub fn append(&self, op: WalOp) -> u64 {
        let Ok(mut guard) = self.entries.lock() else {
            return self.next_seq.load(Ordering::SeqCst);
        };
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let ev = ReplEvent { seq, op };
        let ev_bytes = ev.approx_bytes();
        let (ref mut queue, ref mut total_bytes) = *guard;
        while queue.len() >= self.capacity
            || (*total_bytes + ev_bytes > MAX_BACKLOG_BYTES && !queue.is_empty())
        {
            if let Some(old) = queue.pop_front() {
                *total_bytes = total_bytes.saturating_sub(old.approx_bytes());
            }
        }
        *total_bytes = total_bytes.saturating_add(ev_bytes);
        queue.push_back(ev);
        seq
    }

    pub fn current_offset(&self) -> u64 {
        self.next_seq.load(Ordering::SeqCst)
    }

    pub fn backlog_len(&self) -> usize {
        self.entries.lock().map(|g| g.0.len()).unwrap_or(0)
    }

    /// Returns up to `limit` replication events strictly after `offset` for a specific tenant only.
    pub fn since_for_tenant(&self, tenant_id: u32, offset: u64, limit: usize) -> Vec<ReplEvent> {
        let cap = limit.clamp(1, 2000);
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard
            .0
            .iter()
            .filter(|e| e.seq > offset && e.op.tenant_id() == tenant_id)
            .take(cap)
            .cloned()
            .collect()
    }

    /// Returns up to `limit` replication events strictly after `offset`.
    pub fn since(&self, offset: u64, limit: usize) -> Vec<ReplEvent> {
        let cap = limit.clamp(1, 2000);
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard
            .0
            .iter()
            .filter(|e| e.seq > offset)
            .take(cap)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replication_log_streams_deltas_and_bounds_memory() {
        let log = ReplicationLog::with_capacity(64);
        for i in 0..80 {
            log.append(WalOp::Set {
                tenant_id: 1,
                key: format!("k:{i}"),
                value: b"v".to_vec(),
                expires_at_ms: None,
            });
        }
        assert_eq!(log.current_offset(), 80);
        assert_eq!(log.backlog_len(), 64);

        let delta = log.since(75, 100);
        assert_eq!(delta.len(), 5);
        assert_eq!(delta[0].seq, 76);
        assert_eq!(delta[4].seq, 80);
    }
}
