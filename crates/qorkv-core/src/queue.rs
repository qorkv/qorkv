use crate::CoreError;
use hashbrown::HashMap;
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct QueueJob {
    pub id: u64,
    pub payload: Vec<u8>,
    pub ready_at_ms: u64,
    pub attempts: u32,
    pub max_retries: u32,
    pub lease_until_ms: u64,
}

#[derive(Default)]
struct NamedQueue {
    ready: VecDeque<QueueJob>,
    delayed: Vec<QueueJob>,
    inflight: HashMap<u64, QueueJob>,
    dlq: VecDeque<QueueJob>,
}

/// Per-tenant native delayed job queue with visibility-timeout leases, retries, and dead-letter queue (DLQ).
#[derive(Default)]
pub struct JobQueueStore {
    queues: HashMap<String, NamedQueue>,
    next_id: u64,
    approx_bytes: usize,
}

impl JobQueueStore {
    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn push(
        &mut self,
        queue: &str,
        payload: Vec<u8>,
        delay_ms: u64,
        max_retries: u32,
    ) -> Result<u64, CoreError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(CoreError::Codec(
                "queue job payload exceeds 1 MiB limit".to_string(),
            ));
        }
        let cost = payload.len() + 96;
        if self.approx_bytes.saturating_add(cost) > MAX_QUEUE_BYTES {
            return Err(CoreError::QuotaExceeded);
        }

        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        let now = Self::now_ms();
        let job = QueueJob {
            id,
            payload,
            ready_at_ms: now.saturating_add(delay_ms),
            attempts: 0,
            max_retries: max_retries.clamp(1, 20),
            lease_until_ms: 0,
        };

        let q = self.queues.entry(queue.to_string()).or_default();
        if delay_ms == 0 {
            q.ready.push_back(job);
        } else {
            q.delayed.push(job);
        }
        self.approx_bytes = self.approx_bytes.saturating_add(cost);
        Ok(id)
    }

    /// Pops the next ready job, promoting matured delayed jobs and expired in-flight leases first.
    pub fn pop(&mut self, queue: &str, visibility_timeout_ms: u64) -> Option<QueueJob> {
        let now = Self::now_ms();
        let q = self.queues.get_mut(queue)?;

        // Promote matured delayed jobs
        let mut still_delayed = Vec::with_capacity(q.delayed.len());
        for job in q.delayed.drain(..) {
            if job.ready_at_ms <= now {
                q.ready.push_back(job);
            } else {
                still_delayed.push(job);
            }
        }
        q.delayed = still_delayed;

        // Reclaim expired inflight leases
        let expired_ids: Vec<u64> = q
            .inflight
            .iter()
            .filter(|(_, j)| j.lease_until_ms <= now)
            .map(|(&id, _)| id)
            .collect();
        for id in expired_ids {
            if let Some(job) = q.inflight.remove(&id) {
                if job.attempts >= job.max_retries {
                    q.dlq.push_back(job);
                } else {
                    q.ready.push_back(job);
                }
            }
        }

        let mut job = q.ready.pop_front()?;
        job.attempts = job.attempts.saturating_add(1);
        job.lease_until_ms = now.saturating_add(visibility_timeout_ms.clamp(1_000, 3_600_000));
        let out = job.clone();
        q.inflight.insert(job.id, job);
        Some(out)
    }

    pub fn ack(&mut self, queue: &str, job_id: u64) -> bool {
        let Some(q) = self.queues.get_mut(queue) else {
            return false;
        };
        if let Some(job) = q.inflight.remove(&job_id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(job.payload.len() + 96);
            true
        } else {
            false
        }
    }

    pub fn nack(&mut self, queue: &str, job_id: u64) -> Option<&'static str> {
        let q = self.queues.get_mut(queue)?;
        let mut job = q.inflight.remove(&job_id)?;
        job.lease_until_ms = 0;
        if job.attempts >= job.max_retries {
            q.dlq.push_back(job);
            Some("DLQ")
        } else {
            q.ready.push_back(job);
            Some("REQUEUED")
        }
    }

    pub fn info(&self, queue: &str) -> (usize, usize, usize, usize) {
        self.queues
            .get(queue)
            .map(|q| {
                (
                    q.ready.len(),
                    q.delayed.len(),
                    q.inflight.len(),
                    q.dlq.len(),
                )
            })
            .unwrap_or((0, 0, 0, 0))
    }

    pub fn clear(&mut self) {
        self.queues.clear();
        self.approx_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_push_pop_ack_nack_and_dlq_flow() {
        let mut store = JobQueueStore::default();
        let id1 = store.push("emails", b"job-1".to_vec(), 0, 2).unwrap();
        let id2 = store.push("emails", b"job-2".to_vec(), 60_000, 2).unwrap();
        assert_eq!(store.info("emails"), (1, 1, 0, 0));

        // Pop & NACK twice -> moves to DLQ
        let j = store.pop("emails", 30_000).unwrap();
        assert_eq!(j.id, id1);
        assert_eq!(j.attempts, 1);
        assert_eq!(store.nack("emails", id1), Some("REQUEUED"));

        let j2 = store.pop("emails", 30_000).unwrap();
        assert_eq!(j2.attempts, 2);
        assert_eq!(store.nack("emails", id1), Some("DLQ"));
        assert_eq!(store.info("emails"), (0, 1, 0, 1));
        assert!(id2 > id1);
    }
}
