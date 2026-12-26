#![forbid(unsafe_code)]

//! Pure-Rust, `#![forbid(unsafe_code)]` Work-Stealing Engine for QorKV:
//!
//! 1. **`WorkStealingPool`** — In-process multi-core CPU work-stealing scheduler using
//!    per-worker double-ended queues (`VecDeque`):
//!    - Local worker pushes/pops at the **bottom (`LIFO`)** for CPU L1/L2 cache locality.
//!    - Idle thieves steal from a busy victim's **top (`FIFO`)** to grab older/larger work
//!      units with minimal contention.
//!    - Zero global queue lock; ideal for skewed 64-shard scans, compaction, and batch search.
//!
//! 2. **`WorkStealingQueueStore`** — Distributed multi-tenant work-stealing job queue
//!    backing `QOR.QUEUE.WPUSH`, `QOR.QUEUE.STEAL`, and `QOR.QUEUE.WSTATS`.

use crate::CoreError;
use hashbrown::HashMap;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WS_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_WS_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Telemetry returned by an in-process `WorkStealingPool::execute_all` run.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkStealingStats {
    pub workers: usize,
    pub tasks_executed: u64,
    pub local_pops: u64,
    pub steals: u64,
}

/// In-process Work-Stealing CPU task scheduler (per-worker LIFO local deque + FIFO remote stealing).
pub struct WorkStealingPool {
    workers: usize,
}

impl WorkStealingPool {
    pub fn new(workers: usize) -> Self {
        let clamped = workers.clamp(1, 64);
        Self { workers: clamped }
    }

    pub fn auto() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self::new(cores.min(16))
    }

    /// Executes `tasks` across worker threads using per-worker deques.
    ///
    /// Initial tasks are seeded into worker deques (round-robin or skewed by caller),
    /// each worker pops **LIFO** from its own bottom (`pop_back`), and when empty steals
    /// **FIFO** from the busiest sibling's top (`pop_front`).
    pub fn execute_all<T, R, F>(&self, tasks: Vec<T>, work_fn: F) -> (Vec<R>, WorkStealingStats)
    where
        T: Send,
        R: Send,
        F: Fn(T) -> R + Sync,
    {
        let total_tasks = tasks.len();
        if total_tasks == 0 {
            return (
                Vec::new(),
                WorkStealingStats {
                    workers: self.workers,
                    ..Default::default()
                },
            );
        }

        let num_workers = self.workers.min(total_tasks);
        let deques: Vec<Mutex<VecDeque<(usize, T)>>> = (0..num_workers)
            .map(|_| Mutex::new(VecDeque::new()))
            .collect();

        // Seed tasks across worker deques (contiguous chunks preserve locality & allow
        // realistic stealing when some chunks take significantly longer than others).
        let chunk_size = total_tasks.div_ceil(num_workers);
        for (idx, task) in tasks.into_iter().enumerate() {
            let owner = (idx / chunk_size).min(num_workers - 1);
            if let Ok(mut dq) = deques[owner].lock() {
                dq.push_back((idx, task));
            }
        }

        let remaining = AtomicUsize::new(total_tasks);
        let local_pops = AtomicU64::new(0);
        let steals = AtomicU64::new(0);
        let results: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(total_tasks));

        std::thread::scope(|scope| {
            for wid in 0..num_workers {
                let deques_ref = &deques;
                let remaining_ref = &remaining;
                let local_ref = &local_pops;
                let steals_ref = &steals;
                let results_ref = &results;
                let fn_ref = &work_fn;

                scope.spawn(move || {
                    let mut local_out: Vec<(usize, R)> = Vec::new();
                    loop {
                        // 1. Try local LIFO pop from bottom of own deque (hot cache locality)
                        let next_item =
                            deques_ref[wid].lock().ok().and_then(|mut dq| dq.pop_back());
                        if let Some((idx, task)) = next_item {
                            local_ref.fetch_add(1, Ordering::Relaxed);
                            let r = fn_ref(task);
                            local_out.push((idx, r));
                            remaining_ref.fetch_sub(1, Ordering::Release);
                            continue;
                        }

                        if remaining_ref.load(Ordering::Acquire) == 0 {
                            break;
                        }

                        // 2. Local deque empty -> steal FIFO from top of busiest victim deque
                        let mut stolen: Option<(usize, T)> = None;
                        let mut best_victim: Option<usize> = None;
                        let mut best_len = 0usize;
                        for offset in 1..num_workers {
                            let cand = (wid + offset) % num_workers;
                            let len = deques_ref[cand].lock().map(|dq| dq.len()).unwrap_or(0);
                            if len > best_len {
                                best_len = len;
                                best_victim = Some(cand);
                            }
                        }
                        if let Some(victim) = best_victim {
                            stolen = deques_ref[victim]
                                .lock()
                                .ok()
                                .and_then(|mut dq| dq.pop_front());
                        }

                        if let Some((idx, task)) = stolen {
                            steals_ref.fetch_add(1, Ordering::Relaxed);
                            let r = fn_ref(task);
                            local_out.push((idx, r));
                            remaining_ref.fetch_sub(1, Ordering::Release);
                        } else if remaining_ref.load(Ordering::Acquire) == 0 {
                            break;
                        } else {
                            std::thread::yield_now();
                        }
                    }

                    if !local_out.is_empty() {
                        if let Ok(mut out) = results_ref.lock() {
                            out.extend(local_out);
                        }
                    }
                });
            }
        });

        let mut indexed = results.into_inner().unwrap_or_default();
        indexed.sort_unstable_by_key(|(idx, _)| *idx);
        let ordered = indexed.into_iter().map(|(_, r)| r).collect();
        let lp = local_pops.load(Ordering::Relaxed);
        let st = steals.load(Ordering::Relaxed);

        (
            ordered,
            WorkStealingStats {
                workers: num_workers,
                tasks_executed: lp + st,
                local_pops: lp,
                steals: st,
            },
        )
    }
}

/// Distributed work-stealing job item stored per worker lane in QorKV.
#[derive(Debug, Clone)]
pub struct StealJob {
    pub id: u64,
    pub payload: Vec<u8>,
    pub origin_lane: String,
    pub lease_until_ms: u64,
}

#[derive(Debug, Clone)]
pub struct StealOutcome {
    pub job: StealJob,
    pub stolen: bool,
    pub source_lane: String,
}

#[derive(Default)]
struct StealPool {
    lanes: HashMap<String, VecDeque<StealJob>>,
    inflight: HashMap<u64, StealJob>,
    local_pops: u64,
    steals: u64,
}

/// Per-tenant distributed Work-Stealing Queue Store (`QOR.QUEUE.WPUSH` / `STEAL` / `WSTATS`).
#[derive(Default)]
pub struct WorkStealingQueueStore {
    pools: HashMap<String, StealPool>,
    next_id: u64,
    approx_bytes: usize,
}

impl WorkStealingQueueStore {
    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Pushes a job onto `worker_lane`'s local deque bottom (`LIFO` for local owner).
    pub fn wpush(
        &mut self,
        pool: &str,
        worker_lane: &str,
        payload: Vec<u8>,
    ) -> Result<u64, CoreError> {
        if payload.len() > MAX_WS_PAYLOAD_BYTES {
            return Err(CoreError::Codec(
                "work-stealing job payload exceeds 1 MiB limit".into(),
            ));
        }
        let cost = payload.len() + 96;
        if self.approx_bytes.saturating_add(cost) > MAX_WS_QUEUE_BYTES {
            return Err(CoreError::QuotaExceeded);
        }

        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        let job = StealJob {
            id,
            payload,
            origin_lane: worker_lane.to_string(),
            lease_until_ms: 0,
        };

        let p = self.pools.entry(pool.to_string()).or_default();
        p.lanes
            .entry(worker_lane.to_string())
            .or_default()
            .push_back(job);
        self.approx_bytes = self.approx_bytes.saturating_add(cost);
        Ok(id)
    }

    /// Pops from `worker_lane` **LIFO** (bottom) if available; otherwise steals **FIFO** (top)
    /// from the busiest sibling worker lane in the same `pool`.
    pub fn steal(
        &mut self,
        pool: &str,
        worker_lane: &str,
        visibility_timeout_ms: u64,
    ) -> Option<StealOutcome> {
        let now = Self::now_ms();
        let p = self.pools.get_mut(pool)?;

        // Reclaim expired leases back to their origin lane's top
        let expired: Vec<u64> = p
            .inflight
            .iter()
            .filter(|(_, j)| j.lease_until_ms <= now)
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            if let Some(mut job) = p.inflight.remove(&id) {
                job.lease_until_ms = 0;
                p.lanes
                    .entry(job.origin_lane.clone())
                    .or_default()
                    .push_front(job);
            }
        }

        // 1. Local LIFO pop from own deque bottom (hot locality)
        if let Some(lane_q) = p.lanes.get_mut(worker_lane) {
            if let Some(mut job) = lane_q.pop_back() {
                p.local_pops = p.local_pops.saturating_add(1);
                job.lease_until_ms =
                    now.saturating_add(visibility_timeout_ms.clamp(1_000, 3_600_000));
                let out = job.clone();
                p.inflight.insert(job.id, job);
                return Some(StealOutcome {
                    job: out,
                    stolen: false,
                    source_lane: worker_lane.to_string(),
                });
            }
        }

        // 2. Own lane empty -> find busiest sibling lane and steal FIFO from its top
        let victim_name = p
            .lanes
            .iter()
            .filter(|(name, q)| name.as_str() != worker_lane && !q.is_empty())
            .max_by_key(|(_, q)| q.len())
            .map(|(name, _)| name.clone())?;

        let mut job = p.lanes.get_mut(&victim_name)?.pop_front()?;
        p.steals = p.steals.saturating_add(1);
        job.lease_until_ms = now.saturating_add(visibility_timeout_ms.clamp(1_000, 3_600_000));
        let out = job.clone();
        p.inflight.insert(job.id, job);

        Some(StealOutcome {
            job: out,
            stolen: true,
            source_lane: victim_name,
        })
    }

    /// Acknowledges completion of a leased work-stealing job.
    pub fn wack(&mut self, pool: &str, job_id: u64) -> bool {
        let Some(p) = self.pools.get_mut(pool) else {
            return false;
        };
        if let Some(job) = p.inflight.remove(&job_id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(job.payload.len() + 96);
            true
        } else {
            false
        }
    }

    /// Returns JSON telemetry for a work-stealing pool.
    pub fn wstats_json(&self, pool: &str) -> String {
        let Some(p) = self.pools.get(pool) else {
            return format!(
                r#"{{"pool":"{}","lanes_count":0,"total_queued":0,"inflight":0,"local_pops":0,"steals":0,"steal_ratio_pct":0.0,"lanes":{{}}}}"#,
                pool.replace('"', "")
            );
        };
        let total_queued: usize = p.lanes.values().map(|q| q.len()).sum();
        let total_pops = p.local_pops + p.steals;
        let ratio = if total_pops == 0 {
            0.0
        } else {
            (p.steals as f64 / total_pops as f64) * 100.0
        };
        let mut lane_entries: Vec<String> = p
            .lanes
            .iter()
            .map(|(k, v)| format!(r#""{}":{}"#, k.replace('"', ""), v.len()))
            .collect();
        lane_entries.sort();
        format!(
            r#"{{"pool":"{}","lanes_count":{},"total_queued":{},"inflight":{},"local_pops":{},"steals":{},"steal_ratio_pct":{:.1},"lanes":{{{}}}}}"#,
            pool.replace('"', ""),
            p.lanes.len(),
            total_queued,
            p.inflight.len(),
            p.local_pops,
            p.steals,
            ratio,
            lane_entries.join(",")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_process_work_stealing_balances_skewed_workloads_and_preserves_order() {
        let pool = WorkStealingPool::new(4);
        // Skewed workload: first quarter of tasks do heavier CPU work than the rest
        let inputs: Vec<u64> = (0..64).collect();
        let (out, stats) = pool.execute_all(inputs, |x| {
            let iters = if x < 16 { 50_000 } else { 200 };
            let mut acc = x;
            for i in 0..iters {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i);
            }
            (x, acc)
        });
        assert_eq!(out.len(), 64);
        for (i, (x, _)) in out.iter().enumerate() {
            assert_eq!(*x, i as u64);
        }
        assert_eq!(stats.tasks_executed, 64);
        assert!(
            stats.steals > 0,
            "idle workers should steal heavy tasks from busy worker 0 (stats={stats:?})"
        );
    }

    #[test]
    fn distributed_work_stealing_queue_lifo_local_and_fifo_steal() {
        let mut store = WorkStealingQueueStore::default();
        // Worker A gets 3 heavy tasks; Worker B has 0 tasks
        let j1 = store
            .wpush("xml_import", "worker_a", b"batch_1_oldest".to_vec())
            .unwrap();
        let j2 = store
            .wpush("xml_import", "worker_a", b"batch_2_mid".to_vec())
            .unwrap();
        let j3 = store
            .wpush("xml_import", "worker_a", b"batch_3_newest".to_vec())
            .unwrap();

        // Worker A pops LIFO (bottom) -> gets batch_3_newest (hot cache!)
        let a_pop = store.steal("xml_import", "worker_a", 30_000).unwrap();
        assert!(!a_pop.stolen);
        assert_eq!(a_pop.job.id, j3);
        assert_eq!(a_pop.job.payload, b"batch_3_newest");

        // Idle Worker B steals FIFO (top) from Worker A -> gets batch_1_oldest!
        let b_steal = store.steal("xml_import", "worker_b", 30_000).unwrap();
        assert!(b_steal.stolen);
        assert_eq!(b_steal.source_lane, "worker_a");
        assert_eq!(b_steal.job.id, j1);
        assert_eq!(b_steal.job.payload, b"batch_1_oldest");

        // Ack both and verify stats
        assert!(store.wack("xml_import", j3));
        assert!(store.wack("xml_import", j1));
        let stats = store.wstats_json("xml_import");
        assert!(stats.contains(r#""local_pops":1"#));
        assert!(stats.contains(r#""steals":1"#));
        assert!(stats.contains(r#""total_queued":1"#));

        // Remaining job j2 can still be popped
        let last = store.steal("xml_import", "worker_a", 30_000).unwrap();
        assert_eq!(last.job.id, j2);
    }
}
