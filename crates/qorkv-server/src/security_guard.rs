use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_CONNECTIONS: usize = 2048;
pub const IDLE_TIMEOUT_SECS: u64 = 60;
pub const HTTP_READ_TIMEOUT_SECS: u64 = 10;

struct FailureRecord {
    count: u32,
    locked_until: Option<Instant>,
}

/// Per-IP brute-force lockout guard for RESP, Binary, and Studio HTTP authentication.
pub struct IpAuthGuard {
    max_failures: u32,
    lock_duration: Duration,
    records: Mutex<HashMap<IpAddr, FailureRecord>>,
}

impl Default for IpAuthGuard {
    fn default() -> Self {
        Self::new(10, Duration::from_secs(300))
    }
}

impl IpAuthGuard {
    pub fn new(max_failures: u32, lock_duration: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            lock_duration,
            records: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_locked(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.records.lock() else {
            return false;
        };
        if let Some(rec) = map.get_mut(&ip) {
            if let Some(until) = rec.locked_until {
                if Instant::now() < until {
                    return true;
                }
                // Lock expired — reset
                rec.count = 0;
                rec.locked_until = None;
            }
        }
        false
    }

    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.records.lock() else {
            return false;
        };
        if map.len() > 10_000 {
            let now = Instant::now();
            map.retain(|_, r| r.locked_until.map(|u| now < u).unwrap_or(false));
        }
        let rec = map.entry(ip).or_insert(FailureRecord {
            count: 0,
            locked_until: None,
        });
        rec.count = rec.count.saturating_add(1);
        if rec.count >= self.max_failures {
            rec.locked_until = Some(Instant::now() + self.lock_duration);
            return true;
        }
        false
    }

    pub fn record_success(&self, ip: IpAddr) {
        if let Ok(mut map) = self.records.lock() {
            map.remove(&ip);
        }
    }
}
