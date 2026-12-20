use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_CONNECTIONS: usize = 2048;
pub const IDLE_TIMEOUT_SECS: u64 = 60;
pub const HTTP_READ_TIMEOUT_SECS: u64 = 10;

const FAILURE_WINDOW: Duration = Duration::from_secs(900);
const MAX_TRACKED_IPS: usize = 10_000;

struct FailureRecord {
    count: u32,
    window_start: Instant,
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

/// Normalizes IPv6 addresses to their /64 prefix to prevent per-address lockout rotation.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(
                segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
            ))
        }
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
        let key = normalize_ip(ip);
        let Ok(mut map) = self.records.lock() else {
            return true; // Fail closed on poisoned lock
        };
        let now = Instant::now();
        if let Some(rec) = map.get_mut(&key) {
            if let Some(until) = rec.locked_until {
                if now < until {
                    return true;
                }
                // Lock expired — reset
                rec.count = 0;
                rec.window_start = now;
                rec.locked_until = None;
            }
        }
        false
    }

    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let key = normalize_ip(ip);
        let Ok(mut map) = self.records.lock() else {
            return true;
        };
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&key) {
            // Evict expired entries first, then unlocked entries; NEVER wipe active locks.
            map.retain(|_, r| {
                r.locked_until.map(|u| now < u).unwrap_or(false)
                    || now.duration_since(r.window_start) < FAILURE_WINDOW
            });
            if map.len() >= MAX_TRACKED_IPS {
                map.retain(|_, r| r.locked_until.map(|u| now < u).unwrap_or(false));
            }
            if map.len() >= MAX_TRACKED_IPS {
                // Table saturated with actively locked IPs; fail closed for unknown abusive floods.
                return true;
            }
        }
        let rec = map.entry(key).or_insert(FailureRecord {
            count: 0,
            window_start: now,
            locked_until: None,
        });
        if rec.locked_until.is_none() && now.duration_since(rec.window_start) >= FAILURE_WINDOW {
            rec.count = 0;
            rec.window_start = now;
        }
        rec.count = rec.count.saturating_add(1);
        if rec.count >= self.max_failures {
            rec.locked_until = Some(now + self.lock_duration);
            return true;
        }
        false
    }

    /// Deliberately does NOT clear active failure counts so an attacker cannot reset
    /// brute-force counters by interleaving a valid low-privilege AUTH every 9 attempts.
    pub fn record_success(&self, _ip: IpAddr) {}
}
