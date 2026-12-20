use hashbrown::HashMap;
use std::collections::VecDeque;

/// Native atomic sliding-window rate limiter (zero Lua required).
#[derive(Default)]
pub struct SlidingWindowRateLimiter {
    windows: HashMap<Box<str>, VecDeque<u64>>,
}

impl SlidingWindowRateLimiter {
    /// Checks and records an attempt at `now_ms`.
    /// Returns `(allowed, remaining, reset_ms)`.
    pub fn check(
        &mut self,
        key: &str,
        limit: u64,
        window_ms: u64,
        now_ms: u64,
    ) -> (bool, u64, u64) {
        let win = window_ms.max(1);
        let cutoff = now_ms.saturating_sub(win);
        if self.windows.len() > 4096 {
            self.windows
                .retain(|_, v| v.back().map(|&ts| ts > cutoff).unwrap_or(false));
        }
        let q = self.windows.entry(Box::from(key)).or_default();

        while let Some(&ts) = q.front() {
            if ts <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }

        if (q.len() as u64) < limit {
            q.push_back(now_ms);
            let remaining = limit.saturating_sub(q.len() as u64);
            let reset_ms = q
                .front()
                .map(|&oldest| oldest.saturating_add(win).saturating_sub(now_ms))
                .unwrap_or(win);
            (true, remaining, reset_ms)
        } else {
            let reset_ms = q
                .front()
                .map(|&oldest| oldest.saturating_add(win).saturating_sub(now_ms))
                .unwrap_or(win);
            (false, 0, reset_ms)
        }
    }

    pub fn clear(&mut self) {
        self.windows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_allows_within_limit_and_recovers_after_window() {
        let mut rl = SlidingWindowRateLimiter::default();
        assert!(rl.check("api:ip:1", 2, 1000, 100).0);
        assert!(rl.check("api:ip:1", 2, 1000, 200).0);
        let (allowed, rem, reset) = rl.check("api:ip:1", 2, 1000, 300);
        assert!(!allowed);
        assert_eq!(rem, 0);
        assert_eq!(reset, 800);

        // After 1100ms, the first request at 100ms expired
        assert!(rl.check("api:ip:1", 2, 1000, 1101).0);
    }
}
