//! Bounded Per-Tenant Slow Command Log (`SLOWLOG GET|LEN|RESET`, `#![forbid(unsafe_code)]`).

use std::collections::VecDeque;

const MAX_SLOWLOG_ENTRIES: usize = 128;
/// Default slowlog threshold: 10 milliseconds (10,000 microseconds).
pub const DEFAULT_SLOWLOG_THRESHOLD_US: u64 = 10_000;

#[derive(Debug, Clone)]
pub struct SlowLogEntry {
    pub id: u64,
    pub timestamp_secs: u64,
    pub duration_us: u64,
    pub command: String,
}

pub struct SlowLog {
    entries: VecDeque<SlowLogEntry>,
    next_id: u64,
    threshold_us: u64,
}

impl Default for SlowLog {
    fn default() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_SLOWLOG_ENTRIES),
            next_id: 1,
            threshold_us: DEFAULT_SLOWLOG_THRESHOLD_US,
        }
    }
}

impl SlowLog {
    pub fn threshold_us(&self) -> u64 {
        self.threshold_us
    }

    pub fn set_threshold_us(&mut self, us: u64) {
        self.threshold_us = us;
    }

    pub fn maybe_record(&mut self, duration_us: u64, command: &str, timestamp_secs: u64) {
        if duration_us < self.threshold_us {
            return;
        }
        if self.entries.len() >= MAX_SLOWLOG_ENTRIES {
            self.entries.pop_back();
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push_front(SlowLogEntry {
            id,
            timestamp_secs,
            duration_us,
            command: command.chars().take(160).collect(),
        });
    }

    pub fn get(&self, count: usize) -> Vec<SlowLogEntry> {
        self.entries
            .iter()
            .take(count.clamp(1, MAX_SLOWLOG_ENTRIES))
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn reset(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slowlog_records_newest_first_and_respects_threshold() {
        let mut sl = SlowLog::default();
        sl.maybe_record(500, "GET fast", 100);
        assert_eq!(sl.len(), 0);
        sl.maybe_record(15_000, "QOR.QUERY slow_1", 101);
        sl.maybe_record(25_000, "QOR.QUERY slow_2", 102);
        assert_eq!(sl.len(), 2);
        let items = sl.get(10);
        assert_eq!(items[0].command, "QOR.QUERY slow_2");
        assert_eq!(items[1].command, "QOR.QUERY slow_1");
        sl.reset();
        assert!(sl.is_empty());
    }
}
