use hashbrown::HashMap;
use std::sync::Mutex;

pub const BIG_KEY_THRESHOLD_BYTES: usize = 64 * 1024;
const MAX_TRACKED_KEYS: usize = 512;

#[derive(Debug, Clone)]
pub struct HotKeySnapshot {
    pub top_hot_keys: Vec<(String, u64)>,
    pub big_keys: Vec<(String, usize)>,
}

/// Lightweight per-tenant Hot-Key & Big-Key observability detector.
pub struct HotKeyDetector {
    counts: Mutex<HashMap<String, u64>>,
    big_keys: Mutex<HashMap<String, usize>>,
}

impl Default for HotKeyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl HotKeyDetector {
    pub fn new() -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
            big_keys: Mutex::new(HashMap::new()),
        }
    }

    pub fn record_access(&self, key: &str) {
        if let Ok(mut map) = self.counts.lock() {
            if let Some(c) = map.get_mut(key) {
                *c += 1;
            } else if map.len() < MAX_TRACKED_KEYS {
                map.insert(key.to_string(), 1);
            } else if let Some(min_k) = map.iter().min_by_key(|(_, &v)| v).map(|(k, _)| k.clone()) {
                let min_v = map[&min_k];
                if min_v <= 1 {
                    map.remove(&min_k);
                    map.insert(key.to_string(), 1);
                }
            }
        }
    }

    pub fn record_size(&self, key: &str, bytes: usize) {
        if let Ok(mut map) = self.big_keys.lock() {
            if bytes >= BIG_KEY_THRESHOLD_BYTES {
                if map.len() < 64 || map.contains_key(key) {
                    map.insert(key.to_string(), bytes);
                }
            } else {
                map.remove(key);
            }
        }
    }

    pub fn snapshot(&self, top_n: usize) -> HotKeySnapshot {
        let mut hot: Vec<(String, u64)> = self
            .counts
            .lock()
            .map(|m| m.iter().map(|(k, &v)| (k.clone(), v)).collect())
            .unwrap_or_default();
        hot.sort_by_key(|a| std::cmp::Reverse(a.1));
        hot.truncate(top_n);

        let mut big: Vec<(String, usize)> = self
            .big_keys
            .lock()
            .map(|m| m.iter().map(|(k, &v)| (k.clone(), v)).collect())
            .unwrap_or_default();
        big.sort_by_key(|a| std::cmp::Reverse(a.1));

        HotKeySnapshot {
            top_hot_keys: hot,
            big_keys: big,
        }
    }
}
