use std::collections::BTreeMap;

/// Segcache-inspired (USENIX NSDI 2021) coarse 1-second TTL buckets.
/// Enables O(1) bulk expiration of all keys expiring in past seconds without scanning live keys.
#[derive(Default)]
pub struct TtlBucketIndex {
    buckets: BTreeMap<u64, Vec<Box<str>>>,
}

impl TtlBucketIndex {
    pub fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
        }
    }

    pub fn track(&mut self, key: Box<str>, expires_at_ms: u64) {
        let bucket_sec = expires_at_ms / 1000;
        self.buckets.entry(bucket_sec).or_default().push(key);
    }

    /// Drains all keys whose TTL bucket is <= `now_ms / 1000` in O(expired_buckets).
    pub fn drain_expired(&mut self, now_ms: u64) -> Vec<Box<str>> {
        let cutoff_sec = now_ms / 1000;
        let remaining = self.buckets.split_off(&(cutoff_sec.saturating_add(1)));
        let expired_map = std::mem::replace(&mut self.buckets, remaining);
        let mut expired = Vec::new();
        for (_, mut keys) in expired_map {
            expired.append(&mut keys);
        }
        expired
    }

    pub fn clear(&mut self) {
        self.buckets.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_buckets_drain_only_expired_seconds_in_bulk() {
        let mut idx = TtlBucketIndex::new();
        idx.track("k1".into(), 10_200);
        idx.track("k2".into(), 10_800);
        idx.track("k3".into(), 25_000);

        let drained = idx.drain_expired(11_000);
        assert_eq!(drained.len(), 2);
        assert!(idx.drain_expired(20_000).is_empty());
        assert_eq!(idx.drain_expired(26_000).len(), 1);
    }
}
