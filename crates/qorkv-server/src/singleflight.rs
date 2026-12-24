#![forbid(unsafe_code)]

//! Pure-Rust async Singleflight (Cache Stampede / Thundering Herd protection) for SQL Proxies.
//! When N concurrent clients miss the same cache key simultaneously (e.g. flash-sale TTL expiry),
//! only 1 Leader queries upstream MySQL/PostgreSQL while N-1 Followers await its completion
//! and read the freshly populated result directly from QorKV Hot RAM.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

#[derive(Default)]
pub struct SingleflightGroup {
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
}

pub enum FlightRole {
    /// This caller owns the upstream query; dropping `LeaderGuard` automatically wakes all followers.
    Leader(LeaderGuard),
    /// Another caller is already querying this key; wait briefly on the notifier, then re-read cache.
    Follower(Arc<Notify>),
}

pub struct LeaderGuard {
    group: Arc<SingleflightGroup>,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.group.inflight.lock() {
            map.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

impl SingleflightGroup {
    pub fn enter(self: &Arc<Self>, key: &str) -> FlightRole {
        let mut map = match self.inflight.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(existing) = map.get(key) {
            return FlightRole::Follower(Arc::clone(existing));
        }
        let notify = Arc::new(Notify::new());
        map.insert(key.to_string(), Arc::clone(&notify));
        FlightRole::Leader(LeaderGuard {
            group: Arc::clone(self),
            key: key.to_string(),
            notify,
        })
    }

    /// Waits for the in-flight leader up to `max_wait`, returning `true` if notified in time.
    pub async fn wait_follower(notify: Arc<Notify>, max_wait: Duration) -> bool {
        tokio::time::timeout(max_wait, notify.notified())
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses_into_one_leader() {
        let sf = Arc::new(SingleflightGroup::default());
        let leaders = Arc::new(AtomicUsize::new(0));
        let followers = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..10 {
            let g = Arc::clone(&sf);
            let l = Arc::clone(&leaders);
            let f = Arc::clone(&followers);
            handles.push(tokio::spawn(async move {
                match g.enter("tenant_a:mysql:q:hot_product") {
                    FlightRole::Leader(_guard) => {
                        l.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                    FlightRole::Follower(n) => {
                        let notified =
                            SingleflightGroup::wait_follower(n, Duration::from_secs(1)).await;
                        assert!(notified);
                        f.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(leaders.load(Ordering::SeqCst), 1);
        assert_eq!(followers.load(Ordering::SeqCst), 9);
    }
}
