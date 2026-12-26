//! NSDI'24 **SIEVE** 1-Bit Lock-Free Eviction Cache (`#![forbid(unsafe_code)]`).
//!
//! Reference: Yazhuo Zhang et al., *"SIEVE is Simpler than LRU: an Efficient Turn-Key
//! Eviction Algorithm for Web Caches"*, USENIX NSDI 2024 (Community Award).
//!
//! Key properties:
//! - **Hot-path reads (`get(&self)`) never reorder the queue** and need only a single
//!   relaxed `AtomicBool::store(true)` (no write lock or doubly-linked pointer chasing).
//! - **Quick demotion:** one-hit wonders enter at the head with `visited = false` and are
//!   evicted rapidly when the `hand` pointer sweeps from tail toward head.
//! - **In-place second chance:** surviving objects stay in place with `visited` cleared to
//!   `false`, preserving temporal locality without LRU lock contention.

use hashbrown::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};

struct SieveNode<K, V> {
    key: K,
    value: V,
    visited: AtomicBool,
}

/// Turn-key generic SIEVE cache with O(1) lookup, 1-bit hit tracking, and bounded capacity.
pub struct SieveCache<K, V> {
    capacity: usize,
    /// FIFO order: index 0 = oldest (tail), last index = newest (head).
    nodes: Vec<SieveNode<K, V>>,
    index: HashMap<K, usize>,
    /// Eviction cursor scanning from oldest (0) toward newest.
    hand: usize,
    evictions: u64,
}

impl<K: Eq + Hash + Clone, V> SieveCache<K, V> {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            nodes: Vec::with_capacity(cap.min(1024)),
            index: HashMap::with_capacity(cap.min(1024)),
            hand: 0,
            evictions: 0,
        }
    }

    /// Lock-free hot-path read: marks the 1-bit `visited` flag without reordering the queue.
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        let &pos = self.index.get(key)?;
        let node = self.nodes.get(pos)?;
        node.visited.store(true, Ordering::Relaxed);
        Some(&node.value)
    }

    /// Inserts or updates a key. When at capacity, evicts the first unvisited entry found
    /// by sweeping `hand`, clearing `visited` bits along the way.
    pub fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(&pos) = self.index.get(&key) {
            if let Some(node) = self.nodes.get_mut(pos) {
                node.value = value;
                node.visited.store(true, Ordering::Relaxed);
                return None;
            }
        }

        let mut evicted = None;
        if self.nodes.len() >= self.capacity {
            evicted = self.evict_one();
        }

        let pos = self.nodes.len();
        self.nodes.push(SieveNode {
            key: key.clone(),
            value,
            visited: AtomicBool::new(false),
        });
        self.index.insert(key, pos);
        evicted
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let pos = self.index.remove(key)?;
        let removed = self.nodes.remove(pos);
        // Rebuild indices after removed slot
        for (i, n) in self.nodes.iter().enumerate().skip(pos) {
            self.index.insert(n.key.clone(), i);
        }
        if self.hand > pos {
            self.hand -= 1;
        } else if self.hand >= self.nodes.len() {
            self.hand = 0;
        }
        Some(removed.value)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    fn evict_one(&mut self) -> Option<(K, V)> {
        if self.nodes.is_empty() {
            return None;
        }
        loop {
            if self.hand >= self.nodes.len() {
                self.hand = 0;
            }
            if self.nodes[self.hand].visited.swap(false, Ordering::Relaxed) {
                self.hand += 1;
            } else {
                let victim_pos = self.hand;
                let victim = self.nodes.remove(victim_pos);
                self.index.remove(&victim.key);
                for (i, n) in self.nodes.iter().enumerate().skip(victim_pos) {
                    self.index.insert(n.key.clone(), i);
                }
                if self.hand >= self.nodes.len() {
                    self.hand = 0;
                }
                self.evictions = self.evictions.saturating_add(1);
                return Some((victim.key, victim.value));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sieve_retains_hot_keys_and_evicts_one_hit_wonders() {
        let mut cache = SieveCache::new(3);
        cache.insert("hot".to_string(), 100);
        cache.insert("cold1".to_string(), 1);
        cache.insert("cold2".to_string(), 2);

        // Read "hot" -> sets 1-bit visited flag without moving queue position
        assert_eq!(cache.get(&"hot".to_string()), Some(&100));

        // Insert "new1" -> hand sees "hot" visited=true (clears to false), evicts "cold1"
        let evicted = cache.insert("new1".to_string(), 3);
        assert_eq!(evicted.map(|(k, _)| k), Some("cold1".to_string()));
        assert_eq!(cache.get(&"hot".to_string()), Some(&100));
        assert_eq!(cache.get(&"cold1".to_string()), None);
        assert_eq!(cache.evictions(), 1);
    }
}
