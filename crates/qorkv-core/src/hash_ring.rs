//! Pure-Rust Consistent Hashing Ring (weighted Virtual Nodes + Rack/AZ Awareness)
//! AND Weighted Rendezvous Hashing (HRW: `weight / -ln(u)`) for `QOR.RING.*`
//! and MySQL/PostgreSQL read-replica affinity routing.

use crate::security::TenantId;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const DEFAULT_VNODES_PER_UNIT: u32 = 128;
pub const MAX_VNODES_PER_NODE: u32 = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RingAlgorithm {
    /// Virtual-node Hash Ring: O(log V) lookup, ideal for large clusters (100+ nodes).
    #[default]
    Ring,
    /// Weighted Rendezvous Hashing (HRW): O(N) zero-vnode uniform spread, ideal for 2–100 nodes.
    Hrw,
}

#[derive(Debug, Clone)]
pub struct RingNodeInfo {
    pub node_id: String,
    pub weight: u32,
    pub vnodes: u32,
    pub zone: Option<String>,
}

/// Deterministic 64-bit FNV-1a + Murmur3 finalizer for uniform ring placement.
pub fn ring_hash_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^ (h >> 33)
}

fn pair_hash_64(key: &str, node_id: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in key.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x100000001b3);
    for &b in node_id.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^ (h >> 33)
}

/// Weighted Rendezvous Hashing (HRW) score: `weight / -ln(u)` where `u in (0, 1)`.
/// Higher score wins; mathematically guarantees exact proportional distribution without vnodes.
pub fn hrw_score(key: &str, node_id: &str, weight: u32) -> f64 {
    let h = pair_hash_64(key, node_id);
    // Map u64 strictly into (0.0, 1.0) so ln(u) is always finite and negative
    let u = ((h >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    let neg_ln = -u.ln();
    if neg_ln <= f64::EPSILON {
        f64::MAX
    } else {
        (weight.max(1) as f64) / neg_ln
    }
}

fn vnode_hash(node_id: &str, replica_idx: u32) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in node_id.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= b'#' as u64;
    h = h.wrapping_mul(0x100000001b3);
    for b in replica_idx.to_le_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^ (h >> 33)
}

#[derive(Debug, Clone)]
struct NodeMeta {
    weight: u32,
    vnodes: u32,
    zone: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ConsistentHashRing {
    ring: BTreeMap<u64, String>,
    nodes: HashMap<String, NodeMeta>,
}

impl ConsistentHashRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a ring from a list of node addresses with uniform weight 1.
    pub fn from_nodes(addrs: &[String], vnodes_per_node: u32) -> Self {
        let mut r = Self::new();
        for addr in addrs {
            r.add_node(addr, 1, vnodes_per_node, None);
        }
        r
    }

    /// Adds or updates a physical node with `weight`, `vnodes_per_unit`, and optional `zone` (rack/AZ).
    /// Returns the total virtual nodes placed on the ring for this node.
    pub fn add_node(
        &mut self,
        node_id: &str,
        weight: u32,
        vnodes_per_unit: u32,
        zone: Option<String>,
    ) -> u32 {
        let _ = self.remove_node(node_id);
        let eff_weight = weight.clamp(1, 64);
        let eff_vnodes = vnodes_per_unit.clamp(1, 512);
        let total_vnodes = eff_weight
            .saturating_mul(eff_vnodes)
            .min(MAX_VNODES_PER_NODE);
        for i in 0..total_vnodes {
            let mut h = vnode_hash(node_id, i);
            while self.ring.contains_key(&h) {
                h = h.wrapping_add(1);
            }
            self.ring.insert(h, node_id.to_string());
        }
        self.nodes.insert(
            node_id.to_string(),
            NodeMeta {
                weight: eff_weight,
                vnodes: total_vnodes,
                zone,
            },
        );
        total_vnodes
    }

    /// Removes a physical node and all its virtual nodes from the ring.
    pub fn remove_node(&mut self, node_id: &str) -> bool {
        if self.nodes.remove(node_id).is_none() {
            return false;
        }
        self.ring.retain(|_, owner| owner != node_id);
        true
    }

    /// Routes `key` using either the virtual-node Hash Ring (`O(log V)`) or
    /// Weighted Rendezvous Hashing (`O(N)`), optionally enforcing Rack/AZ-aware distinct-zone placement.
    pub fn route(
        &self,
        key: &str,
        replicas: usize,
        algo: RingAlgorithm,
        rack_aware: bool,
    ) -> Vec<String> {
        let target = replicas.min(self.nodes.len());
        if target == 0 || self.nodes.is_empty() {
            return Vec::new();
        }
        match algo {
            RingAlgorithm::Ring => self.route_ring(key, target, rack_aware),
            RingAlgorithm::Hrw => self.route_hrw(key, target, rack_aware),
        }
    }

    fn route_ring(&self, key: &str, target: usize, rack_aware: bool) -> Vec<String> {
        if self.ring.is_empty() {
            return Vec::new();
        }
        let h = ring_hash_64(key.as_bytes());
        let mut out = Vec::with_capacity(target);
        let mut seen_nodes: HashSet<&str> = HashSet::with_capacity(target);
        let mut seen_zones: HashSet<&str> = HashSet::with_capacity(target);
        let mut deferred: Vec<String> = Vec::new();

        for (_, owner) in self.ring.range(h..).chain(self.ring.range(..h)) {
            if !seen_nodes.insert(owner.as_str()) {
                continue;
            }
            if rack_aware {
                if let Some(zone) = self.nodes.get(owner).and_then(|m| m.zone.as_deref()) {
                    if !seen_zones.insert(zone) {
                        deferred.push(owner.clone());
                        continue;
                    }
                }
            }
            out.push(owner.clone());
            if out.len() >= target {
                return out;
            }
        }
        for fallback in deferred {
            out.push(fallback);
            if out.len() >= target {
                break;
            }
        }
        out
    }

    fn route_hrw(&self, key: &str, target: usize, rack_aware: bool) -> Vec<String> {
        let mut scored: Vec<(&String, f64, Option<&str>)> = self
            .nodes
            .iter()
            .map(|(id, meta)| (id, hrw_score(key, id, meta.weight), meta.zone.as_deref()))
            .collect();
        scored.sort_unstable_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(b.0))
        });

        let mut out = Vec::with_capacity(target);
        let mut seen_zones: HashSet<&str> = HashSet::with_capacity(target);
        let mut deferred: Vec<String> = Vec::new();

        for (id, _, zone) in scored {
            if rack_aware {
                if let Some(z) = zone {
                    if !seen_zones.insert(z) {
                        deferred.push(id.clone());
                        continue;
                    }
                }
            }
            out.push(id.clone());
            if out.len() >= target {
                return out;
            }
        }
        for fallback in deferred {
            out.push(fallback);
            if out.len() >= target {
                break;
            }
        }
        out
    }

    pub fn nodes(&self) -> Vec<RingNodeInfo> {
        let mut out: Vec<RingNodeInfo> = self
            .nodes
            .iter()
            .map(|(node_id, meta)| RingNodeInfo {
                node_id: node_id.clone(),
                weight: meta.weight,
                vnodes: meta.vnodes,
                zone: meta.zone.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

/// Per-tenant named Consistent Hash Ring & HRW store (`QOR.RING.*`).
#[derive(Debug, Default)]
pub struct HashRingStore {
    rings: HashMap<(TenantId, String), ConsistentHashRing>,
}

impl HashRingStore {
    pub fn add_node(
        &mut self,
        tenant: TenantId,
        ring_name: &str,
        node_id: &str,
        weight: u32,
        vnodes: u32,
        zone: Option<String>,
    ) -> u32 {
        let ring = self
            .rings
            .entry((tenant, ring_name.to_string()))
            .or_default();
        ring.add_node(node_id, weight, vnodes, zone)
    }

    pub fn remove_node(&mut self, tenant: TenantId, ring_name: &str, node_id: &str) -> bool {
        let key = (tenant, ring_name.to_string());
        let removed = self
            .rings
            .get_mut(&key)
            .map(|r| r.remove_node(node_id))
            .unwrap_or(false);
        if self.rings.get(&key).map(|r| r.is_empty()).unwrap_or(false) {
            self.rings.remove(&key);
        }
        removed
    }

    pub fn route(
        &self,
        tenant: TenantId,
        ring_name: &str,
        key: &str,
        replicas: usize,
        algo: RingAlgorithm,
        rack_aware: bool,
    ) -> Vec<String> {
        self.rings
            .get(&(tenant, ring_name.to_string()))
            .map(|r| r.route(key, replicas, algo, rack_aware))
            .unwrap_or_default()
    }

    pub fn nodes(&self, tenant: TenantId, ring_name: &str) -> Vec<RingNodeInfo> {
        self.rings
            .get(&(tenant, ring_name.to_string()))
            .map(|r| r.nodes())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consistent_ring_hrw_rack_awareness_and_minimal_remapping() {
        let mut ring = ConsistentHashRing::new();
        ring.add_node("node-a1:6381", 1, 128, Some("eu-west-1a".into()));
        ring.add_node("node-a2:6381", 1, 128, Some("eu-west-1a".into()));
        ring.add_node("node-b1:6381", 1, 128, Some("eu-west-1b".into()));
        ring.add_node("node-c1:6381", 2, 128, Some("eu-west-1c".into()));

        // 1. Rack-aware placement must select 3 distinct availability zones for N=3
        for algo in [RingAlgorithm::Ring, RingAlgorithm::Hrw] {
            let reps = ring.route("order:42", 3, algo, true);
            assert_eq!(reps.len(), 3);
            let zones: HashSet<_> = reps
                .iter()
                .map(|n| ring.nodes[n].zone.as_deref().unwrap())
                .collect();
            assert_eq!(zones.len(), 3, "expected 3 distinct AZs for {algo:?}");
        }

        // 2. Weighted HRW spreads load proportionally without vnodes & remaps only removed node's keys
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut before: Vec<String> = Vec::with_capacity(1000);
        for i in 0..1000 {
            let owner = ring
                .route(&format!("user:{i}"), 1, RingAlgorithm::Hrw, false)
                .pop()
                .unwrap();
            *counts.entry(owner.clone()).or_default() += 1;
            before.push(owner);
        }
        assert!(
            counts["node-c1:6381"] > counts["node-a1:6381"],
            "expected weighted HRW node-c1 ({}) > node-a1 ({})",
            counts["node-c1:6381"],
            counts["node-a1:6381"]
        );

        assert!(ring.remove_node("node-b1:6381"));
        let mut moved = 0usize;
        for (i, prev_owner) in before.iter().enumerate() {
            let new_owner = ring
                .route(&format!("user:{i}"), 1, RingAlgorithm::Hrw, false)
                .pop()
                .unwrap();
            if &new_owner != prev_owner {
                assert_eq!(prev_owner, "node-b1:6381");
                moved += 1;
            }
        }
        assert!(moved > 100 && moved < 320, "unexpected HRW moved: {moved}");
    }
}
