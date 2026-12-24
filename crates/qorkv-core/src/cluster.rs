use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Standard Redis Cluster hash slot count (0..16383).
pub const CLUSTER_SLOTS: u16 = 16_384;

/// Computes Redis-compatible CRC16-XMODEM hash slot with `{hash_tag}` support.
/// Keys sharing `{tag}` (e.g. `{order:42}:items` and `{order:42}:meta`) always map to the same slot.
pub fn key_slot(key: &str) -> u16 {
    let bytes = key.as_bytes();
    let slice = if let Some(s) = bytes.iter().position(|&b| b == b'{') {
        if let Some(rel_e) = bytes[s + 1..].iter().position(|&b| b == b'}') {
            if rel_e > 0 {
                &bytes[s + 1..s + 1 + rel_e]
            } else {
                bytes
            }
        } else {
            bytes
        }
    } else {
        bytes
    };
    crc16_xmodem(slice) % CLUSTER_SLOTS
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlotRange {
    pub node_id: String,
    pub addr: String,
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RaftRole {
    Follower,
    Candidate,
    Leader,
}

/// Lightweight split-brain-safe Raft HA election & quorum state machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaftHaState {
    pub node_id: String,
    pub role: RaftRole,
    pub current_term: u64,
    pub voted_for: Option<String>,
    pub leader_id: Option<String>,
    pub cluster_peers: usize,
    pub commit_index: u64,
}

impl Default for RaftHaState {
    fn default() -> Self {
        Self {
            node_id: "node-1".to_string(),
            role: RaftRole::Leader,
            current_term: 1,
            voted_for: Some("node-1".to_string()),
            leader_id: Some("node-1".to_string()),
            cluster_peers: 1,
            commit_index: 0,
        }
    }
}

impl RaftHaState {
    pub fn quorum(&self) -> usize {
        (self.cluster_peers / 2) + 1
    }

    /// Triggers a deterministic term increment & leader election check given observed votes.
    pub fn elect(&mut self, votes_received: usize, total_nodes: usize) -> bool {
        self.cluster_peers = total_nodes.max(1);
        self.current_term = self.current_term.saturating_add(1);
        self.role = RaftRole::Candidate;
        self.voted_for = Some(self.node_id.clone());

        if votes_received >= self.quorum() {
            self.role = RaftRole::Leader;
            self.leader_id = Some(self.node_id.clone());
            true
        } else {
            self.role = RaftRole::Follower;
            self.leader_id = None;
            false
        }
    }

    pub fn step_down(&mut self, new_term: u64, leader_id: String) {
        if new_term >= self.current_term {
            self.current_term = new_term;
            self.role = RaftRole::Follower;
            self.leader_id = Some(leader_id);
            self.voted_for = None;
        }
    }
}

/// Cluster topology & slot routing table for horizontal sharding.
#[derive(Debug, Clone)]
pub struct ClusterState {
    pub local_node_id: String,
    pub local_addr: String,
    /// start_slot -> SlotRange
    pub ranges: BTreeMap<u16, SlotRange>,
    pub ha: RaftHaState,
}

impl Default for ClusterState {
    fn default() -> Self {
        let mut ranges = BTreeMap::new();
        ranges.insert(
            0,
            SlotRange {
                node_id: "node-1".to_string(),
                addr: "127.0.0.1:6381".to_string(),
                start: 0,
                end: CLUSTER_SLOTS - 1,
            },
        );
        Self {
            local_node_id: "node-1".to_string(),
            local_addr: "127.0.0.1:6381".to_string(),
            ranges,
            ha: RaftHaState::default(),
        }
    }
}

impl ClusterState {
    pub fn assign_slots(&mut self, node_id: String, addr: String, start: u16, end: u16) -> bool {
        if start > end || end >= CLUSTER_SLOTS {
            return false;
        }
        // Remove overlapping ranges cleanly
        self.ranges.retain(|_, r| r.end < start || r.start > end);
        self.ranges.insert(
            start,
            SlotRange {
                node_id,
                addr,
                start,
                end,
            },
        );
        true
    }

    /// Returns `Ok(slot)` if handled locally, or `Err((slot, target_addr))` for `-MOVED` redirect.
    pub fn route_key(&self, key: &str) -> Result<u16, (u16, String)> {
        let slot = key_slot(key);
        for range in self.ranges.values() {
            if slot >= range.start && slot <= range.end {
                if range.node_id == self.local_node_id {
                    return Ok(slot);
                }
                return Err((slot, range.addr.clone()));
            }
        }
        Ok(slot)
    }

    pub fn assigned_slot_count(&self) -> usize {
        self.ranges
            .values()
            .map(|r| (r.end as usize) - (r.start as usize) + 1)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_hash_slot_and_hash_tags_match_redis_cluster_spec() {
        // Standard Redis CRC16 test vector: "123456789" -> CRC16 0x31C3 (12739)
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
        // Hash tags force co-location on the same shard
        assert_eq!(
            key_slot("{tenant:42}:cart"),
            key_slot("{tenant:42}:session")
        );
    }

    #[test]
    fn cluster_slot_routing_and_raft_quorum_prevent_split_brain() {
        let mut cluster = ClusterState::default();
        assert_eq!(cluster.assigned_slot_count(), 16_384);

        cluster.assign_slots("node-1".into(), "10.0.0.1:6381".into(), 0, 8191);
        cluster.assign_slots("node-2".into(), "10.0.0.2:6381".into(), 8192, 16383);

        // Find a key that routes to node-2 and confirm MOVED redirect
        let mut saw_local = false;
        let mut saw_moved = false;
        for i in 0..100 {
            match cluster.route_key(&format!("product:{i}")) {
                Ok(_) => saw_local = true,
                Err((slot, addr)) => {
                    assert!(slot >= 8192);
                    assert_eq!(addr, "10.0.0.2:6381");
                    saw_moved = true;
                }
            }
        }
        assert!(saw_local && saw_moved);

        // 3-node cluster requires quorum=2; 1 vote must NOT become Leader (split-brain guard)
        assert!(!cluster.ha.elect(1, 3));
        assert_eq!(cluster.ha.role, RaftRole::Follower);
        // 2 votes out of 3 elects Leader safely
        assert!(cluster.ha.elect(2, 3));
        assert_eq!(cluster.ha.role, RaftRole::Leader);
    }
}
