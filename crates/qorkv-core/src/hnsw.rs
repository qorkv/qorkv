//! Pure-Rust, `#![forbid(unsafe_code)]` Hierarchical Navigable Small World (HNSW)
//! Approximate Nearest Neighbor (ANN) index (Malkov & Yashunin, IEEE TPAMI 2020).
//!
//! Designed for million-scale semantic vector search (`O(log N)` query complexity)
//! over pre-normalized L2 unit vectors using cosine similarity dot products.

use crate::CoreError;
use hashbrown::{HashMap, HashSet};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

const DEFAULT_M: usize = 16;
const DEFAULT_EF_CONSTRUCTION: usize = 64;
const DEFAULT_EF_SEARCH: usize = 48;
const MAX_HNSW_DIM: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct HnswMatch {
    pub id: String,
    pub score: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct HnswStats {
    pub nodes: usize,
    pub dim: usize,
    pub max_level: usize,
    pub m: usize,
    pub ef_construction: usize,
    pub ef_search: usize,
}

#[derive(Clone, Copy)]
struct Cand {
    score: f32,
    node: usize,
}

impl PartialEq for Cand {
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits() && self.node == other.node
    }
}
impl Eq for Cand {}

// Max-heap ordering (highest similarity score popped first)
impl PartialOrd for Cand {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Cand {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| self.node.cmp(&other.node))
    }
}

#[derive(Clone, Copy)]
struct RevCand(Cand);

impl PartialEq for RevCand {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for RevCand {}

// Min-heap ordering (lowest similarity score popped first)
impl PartialOrd for RevCand {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for RevCand {
    fn cmp(&self, other: &Self) -> Ordering {
        other.0.cmp(&self.0)
    }
}

struct HnswNode {
    id: Box<str>,
    vec: Box<[f32]>,
    neighbors: Vec<Vec<usize>>,
    deleted: bool,
}

/// Safe, tenant-local HNSW graph index for sub-millisecond `O(log N)` semantic search.
pub struct HnswIndex {
    dim: usize,
    m: usize,
    m_max0: usize,
    ef_construction: usize,
    ef_search: usize,
    ml: f64,
    entry_point: Option<usize>,
    max_level: usize,
    nodes: Vec<HnswNode>,
    id_to_node: HashMap<Box<str>, usize>,
    rng_state: u64,
}

impl HnswIndex {
    pub fn new(dim: usize) -> Result<Self, CoreError> {
        Self::with_params(dim, DEFAULT_M, DEFAULT_EF_CONSTRUCTION, DEFAULT_EF_SEARCH)
    }

    pub fn with_params(
        dim: usize,
        m: usize,
        ef_construction: usize,
        ef_search: usize,
    ) -> Result<Self, CoreError> {
        if dim == 0 || dim > MAX_HNSW_DIM {
            return Err(CoreError::Codec(format!(
                "HNSW vector dimension must be in 1..={MAX_HNSW_DIM}"
            )));
        }
        let m = m.clamp(4, 64);
        Ok(Self {
            dim,
            m,
            m_max0: m * 2,
            ef_construction: ef_construction.max(m),
            ef_search: ef_search.max(m),
            ml: 1.0 / (m as f64).ln(),
            entry_point: None,
            max_level: 0,
            nodes: Vec::new(),
            id_to_node: HashMap::new(),
            rng_state: 0x9E37_79B9_7F4A_7C15,
        })
    }

    pub fn stats(&self) -> HnswStats {
        let active = self.nodes.iter().filter(|n| !n.deleted).count();
        HnswStats {
            nodes: active,
            dim: self.dim,
            max_level: self.max_level,
            m: self.m,
            ef_construction: self.ef_construction,
            ef_search: self.ef_search,
        }
    }

    fn next_uniform(&mut self) -> f64 {
        // Deterministic SplitMix64 PRNG (zero unsafe, zero external rand crate)
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        ((z >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0)
    }

    fn sample_level(&mut self) -> usize {
        let u = self.next_uniform().clamp(1e-12, 1.0);
        ((-u.ln()) * self.ml).floor() as usize
    }

    pub fn insert(&mut self, id: &str, raw_vec: &[f32]) -> Result<bool, CoreError> {
        if raw_vec.len() != self.dim {
            return Err(CoreError::Codec(format!(
                "HNSW dimension mismatch: expected {}, got {}",
                self.dim,
                raw_vec.len()
            )));
        }
        let unit = normalize_unit(raw_vec)?;

        if let Some(&existing) = self.id_to_node.get(id) {
            self.nodes[existing].vec = unit;
            self.nodes[existing].deleted = false;
            return Ok(false);
        }

        let level = self.sample_level().min(16);
        let node_idx = self.nodes.len();
        self.nodes.push(HnswNode {
            id: id.into(),
            vec: unit,
            neighbors: vec![Vec::new(); level + 1],
            deleted: false,
        });
        self.id_to_node.insert(id.into(), node_idx);

        let Some(mut ep) = self.entry_point else {
            self.entry_point = Some(node_idx);
            self.max_level = level;
            return Ok(true);
        };

        let query = self.nodes[node_idx].vec.clone();
        let mut ep_score = dot(&query, &self.nodes[ep].vec);

        // 1. Greedy descent from max_level down to level + 1
        for lc in (level + 1..=self.max_level).rev() {
            loop {
                let mut improved = false;
                let nbrs = &self.nodes[ep].neighbors[lc];
                for &nb in nbrs {
                    let s = dot(&query, &self.nodes[nb].vec);
                    if s > ep_score {
                        ep_score = s;
                        ep = nb;
                        improved = true;
                    }
                }
                if !improved {
                    break;
                }
            }
        }

        // 2. Beam search & bidirectional neighbor linking from min(level, max_level) down to 0
        let top = level.min(self.max_level);
        for lc in (0..=top).rev() {
            let candidates = self.search_layer(&query, ep, self.ef_construction, lc);
            if let Some(best) = candidates.first() {
                ep = best.node;
            }
            let max_conn = if lc == 0 { self.m_max0 } else { self.m };
            let selected: Vec<usize> = candidates
                .into_iter()
                .filter(|c| c.node != node_idx)
                .take(max_conn)
                .map(|c| c.node)
                .collect();

            self.nodes[node_idx].neighbors[lc] = selected.clone();

            for nb in selected {
                if lc < self.nodes[nb].neighbors.len() {
                    let nbr_list = &mut self.nodes[nb].neighbors[lc];
                    if !nbr_list.contains(&node_idx) {
                        nbr_list.push(node_idx);
                    }
                    if nbr_list.len() > max_conn {
                        let nb_vec = self.nodes[nb].vec.clone();
                        let mut scored: Vec<(f32, usize)> = self.nodes[nb].neighbors[lc]
                            .iter()
                            .map(|&other| (dot(&nb_vec, &self.nodes[other].vec), other))
                            .collect();
                        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
                        scored.truncate(max_conn);
                        self.nodes[nb].neighbors[lc] = scored.into_iter().map(|(_, n)| n).collect();
                    }
                }
            }
        }

        if level > self.max_level {
            self.max_level = level;
            self.entry_point = Some(node_idx);
        }

        Ok(true)
    }

    pub fn delete(&mut self, id: &str) -> bool {
        if let Some(&idx) = self.id_to_node.get(id) {
            if !self.nodes[idx].deleted {
                self.nodes[idx].deleted = true;
                return true;
            }
        }
        false
    }

    pub fn search(
        &self,
        raw_query: &[f32],
        k: usize,
        ef: Option<usize>,
    ) -> Result<Vec<HnswMatch>, CoreError> {
        if raw_query.len() != self.dim {
            return Err(CoreError::Codec(format!(
                "HNSW query dimension mismatch: expected {}, got {}",
                self.dim,
                raw_query.len()
            )));
        }
        let k = k.clamp(1, 256);
        let Some(mut ep) = self.entry_point else {
            return Ok(Vec::new());
        };
        let query = normalize_unit(raw_query)?;

        // For very small graphs, exact scan is both faster and 100% exact.
        if self.nodes.len() <= 64 {
            let mut all: Vec<HnswMatch> = self
                .nodes
                .iter()
                .filter(|n| !n.deleted)
                .map(|n| HnswMatch {
                    id: n.id.to_string(),
                    score: dot(&query, &n.vec),
                })
                .collect();
            all.sort_by(|a, b| b.score.total_cmp(&a.score));
            all.truncate(k);
            return Ok(all);
        }

        let mut ep_score = dot(&query, &self.nodes[ep].vec);
        for lc in (1..=self.max_level).rev() {
            loop {
                let mut improved = false;
                for &nb in &self.nodes[ep].neighbors[lc] {
                    let s = dot(&query, &self.nodes[nb].vec);
                    if s > ep_score {
                        ep_score = s;
                        ep = nb;
                        improved = true;
                    }
                }
                if !improved {
                    break;
                }
            }
        }

        let ef_val = ef.unwrap_or(self.ef_search).max(k);
        let results = self.search_layer(&query, ep, ef_val, 0);
        Ok(results
            .into_iter()
            .filter(|c| !self.nodes[c.node].deleted)
            .take(k)
            .map(|c| HnswMatch {
                id: self.nodes[c.node].id.to_string(),
                score: c.score,
            })
            .collect())
    }

    fn search_layer(&self, query: &[f32], ep: usize, ef: usize, level: usize) -> Vec<Cand> {
        let mut visited = HashSet::with_capacity(ef * 4);
        visited.insert(ep);

        let ep_score = dot(query, &self.nodes[ep].vec);
        let start = Cand {
            score: ep_score,
            node: ep,
        };

        let mut candidates = BinaryHeap::new();
        candidates.push(start);

        let mut best = BinaryHeap::new();
        best.push(RevCand(start));

        while let Some(curr) = candidates.pop() {
            let worst_best = best.peek().map(|r| r.0.score).unwrap_or(f32::NEG_INFINITY);
            if curr.score < worst_best && best.len() >= ef {
                break;
            }
            if level >= self.nodes[curr.node].neighbors.len() {
                continue;
            }
            for &nb in &self.nodes[curr.node].neighbors[level] {
                if !visited.insert(nb) {
                    continue;
                }
                let s = dot(query, &self.nodes[nb].vec);
                let worst = best.peek().map(|r| r.0.score).unwrap_or(f32::NEG_INFINITY);
                if s > worst || best.len() < ef {
                    let c = Cand { score: s, node: nb };
                    candidates.push(c);
                    best.push(RevCand(c));
                    if best.len() > ef {
                        best.pop();
                    }
                }
            }
        }

        let mut out: Vec<Cand> = best.into_iter().map(|r| r.0).collect();
        out.sort_by(|a, b| b.score.total_cmp(&a.score));
        out
    }
}

fn normalize_unit(v: &[f32]) -> Result<Box<[f32]>, CoreError> {
    let mut sum = 0.0_f64;
    for &x in v {
        if !x.is_finite() {
            return Err(CoreError::Codec("vector contains NaN or Inf".into()));
        }
        sum += (x as f64) * (x as f64);
    }
    let norm = sum.sqrt();
    if norm <= 1e-12 {
        return Err(CoreError::Codec("zero-norm vector is not allowed".into()));
    }
    let inv = (1.0 / norm) as f32;
    Ok(v.iter()
        .map(|&x| x * inv)
        .collect::<Vec<_>>()
        .into_boxed_slice())
}

#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut s0 = 0.0_f32;
    let mut s1 = 0.0_f32;
    let mut s2 = 0.0_f32;
    let mut s3 = 0.0_f32;
    let chunks = a.len() / 4;
    for i in 0..chunks {
        let j = i * 4;
        s0 += a[j] * b[j];
        s1 += a[j + 1] * b[j + 1];
        s2 += a[j + 2] * b[j + 2];
        s3 += a[j + 3] * b[j + 3];
    }
    let mut tail = 0.0_f32;
    for i in (chunks * 4)..a.len() {
        tail += a[i] * b[i];
    }
    (s0 + s1) + (s2 + s3) + tail
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_vec(seed: u64, dim: usize) -> Vec<f32> {
        let mut s = seed.wrapping_add(1);
        (0..dim)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let f = ((s >> 33) as f32) / ((1u32 << 31) as f32);
                f * 2.0 - 1.0
            })
            .collect()
    }

    #[test]
    fn hnsw_high_recall_and_delete() {
        let dim = 32;
        let mut idx = HnswIndex::with_params(dim, 16, 64, 64).unwrap();
        let mut exact_vecs = Vec::new();
        for i in 0..400u64 {
            let v = pseudo_vec(i + 100, dim);
            idx.insert(&format!("doc:{i}"), &v).unwrap();
            exact_vecs.push((format!("doc:{i}"), normalize_unit(&v).unwrap()));
        }
        assert_eq!(idx.stats().nodes, 400);

        let q = pseudo_vec(9999, dim);
        let q_unit = normalize_unit(&q).unwrap();
        let mut exact: Vec<(String, f32)> = exact_vecs
            .iter()
            .map(|(id, u)| (id.clone(), dot(&q_unit, u)))
            .collect();
        exact.sort_by(|a, b| b.1.total_cmp(&a.1));
        let truth: HashSet<String> = exact.iter().take(10).map(|(id, _)| id.clone()).collect();

        let approx = idx.search(&q, 10, Some(64)).unwrap();
        let hits = approx.iter().filter(|m| truth.contains(&m.id)).count();
        assert!(hits >= 8, "expected >= 80% recall@10, got {hits}/10");

        let top_id = approx[0].id.clone();
        assert!(idx.delete(&top_id));
        let after = idx.search(&q, 10, Some(64)).unwrap();
        assert!(after.iter().all(|m| m.id != top_id));
    }
}
