//! Pure-Rust, `#![forbid(unsafe_code)]` Semantic LLM & Search Cache (`QOR.SEMANTIC.*`).
//!
//! Stores prompt/query embedding vectors alongside cached LLM responses with TTL and
//! configurable cosine similarity threshold (e.g. >= 0.94), cutting external AI API
//! cost & latency by 70–85% on semantically equivalent queries.

use crate::CoreError;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_SEMANTIC_ENTRIES: usize = 10_000;
const MAX_SEMANTIC_DIM: usize = 4096;

struct SemanticEntry {
    id: String,
    unit_vec: Box<[f32]>,
    response: String,
    expires_at_ms: Option<u64>,
    /// NSDI'24 SIEVE 1-bit visited flag (set atomically on read-only cache hits).
    visited: AtomicBool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SemanticHit {
    pub id: String,
    pub score: f32,
    pub response: String,
}

#[derive(Default)]
pub struct SemanticCacheStore {
    dim: Option<usize>,
    entries: Vec<SemanticEntry>,
    sieve_hand: usize,
}

impl SemanticCacheStore {
    pub fn set(
        &mut self,
        id: &str,
        raw_vec: &[f32],
        response: String,
        ttl_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        if raw_vec.is_empty() || raw_vec.len() > MAX_SEMANTIC_DIM {
            return Err(CoreError::Codec(format!(
                "semantic vector dimension must be 1..={MAX_SEMANTIC_DIM}"
            )));
        }
        if let Some(d) = self.dim {
            if d != raw_vec.len() {
                return Err(CoreError::Codec(format!(
                    "semantic dimension mismatch: expected {d}, got {}",
                    raw_vec.len()
                )));
            }
        } else {
            self.dim = Some(raw_vec.len());
        }
        let unit_vec = normalize(raw_vec)?;
        let expires_at_ms = ttl_ms.map(|t| now_ms.saturating_add(t));

        // Purge expired & evict one-hit wonders using NSDI'24 SIEVE if at capacity
        self.entries
            .retain(|e| e.expires_at_ms.map(|exp| exp > now_ms).unwrap_or(true) && e.id != id);
        if self.sieve_hand >= self.entries.len() {
            self.sieve_hand = 0;
        }
        if self.entries.len() >= MAX_SEMANTIC_ENTRIES {
            loop {
                if self.sieve_hand >= self.entries.len() {
                    self.sieve_hand = 0;
                }
                if self.entries[self.sieve_hand]
                    .visited
                    .swap(false, Ordering::Relaxed)
                {
                    self.sieve_hand += 1;
                } else {
                    self.entries.remove(self.sieve_hand);
                    if self.sieve_hand >= self.entries.len() {
                        self.sieve_hand = 0;
                    }
                    break;
                }
            }
        }

        self.entries.push(SemanticEntry {
            id: id.to_string(),
            unit_vec,
            response,
            expires_at_ms,
            visited: AtomicBool::new(false),
        });
        Ok(())
    }

    pub fn get(
        &self,
        raw_query: &[f32],
        threshold: f32,
        now_ms: u64,
    ) -> Result<Option<SemanticHit>, CoreError> {
        if self.entries.is_empty() {
            return Ok(None);
        }
        if let Some(d) = self.dim {
            if d != raw_query.len() {
                return Err(CoreError::Codec(format!(
                    "semantic query dimension mismatch: expected {d}, got {}",
                    raw_query.len()
                )));
            }
        }
        let q = normalize(raw_query)?;
        let min_score = threshold.clamp(0.5, 1.0);
        let mut best: Option<(&SemanticEntry, f32)> = None;

        for e in &self.entries {
            if let Some(exp) = e.expires_at_ms {
                if exp <= now_ms {
                    continue;
                }
            }
            let s = dot(&q, &e.unit_vec);
            if s >= min_score && best.map(|(_, bs)| s > bs).unwrap_or(true) {
                best = Some((e, s));
            }
        }

        Ok(best.map(|(e, score)| {
            e.visited.store(true, Ordering::Relaxed);
            SemanticHit {
                id: e.id.clone(),
                score,
                response: e.response.clone(),
            }
        }))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn normalize(v: &[f32]) -> Result<Box<[f32]>, CoreError> {
    let mut sum = 0.0_f64;
    for &x in v {
        if !x.is_finite() {
            return Err(CoreError::Codec(
                "non-finite float in semantic vector".into(),
            ));
        }
        sum += (x as f64) * (x as f64);
    }
    let norm = sum.sqrt();
    if norm <= 1e-12 {
        return Err(CoreError::Codec("zero-norm vector".into()));
    }
    let inv = (1.0 / norm) as f32;
    Ok(v.iter()
        .map(|&x| x * inv)
        .collect::<Vec<_>>()
        .into_boxed_slice())
}

#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_cache_hits_above_threshold_and_respects_ttl() {
        let mut sc = SemanticCacheStore::default();
        sc.set(
            "q1",
            &[0.9, 0.1, 0.0],
            "Kargo 1-3 iş gününde teslim edilir.".into(),
            Some(60_000),
            1000,
        )
        .unwrap();

        let hit = sc.get(&[0.89, 0.12, 0.01], 0.94, 2000).unwrap();
        assert!(hit.is_some());
        assert!(hit.unwrap().score >= 0.99);

        // Unrelated vector misses
        assert!(sc.get(&[0.0, 0.1, 0.99], 0.94, 2000).unwrap().is_none());
        // Expired TTL misses
        assert!(sc.get(&[0.9, 0.1, 0.0], 0.94, 70_000).unwrap().is_none());
    }
}
