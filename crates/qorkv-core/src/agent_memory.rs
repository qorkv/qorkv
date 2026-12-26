//! Pure-Rust (`#![forbid(unsafe_code)]`) **3-Tier AI Agent Temporal Memory Engine** (`QOR.MEM.*`).
//!
//! Unifies the three memory layers production AI agents need inside one zero-dependency engine:
//! 1. **Working / Episodic Memory** (optional TTL, recency-ranked conversation & action traces).
//! 2. **Semantic Long-Term Recall** (hybrid cosine-similarity over optional L2-normalized vectors +
//!    lexical token overlap + entity tag filtering).
//! 3. **Temporal Truth & Supersede Audit Trail** (`QOR.MEM.SUPERSEDE` marks contradicted/outdated
//!    facts with `superseded_by = new_id` so active `RECALL` never hallucinates stale facts while
//!    `TIMELINE` preserves full temporal provenance, plus `FORGET` for GDPR/KVKK erasure).

use crate::CoreError;
use hashbrown::HashMap;
use serde::Serialize;

const MAX_MEMORIES_PER_TENANT: usize = 50_000;
const MAX_VEC_DIM: usize = 4096;

#[derive(Debug, Clone)]
struct MemoryRecord {
    id: String,
    agent_id: String,
    kind: String,
    content: String,
    tags: Vec<String>,
    unit_vec: Option<Box<[f32]>>,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    superseded_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryView {
    pub id: String,
    pub agent_id: String,
    pub kind: String,
    pub content: String,
    pub tags: Vec<String>,
    pub created_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f32>,
}

#[derive(Default)]
pub struct AgentMemoryStore {
    /// agent_id -> chronological records
    by_agent: HashMap<String, Vec<MemoryRecord>>,
    total_records: usize,
    next_seq: u64,
}

impl AgentMemoryStore {
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        agent_id: &str,
        kind: &str,
        content: String,
        tags: Vec<String>,
        raw_vec: Option<&[f32]>,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> Result<String, CoreError> {
        if self.total_records >= MAX_MEMORIES_PER_TENANT {
            self.purge_expired(now_ms);
            if self.total_records >= MAX_MEMORIES_PER_TENANT {
                return Err(CoreError::QuotaExceeded);
            }
        }
        let unit_vec = match raw_vec {
            Some(v) if !v.is_empty() => Some(normalize_vec(v)?),
            _ => None,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        let id = format!("mem_{}", self.next_seq);
        let expires_at_ms = ttl_secs.map(|s| now_ms.saturating_add(s.saturating_mul(1000)));

        let rec = MemoryRecord {
            id: id.clone(),
            agent_id: agent_id.to_string(),
            kind: kind.to_string(),
            content,
            tags,
            unit_vec,
            created_at_ms: now_ms,
            expires_at_ms,
            superseded_by: None,
        };
        self.by_agent
            .entry(agent_id.to_string())
            .or_default()
            .push(rec);
        self.total_records = self.total_records.saturating_add(1);
        Ok(id)
    }

    /// Hybrid recall: supports either a JSON float array vector query (`"[0.9,0.1,...]"`) or
    /// a natural-language lexical query, combined with recency decay and optional kind/tag filters.
    /// Automatically excludes expired and superseded memories.
    #[allow(clippy::too_many_arguments)]
    pub fn recall(
        &self,
        agent_id: &str,
        query: &str,
        limit: usize,
        kind_filter: Option<&str>,
        tag_filter: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<MemoryView>, CoreError> {
        let Some(records) = self.by_agent.get(agent_id) else {
            return Ok(Vec::new());
        };
        let lim = limit.clamp(1, 100);
        let query_vec = parse_optional_vec(query)?;
        let query_tokens: Vec<String> = if query_vec.is_none() {
            tokenize(query)
        } else {
            Vec::new()
        };

        let mut scored: Vec<(f32, &MemoryRecord)> = Vec::new();
        for rec in records {
            if rec.superseded_by.is_some() {
                continue;
            }
            if let Some(exp) = rec.expires_at_ms {
                if exp <= now_ms {
                    continue;
                }
            }
            if let Some(kf) = kind_filter {
                if !rec.kind.eq_ignore_ascii_case(kf) {
                    continue;
                }
            }
            if let Some(tf) = tag_filter {
                if !rec.tags.iter().any(|t| t.eq_ignore_ascii_case(tf)) {
                    continue;
                }
            }

            let age_hours = now_ms.saturating_sub(rec.created_at_ms) as f32 / 3_600_000.0;
            let recency_boost = 1.0 / (1.0 + age_hours * 0.05);

            let relevance = if let Some(ref qv) = query_vec {
                match &rec.unit_vec {
                    Some(rv) if rv.len() == qv.len() => dot(qv, rv).max(0.0),
                    _ => continue,
                }
            } else if query_tokens.is_empty() {
                recency_boost
            } else {
                let hay = rec.content.to_lowercase();
                let mut hits = 0usize;
                for tok in &query_tokens {
                    if hay.contains(tok.as_str())
                        || rec.tags.iter().any(|t| t.eq_ignore_ascii_case(tok))
                    {
                        hits += 1;
                    }
                }
                if hits == 0 {
                    continue;
                }
                (hits as f32 / query_tokens.len() as f32) * 0.85 + recency_boost * 0.15
            };

            scored.push((relevance, rec));
        }

        scored.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| b.1.created_at_ms.cmp(&a.1.created_at_ms))
        });

        Ok(scored
            .into_iter()
            .take(lim)
            .map(|(score, r)| to_view(r, Some(score)))
            .collect())
    }

    /// Atomically supersedes an outdated/contradicted memory `old_id` with `new_content`,
    /// preserving the old record in `TIMELINE` while removing it from active `RECALL`.
    pub fn supersede(
        &mut self,
        agent_id: &str,
        old_id: &str,
        new_content: String,
        raw_vec: Option<&[f32]>,
        now_ms: u64,
    ) -> Result<String, CoreError> {
        let (kind, tags, expires_at_ms) = {
            let Some(records) = self.by_agent.get(agent_id) else {
                return Err(CoreError::Codec(format!(
                    "memory '{old_id}' not found for agent '{agent_id}'"
                )));
            };
            let Some(old) = records.iter().find(|r| r.id == old_id) else {
                return Err(CoreError::Codec(format!(
                    "memory '{old_id}' not found for agent '{agent_id}'"
                )));
            };
            (old.kind.clone(), old.tags.clone(), old.expires_at_ms)
        };

        let unit_vec = match raw_vec {
            Some(v) if !v.is_empty() => Some(normalize_vec(v)?),
            _ => None,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        let new_id = format!("mem_{}", self.next_seq);

        if let Some(records) = self.by_agent.get_mut(agent_id) {
            if let Some(old) = records.iter_mut().find(|r| r.id == old_id) {
                old.superseded_by = Some(new_id.clone());
            }
            records.push(MemoryRecord {
                id: new_id.clone(),
                agent_id: agent_id.to_string(),
                kind,
                content: new_content,
                tags,
                unit_vec,
                created_at_ms: now_ms,
                expires_at_ms,
                superseded_by: None,
            });
            self.total_records = self.total_records.saturating_add(1);
        }
        Ok(new_id)
    }

    /// Chronological temporal audit trail for an agent (newest first).
    pub fn timeline(
        &self,
        agent_id: &str,
        limit: usize,
        include_superseded: bool,
        now_ms: u64,
    ) -> Vec<MemoryView> {
        let Some(records) = self.by_agent.get(agent_id) else {
            return Vec::new();
        };
        let lim = limit.clamp(1, 200);
        records
            .iter()
            .rev()
            .filter(|r| {
                (include_superseded || r.superseded_by.is_none())
                    && r.expires_at_ms.is_none_or(|exp| exp > now_ms)
            })
            .take(lim)
            .map(|r| to_view(r, None))
            .collect()
    }

    /// GDPR / KVKK hard-delete of a specific memory record.
    pub fn forget(&mut self, agent_id: &str, mem_id: &str) -> bool {
        let Some(records) = self.by_agent.get_mut(agent_id) else {
            return false;
        };
        let before = records.len();
        records.retain(|r| r.id != mem_id);
        let removed = before.saturating_sub(records.len());
        self.total_records = self.total_records.saturating_sub(removed);
        removed > 0
    }

    fn purge_expired(&mut self, now_ms: u64) {
        let mut removed = 0usize;
        for records in self.by_agent.values_mut() {
            let before = records.len();
            records.retain(|r| r.expires_at_ms.is_none_or(|exp| exp > now_ms));
            removed += before.saturating_sub(records.len());
        }
        self.total_records = self.total_records.saturating_sub(removed);
    }
}

fn to_view(r: &MemoryRecord, score: Option<f32>) -> MemoryView {
    MemoryView {
        id: r.id.clone(),
        agent_id: r.agent_id.clone(),
        kind: r.kind.clone(),
        content: r.content.clone(),
        tags: r.tags.clone(),
        created_at_ms: r.created_at_ms,
        expires_at_ms: r.expires_at_ms,
        superseded_by: r.superseded_by.clone(),
        score,
    }
}

fn tokenize(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_lowercase())
        .collect()
}

fn parse_optional_vec(raw: &str) -> Result<Option<Box<[f32]>>, CoreError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let parsed: Vec<f32> = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::Codec(format!("invalid memory query vector: {e}")))?;
        if parsed.is_empty() {
            return Ok(None);
        }
        return Ok(Some(normalize_vec(&parsed)?));
    }
    Ok(None)
}

fn normalize_vec(v: &[f32]) -> Result<Box<[f32]>, CoreError> {
    if v.is_empty() || v.len() > MAX_VEC_DIM {
        return Err(CoreError::Codec(format!(
            "memory vector dimension must be 1..={MAX_VEC_DIM}"
        )));
    }
    let mut sum = 0.0_f64;
    for &x in v {
        if !x.is_finite() {
            return Err(CoreError::Codec("non-finite float in memory vector".into()));
        }
        sum += (x as f64) * (x as f64);
    }
    let norm = sum.sqrt();
    if norm <= 1e-12 {
        return Err(CoreError::Codec("zero-norm memory vector".into()));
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
    fn agent_memory_add_recall_supersede_timeline_and_forget() {
        let mut mem = AgentMemoryStore::default();
        let m1 = mem
            .add(
                "support_bot",
                "preference",
                "Customer prefers Yurtiçi Kargo".into(),
                vec!["shipping".into(), "user:42".into()],
                Some(&[0.9, 0.1, 0.0]),
                None,
                1_000,
            )
            .unwrap();
        let _m2 = mem
            .add(
                "support_bot",
                "episodic",
                "Customer asked about invoice PDF".into(),
                vec!["billing".into(), "user:42".into()],
                Some(&[0.0, 0.1, 0.9]),
                Some(3600),
                2_000,
            )
            .unwrap();

        // Semantic vector recall finds shipping preference
        let hits = mem
            .recall(
                "support_bot",
                "[0.88,0.12,0.0]",
                5,
                None,
                Some("user:42"),
                3_000,
            )
            .unwrap();
        assert_eq!(hits[0].id, m1);

        // Supersede outdated shipping preference with new fact
        let m3 = mem
            .supersede(
                "support_bot",
                &m1,
                "Customer switched to Aras Kargo".into(),
                Some(&[0.9, 0.1, 0.0]),
                4_000,
            )
            .unwrap();

        // Active recall returns ONLY m3 (never stale m1!)
        let hits_after = mem
            .recall("support_bot", "kargo", 5, None, None, 5_000)
            .unwrap();
        assert_eq!(hits_after.len(), 1);
        assert_eq!(hits_after[0].id, m3);
        assert!(hits_after[0].content.contains("Aras Kargo"));

        // Timeline with include_superseded=true preserves full provenance (m3 -> m2 -> m1)
        let full_tl = mem.timeline("support_bot", 10, true, 5_000);
        assert_eq!(full_tl.len(), 3);
        let old_rec = full_tl.iter().find(|r| r.id == m1).unwrap();
        assert_eq!(old_rec.superseded_by.as_deref(), Some(m3.as_str()));

        // GDPR Forget hard-deletes m1
        assert!(mem.forget("support_bot", &m1));
        assert_eq!(mem.timeline("support_bot", 10, true, 5_000).len(), 2);
    }
}
