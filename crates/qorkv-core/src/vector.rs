use crate::CoreError;
use hashbrown::HashMap;
use serde::Serialize;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

const MAX_VECTOR_DIM: usize = 4096;
const MAX_TOP_K: usize = 100;

struct VectorRecord {
    /// Pre-normalized L2 unit vector so cosine similarity reduces to a pure SIMD-friendly dot product.
    unit_vec: Box<[f32]>,
    meta: Option<Value>,
}

#[derive(Default)]
struct VectorIndex {
    dim: usize,
    records: HashMap<Box<str>, VectorRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VectorMatch {
    pub id: String,
    pub score: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

#[derive(Debug, Clone)]
struct HeapItem {
    score: f32,
    id: Box<str>,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits() && self.id == other.id
    }
}
impl Eq for HeapItem {}

// Reverse ordering so BinaryHeap acts as a min-heap (smallest score popped first to keep Top-K).
impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| other.id.cmp(&self.id))
    }
}

/// Per-tenant in-memory Vector Search Engine (cosine similarity over pre-normalized f32 embeddings).
#[derive(Default)]
pub struct VectorStore {
    indexes: HashMap<String, VectorIndex>,
}

impl VectorStore {
    pub fn set(
        &mut self,
        index: &str,
        id: &str,
        raw_vec: &[f32],
        meta_json: Option<&[u8]>,
    ) -> Result<bool, CoreError> {
        if raw_vec.is_empty() || raw_vec.len() > MAX_VECTOR_DIM {
            return Err(CoreError::Codec(format!(
                "vector dimension must be between 1 and {MAX_VECTOR_DIM}"
            )));
        }
        let unit_vec = normalize(raw_vec)?;
        let meta = match meta_json {
            Some(bytes) if !bytes.is_empty() => Some(
                serde_json::from_slice::<Value>(bytes)
                    .map_err(|e| CoreError::Codec(format!("invalid vector metadata JSON: {e}")))?,
            ),
            _ => None,
        };

        let idx = self
            .indexes
            .entry(index.to_string())
            .or_insert_with(|| VectorIndex {
                dim: unit_vec.len(),
                records: HashMap::new(),
            });

        if idx.dim != unit_vec.len() {
            return Err(CoreError::Codec(format!(
                "dimension mismatch for index '{index}': expected {}, got {}",
                idx.dim,
                unit_vec.len()
            )));
        }

        let is_new = idx
            .records
            .insert(Box::from(id), VectorRecord { unit_vec, meta })
            .is_none();
        Ok(is_new)
    }

    pub fn delete(&mut self, index: &str, id: &str) -> bool {
        let Some(idx) = self.indexes.get_mut(index) else {
            return false;
        };
        idx.records.remove(id).is_some()
    }

    pub fn info(&self, index: &str) -> (usize, usize) {
        self.indexes
            .get(index)
            .map(|i| (i.records.len(), i.dim))
            .unwrap_or((0, 0))
    }

    pub fn clear(&mut self) {
        self.indexes.clear();
    }

    /// Top-K cosine similarity search using a bounded min-heap and LLVM-auto-vectorizable dot product.
    pub fn search(
        &self,
        index: &str,
        query: &[f32],
        top_k: usize,
    ) -> Result<Vec<VectorMatch>, CoreError> {
        let Some(idx) = self.indexes.get(index) else {
            return Ok(Vec::new());
        };
        if query.len() != idx.dim {
            return Err(CoreError::Codec(format!(
                "query dimension mismatch for index '{index}': expected {}, got {}",
                idx.dim,
                query.len()
            )));
        }
        let q_unit = normalize(query)?;
        let k = top_k.clamp(1, MAX_TOP_K);
        let mut heap: BinaryHeap<HeapItem> = BinaryHeap::with_capacity(k + 1);

        for (id, rec) in &idx.records {
            let score = dot_product(&q_unit, &rec.unit_vec);
            if heap.len() < k {
                heap.push(HeapItem {
                    score,
                    id: id.clone(),
                });
            } else if let Some(min_top) = heap.peek() {
                if score > min_top.score {
                    heap.pop();
                    heap.push(HeapItem {
                        score,
                        id: id.clone(),
                    });
                }
            }
        }

        let mut items: Vec<HeapItem> = heap.into_vec();
        items.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));

        Ok(items
            .into_iter()
            .map(|item| {
                let meta = idx.records.get(&item.id).and_then(|r| r.meta.clone());
                VectorMatch {
                    id: item.id.to_string(),
                    score: item.score,
                    meta,
                }
            })
            .collect())
    }
}

/// Parses a vector from either JSON array (`[0.1, 0.2, 0.3]`) or comma-separated floats (`0.1,0.2,0.3`).
pub fn parse_vector(raw: &str) -> Result<Vec<f32>, CoreError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<f32>>(trimmed)
            .map_err(|e| CoreError::Codec(format!("invalid JSON vector: {e}")))
    } else {
        trimmed
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                s.trim()
                    .parse::<f32>()
                    .map_err(|_| CoreError::Codec(format!("invalid float in vector: '{s}'")))
            })
            .collect()
    }
}

fn normalize(v: &[f32]) -> Result<Box<[f32]>, CoreError> {
    let mut sum_sq = 0.0f32;
    for &x in v {
        if !x.is_finite() {
            return Err(CoreError::Codec("vector contains NaN or Inf".to_string()));
        }
        sum_sq += x * x;
    }
    let norm = sum_sq.sqrt();
    if norm == 0.0 {
        return Err(CoreError::Codec(
            "zero-norm vector cannot be normalized for cosine similarity".to_string(),
        ));
    }
    let inv = 1.0 / norm;
    Ok(v.iter()
        .map(|&x| x * inv)
        .collect::<Vec<f32>>()
        .into_boxed_slice())
}

#[inline]
fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_cosine_topk_search_and_dimension_guard() {
        let mut store = VectorStore::default();
        assert!(store
            .set("emb", "doc:1", &[1.0, 0.0, 0.0], Some(br#"{"tag":"a"}"#))
            .unwrap());
        assert!(store
            .set("emb", "doc:2", &[0.9, 0.1, 0.0], Some(br#"{"tag":"b"}"#))
            .unwrap());
        assert!(store.set("emb", "doc:3", &[0.0, 1.0, 0.0], None).unwrap());

        assert_eq!(store.info("emb"), (3, 3));

        // Dimension mismatch rejected cleanly
        assert!(store.set("emb", "bad", &[1.0, 2.0], None).is_err());

        let hits = store.search("emb", &[1.0, 0.0, 0.0], 2).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "doc:1");
        assert!(hits[0].score > 0.999);
        assert_eq!(hits[1].id, "doc:2");
        assert!(hits[1].score > 0.99);
        assert_eq!(hits[0].meta.as_ref().unwrap()["tag"], "a");
    }
}
