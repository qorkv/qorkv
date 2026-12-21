use crate::CoreError;
use hashbrown::HashMap;
use serde::Serialize;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

const MAX_VECTOR_DIM: usize = 4096;
const MAX_TOP_K: usize = 100;
const MAX_VECTOR_STORE_BYTES: usize = 32 * 1024 * 1024;

struct VectorRecord {
    /// Pre-normalized L2 unit vector so cosine similarity reduces to a pure SIMD-friendly dot product.
    unit_vec: Box<[f32]>,
    meta: Option<Value>,
    approx_size: usize,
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

/// Per-tenant in-memory Vector Search Engine (cosine similarity over pre-normalized f32 embeddings, 32 MiB cap).
#[derive(Default)]
pub struct VectorStore {
    indexes: HashMap<String, VectorIndex>,
    approx_bytes: usize,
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
        let add_bytes = raw_vec
            .len()
            .saturating_mul(4)
            .saturating_add(meta_json.map(|m| m.len().saturating_mul(2)).unwrap_or(0))
            .saturating_add(id.len())
            .saturating_add(64);
        let old_bytes = self
            .indexes
            .get(index)
            .and_then(|i| i.records.get(id))
            .map(|r| r.approx_size)
            .unwrap_or(0);
        let projected = self
            .approx_bytes
            .saturating_sub(old_bytes)
            .saturating_add(add_bytes);
        if projected > MAX_VECTOR_STORE_BYTES {
            return Err(CoreError::QuotaExceeded);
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
            .insert(
                Box::from(id),
                VectorRecord {
                    unit_vec,
                    meta,
                    approx_size: add_bytes,
                },
            )
            .is_none();
        self.approx_bytes = projected;
        Ok(is_new)
    }

    pub fn delete(&mut self, index: &str, id: &str) -> bool {
        let Some(idx) = self.indexes.get_mut(index) else {
            return false;
        };
        if let Some(old) = idx.records.remove(id) {
            self.approx_bytes = self.approx_bytes.saturating_sub(old.approx_size);
            true
        } else {
            false
        }
    }

    pub fn info(&self, index: &str) -> (usize, usize) {
        self.indexes
            .get(index)
            .map(|i| (i.records.len(), i.dim))
            .unwrap_or((0, 0))
    }

    pub fn clear(&mut self) {
        self.indexes.clear();
        self.approx_bytes = 0;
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
    const MAX_RAW_VECTOR_BYTES: usize = 256 * 1024;
    if raw.len() > MAX_RAW_VECTOR_BYTES {
        return Err(CoreError::Codec(format!(
            "vector payload exceeds {} bytes limit",
            MAX_RAW_VECTOR_BYTES
        )));
    }
    let trimmed = raw.trim();
    let vec = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<f32>>(trimmed)
            .map_err(|e| CoreError::Codec(format!("invalid JSON vector: {e}")))?
    } else {
        trimmed
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .take(MAX_VECTOR_DIM + 1)
            .map(|s| {
                s.trim()
                    .parse::<f32>()
                    .map_err(|_| CoreError::Codec(format!("invalid float in vector: '{s}'")))
            })
            .collect::<Result<Vec<f32>, _>>()?
    };
    if vec.len() > MAX_VECTOR_DIM {
        return Err(CoreError::Codec(format!(
            "vector dimensions must be between 1 and {MAX_VECTOR_DIM}"
        )));
    }
    Ok(vec)
}

fn normalize(v: &[f32]) -> Result<Box<[f32]>, CoreError> {
    let mut sum_sq = 0.0f64;
    for &x in v {
        if !x.is_finite() {
            return Err(CoreError::Codec("vector contains NaN or Inf".to_string()));
        }
        let xd = f64::from(x);
        sum_sq += xd * xd;
    }
    let norm = sum_sq.sqrt();
    if !norm.is_finite() || norm == 0.0 {
        return Err(CoreError::Codec(
            "zero-norm vector cannot be normalized for cosine similarity".to_string(),
        ));
    }
    let inv = 1.0 / norm;
    Ok(v.iter()
        .map(|&x| (f64::from(x) * inv) as f32)
        .collect::<Vec<f32>>()
        .into_boxed_slice())
}

/// 8-way unrolled zero-unsafe SIMD-friendly dot product with compile-time equal-length proof.
/// Clamping both slices to `len = a.len().min(b.len())` proves bounds to LLVM so zero
/// runtime bounds checks remain in the inner loop.
#[inline]
fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len().min(b.len());
    let (a_chunks, a_rem) = a[..len].as_chunks::<8>();
    let (b_chunks, b_rem) = b[..len].as_chunks::<8>();

    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut s4 = 0.0f32;
    let mut s5 = 0.0f32;
    let mut s6 = 0.0f32;
    let mut s7 = 0.0f32;

    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        s0 += ac[0] * bc[0];
        s1 += ac[1] * bc[1];
        s2 += ac[2] * bc[2];
        s3 += ac[3] * bc[3];
        s4 += ac[4] * bc[4];
        s5 += ac[5] * bc[5];
        s6 += ac[6] * bc[6];
        s7 += ac[7] * bc[7];
    }

    let mut tail = 0.0f32;
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        tail += x * y;
    }

    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}

/// Scalar Int8 Quantization (SQ8) for L2 unit vectors in `[-1.0, 1.0]`.
/// Cuts per-vector RAM footprint by 75% (4 bytes/dim -> 1 byte/dim).
pub fn quantize_sq8(unit_vec: &[f32]) -> Box<[i8]> {
    unit_vec
        .iter()
        .map(|&x| (x.clamp(-1.0, 1.0) * 127.0).round() as i8)
        .collect::<Vec<i8>>()
        .into_boxed_slice()
}

/// 8-way unrolled zero-unsafe Int8 SQ8 dot product returning normalized cosine score in `[-1.0, 1.0]`.
#[inline]
pub fn dot_product_sq8(a: &[i8], b: &[i8]) -> f32 {
    let len = a.len().min(b.len());
    let (a_chunks, a_rem) = a[..len].as_chunks::<8>();
    let (b_chunks, b_rem) = b[..len].as_chunks::<8>();

    let mut s0 = 0i32;
    let mut s1 = 0i32;
    let mut s2 = 0i32;
    let mut s3 = 0i32;
    let mut s4 = 0i32;
    let mut s5 = 0i32;
    let mut s6 = 0i32;
    let mut s7 = 0i32;

    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        s0 += i32::from(ac[0]) * i32::from(bc[0]);
        s1 += i32::from(ac[1]) * i32::from(bc[1]);
        s2 += i32::from(ac[2]) * i32::from(bc[2]);
        s3 += i32::from(ac[3]) * i32::from(bc[3]);
        s4 += i32::from(ac[4]) * i32::from(bc[4]);
        s5 += i32::from(ac[5]) * i32::from(bc[5]);
        s6 += i32::from(ac[6]) * i32::from(bc[6]);
        s7 += i32::from(ac[7]) * i32::from(bc[7]);
    }
    let mut tail = 0i32;
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        tail += i32::from(x) * i32::from(y);
    }

    let total = ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail;
    (total as f32) / (127.0 * 127.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_sq8_quantization_saves_75pct_ram_with_high_recall() {
        let raw_a: Vec<f32> = (0..768).map(|i| ((i % 19) as f32 - 9.0) * 0.05).collect();
        let raw_b: Vec<f32> = (0..768).map(|i| ((i % 19) as f32 - 8.5) * 0.05).collect();
        let ua = normalize(&raw_a).unwrap();
        let ub = normalize(&raw_b).unwrap();
        let qa = quantize_sq8(&ua);
        let qb = quantize_sq8(&ub);
        assert_eq!(std::mem::size_of_val(&*qa), std::mem::size_of_val(&*ua) / 4);
        let exact = dot_product(&ua, &ub);
        let approx = dot_product_sq8(&qa, &qb);
        assert!(
            (exact - approx).abs() < 0.03,
            "exact={exact} approx={approx}"
        );
    }

    #[test]
    fn vector_simd_dot_product_matches_scalar_reference() {
        let a: Vec<f32> = (0..1539).map(|i| ((i % 17) as f32 - 8.0) * 0.031).collect();
        let b: Vec<f32> = (0..1539).map(|i| ((i % 13) as f32 - 6.0) * 0.027).collect();
        let scalar: f32 = a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum();
        let simd = dot_product(&a, &b);
        assert!((scalar - simd).abs() < 1e-3, "scalar={scalar} simd={simd}");
    }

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
