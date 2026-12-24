use crate::vector::VectorMatch;
use crate::CoreError;
use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Maximum per-tenant RAM budget for full-text search indexes (32 MiB).
const MAX_SEARCH_BYTES_PER_TENANT: usize = 32 * 1024 * 1024;
/// Standard BM25 parameters.
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
/// Standard Reciprocal Rank Fusion constant.
const RRF_K: f64 = 60.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub score: f64,
    pub doc: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub total: usize,
    pub hits: Vec<SearchHit>,
    pub facets: BTreeMap<String, BTreeMap<String, usize>>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub limit: usize,
    pub offset: usize,
    pub filters: Vec<(String, String)>,
    pub ranges: Vec<(String, Option<f64>, Option<f64>)>,
    pub sort_by: Option<(String, bool)>, // (field, ascending)
    pub facet_fields: Vec<String>,
}

#[derive(Debug, Clone)]
struct IndexedDoc {
    raw: Value,
    doc_len: usize,
    term_freqs: HashMap<String, u32>,
    facets: HashMap<String, String>,
    numerics: HashMap<String, f64>,
    approx_bytes: usize,
}

#[derive(Debug, Default)]
struct SearchIndex {
    docs: HashMap<String, IndexedDoc>,
    /// term -> set of doc_ids containing that term
    postings: HashMap<String, HashSet<String>>,
    total_tokens: usize,
}

impl SearchIndex {
    fn avg_doc_len(&self) -> f64 {
        if self.docs.is_empty() {
            1.0
        } else {
            (self.total_tokens as f64 / self.docs.len() as f64).max(1.0)
        }
    }
}

/// Per-tenant full-text, faceted, typo-tolerant & hybrid BM25+Vector search engine.
#[derive(Debug, Default)]
pub struct SearchStore {
    indexes: HashMap<String, SearchIndex>,
    used_bytes: usize,
}

impl SearchStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_doc(&mut self, index: &str, id: &str, json_bytes: &[u8]) -> Result<(), CoreError> {
        let value: Value = serde_json::from_slice(json_bytes)
            .map_err(|e| CoreError::Codec(format!("invalid JSON document: {e}")))?;

        let mut text_buf = String::new();
        let mut facets = HashMap::new();
        let mut numerics = HashMap::new();

        if let Some(obj) = value.as_object() {
            for (k, v) in obj {
                match v {
                    Value::String(s) => {
                        if !text_buf.is_empty() {
                            text_buf.push(' ');
                        }
                        text_buf.push_str(s);
                        if s.len() <= 96 {
                            facets.insert(k.clone(), s.clone());
                        }
                    }
                    Value::Number(n) => {
                        if let Some(f) = n.as_f64() {
                            if f.is_finite() {
                                numerics.insert(k.clone(), f);
                            }
                        }
                    }
                    Value::Bool(b) => {
                        facets.insert(k.clone(), if *b { "true" } else { "false" }.to_string());
                    }
                    Value::Array(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                if !text_buf.is_empty() {
                                    text_buf.push(' ');
                                }
                                text_buf.push_str(s);
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else if let Some(s) = value.as_str() {
            text_buf.push_str(s);
        }

        let tokens = fold_and_tokenize(&text_buf);
        let doc_len = tokens.len();
        let mut term_freqs: HashMap<String, u32> = HashMap::new();
        for t in tokens {
            *term_freqs.entry(t).or_insert(0) += 1;
        }

        let approx_bytes = json_bytes.len()
            + id.len()
            + term_freqs.len() * 32
            + facets.len() * 32
            + numerics.len() * 24
            + 64;

        let prev_bytes = self
            .indexes
            .get(index)
            .and_then(|idx| idx.docs.get(id))
            .map(|d| d.approx_bytes)
            .unwrap_or(0);

        let projected = self
            .used_bytes
            .saturating_sub(prev_bytes)
            .saturating_add(approx_bytes);
        if projected > MAX_SEARCH_BYTES_PER_TENANT {
            return Err(CoreError::QuotaExceeded);
        }

        // Remove old postings if replacing existing doc
        let _ = self.del_doc(index, id);

        let idx = self.indexes.entry(index.to_string()).or_default();
        idx.total_tokens = idx.total_tokens.saturating_add(doc_len);
        for term in term_freqs.keys() {
            idx.postings
                .entry(term.clone())
                .or_default()
                .insert(id.to_string());
        }

        idx.docs.insert(
            id.to_string(),
            IndexedDoc {
                raw: value,
                doc_len,
                term_freqs,
                facets,
                numerics,
                approx_bytes,
            },
        );
        self.used_bytes = self.used_bytes.saturating_add(approx_bytes);
        Ok(())
    }

    pub fn del_doc(&mut self, index: &str, id: &str) -> bool {
        let Some(idx) = self.indexes.get_mut(index) else {
            return false;
        };
        let Some(old) = idx.docs.remove(id) else {
            return false;
        };
        idx.total_tokens = idx.total_tokens.saturating_sub(old.doc_len);
        self.used_bytes = self.used_bytes.saturating_sub(old.approx_bytes);
        for term in old.term_freqs.keys() {
            if let Some(set) = idx.postings.get_mut(term) {
                set.remove(id);
                if set.is_empty() {
                    idx.postings.remove(term);
                }
            }
        }
        true
    }

    pub fn info(&self, index: &str) -> (usize, usize) {
        self.indexes
            .get(index)
            .map(|idx| (idx.docs.len(), idx.postings.len()))
            .unwrap_or((0, 0))
    }

    /// Prefix autocomplete ordered by document frequency (most common terms first).
    pub fn suggest(&self, index: &str, prefix: &str, limit: usize) -> Vec<String> {
        let Some(idx) = self.indexes.get(index) else {
            return Vec::new();
        };
        let folded = fold_str(prefix);
        let needle = folded.trim();
        if needle.is_empty() {
            return Vec::new();
        }
        let lim = limit.clamp(1, 50);
        let mut matches: Vec<(&str, usize)> = idx
            .postings
            .iter()
            .filter(|(term, _)| term.starts_with(needle))
            .map(|(term, docs)| (term.as_str(), docs.len()))
            .collect();
        matches.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        matches
            .into_iter()
            .take(lim)
            .map(|(t, _)| t.to_string())
            .collect()
    }

    /// Execute BM25 full-text search with typo tolerance, filters, ranges, sorting, and facets.
    pub fn search(&self, index: &str, query: &str, opts: &SearchOptions) -> SearchResponse {
        self.search_internal(index, query, opts, None)
    }

    /// Universal model-agnostic Hybrid Search: fuses BM25 + external embedding VectorHits via RRF.
    pub fn hybrid_search(
        &self,
        index: &str,
        query: &str,
        opts: &SearchOptions,
        vector_hits: &[VectorMatch],
    ) -> SearchResponse {
        self.search_internal(index, query, opts, Some(vector_hits))
    }

    fn search_internal(
        &self,
        index: &str,
        query: &str,
        opts: &SearchOptions,
        vector_hits: Option<&[VectorMatch]>,
    ) -> SearchResponse {
        let Some(idx) = self.indexes.get(index) else {
            return SearchResponse {
                total: 0,
                hits: Vec::new(),
                facets: BTreeMap::new(),
            };
        };

        let query_terms = fold_and_tokenize(query);
        let match_all = query.trim().is_empty() || query.trim() == "*";
        let n_docs = idx.docs.len() as f64;
        let avg_dl = idx.avg_doc_len();

        let mut bm25_scores: HashMap<&str, f64> = HashMap::new();

        if match_all {
            for doc_id in idx.docs.keys() {
                bm25_scores.insert(doc_id.as_str(), 1.0);
            }
        } else {
            for q_term in &query_terms {
                // Collect exact + prefix (if >=3 chars) + typo-tolerant (edit distance <= 1) terms
                let mut matched_terms: Vec<(&str, f64)> = Vec::new();
                if let Some((k, _)) = idx.postings.get_key_value(q_term.as_str()) {
                    matched_terms.push((k.as_str(), 1.0));
                }
                if matched_terms.is_empty() {
                    for term in idx.postings.keys() {
                        if q_term.len() >= 3 && term.starts_with(q_term.as_str()) {
                            matched_terms.push((term.as_str(), 0.85));
                        } else if q_term.len() >= 4
                            && term.len().abs_diff(q_term.len()) <= 1
                            && damerau_levenshtein_le_1(q_term, term)
                        {
                            matched_terms.push((term.as_str(), 0.72));
                        }
                    }
                }

                for (term, boost) in matched_terms {
                    if let Some(doc_ids) = idx.postings.get(term) {
                        let df = doc_ids.len() as f64;
                        let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.01);
                        for doc_id in doc_ids {
                            if let Some(doc) = idx.docs.get(doc_id) {
                                let tf = *doc.term_freqs.get(term).unwrap_or(&0) as f64;
                                let denom = tf
                                    + BM25_K1
                                        * (1.0 - BM25_B + BM25_B * (doc.doc_len as f64 / avg_dl));
                                let score = boost * idf * (tf * (BM25_K1 + 1.0)) / denom.max(1e-9);
                                *bm25_scores.entry(doc_id.as_str()).or_insert(0.0) += score;
                            }
                        }
                    }
                }
            }
        }

        // Fuse with external embedding vector hits via Reciprocal Rank Fusion (RRF) if provided
        let mut final_scores: HashMap<&str, f64> = HashMap::new();
        if let Some(vhits) = vector_hits {
            let mut bm25_ranked: Vec<(&str, f64)> = bm25_scores.into_iter().collect();
            bm25_ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(Ordering::Equal));
            for (rank, (doc_id, _)) in bm25_ranked.into_iter().enumerate() {
                *final_scores.entry(doc_id).or_insert(0.0) += 1.0 / (RRF_K + (rank as f64) + 1.0);
            }
            for (rank, vh) in vhits.iter().enumerate() {
                if let Some((doc_id, _)) = idx.docs.get_key_value(vh.id.as_str()) {
                    *final_scores.entry(doc_id.as_str()).or_insert(0.0) +=
                        1.0 / (RRF_K + (rank as f64) + 1.0);
                }
            }
        } else {
            final_scores = bm25_scores;
        }

        // Apply filters and numeric ranges, and build facet counts over all matching documents
        let mut filtered: Vec<(&str, &IndexedDoc, f64)> = Vec::new();
        let mut facets: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();

        for (doc_id, score) in final_scores {
            let Some(doc) = idx.docs.get(doc_id) else {
                continue;
            };
            if !matches_filters(doc, opts) {
                continue;
            }
            for f_field in &opts.facet_fields {
                if let Some(f_val) = doc.facets.get(f_field) {
                    *facets
                        .entry(f_field.clone())
                        .or_default()
                        .entry(f_val.clone())
                        .or_insert(0) += 1;
                }
            }
            filtered.push((doc_id, doc, score));
        }

        // Sort by requested numeric/string field or by relevance score descending
        if let Some((ref sort_field, asc)) = opts.sort_by {
            filtered.sort_by(|a, b| {
                let ord = match (a.1.numerics.get(sort_field), b.1.numerics.get(sort_field)) {
                    (Some(x), Some(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => a.1.facets.get(sort_field).cmp(&b.1.facets.get(sort_field)),
                };
                let directed = if asc { ord } else { ord.reverse() };
                directed.then_with(|| a.0.cmp(b.0))
            });
        } else {
            filtered.sort_by(|a, b| {
                b.2.partial_cmp(&a.2)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| a.0.cmp(b.0))
            });
        }

        let total = filtered.len();
        let limit = if opts.limit == 0 {
            20
        } else {
            opts.limit.min(500)
        };
        let hits = filtered
            .into_iter()
            .skip(opts.offset)
            .take(limit)
            .map(|(id, doc, score)| SearchHit {
                id: id.to_string(),
                score: (score * 10_000.0).round() / 10_000.0,
                doc: doc.raw.clone(),
            })
            .collect();

        SearchResponse {
            total,
            hits,
            facets,
        }
    }
}

fn matches_filters(doc: &IndexedDoc, opts: &SearchOptions) -> bool {
    for (field, expected) in &opts.filters {
        let Some(actual) = doc.facets.get(field) else {
            return false;
        };
        if fold_str(actual) != fold_str(expected) {
            return false;
        }
    }
    for (field, min_v, max_v) in &opts.ranges {
        let Some(&val) = doc.numerics.get(field) else {
            return false;
        };
        if let Some(lo) = min_v {
            if val < *lo {
                return false;
            }
        }
        if let Some(hi) = max_v {
            if val > *hi {
                return false;
            }
        }
    }
    true
}

/// Multilingual Latin/Turkish diacritic folding (UTF-8 safe, zero-unsafe).
pub fn fold_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            'İ' | 'I' | 'ı' | 'î' | 'ï' | 'í' | 'ì' | 'Î' | 'Ï' | 'Í' | 'Ì' => {
                out.push('i')
            }
            'Ş' | 'ş' | 'Ś' | 'ś' | 'Š' | 'š' => out.push('s'),
            'Ğ' | 'ğ' => out.push('g'),
            'Ü' | 'ü' | 'Ú' | 'ú' | 'Ù' | 'ù' | 'Û' | 'û' => out.push('u'),
            'Ö' | 'ö' | 'Ó' | 'ó' | 'Ò' | 'ò' | 'Ô' | 'ô' | 'Õ' | 'õ' => out.push('o'),
            'Ç' | 'ç' | 'Ć' | 'ć' | 'Č' | 'č' => out.push('c'),
            'Ä' | 'ä' | 'Á' | 'á' | 'À' | 'à' | 'Â' | 'â' | 'Ã' | 'ã' | 'Å' | 'å' => {
                out.push('a')
            }
            'É' | 'é' | 'È' | 'è' | 'Ê' | 'ê' | 'Ë' | 'ë' => out.push('e'),
            'Ñ' | 'ñ' => out.push('n'),
            'ß' => out.push_str("ss"),
            _ => {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

pub fn fold_and_tokenize(input: &str) -> Vec<String> {
    let folded = fold_str(input);
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in folded.chars() {
        if ch.is_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Fast O(N) Damerau-Levenshtein distance <= 1 check (handles single insert, delete, replace, or adjacent swap).
fn damerau_levenshtein_le_1(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (m, n) = (a.len(), b.len());
    if m.abs_diff(n) > 1 {
        return false;
    }
    let mut i = 0;
    let mut j = 0;
    let mut edits = 0;
    while i < m && j < n {
        if a[i] == b[j] {
            i += 1;
            j += 1;
        } else {
            edits += 1;
            if edits > 1 {
                return false;
            }
            if m == n {
                // Check adjacent transposition
                if i + 1 < m && a[i] == b[j + 1] && a[i + 1] == b[j] {
                    i += 2;
                    j += 2;
                } else {
                    i += 1;
                    j += 1;
                }
            } else if m > n {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    if i < m || j < n {
        edits += 1;
    }
    edits <= 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turkish_bm25_typo_facets_and_hybrid_rrf_work_end_to_end() {
        let mut store = SearchStore::new();
        store
            .add_doc(
                "products",
                "p1",
                r#"{"title":"Kışlık Su Geçirmez Trekking Ayakkabı","brand":"Salomon","color":"Siyah","price":2490}"#.as_bytes(),
            )
            .unwrap();
        store
            .add_doc(
                "products",
                "p2",
                r#"{"title":"Yazlık Koşu Ayakkabısı Hafif","brand":"Nike","color":"Beyaz","price":1890}"#.as_bytes(),
            )
            .unwrap();
        store
            .add_doc(
                "products",
                "p3",
                r#"{"title":"Deri Kışlık Kar Çizmesi","brand":"Salomon","color":"Siyah","price":3200}"#.as_bytes(),
            )
            .unwrap();

        // 1. Typo tolerance + Turkish diacritic folding ("ayakkbi" -> "ayakkabi")
        let opts = SearchOptions {
            limit: 10,
            facet_fields: vec!["brand".to_string(), "color".to_string()],
            ..Default::default()
        };
        let res = store.search("products", "kislik ayakkbi", &opts);
        assert!(res.total >= 1);
        assert_eq!(res.hits[0].id, "p1");
        assert_eq!(
            res.facets.get("brand").and_then(|m| m.get("Salomon")),
            Some(&2)
        );

        // 2. Facet + numeric price range filter
        let ranged = SearchOptions {
            limit: 10,
            filters: vec![("brand".to_string(), "salomon".to_string())],
            ranges: vec![("price".to_string(), Some(2000.0), Some(2800.0))],
            ..Default::default()
        };
        let r2 = store.search("products", "*", &ranged);
        assert_eq!(r2.total, 1);
        assert_eq!(r2.hits[0].id, "p1");

        // 3. Prefix autocomplete
        let sugg = store.suggest("products", "ayakk", 5);
        assert!(sugg.iter().any(|s| s.starts_with("ayakk")));

        // 4. Universal Hybrid BM25 + External Embedding Vector RRF (e.g., TUBITAK / BGE-M3 / OpenAI)
        let vec_hits = vec![
            VectorMatch {
                id: "p3".to_string(),
                score: 0.94,
                meta: None,
            },
            VectorMatch {
                id: "p1".to_string(),
                score: 0.89,
                meta: None,
            },
        ];
        let hybrid = store.hybrid_search("products", "kislik bot", &opts, &vec_hits);
        assert_eq!(hybrid.total, 2);
        // Both p1 and p3 are fused; p3 (semantic match "Kar Çizmesi") surfaces cleanly
        assert!(hybrid.hits.iter().any(|h| h.id == "p3"));
    }
}
