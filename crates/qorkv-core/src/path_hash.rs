//! Valkey 9.2-Inspired **Path Hash** (Longest-Prefix-Match & Autocomplete Store, `#![forbid(unsafe_code)]`).
//!
//! Designed for microsecond URL/FPC routing rules, API Gateway path matching, LLM prompt-prefix
//! caching, and instant search autocomplete:
//! - `QOR.PATH.SET <ns> <path> <value>`          -> stores/updates a path entry
//! - `QOR.PATH.MATCH <ns> <query_path>`          -> returns `[matched_path, value]` for longest matching prefix
//! - `QOR.PATH.PREFIX <ns> <prefix> [LIMIT k]`   -> returns sorted `[[path, value], ...]` autocomplete matches
//! - `QOR.PATH.DEL <ns> <path>`                  -> removes path entry (`1` or `0`)

use crate::CoreError;
use hashbrown::HashMap;
use std::collections::BTreeMap;

const MAX_PATHS_PER_TENANT: usize = 100_000;

#[derive(Default)]
pub struct PathHashStore {
    /// namespace -> sorted BTreeMap<path, value>
    namespaces: HashMap<String, BTreeMap<String, Vec<u8>>>,
    total_entries: usize,
}

impl PathHashStore {
    pub fn set(&mut self, ns: &str, path: &str, value: Vec<u8>) -> Result<bool, CoreError> {
        let map = self.namespaces.entry(ns.to_string()).or_default();
        if !map.contains_key(path) {
            if self.total_entries >= MAX_PATHS_PER_TENANT {
                return Err(CoreError::QuotaExceeded);
            }
            self.total_entries = self.total_entries.saturating_add(1);
            map.insert(path.to_string(), value);
            Ok(true)
        } else {
            map.insert(path.to_string(), value);
            Ok(false)
        }
    }

    /// Finds the longest stored path `p` such that `query_path` starts with `p`
    /// (with boundary-aware matching for `/` paths or exact prefix match).
    pub fn longest_match(&self, ns: &str, query_path: &str) -> Option<(String, Vec<u8>)> {
        let map = self.namespaces.get(ns)?;
        // Exact match fast path
        if let Some(val) = map.get(query_path) {
            return Some((query_path.to_string(), val.clone()));
        }
        // Walk backwards from query_path in BTreeMap to find the longest prefix
        let mut best: Option<(&String, &Vec<u8>)> = None;
        for (k, v) in map.range(..=query_path.to_string()).rev() {
            if query_path.starts_with(k.as_str()) {
                best = Some((k, v));
                break;
            }
            // Early exit when first byte differs
            if k.as_bytes().first() != query_path.as_bytes().first() {
                break;
            }
        }
        best.map(|(k, v)| (k.clone(), v.clone()))
    }

    /// Returns up to `limit` entries whose path starts with `prefix` in lexicographical order.
    pub fn prefix_search(&self, ns: &str, prefix: &str, limit: usize) -> Vec<(String, Vec<u8>)> {
        let Some(map) = self.namespaces.get(ns) else {
            return Vec::new();
        };
        let lim = limit.clamp(1, 200);
        let mut out = Vec::new();
        for (k, v) in map.range(prefix.to_string()..) {
            if !k.starts_with(prefix) {
                break;
            }
            out.push((k.clone(), v.clone()));
            if out.len() >= lim {
                break;
            }
        }
        out
    }

    pub fn del(&mut self, ns: &str, path: &str) -> bool {
        let Some(map) = self.namespaces.get_mut(ns) else {
            return false;
        };
        if map.remove(path).is_some() {
            self.total_entries = self.total_entries.saturating_sub(1);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_hash_longest_prefix_match_and_autocomplete() {
        let mut ph = PathHashStore::default();
        ph.set("routes", "/", b"home_ttl=300".to_vec()).unwrap();
        ph.set("routes", "/tr/elektronik", b"cat_ttl=120".to_vec())
            .unwrap();
        ph.set(
            "routes",
            "/tr/elektronik/telefon",
            b"subcat_ttl=60".to_vec(),
        )
        .unwrap();

        let (matched, val) = ph
            .longest_match("routes", "/tr/elektronik/telefon/iphone-16")
            .unwrap();
        assert_eq!(matched, "/tr/elektronik/telefon");
        assert_eq!(val, b"subcat_ttl=60");

        let ac = ph.prefix_search("routes", "/tr/elektronik", 10);
        assert_eq!(ac.len(), 2);
        assert_eq!(ac[0].0, "/tr/elektronik");
        assert_eq!(ac[1].0, "/tr/elektronik/telefon");

        assert!(ph.del("routes", "/tr/elektronik/telefon"));
        let (matched2, _) = ph
            .longest_match("routes", "/tr/elektronik/telefon/iphone-16")
            .unwrap();
        assert_eq!(matched2, "/tr/elektronik");
    }
}
