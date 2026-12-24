//! Pure-Rust, `#![forbid(unsafe_code)]` Native JSONPath Engine (`JSON.SET`, `JSON.GET`, `JSON.NUMINCRBY`).
//!
//! Enables atomic partial updates (e.g. `$.stock`, `$.pricing.try`) inside stored JSON documents
//! without transferring the entire JSON payload over the network.

use crate::CoreError;
use serde_json::{Map, Value};

fn split_path(path: &str) -> Result<Vec<&str>, CoreError> {
    let p = path.trim();
    if p == "$" || p == "." || p.is_empty() {
        return Ok(Vec::new());
    }
    let stripped = p
        .strip_prefix("$.")
        .or_else(|| p.strip_prefix('.'))
        .unwrap_or(p);
    let segs: Vec<&str> = stripped.split('.').filter(|s| !s.is_empty()).collect();
    if segs.len() > 16 {
        return Err(CoreError::Codec(
            "JSONPath nesting limit (16) exceeded".into(),
        ));
    }
    Ok(segs)
}

pub fn json_get(raw: &[u8], path: &str) -> Result<Option<Vec<u8>>, CoreError> {
    let root: Value =
        serde_json::from_slice(raw).map_err(|e| CoreError::Codec(format!("invalid JSON: {e}")))?;
    let segs = split_path(path)?;
    let mut cur = &root;
    for seg in segs {
        match cur {
            Value::Object(map) => match map.get(seg) {
                Some(v) => cur = v,
                None => return Ok(None),
            },
            _ => return Ok(None),
        }
    }
    serde_json::to_vec(cur)
        .map(Some)
        .map_err(|e| CoreError::Codec(e.to_string()))
}

pub fn json_set(
    existing: Option<&[u8]>,
    path: &str,
    value_json: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let new_val: Value = serde_json::from_slice(value_json)
        .map_err(|e| CoreError::Codec(format!("invalid JSON value: {e}")))?;
    let segs = split_path(path)?;
    if segs.is_empty() {
        return serde_json::to_vec(&new_val).map_err(|e| CoreError::Codec(e.to_string()));
    }

    let mut root: Value = match existing {
        Some(bytes) => serde_json::from_slice(bytes)
            .map_err(|e| CoreError::Codec(format!("existing value is not JSON: {e}")))?,
        None => Value::Object(Map::new()),
    };

    let mut cur = &mut root;
    for &seg in &segs[..segs.len() - 1] {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let map = cur.as_object_mut().expect("object guaranteed");
        cur = map
            .entry(seg.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if !cur.is_object() {
        *cur = Value::Object(Map::new());
    }
    cur.as_object_mut()
        .expect("object guaranteed")
        .insert(segs[segs.len() - 1].to_string(), new_val);

    serde_json::to_vec(&root).map_err(|e| CoreError::Codec(e.to_string()))
}

pub fn json_numincrby(
    existing: &[u8],
    path: &str,
    delta: f64,
) -> Result<(Vec<u8>, f64), CoreError> {
    if !delta.is_finite() {
        return Err(CoreError::Codec("delta must be finite".into()));
    }
    let segs = split_path(path)?;
    if segs.is_empty() {
        return Err(CoreError::Codec(
            "JSON.NUMINCRBY requires a field path".into(),
        ));
    }
    let mut root: Value = serde_json::from_slice(existing)
        .map_err(|e| CoreError::Codec(format!("invalid JSON: {e}")))?;
    let mut cur = &mut root;
    for &seg in &segs {
        cur = cur
            .as_object_mut()
            .and_then(|m| m.get_mut(seg))
            .ok_or_else(|| CoreError::Codec(format!("JSONPath '{path}' not found")))?;
    }
    let current = cur
        .as_f64()
        .ok_or_else(|| CoreError::Codec(format!("JSONPath '{path}' is not numeric")))?;
    let next = current + delta;
    *cur = serde_json::Number::from_f64(next)
        .map(Value::Number)
        .ok_or_else(|| CoreError::Codec("numeric overflow".into()))?;
    let updated = serde_json::to_vec(&root).map_err(|e| CoreError::Codec(e.to_string()))?;
    Ok((updated, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_set_get_and_numincrby_work_atomically() {
        let doc = json_set(
            None,
            "$",
            br#"{"title":"Boot","pricing":{"try":1200},"stock":10}"#,
        )
        .unwrap();
        let doc = json_set(Some(&doc), "$.pricing.try", b"1490").unwrap();
        let price = json_get(&doc, "$.pricing.try").unwrap().unwrap();
        assert_eq!(price, b"1490");

        let (doc, new_stock) = json_numincrby(&doc, "$.stock", -2.0).unwrap();
        assert_eq!(new_stock, 8.0);
        assert_eq!(json_get(&doc, "$.stock").unwrap().unwrap(), b"8.0");
    }
}
