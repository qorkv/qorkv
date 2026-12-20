use crate::CoreError;
use hashbrown::{HashMap, HashSet};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_QUERY_LIMIT: usize = 1000;
const MAX_DOCSTORE_BYTES: usize = 32 * 1024 * 1024;

/// Ordered numeric key wrapper (f64 scaled to fixed i64 micro-units for total Ord without NaN).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct OrderedNum(i64);

impl OrderedNum {
    fn from_f64(v: f64) -> Option<Self> {
        if !v.is_finite() || v.abs() > 9_000_000_000_000.0 {
            return None;
        }
        Some(Self((v * 1_000_000.0).round() as i64))
    }
}

#[derive(Default)]
struct FieldIndex {
    eq_str: HashMap<String, HashSet<Box<str>>>,
    range_num: BTreeMap<OrderedNum, HashSet<Box<str>>>,
}

impl FieldIndex {
    fn insert(&mut self, doc_id: &str, val: &Value) {
        match val {
            Value::String(s) => {
                self.eq_str
                    .entry(s.to_lowercase())
                    .or_default()
                    .insert(Box::from(doc_id));
            }
            Value::Number(n) => {
                if let Some(f) = n.as_f64() {
                    if let Some(on) = OrderedNum::from_f64(f) {
                        self.range_num
                            .entry(on)
                            .or_default()
                            .insert(Box::from(doc_id));
                    }
                }
            }
            Value::Bool(b) => {
                self.eq_str
                    .entry(b.to_string())
                    .or_default()
                    .insert(Box::from(doc_id));
            }
            _ => {}
        }
    }

    fn remove(&mut self, doc_id: &str, val: &Value) {
        match val {
            Value::String(s) => {
                let k = s.to_lowercase();
                if let Some(set) = self.eq_str.get_mut(&k) {
                    set.remove(doc_id);
                    if set.is_empty() {
                        self.eq_str.remove(&k);
                    }
                }
            }
            Value::Number(n) => {
                if let Some(f) = n.as_f64().and_then(OrderedNum::from_f64) {
                    if let Some(set) = self.range_num.get_mut(&f) {
                        set.remove(doc_id);
                        if set.is_empty() {
                            self.range_num.remove(&f);
                        }
                    }
                }
            }
            Value::Bool(b) => {
                let k = b.to_string();
                if let Some(set) = self.eq_str.get_mut(&k) {
                    set.remove(doc_id);
                    if set.is_empty() {
                        self.eq_str.remove(&k);
                    }
                }
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct Collection {
    docs: HashMap<Box<str>, Value>,
    doc_sizes: HashMap<Box<str>, usize>,
    indexes: HashMap<String, FieldIndex>,
}

/// Per-tenant in-memory JSON document store with secondary indexes & read-only SQL query engine.
#[derive(Default)]
pub struct DocStore {
    collections: HashMap<String, Collection>,
    approx_bytes: usize,
}

impl DocStore {
    pub fn put(
        &mut self,
        collection: &str,
        id: &str,
        json_bytes: &[u8],
    ) -> Result<bool, CoreError> {
        let doc: Value = serde_json::from_slice(json_bytes)
            .map_err(|e| CoreError::Codec(format!("invalid JSON document: {e}")))?;
        if !doc.is_object() {
            return Err(CoreError::Codec(
                "document must be a JSON object".to_string(),
            ));
        }

        let new_cost = id.len() + json_bytes.len().saturating_mul(2) + 64;
        let old_cost = self
            .collections
            .get(collection)
            .and_then(|c| c.doc_sizes.get(id))
            .copied()
            .unwrap_or(0);
        let projected = self
            .approx_bytes
            .saturating_sub(old_cost)
            .saturating_add(new_cost);
        if projected > MAX_DOCSTORE_BYTES {
            return Err(CoreError::QuotaExceeded);
        }

        let col = self.collections.entry(collection.to_string()).or_default();
        let is_new = if let Some(old) = col.docs.insert(Box::from(id), doc.clone()) {
            for (field, idx) in &mut col.indexes {
                if let Some(old_val) = old.get(field) {
                    idx.remove(id, old_val);
                }
            }
            false
        } else {
            true
        };
        col.doc_sizes.insert(Box::from(id), new_cost);
        self.approx_bytes = projected;

        for (field, idx) in &mut col.indexes {
            if let Some(new_val) = doc.get(field) {
                idx.insert(id, new_val);
            }
        }
        Ok(is_new)
    }

    pub fn delete(&mut self, collection: &str, id: &str) -> bool {
        let Some(col) = self.collections.get_mut(collection) else {
            return false;
        };
        if let Some(old) = col.docs.remove(id) {
            if let Some(sz) = col.doc_sizes.remove(id) {
                self.approx_bytes = self.approx_bytes.saturating_sub(sz);
            }
            for (field, idx) in &mut col.indexes {
                if let Some(old_val) = old.get(field) {
                    idx.remove(id, old_val);
                }
            }
            true
        } else {
            false
        }
    }

    pub fn create_index(&mut self, collection: &str, field: &str) -> usize {
        let col = self.collections.entry(collection.to_string()).or_default();
        let mut idx = FieldIndex::default();
        let mut indexed = 0usize;
        for (id, doc) in &col.docs {
            if let Some(v) = doc.get(field) {
                idx.insert(id, v);
                indexed += 1;
            }
        }
        col.indexes.insert(field.to_string(), idx);
        indexed
    }

    pub fn clear(&mut self) {
        self.collections.clear();
        self.approx_bytes = 0;
    }

    /// Executes a safe, read-only SQL `SELECT` query against a single tenant collection.
    pub fn query(&self, sql: &str) -> Result<Vec<u8>, CoreError> {
        let parsed = parse_select(sql)?;
        let Some(col) = self.collections.get(&parsed.from) else {
            return if parsed.count_only {
                Ok(b"0".to_vec())
            } else {
                Ok(b"[]".to_vec())
            };
        };

        // Pick an indexed candidate set when available to avoid full collection scan
        let candidate_ids: Option<Vec<Box<str>>> =
            select_indexed_candidates(col, &parsed.predicates);

        let mut matched: Vec<&Value> = Vec::new();
        if let Some(ids) = candidate_ids {
            for id in &ids {
                if let Some(doc) = col.docs.get(id) {
                    if parsed.predicates.iter().all(|p| eval_pred(doc, p)) {
                        matched.push(doc);
                    }
                }
            }
        } else {
            for doc in col.docs.values() {
                if parsed.predicates.iter().all(|p| eval_pred(doc, p)) {
                    matched.push(doc);
                }
            }
        }

        if parsed.count_only {
            return Ok(matched.len().to_string().into_bytes());
        }

        if let Some((ref order_field, desc)) = parsed.order_by {
            matched.sort_by(|a, b| {
                let ord = cmp_json_values(a.get(order_field), b.get(order_field));
                if desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }

        let limit = parsed.limit.unwrap_or(100).min(MAX_QUERY_LIMIT);
        let offset = parsed.offset.unwrap_or(0);
        let sliced = matched.into_iter().skip(offset).take(limit);

        let out_rows: Vec<Value> = if parsed.fields.is_empty() {
            sliced.cloned().collect()
        } else {
            sliced
                .map(|doc| {
                    let mut obj = serde_json::Map::with_capacity(parsed.fields.len());
                    for f in &parsed.fields {
                        if let Some(v) = doc.get(f) {
                            obj.insert(f.clone(), v.clone());
                        } else {
                            obj.insert(f.clone(), Value::Null);
                        }
                    }
                    Value::Object(obj)
                })
                .collect()
        };

        serde_json::to_vec(&out_rows).map_err(|e| CoreError::Codec(e.to_string()))
    }
}

#[derive(Debug, Clone)]
enum Op {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Like,
}

#[derive(Debug, Clone)]
enum Lit {
    Str(String),
    Num(f64),
    Bool(bool),
}

#[derive(Debug, Clone)]
struct Predicate {
    field: String,
    op: Op,
    lit: Lit,
}

struct ParsedSelect {
    count_only: bool,
    fields: Vec<String>,
    from: String,
    predicates: Vec<Predicate>,
    order_by: Option<(String, bool)>,
    limit: Option<usize>,
    offset: Option<usize>,
}

fn select_indexed_candidates(col: &Collection, preds: &[Predicate]) -> Option<Vec<Box<str>>> {
    for p in preds {
        let Some(idx) = col.indexes.get(&p.field) else {
            continue;
        };
        match (&p.op, &p.lit) {
            (Op::Eq, Lit::Str(s)) => {
                let ids = idx
                    .eq_str
                    .get(&s.to_lowercase())
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default();
                return Some(ids);
            }
            (Op::Eq, Lit::Bool(b)) => {
                let ids = idx
                    .eq_str
                    .get(&b.to_string())
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default();
                return Some(ids);
            }
            (Op::Eq, Lit::Num(n)) => {
                let ids = OrderedNum::from_f64(*n)
                    .and_then(|k| idx.range_num.get(&k))
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_default();
                return Some(ids);
            }
            (Op::Gt | Op::Ge | Op::Lt | Op::Le, Lit::Num(n)) => {
                let Some(key) = OrderedNum::from_f64(*n) else {
                    continue;
                };
                let mut ids = Vec::new();
                let iter: Box<dyn Iterator<Item = (&OrderedNum, &HashSet<Box<str>>)>> = match p.op {
                    Op::Ge => Box::new(idx.range_num.range(key..)),
                    Op::Gt => Box::new(
                        idx.range_num
                            .range((std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded)),
                    ),
                    Op::Le => Box::new(idx.range_num.range(..=key)),
                    Op::Lt => Box::new(idx.range_num.range(..key)),
                    _ => unreachable!(),
                };
                for (_, set) in iter {
                    ids.extend(set.iter().cloned());
                }
                return Some(ids);
            }
            _ => {}
        }
    }
    None
}

fn eval_pred(doc: &Value, pred: &Predicate) -> bool {
    let Some(val) = doc.get(&pred.field) else {
        return false;
    };
    match (&pred.op, &pred.lit) {
        (Op::Eq, Lit::Str(s)) => val
            .as_str()
            .map(|v| v.to_lowercase() == s.to_lowercase())
            .unwrap_or(false),
        (Op::Ne, Lit::Str(s)) => val
            .as_str()
            .map(|v| v.to_lowercase() != s.to_lowercase())
            .unwrap_or(true),
        (Op::Eq, Lit::Bool(b)) => val.as_bool() == Some(*b),
        (Op::Ne, Lit::Bool(b)) => val.as_bool() != Some(*b),
        (Op::Eq, Lit::Num(n)) => val.as_f64().map(|v| (v - n).abs() < 1e-9).unwrap_or(false),
        (Op::Ne, Lit::Num(n)) => val.as_f64().map(|v| (v - n).abs() >= 1e-9).unwrap_or(true),
        (Op::Gt, Lit::Num(n)) => val.as_f64().map(|v| v > *n).unwrap_or(false),
        (Op::Ge, Lit::Num(n)) => val.as_f64().map(|v| v >= *n).unwrap_or(false),
        (Op::Lt, Lit::Num(n)) => val.as_f64().map(|v| v < *n).unwrap_or(false),
        (Op::Le, Lit::Num(n)) => val.as_f64().map(|v| v <= *n).unwrap_or(false),
        (Op::Like, Lit::Str(pat)) => {
            let Some(s) = val.as_str() else {
                return false;
            };
            let s_low = s.to_lowercase();
            let p_low = pat.to_lowercase();
            let starts = p_low.starts_with('%');
            let ends = p_low.ends_with('%');
            let core = p_low.trim_matches('%');
            match (starts, ends) {
                (true, true) => s_low.contains(core),
                (true, false) => s_low.ends_with(core),
                (false, true) => s_low.starts_with(core),
                (false, false) => s_low == core,
            }
        }
        _ => false,
    }
}

fn cmp_json_values(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(Value::Number(na)), Some(Value::Number(nb))) => {
            let fa = na.as_f64().unwrap_or(0.0);
            let fb = nb.as_f64().unwrap_or(0.0);
            fa.total_cmp(&fb)
        }
        (Some(Value::String(sa)), Some(Value::String(sb))) => sa.cmp(sb),
        (Some(Value::Bool(ba)), Some(Value::Bool(bb))) => ba.cmp(bb),
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        _ => std::cmp::Ordering::Equal,
    }
}

/// Tokenizes a read-only SQL SELECT statement while preserving single-quoted string literals.
fn tokenize_sql(sql: &str) -> Result<Vec<String>, CoreError> {
    if sql.len() > 16 * 1024 {
        return Err(CoreError::Codec(
            "SQL query exceeds 16 KiB limit".to_string(),
        ));
    }
    if sql.contains(';') {
        return Err(CoreError::Codec(
            "only single SELECT queries are allowed (no semicolons)".to_string(),
        ));
    }
    let mut tokens = Vec::new();
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == ',' {
            i += 1;
            continue;
        }
        if c == '\'' {
            let mut lit = String::from("'");
            i += 1;
            while i < chars.len() && chars[i] != '\'' {
                lit.push(chars[i]);
                i += 1;
            }
            if i >= chars.len() {
                return Err(CoreError::Codec("unterminated string literal".to_string()));
            }
            lit.push('\'');
            i += 1;
            tokens.push(lit);
            continue;
        }
        if matches!(c, '=' | '!' | '<' | '>') {
            let mut op = String::new();
            op.push(c);
            if i + 1 < chars.len() && chars[i + 1] == '=' {
                op.push('=');
                i += 2;
            } else {
                i += 1;
            }
            tokens.push(op);
            continue;
        }
        let start = i;
        while i < chars.len()
            && !chars[i].is_whitespace()
            && chars[i] != ','
            && !matches!(chars[i], '=' | '!' | '<' | '>')
        {
            i += 1;
        }
        tokens.push(chars[start..i].iter().collect());
    }
    Ok(tokens)
}

fn parse_select(sql: &str) -> Result<ParsedSelect, CoreError> {
    let tokens = tokenize_sql(sql)?;
    if tokens.is_empty() || !tokens[0].eq_ignore_ascii_case("SELECT") {
        return Err(CoreError::Codec(
            "only read-only SELECT queries are allowed".to_string(),
        ));
    }

    let mut i = 1;
    let mut count_only = false;
    let mut fields = Vec::new();
    while i < tokens.len() && !tokens[i].eq_ignore_ascii_case("FROM") {
        if tokens[i].eq_ignore_ascii_case("COUNT(*)") {
            count_only = true;
        } else if tokens[i] != "*" {
            fields.push(tokens[i].clone());
        }
        i += 1;
    }

    if i + 1 >= tokens.len() || !tokens[i].eq_ignore_ascii_case("FROM") {
        return Err(CoreError::Codec("missing FROM <collection>".to_string()));
    }
    let from = tokens[i + 1].clone();
    i += 2;

    let mut predicates = Vec::new();
    if i < tokens.len() && tokens[i].eq_ignore_ascii_case("WHERE") {
        i += 1;
        while i < tokens.len()
            && !tokens[i].eq_ignore_ascii_case("ORDER")
            && !tokens[i].eq_ignore_ascii_case("LIMIT")
            && !tokens[i].eq_ignore_ascii_case("OFFSET")
        {
            if tokens[i].eq_ignore_ascii_case("AND") {
                i += 1;
                continue;
            }
            if i + 2 >= tokens.len() {
                return Err(CoreError::Codec("incomplete WHERE predicate".to_string()));
            }
            let field = tokens[i].clone();
            let op = match tokens[i + 1].to_uppercase().as_str() {
                "=" => Op::Eq,
                "!=" => Op::Ne,
                ">" => Op::Gt,
                ">=" => Op::Ge,
                "<" => Op::Lt,
                "<=" => Op::Le,
                "LIKE" => Op::Like,
                other => {
                    return Err(CoreError::Codec(format!(
                        "unsupported WHERE operator: {other}"
                    )))
                }
            };
            let raw_lit = &tokens[i + 2];
            let lit = if raw_lit.starts_with('\'') && raw_lit.ends_with('\'') && raw_lit.len() >= 2
            {
                Lit::Str(raw_lit[1..raw_lit.len() - 1].to_string())
            } else if raw_lit.eq_ignore_ascii_case("true") {
                Lit::Bool(true)
            } else if raw_lit.eq_ignore_ascii_case("false") {
                Lit::Bool(false)
            } else if let Ok(n) = raw_lit.parse::<f64>() {
                Lit::Num(n)
            } else {
                Lit::Str(raw_lit.clone())
            };
            predicates.push(Predicate { field, op, lit });
            i += 3;
        }
    }

    let mut order_by = None;
    if i + 2 < tokens.len()
        && tokens[i].eq_ignore_ascii_case("ORDER")
        && tokens[i + 1].eq_ignore_ascii_case("BY")
    {
        let field = tokens[i + 2].clone();
        i += 3;
        let mut desc = false;
        if i < tokens.len() {
            if tokens[i].eq_ignore_ascii_case("DESC") {
                desc = true;
                i += 1;
            } else if tokens[i].eq_ignore_ascii_case("ASC") {
                i += 1;
            }
        }
        order_by = Some((field, desc));
    }

    let mut limit = None;
    let mut offset = None;
    while i < tokens.len() {
        if tokens[i].eq_ignore_ascii_case("LIMIT") && i + 1 < tokens.len() {
            limit = Some(
                tokens[i + 1]
                    .parse::<usize>()
                    .map_err(|_| CoreError::Codec("invalid LIMIT".to_string()))?,
            );
            i += 2;
        } else if tokens[i].eq_ignore_ascii_case("OFFSET") && i + 1 < tokens.len() {
            offset = Some(
                tokens[i + 1]
                    .parse::<usize>()
                    .map_err(|_| CoreError::Codec("invalid OFFSET".to_string()))?,
            );
            i += 2;
        } else {
            return Err(CoreError::Codec(format!(
                "unexpected SQL token: {}",
                tokens[i]
            )));
        }
    }

    Ok(ParsedSelect {
        count_only,
        fields,
        from,
        predicates,
        order_by,
        limit,
        offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_indexed_sql_select_filter_sort_limit_and_count() {
        let mut store = DocStore::default();
        store
            .put(
                "records",
                "1",
                br#"{"id":1,"region":"eu","score":150,"title":"Alpha Node"}"#,
            )
            .unwrap();
        store
            .put(
                "records",
                "2",
                br#"{"id":2,"region":"eu","score":420,"title":"Beta Node"}"#,
            )
            .unwrap();
        store
            .put(
                "records",
                "3",
                br#"{"id":3,"region":"us","score":900,"title":"Gamma Node"}"#,
            )
            .unwrap();

        assert_eq!(store.create_index("records", "region"), 3);
        assert_eq!(store.create_index("records", "score"), 3);

        let res = store
            .query("SELECT id, title FROM records WHERE region = 'eu' AND score >= 200 ORDER BY score DESC LIMIT 5")
            .unwrap();
        let rows: Vec<Value> = serde_json::from_slice(&res).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], 2);
        assert_eq!(rows[0]["title"], "Beta Node");

        let cnt = store
            .query("SELECT COUNT(*) FROM records WHERE title LIKE '%Node'")
            .unwrap();
        assert_eq!(cnt, b"3");

        // Reject destructive SQL attempts
        assert!(store.query("DROP TABLE records").is_err());
        assert!(store
            .query("SELECT * FROM records; DROP TABLE records")
            .is_err());
    }
}
