#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PgProxyConfig {
    /// Inline listener definitions (from main qorkv.{toml,yml,json}).
    #[serde(default)]
    pub listeners: Vec<PgListenerConfig>,
    /// External profile files (.json, .yml, .yaml, .toml) containing one or more listeners.
    #[serde(default)]
    pub profile_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PgListenerConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub tenant: String,
    pub listen_addr: String,
    pub upstream_addr: String,
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_max_cache_bytes")]
    pub max_cache_bytes: usize,
    #[serde(default)]
    pub cacheable_tables: Vec<String>,
    #[serde(default)]
    pub exclude_tables: Vec<String>,
    #[serde(default)]
    pub table_ttls: HashMap<String, u64>,
    #[serde(default)]
    pub exclude_query_patterns: Vec<String>,
    #[serde(default)]
    pub cdc_tables: Vec<String>,
    #[serde(default)]
    pub cdc_stream: bool,
    /// Optional: publish CDC events into an embedded Kafka-style Partitioned Topic (`cdc.<tenant>.<table>`).
    #[serde(default)]
    pub cdc_topic: bool,
    /// Number of partitions for the embedded CDC topic when `cdc_topic = true` (default 4).
    #[serde(default = "default_cdc_topic_partitions")]
    pub cdc_topic_partitions: u32,
    /// Optional: emit Debezium-compatible JSON envelope format for Kafka/Flink/ClickHouse consumers.
    #[serde(default)]
    pub cdc_debezium_format: bool,
    /// Optional: push CDC events asynchronously to HTTP webhooks with HMAC-SHA256 signing, retry, and automatic DLQ.
    #[serde(default)]
    pub cdc_webhooks: Vec<crate::webhook_sink::WebhookSinkConfig>,
    /// Optional: map SQL table names to QorKV BM25/Vector search index names for Zero-ETL epoch bump & search sync.
    #[serde(default)]
    pub cdc_search_indexes: HashMap<String, String>,
    /// Optional list of PostgreSQL Read-Replica `host:port` endpoints for Read/Write Split (auto Primary failback).
    #[serde(default)]
    pub read_replicas: Vec<String>,
    /// Replica selection strategy: `"round_robin"` (default), `"consistent_hash"` (vnode ring),
    /// or `"rendezvous"` / `"hrw"` (Highest Random Weight, zero-vnode uniform spread).
    #[serde(default)]
    pub replica_strategy: String,
    /// Optional PostgreSQL username for Read-Replica authentication (defaults to client's StartupMessage user).
    #[serde(default)]
    pub replica_user: Option<String>,
    /// Optional PostgreSQL password for Read-Replica authentication.
    #[serde(default)]
    pub replica_password: Option<String>,
    /// Optional PostgreSQL database for Read-Replica connection (defaults to client's StartupMessage database).
    #[serde(default)]
    pub replica_database: Option<String>,
    #[serde(default)]
    pub cache_key_prefix: Option<String>,
    #[serde(default)]
    pub cdc_channel_prefix: Option<String>,
    /// Threshold in milliseconds to flag slow upstream SQL queries in metrics/logs (default 200ms, 0 disables).
    #[serde(default = "default_slow_query_ms")]
    pub slow_query_ms: u64,
    /// Max wait in milliseconds for Singleflight followers during a cache stampede (default 1500ms).
    #[serde(default = "default_singleflight_wait_ms")]
    pub singleflight_wait_ms: u64,
    /// Multi-Tenant SaaS mode: scope cache keys & CDC channels/topics by active StartupMessage database
    /// so hundreds of SaaS databases share one `:5432` port with zero cross-database cache bleed.
    #[serde(default)]
    pub isolate_by_database: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PgProfileDocument {
    Multi { listeners: Vec<PgListenerConfig> },
    Single(Box<PgListenerConfig>),
}

fn default_enabled() -> bool {
    true
}

fn default_cache_ttl_secs() -> u64 {
    30
}

fn default_max_cache_bytes() -> usize {
    2 * 1024 * 1024
}

fn default_cdc_topic_partitions() -> u32 {
    4
}

fn default_slow_query_ms() -> u64 {
    200
}

fn default_singleflight_wait_ms() -> u64 {
    1500
}

fn matches_pattern(table_lower: &str, rule: &str) -> bool {
    let r = rule.trim().to_ascii_lowercase();
    if r == "*" {
        true
    } else if let Some(prefix) = r.strip_suffix('*') {
        table_lower.starts_with(prefix)
    } else {
        table_lower == r
    }
}

impl PgProxyConfig {
    pub fn resolve_all_listeners(
        &self,
        base_dir: Option<&Path>,
        extra_files: &[PathBuf],
    ) -> Result<Vec<PgListenerConfig>, String> {
        let mut all = self.listeners.clone();
        for p in &self.profile_files {
            let resolved = if p.is_relative() {
                match base_dir {
                    Some(dir) => dir.join(p),
                    None => p.clone(),
                }
            } else {
                p.clone()
            };
            all.extend(load_pg_profile_file(&resolved)?);
        }
        for p in extra_files {
            all.extend(load_pg_profile_file(p)?);
        }
        Ok(all)
    }
}

/// Load one or more `PgListenerConfig` entries from a `.json`, `.yml`, `.yaml`, or `.toml` file.
pub fn load_pg_profile_file(path: &Path) -> Result<Vec<PgListenerConfig>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read pg proxy profile '{}': {e}", path.display()))?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let doc: PgProfileDocument = match ext.as_str() {
        "json" => serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in pg profile '{}': {e}", path.display()))?,
        "yml" | "yaml" => serde_saphyr::from_str(&raw)
            .map_err(|e| format!("invalid YAML in pg profile '{}': {e}", path.display()))?,
        "toml" => toml::from_str(&raw)
            .map_err(|e| format!("invalid TOML in pg profile '{}': {e}", path.display()))?,
        other => {
            return Err(format!(
                "unsupported pg profile extension '.{other}' for '{}' (expected .json, .yml, .yaml, or .toml)",
                path.display()
            ));
        }
    };

    match doc {
        PgProfileDocument::Multi { listeners } => Ok(listeners),
        PgProfileDocument::Single(listener) => Ok(vec![*listener]),
    }
}

impl PgListenerConfig {
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.tenant)
    }

    pub fn cache_namespace(&self) -> String {
        self.cache_key_prefix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| format!("{}:pg", self.tenant))
    }

    pub fn cdc_namespace(&self) -> String {
        self.cdc_channel_prefix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| format!("{}:cdc", self.tenant))
    }

    pub fn is_table_cacheable(&self, table: &str) -> bool {
        let t = table.to_ascii_lowercase();
        if self
            .exclude_tables
            .iter()
            .any(|rule| matches_pattern(&t, rule))
        {
            return false;
        }
        self.cacheable_tables
            .iter()
            .any(|rule| matches_pattern(&t, rule))
    }

    pub fn is_query_excluded(&self, sql: &str) -> bool {
        if self.exclude_query_patterns.is_empty() {
            return false;
        }
        let upper = sql.to_ascii_uppercase();
        self.exclude_query_patterns
            .iter()
            .filter(|p| !p.trim().is_empty())
            .any(|p| upper.contains(&p.trim().to_ascii_uppercase()))
    }

    pub fn effective_ttl_secs(&self, tables: &[String]) -> u64 {
        let mut best: Option<u64> = None;
        for tbl in tables {
            let t = tbl.to_ascii_lowercase();
            for (rule, ttl) in &self.table_ttls {
                if matches_pattern(&t, rule) {
                    best = Some(match best {
                        Some(cur) => cur.min(*ttl),
                        None => *ttl,
                    });
                }
            }
        }
        best.unwrap_or(self.cache_ttl_secs)
    }

    pub fn is_table_cdc_enabled(&self, table: &str) -> bool {
        let t = table.to_ascii_lowercase();
        self.cdc_tables.iter().any(|rule| matches_pattern(&t, rule))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_pg_profile_parses_cleanly() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../config/pg_profiles/postgres_web_app.yml");
        let listeners = load_pg_profile_file(&path).unwrap();
        assert_eq!(listeners.len(), 1);
        assert!(listeners[0].is_table_cacheable("products"));
        assert!(!listeners[0].is_table_cacheable("sessions"));
        assert_eq!(listeners[0].effective_ttl_secs(&["categories".into()]), 300);
    }
}
