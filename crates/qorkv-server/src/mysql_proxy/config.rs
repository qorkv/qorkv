#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MysqlProxyConfig {
    /// Inline listener definitions (from main qorkv.{toml,yml,json}).
    #[serde(default)]
    pub listeners: Vec<MysqlListenerConfig>,
    /// External profile files (.json, .yml, .yaml, .toml) containing one or more listeners.
    /// Useful for separating rules per legacy web app, ERP, desktop app, or game server.
    #[serde(default)]
    pub profile_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MysqlListenerConfig {
    /// Optional human-readable profile name (e.g. "legacy-php-web", "desktop-erp", "realtime-app").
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
    /// Tables eligible for Read-Through caching. Supports exact names, prefix wildcards (`cfg_*`), or `*`.
    #[serde(default)]
    pub cacheable_tables: Vec<String>,
    /// Tables that must NEVER be cached even if matched by `cacheable_tables` (e.g. `sessions`, `audit_*`).
    #[serde(default)]
    pub exclude_tables: Vec<String>,
    /// Optional per-table TTL overrides in seconds (supports exact names or prefix wildcards like `cfg_*`).
    #[serde(default)]
    pub table_ttls: HashMap<String, u64>,
    /// Optional case-insensitive SQL substring patterns that always bypass cache (fail-open passthrough).
    #[serde(default)]
    pub exclude_query_patterns: Vec<String>,
    /// Tables that emit real-time JSON CDC events on committed INSERT/UPDATE/DELETE/REPLACE.
    #[serde(default)]
    pub cdc_tables: Vec<String>,
    /// Optional: also append CDC JSON events to a durable QorKV Stream (`<cdc_prefix>:stream:<table>`).
    #[serde(default)]
    pub cdc_stream: bool,
    /// Optional: also publish CDC events into an embedded Kafka-style Partitioned Topic (`cdc.<tenant>.<table>`).
    #[serde(default)]
    pub cdc_topic: bool,
    /// Number of partitions for the embedded CDC topic when `cdc_topic = true` (default 4).
    #[serde(default = "default_cdc_topic_partitions")]
    pub cdc_topic_partitions: u32,
    /// Optional: emit CDC events in Debezium-compatible JSON envelope format (`{"payload":{"source":...,"op":"c"|"u"|"d","ts_ms":...}}`)
    /// so Kafka Connect / Debezium / Flink / ClickHouse consumers can ingest them without schema changes.
    #[serde(default)]
    pub cdc_debezium_format: bool,
    /// Optional: push CDC events asynchronously to HTTP webhooks with HMAC-SHA256 signing, retry, and automatic DLQ.
    #[serde(default)]
    pub cdc_webhooks: Vec<crate::webhook_sink::WebhookSinkConfig>,
    /// Optional: map SQL table names to QorKV BM25/Vector search index names for Zero-ETL epoch bump & search sync.
    #[serde(default)]
    pub cdc_search_indexes: HashMap<String, String>,
    /// Optional custom key prefix for cached queries (defaults to `<tenant>:mysql`).
    #[serde(default)]
    pub cache_key_prefix: Option<String>,
    /// Optional custom Pub/Sub channel prefix for CDC events (defaults to `<tenant>:cdc`).
    #[serde(default)]
    pub cdc_channel_prefix: Option<String>,
    /// Optional list of Read-Replica `host:port` endpoints for Read/Write Split.
    /// Cache-miss SELECT queries (outside transactions) route round-robin to healthy replicas
    /// and automatically fail back to `upstream_addr` (Primary) if a replica is unavailable.
    #[serde(default)]
    pub read_replicas: Vec<String>,
    /// Replica selection strategy: `"round_robin"` (default), `"consistent_hash"` (vnode ring),
    /// or `"rendezvous"` / `"hrw"` (Highest Random Weight, zero-vnode uniform spread).
    #[serde(default)]
    pub replica_strategy: String,
    /// Optional MySQL username for Read-Replica authentication (defaults to client's username).
    #[serde(default)]
    pub replica_user: Option<String>,
    /// Optional MySQL password for Read-Replica `mysql_native_password` authentication.
    #[serde(default)]
    pub replica_password: Option<String>,
    /// Enable Read-Through Cache + Write-Through Invalidation/CDC for modern binary
    /// Prepared Statements (`COM_STMT_PREPARE` / `COM_STMT_EXECUTE`). Defaults to `true`.
    #[serde(default = "default_enabled")]
    pub cache_prepared_statements: bool,
    /// Threshold in milliseconds to flag slow upstream SQL queries in metrics/logs (default 200ms, 0 disables).
    #[serde(default = "default_slow_query_ms")]
    pub slow_query_ms: u64,
    /// Max wait in milliseconds for Singleflight followers during a cache stampede (default 1500ms).
    #[serde(default = "default_singleflight_wait_ms")]
    pub singleflight_wait_ms: u64,
    /// Multi-Tenant SaaS mode: scope cache keys & CDC channels/topics by active database (`USE <db>`)
    /// so hundreds of SaaS databases share one `:3306` port with zero cross-database cache bleed.
    #[serde(default)]
    pub isolate_by_database: bool,
}

/// Helper enum allowing an external profile file (.json/.yml/.yaml/.toml) to contain either
/// `{ "listeners": [ ... ] }` or a single listener object directly.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ProfileDocument {
    Multi { listeners: Vec<MysqlListenerConfig> },
    Single(Box<MysqlListenerConfig>),
}

fn default_enabled() -> bool {
    true
}

fn default_cache_ttl_secs() -> u64 {
    30
}

fn default_max_cache_bytes() -> usize {
    2 * 1024 * 1024 // 2 MiB max cached resultset size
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

impl MysqlProxyConfig {
    /// Merge inline listeners with all `profile_files` and CLI `--mysql-proxy-config` paths.
    /// Relative paths inside `profile_files` are resolved relative to `base_dir` if provided.
    pub fn resolve_all_listeners(
        &self,
        base_dir: Option<&Path>,
        extra_files: &[PathBuf],
    ) -> Result<Vec<MysqlListenerConfig>, String> {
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
            all.extend(load_profile_file(&resolved)?);
        }

        for p in extra_files {
            all.extend(load_profile_file(p)?);
        }

        Ok(all)
    }
}

/// Load one or more `MysqlListenerConfig` entries from a `.json`, `.yml`, `.yaml`, or `.toml` file.
pub fn load_profile_file(path: &Path) -> Result<Vec<MysqlListenerConfig>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "failed to read mysql proxy profile '{}': {e}",
            path.display()
        )
    })?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let doc: ProfileDocument = match ext.as_str() {
        "json" => serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in profile '{}': {e}", path.display()))?,
        "yml" | "yaml" => serde_saphyr::from_str(&raw)
            .map_err(|e| format!("invalid YAML in profile '{}': {e}", path.display()))?,
        "toml" => toml::from_str(&raw)
            .map_err(|e| format!("invalid TOML in profile '{}': {e}", path.display()))?,
        other => {
            return Err(format!(
                "unsupported profile extension '.{other}' for '{}' (expected .json, .yml, .yaml, or .toml)",
                path.display()
            ));
        }
    };

    match doc {
        ProfileDocument::Multi { listeners } => Ok(listeners),
        ProfileDocument::Single(listener) => Ok(vec![*listener]),
    }
}

impl MysqlListenerConfig {
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.tenant)
    }

    pub fn cache_namespace(&self) -> String {
        self.cache_key_prefix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| format!("{}:mysql", self.tenant))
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

    /// Resolve effective TTL in seconds for a query touching `tables`.
    /// If multiple tables have overrides, the shortest (most conservative) TTL wins.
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

    fn write_temp_file(name: &str, contents: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "qorkv_profile_test_{}_{nanos}_{name}",
            std::process::id()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn loads_json_yaml_and_toml_profiles_and_applies_rules() {
        let json_path = write_temp_file(
            "desktop_erp.json",
            r#"{
                "name": "desktop-erp",
                "tenant": "tenant_a",
                "listen_addr": "127.0.0.1:13306",
                "upstream_addr": "127.0.0.1:13307",
                "cache_ttl_secs": 45,
                "cacheable_tables": ["*"],
                "exclude_tables": ["sessions", "audit_*"],
                "table_ttls": { "settings": 300, "inv_*": 15 },
                "exclude_query_patterns": ["SQL_NO_CACHE", "SECRET_AUDIT"],
                "cdc_tables": ["invoices", "stock_moves"],
                "cdc_stream": true
            }"#,
        );

        let yaml_path = write_temp_file(
            "legacy_web.yml",
            r#"
listeners:
  - name: legacy-php-web
    tenant: tenant_b
    listen_addr: "127.0.0.1:13308"
    upstream_addr: "127.0.0.1:13309"
    cache_ttl_secs: 60
    cacheable_tables:
      - products
      - categories
      - "cfg_*"
    exclude_tables:
      - cfg_secrets
    cdc_tables:
      - orders
"#,
        );

        let toml_path = write_temp_file(
            "realtime_app.toml",
            r#"
name = "realtime-backend"
tenant = "tenant_c"
listen_addr = "127.0.0.1:13310"
upstream_addr = "127.0.0.1:13311"
cache_ttl_secs = 20
cacheable_tables = ["profiles", "items"]
cdc_tables = ["profiles"]
cache_key_prefix = "custom_app:sql"
cdc_channel_prefix = "custom_app:events"
"#,
        );

        let base = MysqlProxyConfig {
            listeners: vec![],
            profile_files: vec![json_path.clone(), yaml_path.clone()],
        };
        let all = base
            .resolve_all_listeners(None, std::slice::from_ref(&toml_path))
            .unwrap();
        assert_eq!(all.len(), 3);

        // JSON profile assertions
        let erp = &all[0];
        assert_eq!(erp.display_name(), "desktop-erp");
        assert!(erp.is_table_cacheable("customers"));
        assert!(!erp.is_table_cacheable("sessions"));
        assert!(!erp.is_table_cacheable("audit_logs"));
        assert_eq!(erp.effective_ttl_secs(&["settings".into()]), 300);
        assert_eq!(erp.effective_ttl_secs(&["inv_items".into()]), 15);
        assert_eq!(
            erp.effective_ttl_secs(&["settings".into(), "inv_items".into()]),
            15
        );
        assert_eq!(erp.effective_ttl_secs(&["customers".into()]), 45);
        assert!(erp.is_query_excluded("SELECT /* SQL_NO_CACHE */ * FROM customers"));
        assert!(!erp.is_query_excluded("SELECT * FROM customers"));

        // YAML profile assertions
        let web = &all[1];
        assert_eq!(web.display_name(), "legacy-php-web");
        assert!(web.is_table_cacheable("cfg_theme"));
        assert!(!web.is_table_cacheable("cfg_secrets"));
        assert!(web.is_table_cdc_enabled("orders"));

        // TOML profile assertions
        let rt = &all[2];
        assert_eq!(rt.display_name(), "realtime-backend");
        assert_eq!(rt.cache_namespace(), "custom_app:sql");
        assert_eq!(rt.cdc_namespace(), "custom_app:events");

        let _ = std::fs::remove_file(json_path);
        let _ = std::fs::remove_file(yaml_path);
        let _ = std::fs::remove_file(toml_path);
    }

    #[test]
    fn bundled_example_profiles_parse_cleanly() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/mysql_profiles");
        for fname in [
            "legacy_web_app.yml",
            "desktop_erp.json",
            "realtime_app.toml",
        ] {
            let listeners = load_profile_file(&base.join(fname))
                .unwrap_or_else(|e| panic!("failed to parse bundled profile {fname}: {e}"));
            assert!(
                !listeners.is_empty(),
                "bundled profile {fname} must define at least one listener"
            );
        }
    }
}
