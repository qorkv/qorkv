#![forbid(unsafe_code)]

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MysqlProxyConfig {
    #[serde(default)]
    pub listeners: Vec<MysqlListenerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MysqlListenerConfig {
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
    pub cdc_tables: Vec<String>,
    /// Optional: also append CDC JSON events to a durable QorKV Stream (`<tenant>:cdc:stream:<table>`).
    #[serde(default)]
    pub cdc_stream: bool,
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

impl MysqlListenerConfig {
    pub fn is_table_cacheable(&self, table: &str) -> bool {
        let t = table.to_ascii_lowercase();
        self.cacheable_tables.iter().any(|rule| {
            let r = rule.trim().to_ascii_lowercase();
            if r == "*" {
                true
            } else if let Some(prefix) = r.strip_suffix('*') {
                t.starts_with(prefix)
            } else {
                t == r
            }
        })
    }

    pub fn is_table_cdc_enabled(&self, table: &str) -> bool {
        let t = table.to_ascii_lowercase();
        self.cdc_tables.iter().any(|rule| {
            let r = rule.trim().to_ascii_lowercase();
            if r == "*" {
                true
            } else if let Some(prefix) = r.strip_suffix('*') {
                t.starts_with(prefix)
            } else {
                t == r
            }
        })
    }
}
