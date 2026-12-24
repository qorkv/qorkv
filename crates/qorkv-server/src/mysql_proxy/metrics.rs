#![forbid(unsafe_code)]

use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

#[derive(Default)]
pub struct MysqlProxyMetrics {
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub stmt_cache_hits: AtomicU64,
    pub stmt_cache_misses: AtomicU64,
    pub replica_reads: AtomicU64,
    pub replica_fallbacks: AtomicU64,
    pub stampede_coalesced: AtomicU64,
    pub slow_queries: AtomicU64,
    pub passthrough_queries: AtomicU64,
    pub invalidations: AtomicU64,
    pub cdc_published: AtomicU64,
    pub upstream_errors: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MysqlProxyMetricsSnapshot {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub stmt_cache_hits: u64,
    pub stmt_cache_misses: u64,
    pub replica_reads: u64,
    pub replica_fallbacks: u64,
    pub stampede_coalesced: u64,
    pub slow_queries: u64,
    pub passthrough_queries: u64,
    pub invalidations: u64,
    pub cdc_published: u64,
    pub upstream_errors: u64,
}

impl MysqlProxyMetrics {
    pub fn snapshot(&self) -> MysqlProxyMetricsSnapshot {
        MysqlProxyMetricsSnapshot {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            stmt_cache_hits: self.stmt_cache_hits.load(Ordering::Relaxed),
            stmt_cache_misses: self.stmt_cache_misses.load(Ordering::Relaxed),
            replica_reads: self.replica_reads.load(Ordering::Relaxed),
            replica_fallbacks: self.replica_fallbacks.load(Ordering::Relaxed),
            stampede_coalesced: self.stampede_coalesced.load(Ordering::Relaxed),
            slow_queries: self.slow_queries.load(Ordering::Relaxed),
            passthrough_queries: self.passthrough_queries.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
            cdc_published: self.cdc_published.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
        }
    }
}

/// Global registry mapping tenant names to their MySQL Proxy metric counters for `/metrics`.
#[derive(Default)]
pub struct MysqlProxyMetricsRegistry {
    by_tenant: RwLock<HashMap<String, Arc<MysqlProxyMetrics>>>,
}

impl MysqlProxyMetricsRegistry {
    pub fn register(&self, tenant: &str, metrics: Arc<MysqlProxyMetrics>) {
        if let Ok(mut guard) = self.by_tenant.write() {
            guard.insert(tenant.to_string(), metrics);
        }
    }

    pub fn snapshot_for_tenant(&self, tenant: &str) -> Option<MysqlProxyMetricsSnapshot> {
        self.by_tenant
            .read()
            .ok()
            .and_then(|g| g.get(tenant).map(|m| m.snapshot()))
    }

    pub fn render_prometheus_for_tenant(&self, tenant: &str) -> String {
        let Ok(guard) = self.by_tenant.read() else {
            return String::new();
        };
        let Some(m) = guard.get(tenant) else {
            return String::new();
        };
        let s = m.snapshot();
        format!(
            "# HELP qorkv_mysql_proxy_cache_hits_total MySQL Proxy Read-Through Cache HITs\n\
             # TYPE qorkv_mysql_proxy_cache_hits_total counter\n\
             qorkv_mysql_proxy_cache_hits_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_cache_misses_total MySQL Proxy Read-Through Cache MISSes\n\
             # TYPE qorkv_mysql_proxy_cache_misses_total counter\n\
             qorkv_mysql_proxy_cache_misses_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_stmt_cache_hits_total MySQL Proxy Prepared Statement Cache HITs\n\
             # TYPE qorkv_mysql_proxy_stmt_cache_hits_total counter\n\
             qorkv_mysql_proxy_stmt_cache_hits_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_stmt_cache_misses_total MySQL Proxy Prepared Statement Cache MISSes\n\
             # TYPE qorkv_mysql_proxy_stmt_cache_misses_total counter\n\
             qorkv_mysql_proxy_stmt_cache_misses_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_replica_reads_total MySQL Proxy Read/Write Split reads served by Read-Replicas\n\
             # TYPE qorkv_mysql_proxy_replica_reads_total counter\n\
             qorkv_mysql_proxy_replica_reads_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_replica_fallbacks_total MySQL Proxy Read-Replica failbacks to Primary\n\
             # TYPE qorkv_mysql_proxy_replica_fallbacks_total counter\n\
             qorkv_mysql_proxy_replica_fallbacks_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_stampede_coalesced_total MySQL Proxy Singleflight cache stampede requests coalesced\n\
             # TYPE qorkv_mysql_proxy_stampede_coalesced_total counter\n\
             qorkv_mysql_proxy_stampede_coalesced_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_slow_queries_total MySQL Proxy upstream queries exceeding slow_query_ms\n\
             # TYPE qorkv_mysql_proxy_slow_queries_total counter\n\
             qorkv_mysql_proxy_slow_queries_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_passthrough_queries_total MySQL Proxy fail-open passthrough queries\n\
             # TYPE qorkv_mysql_proxy_passthrough_queries_total counter\n\
             qorkv_mysql_proxy_passthrough_queries_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_invalidations_total MySQL Proxy Write-Through cache invalidations\n\
             # TYPE qorkv_mysql_proxy_invalidations_total counter\n\
             qorkv_mysql_proxy_invalidations_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_cdc_published_total MySQL Proxy Pub/Sub CDC events published\n\
             # TYPE qorkv_mysql_proxy_cdc_published_total counter\n\
             qorkv_mysql_proxy_cdc_published_total{{tenant=\"{tenant}\"}} {}\n\
             # HELP qorkv_mysql_proxy_upstream_errors_total MySQL Proxy upstream connection/protocol errors\n\
             # TYPE qorkv_mysql_proxy_upstream_errors_total counter\n\
             qorkv_mysql_proxy_upstream_errors_total{{tenant=\"{tenant}\"}} {}\n",
            s.cache_hits,
            s.cache_misses,
            s.stmt_cache_hits,
            s.stmt_cache_misses,
            s.replica_reads,
            s.replica_fallbacks,
            s.stampede_coalesced,
            s.slow_queries,
            s.passthrough_queries,
            s.invalidations,
            s.cdc_published,
            s.upstream_errors,
        )
    }
}
