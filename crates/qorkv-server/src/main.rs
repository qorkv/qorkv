#![forbid(unsafe_code)]

use clap::Parser;
use qorkv_core::engine::{EngineConfig, QorkvEngine, DEFAULT_SHARDS};
use qorkv_core::security::{SecurityMode, TenantConfig};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(
    name = "qorkv-server",
    version,
    about = "QorKV Low-RAM Hybrid Zero-Trust In-Memory Server"
)]
struct Cli {
    /// Main server configuration file (.toml, .yml, .yaml, or .json)
    #[arg(short, long, default_value = "config/qorkv.example.toml")]
    config: PathBuf,
    /// Optional external MySQL Proxy profile files (.json, .yml, .yaml, or .toml); repeatable
    #[arg(long = "mysql-proxy-config")]
    mysql_proxy_configs: Vec<PathBuf>,
    /// Optional external PostgreSQL Proxy profile files (.json, .yml, .yaml, or .toml); repeatable
    #[arg(long = "pg-proxy-config")]
    pg_proxy_configs: Vec<PathBuf>,
    /// Override security profile: zero_trust (default), acl, or fast_single (loopback single-tenant)
    #[arg(long = "security-mode")]
    security_mode: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ServerConfigFile {
    #[serde(default)]
    security_mode: SecurityMode,
    #[serde(default)]
    allow_public_fast_single: bool,
    #[serde(default = "default_resp_bind")]
    resp_bind: String,
    #[serde(default = "default_binary_bind")]
    binary_bind: String,
    #[serde(default = "default_metrics_bind")]
    metrics_bind: String,
    #[serde(default = "default_shards")]
    shards: usize,
    #[serde(default = "default_disk_dir")]
    disk_dir: PathBuf,
    #[serde(default = "default_enable_wal")]
    enable_wal: bool,
    #[serde(default)]
    tls: Option<qorkv_server::tls::TlsConfigFile>,
    #[serde(default)]
    replication: Option<qorkv_server::replication_client::ReplicationConfig>,
    #[serde(default)]
    unix_socket: Option<PathBuf>,
    #[serde(default)]
    mysql_proxy: Option<qorkv_server::mysql_proxy::config::MysqlProxyConfig>,
    #[serde(default)]
    pg_proxy: Option<qorkv_server::pg_proxy::config::PgProxyConfig>,
    tenants: Vec<TenantConfig>,
}

fn default_resp_bind() -> String {
    "127.0.0.1:6381".to_string()
}
fn default_binary_bind() -> String {
    "127.0.0.1:6382".to_string()
}
fn default_metrics_bind() -> String {
    "127.0.0.1:9121".to_string()
}
fn default_shards() -> usize {
    DEFAULT_SHARDS
}
fn default_disk_dir() -> PathBuf {
    PathBuf::from("./qorkv_data")
}
fn default_enable_wal() -> bool {
    true
}

fn load_server_config(
    path: &std::path::Path,
) -> Result<ServerConfigFile, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let cfg = match ext.as_str() {
        "json" => serde_json::from_str(&raw)?,
        "yml" | "yaml" => serde_saphyr::from_str(&raw)?,
        _ => toml::from_str(&raw)?,
    };
    Ok(cfg)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let cfg = load_server_config(&cli.config)?;

    let effective_mode = match cli.security_mode.as_deref() {
        Some("fast_single") | Some("fast-single") => SecurityMode::FastSingle,
        Some("acl") => SecurityMode::Acl,
        Some("zero_trust") | Some("zero-trust") => SecurityMode::ZeroTrust,
        Some(other) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "invalid --security-mode '{other}' (expected: zero_trust, acl, fast_single)"
                ),
            )
            .into());
        }
        None => cfg.security_mode,
    };

    if effective_mode == SecurityMode::FastSingle && !cfg.allow_public_fast_single {
        let is_loopback = |addr: &str| {
            addr.starts_with("127.0.0.1:")
                || addr.starts_with("localhost:")
                || addr.starts_with("[::1]:")
        };
        if !is_loopback(&cfg.resp_bind) || !is_loopback(&cfg.binary_bind) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "security_mode = fast_single refuses non-loopback bind (0.0.0.0) unless allow_public_fast_single = true is explicitly configured",
            )
            .into());
        }
    }

    let engine = Arc::new(QorkvEngine::new(EngineConfig {
        shards: cfg.shards,
        disk_dir: cfg.disk_dir,
        enable_wal: cfg.enable_wal,
        tenants: cfg.tenants,
    })?);
    engine.set_security_mode(effective_mode);

    let tls_acceptor = match &cfg.tls {
        Some(tls_cfg) => Some(
            qorkv_server::tls::build_tls_acceptor(tls_cfg)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
        ),
        None => None,
    };

    let resp_listener = TcpListener::bind(&cfg.resp_bind).await?;
    let bin_listener = TcpListener::bind(&cfg.binary_bind).await?;
    let metrics_listener = TcpListener::bind(&cfg.metrics_bind).await?;

    let tls_mode = if cfg
        .tls
        .as_ref()
        .and_then(|t| t.client_ca_path.as_ref())
        .is_some()
    {
        "TLS 1.3 + mTLS"
    } else if tls_acceptor.is_some() {
        "TLS 1.3"
    } else {
        "Plain TCP (dev)"
    };

    let role_label = if let Some(repl_cfg) = cfg.replication {
        qorkv_server::replication_client::spawn_replica_sync(Arc::clone(&engine), repl_cfg);
        "Replica (Read-Only)"
    } else {
        "Primary"
    };

    println!(
        "QorKV v{} ({}, {}, security={}) listening — RESP: {} | Native Binary: {} | Studio UI: http://{}/studio | Metrics: http://{}/metrics",
        env!("CARGO_PKG_VERSION"), role_label, tls_mode, effective_mode.as_str(), cfg.resp_bind, cfg.binary_bind, cfg.metrics_bind, cfg.metrics_bind
    );

    // Background Segcache O(expired_buckets) TTL sweeper (runs every 5s across all tenants)
    let sweeper_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            for tid in sweeper_engine.tenant_ids() {
                let _ = sweeper_engine.sweep_expired_buckets(tid);
            }
        }
    });

    let shared_guard = Arc::new(qorkv_server::security_guard::IpAuthGuard::default());
    let shared_broker = Arc::new(qorkv_server::pubsub::PubSubBroker::new());
    let mysql_metrics_registry =
        Arc::new(qorkv_server::mysql_proxy::metrics::MysqlProxyMetricsRegistry::default());
    let pg_metrics_registry =
        Arc::new(qorkv_server::pg_proxy::metrics::PgProxyMetricsRegistry::default());
    let dynamic_route_registry =
        Arc::new(qorkv_server::dynamic_routes::DynamicRouteRegistry::default());

    let base_mp_cfg = cfg.mysql_proxy.unwrap_or_default();
    let mysql_listeners = base_mp_cfg
        .resolve_all_listeners(cli.config.parent(), &cli.mysql_proxy_configs)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    for lcfg in mysql_listeners {
        if !lcfg.enabled {
            continue;
        }
        let tcp = TcpListener::bind(&lcfg.listen_addr).await?;
        println!(
            "QorKV MySQL Proxy [{}] listening: {} -> {} (tenant: {}, ttl: {}s, cache_tables: {:?}, exclude_tables: {:?}, cdc_tables: {:?})",
            lcfg.display_name(),
            lcfg.listen_addr,
            lcfg.upstream_addr,
            lcfg.tenant,
            lcfg.cache_ttl_secs,
            lcfg.cacheable_tables,
            lcfg.exclude_tables,
            lcfg.cdc_tables
        );
        let _ = qorkv_server::mysql_proxy::serve_mysql_proxy_listener_with_routes(
            Arc::clone(&engine),
            Arc::clone(&shared_broker),
            Arc::clone(&mysql_metrics_registry),
            Arc::clone(&dynamic_route_registry),
            lcfg,
            tcp,
        )
        .await;
    }

    let base_pg_cfg = cfg.pg_proxy.unwrap_or_default();
    let pg_listeners = base_pg_cfg
        .resolve_all_listeners(cli.config.parent(), &cli.pg_proxy_configs)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    for lcfg in pg_listeners {
        if !lcfg.enabled {
            continue;
        }
        let tcp = TcpListener::bind(&lcfg.listen_addr).await?;
        println!(
            "QorKV PostgreSQL Proxy [{}] listening: {} -> {} (tenant: {}, ttl: {}s, cache_tables: {:?}, exclude_tables: {:?}, cdc_tables: {:?})",
            lcfg.display_name(),
            lcfg.listen_addr,
            lcfg.upstream_addr,
            lcfg.tenant,
            lcfg.cache_ttl_secs,
            lcfg.cacheable_tables,
            lcfg.exclude_tables,
            lcfg.cdc_tables
        );
        let _ = qorkv_server::pg_proxy::serve_pg_proxy_listener_with_routes(
            Arc::clone(&engine),
            Arc::clone(&shared_broker),
            Arc::clone(&pg_metrics_registry),
            Arc::clone(&dynamic_route_registry),
            lcfg,
            tcp,
        )
        .await;
    }

    #[cfg(unix)]
    if let Some(sock_path) = cfg.unix_socket {
        let _ = std::fs::remove_file(&sock_path);
        let unix_listener = tokio::net::UnixListener::bind(&sock_path)?;
        println!(
            "QorKV Unix Domain Socket listening: {}",
            sock_path.display()
        );
        tokio::spawn(qorkv_server::serve_unix_resp_listener_with_broker(
            Arc::clone(&engine),
            unix_listener,
            Arc::clone(&shared_guard),
            Arc::clone(&shared_broker),
        ));
    }
    #[cfg(not(unix))]
    let _ = cfg.unix_socket;

    tokio::spawn(qorkv_server::serve_resp_listener_with_broker(
        Arc::clone(&engine),
        resp_listener,
        tls_acceptor.clone(),
        Arc::clone(&shared_guard),
        Arc::clone(&shared_broker),
    ));
    tokio::spawn(qorkv_server::serve_binary_listener_with_tls_and_guard(
        Arc::clone(&engine),
        bin_listener,
        tls_acceptor,
        Arc::clone(&shared_guard),
    ));
    tokio::spawn(qorkv_server::serve_metrics_listener_full(
        Arc::clone(&engine),
        metrics_listener,
        shared_guard,
        mysql_metrics_registry,
        pg_metrics_registry,
        dynamic_route_registry,
    ));

    let _ = tokio::signal::ctrl_c().await;
    println!("Shutting down QorKV cleanly...");

    Ok(())
}
