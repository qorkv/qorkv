#![forbid(unsafe_code)]

//! Transparent PostgreSQL Wire Protocol v3.0 Proxy (PostgreSQL 9.x – 17.x) with:
//! - Byte-for-byte Fail-Open Startup / SCRAM-SHA-256 / MD5 / TLS Passthrough
//! - Exact Transaction Tracking via Backend `ReadyForQuery ('Z')` (`'I'` / `'T'` / `'E'`)
//! - Selective Read-Through Cache in QorKV Hot RAM (`<ns>:q:<sha256>`)
//! - Table Reverse Index (`<ns>:tbl:<table>`) + Write-Through Invalidation
//! - Extended Query (`Parse`/`Bind`/`Execute`/`Sync`) Mutation Tracking, Invalidation & CDC
//! - Real-Time Pub/Sub CDC (`<cdc_ns>:<table>`) & optional durable QorKV Streams

pub mod config;
pub mod metrics;
pub mod packet;
pub mod replica;

use crate::dynamic_routes::DynamicRouteRegistry;
use crate::mysql_proxy::sql_classifier::{classify_sql, SqlKind};
use crate::pubsub::PubSubBroker;
use crate::singleflight::{FlightRole, SingleflightGroup};
use config::PgListenerConfig;
use metrics::{PgProxyMetrics, PgProxyMetricsRegistry};
use packet::{
    encode_pg_wire_frames, parse_frontend_bind, parse_frontend_execute, parse_frontend_parse,
    read_pg_message, read_startup_packet, write_pg_message, write_startup_packet, PgMessage,
};
use qorkv_core::engine::QorkvEngine;
use qorkv_core::security::TenantId;
use replica::{connect_and_authenticate_pg_replica, parse_pg_startup_user_db};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn serve_pg_proxy_listener(
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics_registry: Arc<PgProxyMetricsRegistry>,
    cfg: PgListenerConfig,
    listener: TcpListener,
) -> Arc<PgProxyMetrics> {
    serve_pg_proxy_listener_with_routes(
        engine,
        broker,
        metrics_registry,
        Arc::new(DynamicRouteRegistry::default()),
        cfg,
        listener,
    )
    .await
}

pub async fn serve_pg_proxy_listener_with_routes(
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics_registry: Arc<PgProxyMetricsRegistry>,
    route_registry: Arc<DynamicRouteRegistry>,
    cfg: PgListenerConfig,
    listener: TcpListener,
) -> Arc<PgProxyMetrics> {
    let m = Arc::new(PgProxyMetrics::default());
    metrics_registry.register(&cfg.tenant, Arc::clone(&m));
    let cfg = Arc::new(cfg);

    let tenant_id = match engine.tenant_id_by_name(&cfg.tenant) {
        Some(tid) => tid,
        None => {
            eprintln!(
                "QorKV PostgreSQL Proxy WARNING: tenant '{}' not found in [[tenants]]; proxy {} disabled.",
                cfg.tenant, cfg.listen_addr
            );
            return m;
        }
    };

    let m_bg = Arc::clone(&m);
    let replica_rr = Arc::new(AtomicUsize::new(0));
    let singleflight = Arc::new(SingleflightGroup::default());
    tokio::spawn(async move {
        loop {
            let (client, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
            };
            let _ = client.set_nodelay(true);
            let eng = Arc::clone(&engine);
            let brk = Arc::clone(&broker);
            let met = Arc::clone(&m_bg);
            let c = Arc::clone(&cfg);
            let rr = Arc::clone(&replica_rr);
            let sf = Arc::clone(&singleflight);
            let dr = Arc::clone(&route_registry);
            tokio::spawn(async move {
                let _ = handle_pg_connection(client, eng, brk, met, c, tenant_id, rr, sf, dr).await;
            });
        }
    });

    m
}

#[allow(clippy::too_many_arguments)]
async fn handle_pg_connection(
    mut client: TcpStream,
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics: Arc<PgProxyMetrics>,
    cfg: Arc<PgListenerConfig>,
    tenant_id: TenantId,
    replica_rr: Arc<AtomicUsize>,
    singleflight: Arc<SingleflightGroup>,
    route_registry: Arc<DynamicRouteRegistry>,
) -> io::Result<()> {
    let mut upstream = match TcpStream::connect(&cfg.upstream_addr).await {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            s
        }
        Err(e) => {
            metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };

    // ---- Phase 1: Startup / SSLRequest / CancelRequest / Auth Passthrough ----
    let (client_user, client_db) = loop {
        let Some(startup) = read_startup_packet(&mut client).await? else {
            return Ok(());
        };
        write_startup_packet(&mut upstream, &startup).await?;
        upstream.flush().await?;

        if startup.is_cancel_request() {
            return Ok(());
        }

        if startup.is_ssl_request() {
            let mut reply = [0u8; 1];
            upstream.read_exact(&mut reply).await?;
            client.write_all(&reply).await?;
            client.flush().await?;
            if reply[0] == b'S' {
                // Upgrade to raw bidirectional TLS tunnel (zero data break)
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                return Ok(());
            }
            // Server declined SSL ('N') -> client sends StartupMessage next
            continue;
        }
        break parse_pg_startup_user_db(&startup.body);
    };

    let mut in_transaction = false;

    // Complete Startup Auth exchange (Trust, Cleartext, MD5, SCRAM-SHA-256, Cert)
    loop {
        let Some(msg) = read_pg_message(&mut upstream).await? else {
            return Ok(());
        };
        let needs_reply = msg.auth_needs_client_reply();
        let is_ready = msg.is_ready_for_query();
        let is_err = msg.is_error();
        if let Some(tx) = msg.ready_tx_status() {
            in_transaction = tx != b'I';
        }
        write_pg_message(&mut client, &msg).await?;
        client.flush().await?;

        if is_ready {
            break;
        }
        if is_err {
            return Ok(());
        }
        if needs_reply {
            let Some(cli_auth) = read_pg_message(&mut client).await? else {
                return Ok(());
            };
            write_pg_message(&mut upstream, &cli_auth).await?;
            upstream.flush().await?;
        }
    }

    // ---- Phase 2: Command Loop (Simple Query 'Q' + Extended Query Pipeline + Read/Write Split) ----
    let mut prepared_stmts: HashMap<String, (String, SqlKind)> = HashMap::new();
    let mut bound_portals: HashMap<String, String> = HashMap::new();
    let mut pending_mutations: Vec<(&'static str, String)> = Vec::new();
    let mut replica_conn: Option<TcpStream> = None;

    loop {
        let Some(msg) = read_pg_message(&mut client).await? else {
            return Ok(());
        };

        // Terminate ('X')
        if msg.tag == b'X' {
            let _ = write_pg_message(&mut upstream, &msg).await;
            let _ = upstream.flush().await;
            return Ok(());
        }

        // Simple Query ('Q')
        if msg.tag == b'Q' {
            let sql = String::from_utf8_lossy(&msg.body)
                .trim_end_matches('\0')
                .to_string();
            let kind = classify_sql(&sql);
            let eff_cfg = resolve_effective_pg_cfg(&cfg, &route_registry, client_db.as_deref());
            let cache_ns = scoped_pg_cache_ns(&eff_cfg, client_db.as_deref());

            match kind {
                SqlKind::CacheableSelect {
                    normalized_sql,
                    tables,
                } if !in_transaction
                    && !eff_cfg.is_query_excluded(&sql)
                    && tables.iter().all(|t| eff_cfg.is_table_cacheable(t)) =>
                {
                    let cache_key = pg_query_cache_key(&cache_ns, &normalized_sql);

                    if let Ok(Some(cached)) = engine.get(tenant_id, &cache_key) {
                        if !cached.is_empty() {
                            client.write_all(&cached).await?;
                            metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    let _leader_guard = match singleflight.enter(&cache_key) {
                        FlightRole::Leader(guard) => Some(guard),
                        FlightRole::Follower(notify) => {
                            let wait =
                                Duration::from_millis(cfg.singleflight_wait_ms.clamp(50, 10_000));
                            if SingleflightGroup::wait_follower(notify, wait).await {
                                if let Ok(Some(cached)) = engine.get(tenant_id, &cache_key) {
                                    if !cached.is_empty() {
                                        client.write_all(&cached).await?;
                                        metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                                        metrics.stampede_coalesced.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                }
                            }
                            None
                        }
                    };

                    metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
                    let started = Instant::now();
                    let outcome = execute_pg_read_with_replica_fallback(
                        &mut upstream,
                        &mut replica_conn,
                        &mut client,
                        &msg,
                        &cfg,
                        &replica_rr,
                        client_user.as_deref(),
                        client_db.as_deref(),
                        true,
                        &metrics,
                    )
                    .await?;
                    if cfg.slow_query_ms > 0
                        && started.elapsed().as_millis() as u64 >= cfg.slow_query_ms
                    {
                        metrics.slow_queries.fetch_add(1, Ordering::Relaxed);
                    }
                    in_transaction = outcome.in_transaction;

                    if let Some(captured) = outcome.captured {
                        let encoded = encode_pg_wire_frames(&captured);
                        let ttl_secs = cfg.effective_ttl_secs(&tables);
                        let ttl_ms = Some(ttl_secs.saturating_mul(1000));
                        if engine
                            .set(tenant_id, &cache_key, &encoded, ttl_ms, false)
                            .is_ok()
                        {
                            for tbl in &tables {
                                let idx_key = pg_table_index_key(&cache_ns, tbl);
                                let _ = engine.sadd(
                                    tenant_id,
                                    &idx_key,
                                    std::slice::from_ref(&cache_key),
                                );
                            }
                        }
                    }
                }
                SqlKind::Mutation { op, table } => {
                    write_pg_message(&mut upstream, &msg).await?;
                    upstream.flush().await?;

                    let outcome =
                        forward_until_ready(&mut upstream, &mut client, false, cfg.max_cache_bytes)
                            .await?;
                    in_transaction = outcome.in_transaction;

                    if !outcome.had_error {
                        let cache_ns = cfg.cache_namespace();
                        invalidate_pg_table(&engine, tenant_id, &cache_ns, &table, &metrics);
                        if cfg.is_table_cdc_enabled(&table) {
                            publish_pg_cdc_event(
                                &engine,
                                &broker,
                                tenant_id,
                                &cfg,
                                &table,
                                op,
                                outcome.affected_rows,
                                &metrics,
                            );
                        }
                    }
                }
                _ => {
                    metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
                    write_pg_message(&mut upstream, &msg).await?;
                    upstream.flush().await?;
                    let outcome =
                        forward_until_ready(&mut upstream, &mut client, false, cfg.max_cache_bytes)
                            .await?;
                    in_transaction = outcome.in_transaction;
                }
            }
            continue;
        }

        // Extended Query Protocol: Parse ('P'), Bind ('B'), Describe ('D'), Execute ('E'), Close ('C'), Flush ('H'), Sync ('S')
        match msg.tag {
            b'P' => {
                if let Some((stmt_name, sql)) = parse_frontend_parse(&msg.body) {
                    let kind = classify_sql(&sql);
                    prepared_stmts.insert(stmt_name, (sql, kind));
                }
                write_pg_message(&mut upstream, &msg).await?;
            }
            b'B' => {
                if let Some((portal, stmt_name)) = parse_frontend_bind(&msg.body) {
                    bound_portals.insert(portal, stmt_name);
                }
                write_pg_message(&mut upstream, &msg).await?;
            }
            b'E' => {
                if let Some(portal) = parse_frontend_execute(&msg.body) {
                    if let Some(stmt_name) = bound_portals.get(&portal) {
                        if let Some((_, SqlKind::Mutation { op, table })) =
                            prepared_stmts.get(stmt_name)
                        {
                            pending_mutations.push((*op, table.clone()));
                        }
                    }
                }
                metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
                write_pg_message(&mut upstream, &msg).await?;
            }
            b'C' => {
                if msg.body.len() >= 2 {
                    let target_kind = msg.body[0];
                    let name = String::from_utf8_lossy(&msg.body[1..])
                        .trim_end_matches('\0')
                        .to_string();
                    if target_kind == b'S' {
                        prepared_stmts.remove(&name);
                    } else if target_kind == b'P' {
                        bound_portals.remove(&name);
                    }
                }
                write_pg_message(&mut upstream, &msg).await?;
            }
            b'S' => {
                // Sync ('S'): flush pipeline and stream all Backend responses up to ReadyForQuery ('Z')
                write_pg_message(&mut upstream, &msg).await?;
                upstream.flush().await?;
                let outcome =
                    forward_until_ready(&mut upstream, &mut client, false, cfg.max_cache_bytes)
                        .await?;
                in_transaction = outcome.in_transaction;

                if !outcome.had_error {
                    let cache_ns = cfg.cache_namespace();
                    for (op, table) in pending_mutations.drain(..) {
                        invalidate_pg_table(&engine, tenant_id, &cache_ns, &table, &metrics);
                        if cfg.is_table_cdc_enabled(&table) {
                            publish_pg_cdc_event(
                                &engine,
                                &broker,
                                tenant_id,
                                &cfg,
                                &table,
                                op,
                                outcome.affected_rows,
                                &metrics,
                            );
                        }
                    }
                } else {
                    pending_mutations.clear();
                }
            }
            _ => {
                write_pg_message(&mut upstream, &msg).await?;
                upstream.flush().await?;
            }
        }
    }
}

struct PgForwardOutcome {
    in_transaction: bool,
    had_error: bool,
    affected_rows: u64,
    captured: Option<Vec<PgMessage>>,
}

#[allow(clippy::too_many_arguments)]
async fn execute_pg_read_with_replica_fallback(
    primary: &mut TcpStream,
    replica_conn: &mut Option<TcpStream>,
    client: &mut TcpStream,
    msg: &PgMessage,
    cfg: &PgListenerConfig,
    replica_rr: &AtomicUsize,
    client_user: Option<&str>,
    client_db: Option<&str>,
    allow_capture: bool,
    metrics: &PgProxyMetrics,
) -> io::Result<PgForwardOutcome> {
    if !cfg.read_replicas.is_empty() {
        if replica_conn.is_none() {
            let user = cfg
                .replica_user
                .as_deref()
                .or(client_user)
                .unwrap_or("postgres");
            let password = cfg.replica_password.as_deref();
            let db = cfg.replica_database.as_deref().or(client_db);
            let n = cfg.read_replicas.len();
            let ordered_replicas: Vec<String> = match cfg
                .replica_strategy
                .to_ascii_lowercase()
                .as_str()
            {
                "consistent_hash" | "consistent" | "ring" => {
                    let key = db.unwrap_or(&cfg.tenant);
                    qorkv_core::hash_ring::ConsistentHashRing::from_nodes(&cfg.read_replicas, 64)
                        .route(key, n, qorkv_core::hash_ring::RingAlgorithm::Ring, false)
                }
                "rendezvous" | "hrw" => {
                    let key = db.unwrap_or(&cfg.tenant);
                    qorkv_core::hash_ring::ConsistentHashRing::from_nodes(&cfg.read_replicas, 1)
                        .route(key, n, qorkv_core::hash_ring::RingAlgorithm::Hrw, false)
                }
                _ => {
                    let start = replica_rr.fetch_add(1, Ordering::Relaxed) % n;
                    (0..n)
                        .map(|offset| cfg.read_replicas[(start + offset) % n].clone())
                        .collect()
                }
            };
            for addr in &ordered_replicas {
                match connect_and_authenticate_pg_replica(addr, user, password, db).await {
                    Ok(stream) => {
                        *replica_conn = Some(stream);
                        break;
                    }
                    Err(_) => {
                        metrics.replica_fallbacks.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        if let Some(rep) = replica_conn.as_mut() {
            if write_pg_message(rep, msg).await.is_ok() && rep.flush().await.is_ok() {
                match forward_until_ready(rep, client, allow_capture, cfg.max_cache_bytes).await {
                    Ok(outcome) => {
                        metrics.replica_reads.fetch_add(1, Ordering::Relaxed);
                        return Ok(outcome);
                    }
                    Err(_) => {
                        *replica_conn = None;
                        metrics.replica_fallbacks.fetch_add(1, Ordering::Relaxed);
                    }
                }
            } else {
                *replica_conn = None;
                metrics.replica_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    write_pg_message(primary, msg).await?;
    primary.flush().await?;
    forward_until_ready(primary, client, allow_capture, cfg.max_cache_bytes).await
}

async fn forward_until_ready(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    allow_capture: bool,
    max_cache_bytes: usize,
) -> io::Result<PgForwardOutcome> {
    let mut captured: Option<Vec<PgMessage>> = if allow_capture {
        Some(Vec::new())
    } else {
        None
    };
    let mut total_bytes = 0usize;
    let mut had_error = false;
    let mut affected_rows = 0u64;
    let mut in_transaction = false;

    loop {
        let Some(msg) = read_pg_message(upstream).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream PostgreSQL closed before ReadyForQuery",
            ));
        };

        if msg.is_error() {
            had_error = true;
            captured = None;
        } else if msg.tag == b'T' && msg.row_description_has_bytea() {
            // Never cache binary bytea columns
            captured = None;
        } else if msg.tag == b'C' {
            affected_rows = msg.command_complete_rows();
        }

        let is_ready = msg.is_ready_for_query();
        if let Some(tx) = msg.ready_tx_status() {
            in_transaction = tx != b'I';
        }

        write_pg_message(client, &msg).await?;

        if let Some(ref mut buf) = captured {
            total_bytes += 5 + msg.body.len();
            if total_bytes <= max_cache_bytes {
                buf.push(msg);
            } else {
                captured = None;
            }
        }

        if is_ready {
            client.flush().await?;
            return Ok(PgForwardOutcome {
                in_transaction,
                had_error,
                affected_rows,
                captured: if had_error { None } else { captured },
            });
        }
    }
}

fn resolve_effective_pg_cfg(
    base: &PgListenerConfig,
    reg: &DynamicRouteRegistry,
    current_db: Option<&str>,
) -> PgListenerConfig {
    let mut cfg = base.clone();
    if let Some(db) = current_db.filter(|s| !s.is_empty()) {
        if let Some(route) = reg.get(&base.tenant, db) {
            if let Some(ttl) = route.cache_ttl_secs {
                cfg.cache_ttl_secs = ttl;
            }
            if let Some(tables) = route.cacheable_tables {
                cfg.cacheable_tables = tables;
            }
            if let Some(excl) = route.exclude_tables {
                cfg.exclude_tables = excl;
            }
            if let Some(cdc) = route.cdc_tables {
                cfg.cdc_tables = cdc;
            }
            if let Some(t) = route.cdc_topic {
                cfg.cdc_topic = t;
            }
            if let Some(reps) = route.read_replicas {
                cfg.read_replicas = reps;
            }
        }
    }
    cfg
}

fn scoped_pg_cache_ns(cfg: &PgListenerConfig, current_db: Option<&str>) -> String {
    let base = cfg.cache_namespace();
    if cfg.isolate_by_database {
        if let Some(db) = current_db.filter(|s| !s.is_empty()) {
            return format!("{base}:{}", db.to_ascii_lowercase());
        }
    }
    base
}

fn pg_query_cache_key(cache_ns: &str, normalized_sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(normalized_sql.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("{cache_ns}:q:{hex}")
}

fn pg_table_index_key(cache_ns: &str, table: &str) -> String {
    format!("{cache_ns}:tbl:{table}")
}

fn invalidate_pg_table(
    engine: &QorkvEngine,
    tenant_id: TenantId,
    cache_ns: &str,
    table: &str,
    metrics: &PgProxyMetrics,
) {
    let idx_key = pg_table_index_key(cache_ns, table);
    if let Ok(members) = engine.smembers(tenant_id, &idx_key) {
        let removed = if members.is_empty() {
            0
        } else {
            engine.del(tenant_id, &members).unwrap_or(0)
        };
        let _ = engine.del(tenant_id, &[idx_key]);
        if removed > 0 {
            metrics.invalidations.fetch_add(removed, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_pg_cdc_event(
    engine: &Arc<QorkvEngine>,
    broker: &PubSubBroker,
    tenant_id: TenantId,
    cfg: &PgListenerConfig,
    table: &str,
    op: &str,
    affected_rows: u64,
    metrics: &PgProxyMetrics,
) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = if cfg.cdc_debezium_format {
        let deb_op = match op {
            "INSERT" => "c",
            "UPDATE" => "u",
            "DELETE" => "d",
            _ => "u",
        };
        serde_json::json!({
            "schema": { "type": "struct", "name": format!("qorkv.{}.{table}.Envelope", cfg.tenant) },
            "payload": {
                "before": null,
                "after": { "affected_rows": affected_rows },
                "source": {
                    "version": env!("CARGO_PKG_VERSION"),
                    "connector": "qorkv-pg-proxy",
                    "name": cfg.display_name(),
                    "ts_ms": ts_ms,
                    "db": cfg.tenant,
                    "table": table
                },
                "op": deb_op,
                "ts_ms": ts_ms
            }
        })
        .to_string()
    } else {
        serde_json::json!({
            "engine": "postgresql",
            "profile": cfg.display_name(),
            "tenant": cfg.tenant,
            "table": table,
            "op": op,
            "timestamp": ts_ms,
            "affected_rows": affected_rows,
        })
        .to_string()
    };

    let cdc_ns = cfg.cdc_namespace();
    let channel = format!("{cdc_ns}:{table}");
    broker.publish(tenant_id, &channel, payload.as_bytes().to_vec());
    metrics.cdc_published.fetch_add(1, Ordering::Relaxed);

    if cfg.cdc_topic {
        let topic_name = format!("cdc.{}.{table}", cfg.tenant);
        let _ = engine.topic_produce(
            tenant_id,
            &topic_name,
            Some(table),
            payload.as_bytes().to_vec(),
            cfg.cdc_topic_partitions,
        );
    }

    if !cfg.cdc_webhooks.is_empty() {
        crate::webhook_sink::dispatch_cdc_webhooks(
            Arc::clone(engine),
            tenant_id,
            channel.clone(),
            format!("cdc.{}.{table}.webhook.dlq", cfg.tenant),
            payload.clone(),
            cfg.cdc_webhooks.clone(),
        );
    }

    if let Some(search_idx) = cfg.cdc_search_indexes.get(table) {
        let _ = engine.epoch_bump(tenant_id, &format!("search:{search_idx}"));
        let search_topic = format!("cdc.search.{search_idx}");
        let _ = engine.topic_produce(
            tenant_id,
            &search_topic,
            Some(table),
            payload.as_bytes().to_vec(),
            1,
        );
    }

    if cfg.cdc_stream {
        let stream_key = format!("{cdc_ns}:stream:{table}");
        let _ = engine.xadd(
            tenant_id,
            &stream_key,
            "*",
            vec![
                ("engine".to_string(), b"postgresql".to_vec()),
                ("tenant".to_string(), cfg.tenant.as_bytes().to_vec()),
                ("table".to_string(), table.as_bytes().to_vec()),
                ("op".to_string(), op.as_bytes().to_vec()),
                (
                    "affected_rows".to_string(),
                    affected_rows.to_string().into_bytes(),
                ),
                ("payload".to_string(), payload.into_bytes()),
            ],
            Some(10_000),
        );
    }
}
