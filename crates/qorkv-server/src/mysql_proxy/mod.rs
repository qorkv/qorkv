#![forbid(unsafe_code)]

//! Transparent MySQL 5.x–8.x / MariaDB Wire-Protocol Proxy with:
//! - Byte-for-byte Fail-Open Handshake & Transaction Passthrough
//! - Selective Read-Through Cache in QorKV Hot RAM (`<tenant>:mysql:q:<sha256>`)
//! - Table Reverse Index (`<tenant>:mysql:tbl:<table>`) + Write-Through Invalidation
//! - Real-Time Pub/Sub CDC (`<tenant>:cdc:<table>`) & optional durable QorKV Streams

pub mod config;
pub mod metrics;
pub mod packet;
pub mod replica;
pub mod sql_classifier;

use crate::dynamic_routes::DynamicRouteRegistry;
use crate::pubsub::PubSubBroker;
use crate::singleflight::{FlightRole, SingleflightGroup};
use config::MysqlListenerConfig;
use metrics::{MysqlProxyMetrics, MysqlProxyMetricsRegistry};
use packet::{
    column_def_is_blob, encode_wire_frames, read_lenenc_int, read_packet, write_packet,
    MysqlPacket, CLIENT_DEPRECATE_EOF, CLIENT_SSL, COM_INIT_DB, COM_QUERY, COM_QUIT,
    COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, COM_STMT_RESET, COM_STMT_SEND_LONG_DATA,
};
use qorkv_core::engine::QorkvEngine;
use qorkv_core::security::TenantId;
use replica::{connect_and_authenticate_replica, parse_client_handshake_user_db, sync_replica_db};
use sha2::{Digest, Sha256};
use sql_classifier::{classify_sql, SqlKind};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
struct PreparedStmtInfo {
    sql: String,
    kind: SqlKind,
    has_long_data: bool,
}

pub async fn serve_mysql_proxy_listener(
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics_registry: Arc<MysqlProxyMetricsRegistry>,
    cfg: MysqlListenerConfig,
    listener: TcpListener,
) -> Arc<MysqlProxyMetrics> {
    serve_mysql_proxy_listener_with_routes(
        engine,
        broker,
        metrics_registry,
        Arc::new(DynamicRouteRegistry::default()),
        cfg,
        listener,
    )
    .await
}

pub async fn serve_mysql_proxy_listener_with_routes(
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics_registry: Arc<MysqlProxyMetricsRegistry>,
    route_registry: Arc<DynamicRouteRegistry>,
    cfg: MysqlListenerConfig,
    listener: TcpListener,
) -> Arc<MysqlProxyMetrics> {
    let m = Arc::new(MysqlProxyMetrics::default());
    metrics_registry.register(&cfg.tenant, Arc::clone(&m));
    let cfg = Arc::new(cfg);

    let tenant_id = match engine.tenant_id_by_name(&cfg.tenant) {
        Some(tid) => tid,
        None => {
            eprintln!(
                "QorKV MySQL Proxy WARNING: tenant '{}' not found in [[tenants]]; proxy {} disabled.",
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
                let _ =
                    handle_mysql_connection(client, eng, brk, met, c, tenant_id, rr, sf, dr).await;
            });
        }
    });

    m
}

#[allow(clippy::too_many_arguments)]
async fn handle_mysql_connection(
    mut client: TcpStream,
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics: Arc<MysqlProxyMetrics>,
    cfg: Arc<MysqlListenerConfig>,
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

    // ---- Phase 1: Byte-for-byte HandshakeV10 / Auth Passthrough (MySQL 5.x & 8.x & MariaDB) ----
    let Some(greeting) = read_packet(&mut upstream).await? else {
        return Ok(());
    };
    write_packet(&mut client, &greeting).await?;
    client.flush().await?;
    if greeting.is_err() {
        return Ok(());
    }

    let Some(auth_resp) = read_packet(&mut client).await? else {
        return Ok(());
    };
    let client_flags = if auth_resp.payload.len() >= 4 {
        u32::from_le_bytes([
            auth_resp.payload[0],
            auth_resp.payload[1],
            auth_resp.payload[2],
            auth_resp.payload[3],
        ])
    } else {
        0
    };
    let deprecate_eof = (client_flags & CLIENT_DEPRECATE_EOF) != 0;
    let (client_user, mut current_db) = parse_client_handshake_user_db(&auth_resp.payload);
    write_packet(&mut upstream, &auth_resp).await?;
    upstream.flush().await?;

    // If client requested SSL upgrade, fall back to raw bidirectional TLS tunnel (zero data break)
    if (client_flags & CLIENT_SSL) != 0 && auth_resp.payload.len() == 32 {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Complete multi-round auth exchange (mysql_native_password, caching_sha2_password, etc.)
    loop {
        let Some(srv_pkt) = read_packet(&mut upstream).await? else {
            return Ok(());
        };
        write_packet(&mut client, &srv_pkt).await?;
        client.flush().await?;

        if srv_pkt.is_ok() {
            break;
        }
        if srv_pkt.is_err() {
            return Ok(());
        }
        // AuthSwitchRequest (0xFE) or AuthMoreData (0x01) -> forward client's reply
        let Some(cli_more) = read_packet(&mut client).await? else {
            return Ok(());
        };
        write_packet(&mut upstream, &cli_more).await?;
        upstream.flush().await?;
    }

    // ---- Phase 2: Command Loop (Read-Through Cache, Read/Write Split, Prepared Statements & CDC) ----
    let mut in_transaction = false;
    let mut prepared_stmts: HashMap<u32, PreparedStmtInfo> = HashMap::new();
    let mut replica_conn: Option<TcpStream> = None;
    let mut replica_db_synced = true;

    loop {
        let Some(cmd_pkt) = read_packet(&mut client).await? else {
            return Ok(());
        };
        let Some(&cmd_byte) = cmd_pkt.payload.first() else {
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            continue;
        };

        if cmd_byte == COM_QUIT {
            let _ = write_packet(&mut upstream, &cmd_pkt).await;
            let _ = upstream.flush().await;
            if let Some(mut rep) = replica_conn.take() {
                let _ = write_packet(&mut rep, &cmd_pkt).await;
                let _ = rep.flush().await;
            }
            return Ok(());
        }

        // Track USE <db> (`COM_INIT_DB`) so Read-Replicas stay schema-synchronized with Primary
        if cmd_byte == COM_INIT_DB {
            metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
            let db_name = String::from_utf8_lossy(&cmd_pkt.payload[1..]).to_string();
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            let outcome = forward_query_response(
                &mut upstream,
                &mut client,
                deprecate_eof,
                false,
                cfg.max_cache_bytes,
            )
            .await?;
            if outcome.was_ok {
                current_db = Some(db_name);
                replica_db_synced = false;
            }
            continue;
        }

        // Modern Binary Prepared Statements (`COM_STMT_PREPARE` / `EXECUTE` / `SEND_LONG_DATA` / `CLOSE` / `RESET`)
        if cmd_byte == COM_STMT_PREPARE {
            let sql = String::from_utf8_lossy(&cmd_pkt.payload[1..]).to_string();
            let kind = classify_sql(&sql);
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            if let Some(stmt_id) =
                forward_stmt_prepare_response(&mut upstream, &mut client, deprecate_eof).await?
            {
                prepared_stmts.insert(
                    stmt_id,
                    PreparedStmtInfo {
                        sql,
                        kind,
                        has_long_data: false,
                    },
                );
            }
            continue;
        }

        if cmd_byte == COM_STMT_SEND_LONG_DATA {
            if cmd_pkt.payload.len() >= 5 {
                let stmt_id = u32::from_le_bytes([
                    cmd_pkt.payload[1],
                    cmd_pkt.payload[2],
                    cmd_pkt.payload[3],
                    cmd_pkt.payload[4],
                ]);
                if let Some(info) = prepared_stmts.get_mut(&stmt_id) {
                    info.has_long_data = true;
                }
            }
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            continue;
        }

        if cmd_byte == COM_STMT_CLOSE {
            if cmd_pkt.payload.len() >= 5 {
                let stmt_id = u32::from_le_bytes([
                    cmd_pkt.payload[1],
                    cmd_pkt.payload[2],
                    cmd_pkt.payload[3],
                    cmd_pkt.payload[4],
                ]);
                prepared_stmts.remove(&stmt_id);
            }
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            continue;
        }

        if cmd_byte == COM_STMT_RESET {
            if cmd_pkt.payload.len() >= 5 {
                let stmt_id = u32::from_le_bytes([
                    cmd_pkt.payload[1],
                    cmd_pkt.payload[2],
                    cmd_pkt.payload[3],
                    cmd_pkt.payload[4],
                ]);
                if let Some(info) = prepared_stmts.get_mut(&stmt_id) {
                    info.has_long_data = false;
                }
            }
            metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            let _ = forward_query_response(
                &mut upstream,
                &mut client,
                deprecate_eof,
                false,
                cfg.max_cache_bytes,
            )
            .await?;
            continue;
        }

        if cmd_byte == COM_STMT_EXECUTE {
            let stmt_info = if cmd_pkt.payload.len() >= 5 {
                let stmt_id = u32::from_le_bytes([
                    cmd_pkt.payload[1],
                    cmd_pkt.payload[2],
                    cmd_pkt.payload[3],
                    cmd_pkt.payload[4],
                ]);
                prepared_stmts.get(&stmt_id).cloned()
            } else {
                None
            };

            if let Some(info) = stmt_info {
                match info.kind {
                    SqlKind::CacheableSelect {
                        normalized_sql,
                        tables,
                    } if cfg.cache_prepared_statements
                        && !in_transaction
                        && !info.has_long_data
                        && !cfg.is_query_excluded(&info.sql)
                        && tables.iter().all(|t| cfg.is_table_cacheable(t)) =>
                    {
                        let cache_ns = cfg.cache_namespace();
                        let param_bytes = if cmd_pkt.payload.len() > 5 {
                            &cmd_pkt.payload[5..]
                        } else {
                            &[]
                        };
                        let cache_key = stmt_cache_key(&cache_ns, &normalized_sql, param_bytes);

                        if let Ok(Some(cached_bytes)) = engine.get(tenant_id, &cache_key) {
                            if !cached_bytes.is_empty() {
                                client.write_all(&cached_bytes).await?;
                                metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                                metrics.stmt_cache_hits.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }

                        metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
                        metrics.stmt_cache_misses.fetch_add(1, Ordering::Relaxed);
                        write_packet(&mut upstream, &cmd_pkt).await?;
                        upstream.flush().await?;

                        let outcome = forward_query_response(
                            &mut upstream,
                            &mut client,
                            deprecate_eof,
                            true,
                            cfg.max_cache_bytes,
                        )
                        .await?;

                        if let Some(captured) = outcome.captured_packets {
                            let encoded = encode_wire_frames(&captured);
                            let ttl_secs = cfg.effective_ttl_secs(&tables);
                            let ttl_ms = Some(ttl_secs.saturating_mul(1000));
                            if engine
                                .set(tenant_id, &cache_key, &encoded, ttl_ms, false)
                                .is_ok()
                            {
                                for tbl in &tables {
                                    let idx_key = table_index_key(&cache_ns, tbl);
                                    let _ = engine.sadd(
                                        tenant_id,
                                        &idx_key,
                                        std::slice::from_ref(&cache_key),
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    SqlKind::Mutation { op, table } => {
                        write_packet(&mut upstream, &cmd_pkt).await?;
                        upstream.flush().await?;
                        let outcome = forward_query_response(
                            &mut upstream,
                            &mut client,
                            deprecate_eof,
                            false,
                            cfg.max_cache_bytes,
                        )
                        .await?;
                        if outcome.was_ok {
                            let cache_ns = cfg.cache_namespace();
                            invalidate_table(&engine, tenant_id, &cache_ns, &table, &metrics);
                            if cfg.is_table_cdc_enabled(&table) {
                                publish_cdc_event(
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
                        continue;
                    }
                    _ => {}
                }
            }

            metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            let _ = forward_query_response(
                &mut upstream,
                &mut client,
                deprecate_eof,
                false,
                cfg.max_cache_bytes,
            )
            .await?;
            continue;
        }

        // All other non-COM_QUERY commands (COM_PING, COM_STATISTICS, etc.) pass through safely.
        if cmd_byte != COM_QUERY {
            metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            forward_generic_response(&mut upstream, &mut client, deprecate_eof, cmd_byte).await?;
            continue;
        }

        let sql = String::from_utf8_lossy(&cmd_pkt.payload[1..]).to_string();
        let kind = classify_sql(&sql);
        let eff_cfg = resolve_effective_mysql_cfg(&cfg, &route_registry, current_db.as_deref());
        let cache_ns = scoped_mysql_cache_ns(&eff_cfg, current_db.as_deref());

        match kind {
            SqlKind::TxBegin => {
                in_transaction = true;
                metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
                write_packet(&mut upstream, &cmd_pkt).await?;
                upstream.flush().await?;
                let _ = forward_query_response(
                    &mut upstream,
                    &mut client,
                    deprecate_eof,
                    false,
                    cfg.max_cache_bytes,
                )
                .await?;
            }
            SqlKind::TxEnd => {
                in_transaction = false;
                metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
                write_packet(&mut upstream, &cmd_pkt).await?;
                upstream.flush().await?;
                let _ = forward_query_response(
                    &mut upstream,
                    &mut client,
                    deprecate_eof,
                    false,
                    cfg.max_cache_bytes,
                )
                .await?;
            }
            SqlKind::CacheableSelect {
                normalized_sql,
                tables,
            } if !in_transaction
                && !eff_cfg.is_query_excluded(&sql)
                && tables.iter().all(|t| eff_cfg.is_table_cacheable(t)) =>
            {
                let cache_key = query_cache_key(&cache_ns, &normalized_sql);

                // 1. Read-Through Cache HIT check in QorKV Hot RAM (single-syscall wire-frame flush)
                if let Ok(Some(cached_bytes)) = engine.get(tenant_id, &cache_key) {
                    if !cached_bytes.is_empty() {
                        client.write_all(&cached_bytes).await?;
                        metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }

                // 2. Singleflight Stampede Protection: coalesce concurrent misses for the same hot SQL key
                let _leader_guard = match singleflight.enter(&cache_key) {
                    FlightRole::Leader(guard) => Some(guard),
                    FlightRole::Follower(notify) => {
                        let wait =
                            Duration::from_millis(cfg.singleflight_wait_ms.clamp(50, 10_000));
                        if SingleflightGroup::wait_follower(notify, wait).await {
                            if let Ok(Some(cached_bytes)) = engine.get(tenant_id, &cache_key) {
                                if !cached_bytes.is_empty() {
                                    client.write_all(&cached_bytes).await?;
                                    metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                                    metrics.stampede_coalesced.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            }
                        }
                        None
                    }
                };

                // 3. Cache MISS -> Read/Write Split to healthy Read-Replica (with automatic Primary failback)
                metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
                let started = Instant::now();
                let outcome = execute_read_with_replica_fallback(
                    &mut upstream,
                    &mut replica_conn,
                    &mut replica_db_synced,
                    &mut client,
                    &cmd_pkt,
                    &cfg,
                    &replica_rr,
                    client_user.as_deref(),
                    current_db.as_deref(),
                    deprecate_eof,
                    true,
                    &metrics,
                )
                .await?;
                if cfg.slow_query_ms > 0
                    && started.elapsed().as_millis() as u64 >= cfg.slow_query_ms
                {
                    metrics.slow_queries.fetch_add(1, Ordering::Relaxed);
                }

                if let Some(captured) = outcome.captured_packets {
                    let encoded = encode_wire_frames(&captured);
                    let ttl_secs = eff_cfg.effective_ttl_secs(&tables);
                    let ttl_ms = Some(ttl_secs.saturating_mul(1000));
                    if engine
                        .set(tenant_id, &cache_key, &encoded, ttl_ms, false)
                        .is_ok()
                    {
                        for tbl in &tables {
                            let idx_key = table_index_key(&cache_ns, tbl);
                            let _ =
                                engine.sadd(tenant_id, &idx_key, std::slice::from_ref(&cache_key));
                        }
                    }
                }
            }
            SqlKind::Mutation { op, table } => {
                // Always execute write on real MySQL FIRST (Write-Through)
                write_packet(&mut upstream, &cmd_pkt).await?;
                upstream.flush().await?;

                let outcome = forward_query_response(
                    &mut upstream,
                    &mut client,
                    deprecate_eof,
                    false,
                    cfg.max_cache_bytes,
                )
                .await?;

                // Only invalidate & emit CDC when MySQL confirmed OK (0x00)
                if outcome.was_ok {
                    invalidate_table(&engine, tenant_id, &cache_ns, &table, &metrics);
                    if eff_cfg.is_table_cdc_enabled(&table) {
                        publish_cdc_event(
                            &engine,
                            &broker,
                            tenant_id,
                            &eff_cfg,
                            &table,
                            op,
                            outcome.affected_rows,
                            &metrics,
                        );
                    }
                }
            }
            SqlKind::CacheableSelect { .. } if !in_transaction && !cfg.read_replicas.is_empty() => {
                // Non-whitelisted pure SELECT outside transaction: still benefits from Read/Write Split
                metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
                let _ = execute_read_with_replica_fallback(
                    &mut upstream,
                    &mut replica_conn,
                    &mut replica_db_synced,
                    &mut client,
                    &cmd_pkt,
                    &cfg,
                    &replica_rr,
                    client_user.as_deref(),
                    current_db.as_deref(),
                    deprecate_eof,
                    false,
                    &metrics,
                )
                .await?;
            }
            _ => {
                metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
                write_packet(&mut upstream, &cmd_pkt).await?;
                upstream.flush().await?;
                let _ = forward_query_response(
                    &mut upstream,
                    &mut client,
                    deprecate_eof,
                    false,
                    cfg.max_cache_bytes,
                )
                .await?;
            }
        }
    }
}

struct QueryResponseOutcome {
    was_ok: bool,
    affected_rows: u64,
    captured_packets: Option<Vec<MysqlPacket>>,
}

/// Forwards a complete `COM_QUERY` response (OK, ERR, or full Text ResultSet) from upstream MySQL
/// to the client. Captures packets for caching ONLY when `allow_capture == true`, resultset has
/// no BLOB columns, no ERR occurred, and total bytes <= `max_cache_bytes`.
async fn forward_query_response(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    deprecate_eof: bool,
    allow_capture: bool,
    max_cache_bytes: usize,
) -> io::Result<QueryResponseOutcome> {
    let Some(first) = read_packet(upstream).await? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "upstream closed during query response",
        ));
    };
    write_packet(client, &first).await?;

    if first.is_ok() {
        client.flush().await?;
        return Ok(QueryResponseOutcome {
            was_ok: true,
            affected_rows: first.ok_affected_rows(),
            captured_packets: None,
        });
    }
    if first.is_err() || first.payload.first() == Some(&0xFB) {
        client.flush().await?;
        return Ok(QueryResponseOutcome {
            was_ok: false,
            affected_rows: 0,
            captured_packets: None,
        });
    }

    // Text ResultSet: first packet payload is length-encoded column_count
    let col_count = read_lenenc_int(&first.payload, 0)
        .map(|(n, _)| n as usize)
        .unwrap_or(0);

    let mut capturing = allow_capture && col_count > 0;
    let mut captured_bytes = first.payload.len();
    let mut captured = if capturing { vec![first] } else { Vec::new() };

    // 1. Column definitions
    for _ in 0..col_count {
        let Some(col_pkt) = read_packet(upstream).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed during column defs",
            ));
        };
        if capturing && column_def_is_blob(&col_pkt.payload) {
            capturing = false;
            captured.clear();
        }
        write_packet(client, &col_pkt).await?;
        if capturing {
            captured_bytes += col_pkt.payload.len();
            if captured_bytes <= max_cache_bytes {
                captured.push(col_pkt);
            } else {
                capturing = false;
                captured.clear();
            }
        }
    }

    // 2. Intermediate EOF packet (only when CLIENT_DEPRECATE_EOF is NOT negotiated)
    if !deprecate_eof {
        let Some(eof_pkt) = read_packet(upstream).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed before column EOF",
            ));
        };
        write_packet(client, &eof_pkt).await?;
        if capturing {
            captured_bytes += eof_pkt.payload.len();
            if captured_bytes <= max_cache_bytes {
                captured.push(eof_pkt);
            } else {
                capturing = false;
                captured.clear();
            }
        }
    }

    // 3. ResultSet rows until terminating EOF (or OK-with-0xFE when CLIENT_DEPRECATE_EOF) or ERR
    loop {
        let Some(row_pkt) = read_packet(upstream).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed during rows",
            ));
        };
        let is_err = row_pkt.is_err();
        let is_end = row_pkt.is_eof() || is_err;
        write_packet(client, &row_pkt).await?;

        if is_err {
            capturing = false;
            captured.clear();
        } else if capturing {
            captured_bytes += row_pkt.payload.len();
            if captured_bytes <= max_cache_bytes {
                captured.push(row_pkt);
            } else {
                capturing = false;
                captured.clear();
            }
        }

        if is_end {
            break;
        }
    }

    client.flush().await?;
    Ok(QueryResponseOutcome {
        was_ok: false,
        affected_rows: 0,
        captured_packets: if capturing { Some(captured) } else { None },
    })
}

/// Fail-open forwarding for non-`COM_QUERY` commands (`COM_PING`, `COM_INIT_DB`, `COM_STMT_*`, etc.).
async fn forward_generic_response(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    deprecate_eof: bool,
    cmd_byte: u8,
) -> io::Result<()> {
    // Most single-packet admin commands (COM_INIT_DB=0x02, COM_PING=0x0E, COM_STMT_CLOSE=0x19)
    if cmd_byte == 0x19 {
        // COM_STMT_CLOSE has no server response
        return Ok(());
    }
    let Some(first) = read_packet(upstream).await? else {
        return Ok(());
    };
    write_packet(client, &first).await?;

    // COM_STMT_PREPARE (0x16): OK header includes num_columns (u16 at [5..7]) and num_params (u16 at [7..9])
    if cmd_byte == 0x16 && first.payload.first() == Some(&0x00) && first.payload.len() >= 12 {
        let num_cols = u16::from_le_bytes([first.payload[5], first.payload[6]]) as usize;
        let num_params = u16::from_le_bytes([first.payload[7], first.payload[8]]) as usize;
        if num_params > 0 {
            for _ in 0..num_params {
                if let Some(p) = read_packet(upstream).await? {
                    write_packet(client, &p).await?;
                }
            }
            if !deprecate_eof {
                if let Some(p) = read_packet(upstream).await? {
                    write_packet(client, &p).await?;
                }
            }
        }
        if num_cols > 0 {
            for _ in 0..num_cols {
                if let Some(p) = read_packet(upstream).await? {
                    write_packet(client, &p).await?;
                }
            }
            if !deprecate_eof {
                if let Some(p) = read_packet(upstream).await? {
                    write_packet(client, &p).await?;
                }
            }
        }
        client.flush().await?;
        return Ok(());
    }

    // COM_STMT_EXECUTE (0x17) can return a binary resultset (same EOF framing as COM_QUERY)
    if cmd_byte == 0x17 && !first.is_ok() && !first.is_err() {
        let col_count = read_lenenc_int(&first.payload, 0)
            .map(|(n, _)| n as usize)
            .unwrap_or(0);
        for _ in 0..col_count {
            if let Some(p) = read_packet(upstream).await? {
                write_packet(client, &p).await?;
            }
        }
        if !deprecate_eof {
            if let Some(p) = read_packet(upstream).await? {
                write_packet(client, &p).await?;
            }
        }
        loop {
            let Some(p) = read_packet(upstream).await? else {
                break;
            };
            let end = p.is_eof() || p.is_err();
            write_packet(client, &p).await?;
            if end {
                break;
            }
        }
    }

    client.flush().await?;
    Ok(())
}

/// Forwards a `COM_STMT_PREPARE` response (`COM_STMT_PREPARE_OK` + param defs + column defs)
/// and returns the allocated `stmt_id` on success.
async fn forward_stmt_prepare_response(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    deprecate_eof: bool,
) -> io::Result<Option<u32>> {
    let Some(first) = read_packet(upstream).await? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "upstream closed during COM_STMT_PREPARE",
        ));
    };
    write_packet(client, &first).await?;

    if first.is_err() {
        client.flush().await?;
        return Ok(None);
    }

    let Some((stmt_id, num_cols, num_params)) = first.parse_stmt_prepare_ok() else {
        client.flush().await?;
        return Ok(None);
    };

    if num_params > 0 {
        for _ in 0..num_params {
            if let Some(p) = read_packet(upstream).await? {
                write_packet(client, &p).await?;
            }
        }
        if !deprecate_eof {
            if let Some(eof) = read_packet(upstream).await? {
                write_packet(client, &eof).await?;
            }
        }
    }

    if num_cols > 0 {
        for _ in 0..num_cols {
            if let Some(p) = read_packet(upstream).await? {
                write_packet(client, &p).await?;
            }
        }
        if !deprecate_eof {
            if let Some(eof) = read_packet(upstream).await? {
                write_packet(client, &eof).await?;
            }
        }
    }

    client.flush().await?;
    Ok(Some(stmt_id))
}

/// Executes a read-only `COM_QUERY` against a healthy Read-Replica (round-robin) when
/// `cfg.read_replicas` is non-empty, automatically failing back to Primary (`upstream`)
/// on any connection, auth, or pre-response I/O error.
#[allow(clippy::too_many_arguments)]
async fn execute_read_with_replica_fallback(
    primary: &mut TcpStream,
    replica_conn: &mut Option<TcpStream>,
    replica_db_synced: &mut bool,
    client: &mut TcpStream,
    cmd_pkt: &MysqlPacket,
    cfg: &MysqlListenerConfig,
    replica_rr: &AtomicUsize,
    client_user: Option<&str>,
    current_db: Option<&str>,
    deprecate_eof: bool,
    allow_capture: bool,
    metrics: &MysqlProxyMetrics,
) -> io::Result<QueryResponseOutcome> {
    if !cfg.read_replicas.is_empty() {
        // Lazily establish a replica connection on first read (trying each configured replica once)
        if replica_conn.is_none() {
            let user = cfg
                .replica_user
                .as_deref()
                .or(client_user)
                .unwrap_or("root");
            let password = cfg.replica_password.as_deref().unwrap_or("");
            let n = cfg.read_replicas.len();
            let ordered_replicas: Vec<String> = match cfg
                .replica_strategy
                .to_ascii_lowercase()
                .as_str()
            {
                "consistent_hash" | "consistent" | "ring" => {
                    let key = current_db.unwrap_or(&cfg.tenant);
                    qorkv_core::hash_ring::ConsistentHashRing::from_nodes(&cfg.read_replicas, 64)
                        .route(key, n, qorkv_core::hash_ring::RingAlgorithm::Ring, false)
                }
                "rendezvous" | "hrw" => {
                    let key = current_db.unwrap_or(&cfg.tenant);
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
                match connect_and_authenticate_replica(
                    addr,
                    user,
                    password,
                    current_db,
                    deprecate_eof,
                )
                .await
                {
                    Ok(stream) => {
                        *replica_conn = Some(stream);
                        *replica_db_synced = true;
                        break;
                    }
                    Err(_) => {
                        metrics.replica_fallbacks.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        if let Some(rep) = replica_conn.as_mut() {
            let mut ready = true;
            if !*replica_db_synced {
                if let Some(db) = current_db {
                    if sync_replica_db(rep, db).await.is_ok() {
                        *replica_db_synced = true;
                    } else {
                        ready = false;
                    }
                } else {
                    *replica_db_synced = true;
                }
            }

            if ready && write_packet(rep, cmd_pkt).await.is_ok() && rep.flush().await.is_ok() {
                match forward_query_response(
                    rep,
                    client,
                    deprecate_eof,
                    allow_capture,
                    cfg.max_cache_bytes,
                )
                .await
                {
                    Ok(outcome) => {
                        metrics.replica_reads.fetch_add(1, Ordering::Relaxed);
                        return Ok(outcome);
                    }
                    Err(_) => {
                        // Drop broken replica; fall back to Primary if nothing broke client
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

    // Primary execution (default when no replicas configured, or automatic failback)
    write_packet(primary, cmd_pkt).await?;
    primary.flush().await?;
    forward_query_response(
        primary,
        client,
        deprecate_eof,
        allow_capture,
        cfg.max_cache_bytes,
    )
    .await
}

fn resolve_effective_mysql_cfg(
    base: &MysqlListenerConfig,
    reg: &DynamicRouteRegistry,
    current_db: Option<&str>,
) -> MysqlListenerConfig {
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

fn scoped_mysql_cache_ns(cfg: &MysqlListenerConfig, current_db: Option<&str>) -> String {
    let base = cfg.cache_namespace();
    if cfg.isolate_by_database {
        if let Some(db) = current_db.filter(|s| !s.is_empty()) {
            return format!("{base}:{}", db.to_ascii_lowercase());
        }
    }
    base
}

fn query_cache_key(cache_ns: &str, normalized_sql: &str) -> String {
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

fn stmt_cache_key(cache_ns: &str, normalized_sql: &str, param_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(normalized_sql.as_bytes());
    hasher.update([0x00]);
    hasher.update(param_bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("{cache_ns}:stmt:{hex}")
}

fn table_index_key(cache_ns: &str, table: &str) -> String {
    format!("{cache_ns}:tbl:{table}")
}

fn invalidate_table(
    engine: &QorkvEngine,
    tenant_id: TenantId,
    cache_ns: &str,
    table: &str,
    metrics: &MysqlProxyMetrics,
) {
    let idx_key = table_index_key(cache_ns, table);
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
fn publish_cdc_event(
    engine: &Arc<QorkvEngine>,
    broker: &PubSubBroker,
    tenant_id: TenantId,
    cfg: &MysqlListenerConfig,
    table: &str,
    op: &str,
    affected_rows: u64,
    metrics: &MysqlProxyMetrics,
) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = if cfg.cdc_debezium_format {
        let deb_op = match op {
            "INSERT" | "REPLACE" => "c",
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
                    "connector": "qorkv-mysql-proxy",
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
            "engine": "mysql",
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
