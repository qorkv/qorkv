#![forbid(unsafe_code)]

//! Transparent MySQL 5.x–8.x / MariaDB Wire-Protocol Proxy with:
//! - Byte-for-byte Fail-Open Handshake & Transaction Passthrough
//! - Selective Read-Through Cache in QorKV Hot RAM (`<tenant>:mysql:q:<sha256>`)
//! - Table Reverse Index (`<tenant>:mysql:tbl:<table>`) + Write-Through Invalidation
//! - Real-Time Pub/Sub CDC (`<tenant>:cdc:<table>`) & optional durable QorKV Streams

pub mod config;
pub mod metrics;
pub mod packet;
pub mod sql_classifier;

use crate::pubsub::PubSubBroker;
use config::MysqlListenerConfig;
use metrics::{MysqlProxyMetrics, MysqlProxyMetricsRegistry};
use packet::{
    column_def_is_blob, decode_cached_packets, encode_cached_packets, read_lenenc_int, read_packet,
    write_packet, MysqlPacket, CLIENT_DEPRECATE_EOF, CLIENT_SSL, COM_QUERY, COM_QUIT,
};
use qorkv_core::engine::QorkvEngine;
use qorkv_core::security::TenantId;
use sha2::{Digest, Sha256};
use sql_classifier::{classify_sql, SqlKind};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

pub async fn serve_mysql_proxy_listener(
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics_registry: Arc<MysqlProxyMetricsRegistry>,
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
            tokio::spawn(async move {
                let _ = handle_mysql_connection(client, eng, brk, met, c, tenant_id).await;
            });
        }
    });

    m
}

async fn handle_mysql_connection(
    mut client: TcpStream,
    engine: Arc<QorkvEngine>,
    broker: Arc<PubSubBroker>,
    metrics: Arc<MysqlProxyMetrics>,
    cfg: Arc<MysqlListenerConfig>,
    tenant_id: TenantId,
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

    // ---- Phase 2: Command Loop (Read-Through Cache, Write-Through Invalidation & CDC) ----
    let mut in_transaction = false;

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
            return Ok(());
        }

        // Only COM_QUERY (0x03) is inspected; COM_STMT_*, COM_INIT_DB, COM_PING, etc. pass through.
        if cmd_byte != COM_QUERY {
            metrics.passthrough_queries.fetch_add(1, Ordering::Relaxed);
            write_packet(&mut upstream, &cmd_pkt).await?;
            upstream.flush().await?;
            forward_generic_response(&mut upstream, &mut client, deprecate_eof, cmd_byte).await?;
            continue;
        }

        let sql = String::from_utf8_lossy(&cmd_pkt.payload[1..]).to_string();
        let kind = classify_sql(&sql);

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
                && !cfg.is_query_excluded(&sql)
                && tables.iter().all(|t| cfg.is_table_cacheable(t)) =>
            {
                let cache_ns = cfg.cache_namespace();
                let cache_key = query_cache_key(&cache_ns, &normalized_sql);

                // 1. Read-Through Cache HIT check in QorKV Hot RAM
                if let Ok(Some(cached_bytes)) = engine.get(tenant_id, &cache_key) {
                    if let Some(pkts) = decode_cached_packets(&cached_bytes) {
                        for pkt in &pkts {
                            write_packet(&mut client, pkt).await?;
                        }
                        client.flush().await?;
                        metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }

                // 2. Cache MISS -> query upstream MySQL, stream to client, populate QorKV cache
                metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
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
                    let encoded = encode_cached_packets(&captured);
                    let ttl_secs = cfg.effective_ttl_secs(&tables);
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
    engine: &QorkvEngine,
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
    let payload = serde_json::json!({
        "profile": cfg.display_name(),
        "tenant": cfg.tenant,
        "table": table,
        "op": op,
        "timestamp": ts_ms,
        "affected_rows": affected_rows,
    })
    .to_string();

    let cdc_ns = cfg.cdc_namespace();
    let channel = format!("{cdc_ns}:{table}");
    broker.publish(tenant_id, &channel, payload.as_bytes().to_vec());
    metrics.cdc_published.fetch_add(1, Ordering::Relaxed);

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
