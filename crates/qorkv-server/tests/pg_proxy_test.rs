#![forbid(unsafe_code)]

use qorkv_core::engine::{EngineConfig, QorkvEngine};
use qorkv_core::security::{TenantConfig, TenantId};
use qorkv_server::pg_proxy::config::PgListenerConfig;
use qorkv_server::pg_proxy::metrics::PgProxyMetricsRegistry;
use qorkv_server::pg_proxy::packet::{
    read_pg_message, read_startup_packet, write_pg_message, write_startup_packet, PgMessage,
    PgStartupPacket,
};
use qorkv_server::pg_proxy::serve_pg_proxy_listener;
use qorkv_server::pubsub::PubSubBroker;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pg_row_description(col_name: &str, type_oid: u32) -> PgMessage {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes()); // 1 column
    body.extend_from_slice(col_name.as_bytes());
    body.push(0);
    body.extend_from_slice(&0u32.to_be_bytes()); // table oid
    body.extend_from_slice(&1u16.to_be_bytes()); // attr num
    body.extend_from_slice(&type_oid.to_be_bytes()); // type oid (25 = text, 17 = bytea)
    body.extend_from_slice(&(-1i16).to_be_bytes()); // type size
    body.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
    body.extend_from_slice(&0u16.to_be_bytes()); // format text
    PgMessage { tag: b'T', body }
}

fn pg_data_row(val: &str) -> PgMessage {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&(val.len() as u32).to_be_bytes());
    body.extend_from_slice(val.as_bytes());
    PgMessage { tag: b'D', body }
}

fn pg_command_complete(tag_str: &str) -> PgMessage {
    let mut body = tag_str.as_bytes().to_vec();
    body.push(0);
    PgMessage { tag: b'C', body }
}

fn pg_ready(status: u8) -> PgMessage {
    PgMessage {
        tag: b'Z',
        body: vec![status],
    }
}

/// Spawns a minimal PostgreSQL v3.0 Wire-Protocol mock server.
async fn spawn_mock_postgres() -> (String, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let query_count = Arc::new(AtomicU64::new(0));
    let qc = Arc::clone(&query_count);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let qc_conn = Arc::clone(&qc);
            tokio::spawn(async move {
                // 1. Read StartupMessage -> send AuthOk ('R' 0) + ReadyForQuery ('Z' 'I')
                if read_startup_packet(&mut sock)
                    .await
                    .ok()
                    .flatten()
                    .is_none()
                {
                    return;
                }
                let _ = write_pg_message(
                    &mut sock,
                    &PgMessage {
                        tag: b'R',
                        body: 0u32.to_be_bytes().to_vec(),
                    },
                )
                .await;
                let _ = write_pg_message(&mut sock, &pg_ready(b'I')).await;
                let _ = sock.flush().await;

                let mut tx_status = b'I';
                let mut ext_last_sql = String::new();

                loop {
                    let Ok(Some(msg)) = read_pg_message(&mut sock).await else {
                        break;
                    };
                    match msg.tag {
                        b'X' => break,
                        b'Q' => {
                            qc_conn.fetch_add(1, Ordering::SeqCst);
                            let sql = String::from_utf8_lossy(&msg.body)
                                .trim_end_matches('\0')
                                .trim()
                                .to_uppercase();
                            if sql.starts_with("BEGIN") {
                                tx_status = b'T';
                                let _ = write_pg_message(&mut sock, &pg_command_complete("BEGIN"))
                                    .await;
                                let _ = write_pg_message(&mut sock, &pg_ready(tx_status)).await;
                            } else if sql.starts_with("COMMIT") {
                                tx_status = b'I';
                                let _ = write_pg_message(&mut sock, &pg_command_complete("COMMIT"))
                                    .await;
                                let _ = write_pg_message(&mut sock, &pg_ready(tx_status)).await;
                            } else if sql.starts_with("SELECT") {
                                let _ =
                                    write_pg_message(&mut sock, &pg_row_description("name", 25))
                                        .await;
                                let _ =
                                    write_pg_message(&mut sock, &pg_data_row("LaptopPro")).await;
                                let _ =
                                    write_pg_message(&mut sock, &pg_command_complete("SELECT 1"))
                                        .await;
                                let _ = write_pg_message(&mut sock, &pg_ready(tx_status)).await;
                            } else if sql.starts_with("UPDATE") {
                                let _ =
                                    write_pg_message(&mut sock, &pg_command_complete("UPDATE 2"))
                                        .await;
                                let _ = write_pg_message(&mut sock, &pg_ready(tx_status)).await;
                            } else {
                                let _ =
                                    write_pg_message(&mut sock, &pg_command_complete("OK")).await;
                                let _ = write_pg_message(&mut sock, &pg_ready(tx_status)).await;
                            }
                            let _ = sock.flush().await;
                        }
                        b'P' => {
                            // Parse: stmt_name\0 sql\0 ...
                            if let Some(n1) = msg.body.iter().position(|&b| b == 0) {
                                let rest = &msg.body[n1 + 1..];
                                if let Some(n2) = rest.iter().position(|&b| b == 0) {
                                    ext_last_sql =
                                        String::from_utf8_lossy(&rest[..n2]).to_uppercase();
                                }
                            }
                            let _ = write_pg_message(
                                &mut sock,
                                &PgMessage {
                                    tag: b'1',
                                    body: vec![],
                                },
                            )
                            .await;
                        }
                        b'B' => {
                            let _ = write_pg_message(
                                &mut sock,
                                &PgMessage {
                                    tag: b'2',
                                    body: vec![],
                                },
                            )
                            .await;
                        }
                        b'E' => {
                            qc_conn.fetch_add(1, Ordering::SeqCst);
                            if ext_last_sql.starts_with("UPDATE") {
                                let _ =
                                    write_pg_message(&mut sock, &pg_command_complete("UPDATE 1"))
                                        .await;
                            } else {
                                let _ =
                                    write_pg_message(&mut sock, &pg_command_complete("SELECT 1"))
                                        .await;
                            }
                        }
                        b'S' => {
                            let _ = write_pg_message(&mut sock, &pg_ready(tx_status)).await;
                            let _ = sock.flush().await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    (addr, query_count)
}

async fn send_pg_simple_query(sock: &mut TcpStream, sql: &str) -> Vec<PgMessage> {
    let mut body = sql.as_bytes().to_vec();
    body.push(0);
    write_pg_message(sock, &PgMessage { tag: b'Q', body })
        .await
        .unwrap();
    sock.flush().await.unwrap();
    let mut out = Vec::new();
    loop {
        let m = read_pg_message(sock).await.unwrap().unwrap();
        let done = m.is_ready_for_query();
        out.push(m);
        if done {
            break;
        }
    }
    out
}

#[tokio::test]
async fn pg_v3_proxy_handshake_cache_invalidation_cdc_tx_and_extended_query() {
    let (pg_addr, pg_queries) = spawn_mock_postgres().await;

    let tmp_dir = TempDirGuard::new("qorkv_pg_proxy_test");
    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: tmp_dir.path().to_path_buf(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".into(),
                token: "admin-secret-token".into(),
                ram_limit_bytes: 16 * 1024 * 1024,
                disk_limit_bytes: 32 * 1024 * 1024,
                max_qps: 100_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let broker = Arc::new(PubSubBroker::new());
    let mut cdc_rx = broker.subscribe(TenantId(1), "tenant_a:cdc:products");

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let metrics_reg = Arc::new(PgProxyMetricsRegistry::default());

    let metrics = serve_pg_proxy_listener(
        Arc::clone(&engine),
        Arc::clone(&broker),
        Arc::clone(&metrics_reg),
        PgListenerConfig {
            name: Some("pg-saas-app".into()),
            enabled: true,
            tenant: "tenant_a".into(),
            listen_addr: proxy_addr.to_string(),
            upstream_addr: pg_addr,
            cache_ttl_secs: 60,
            max_cache_bytes: 2 * 1024 * 1024,
            cacheable_tables: vec!["products".into()],
            exclude_tables: vec!["sessions".into()],
            table_ttls: HashMap::new(),
            exclude_query_patterns: vec!["NO_QORKV_CACHE".into()],
            cdc_tables: vec!["products".into()],
            cdc_stream: true,
            cdc_topic: true,
            cdc_topic_partitions: 1,
            cdc_debezium_format: false,
            cdc_webhooks: vec![],
            cdc_search_indexes: HashMap::new(),
            read_replicas: vec![],
            replica_strategy: String::new(),
            replica_user: None,
            replica_password: None,
            replica_database: None,
            cache_key_prefix: None,
            cdc_channel_prefix: None,
            slow_query_ms: 200,
            singleflight_wait_ms: 1500,
            isolate_by_database: false,
        },
        proxy_listener,
    )
    .await;

    // 1. StartupMessage (protocol 3.0 = 0x00030000)
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut startup_body = 196_608u32.to_be_bytes().to_vec();
    startup_body.extend_from_slice(b"user\0postgres\0database\0app\0\0");
    write_startup_packet(&mut client, &PgStartupPacket { body: startup_body })
        .await
        .unwrap();
    client.flush().await.unwrap();
    let auth_ok = read_pg_message(&mut client).await.unwrap().unwrap();
    assert_eq!(auth_ok.tag, b'R');
    let ready = read_pg_message(&mut client).await.unwrap().unwrap();
    assert_eq!(ready.ready_tx_status(), Some(b'I'));

    // 2. First SELECT -> Cache MISS
    let r1 =
        send_pg_simple_query(&mut client, "SELECT name FROM public.products WHERE id = 1").await;
    assert_eq!(r1.len(), 4); // RowDescription, DataRow, CommandComplete, ReadyForQuery
    assert_eq!(pg_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().cache_misses, 1);

    // 3. Second SELECT -> Cache HIT (QorKV Hot RAM; upstream Postgres NOT touched!)
    let r2 =
        send_pg_simple_query(&mut client, "SELECT name FROM public.products WHERE id = 1").await;
    assert_eq!(r1, r2);
    assert_eq!(pg_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().cache_hits, 1);

    // 4. Write-Through UPDATE -> invalidates cache + publishes Pub/Sub & Stream CDC
    let upd = send_pg_simple_query(
        &mut client,
        "UPDATE public.products SET name = 'Pro2' WHERE id = 1",
    )
    .await;
    assert_eq!(upd[0].command_complete_rows(), 2);
    assert_eq!(pg_queries.load(Ordering::SeqCst), 2);
    assert_eq!(metrics.snapshot().invalidations, 1);
    assert_eq!(metrics.snapshot().cdc_published, 1);

    let cdc_msg = tokio::time::timeout(std::time::Duration::from_secs(2), cdc_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ev: serde_json::Value = serde_json::from_slice(&cdc_msg.payload).unwrap();
    assert_eq!(ev["engine"], "postgresql");
    assert_eq!(ev["table"], "products");
    assert_eq!(ev["op"], "UPDATE");
    assert_eq!(ev["affected_rows"], 2);
    assert_eq!(
        engine
            .xlen(TenantId(1), "tenant_a:cdc:stream:products")
            .unwrap(),
        1
    );

    // Next SELECT after UPDATE must MISS (cache invalidated!)
    let _ =
        send_pg_simple_query(&mut client, "SELECT name FROM public.products WHERE id = 1").await;
    assert_eq!(pg_queries.load(Ordering::SeqCst), 3);

    // 5. Transaction fail-open passthrough (ReadyForQuery 'T' blocks caching automatically)
    let _ = send_pg_simple_query(&mut client, "BEGIN").await;
    let _ =
        send_pg_simple_query(&mut client, "SELECT name FROM public.products WHERE id = 1").await;
    let _ = send_pg_simple_query(&mut client, "COMMIT").await;
    assert_eq!(pg_queries.load(Ordering::SeqCst), 6);

    // 6. Extended Query (Parse + Bind + Execute + Sync) UPDATE triggers invalidation & CDC
    write_pg_message(
        &mut client,
        &PgMessage {
            tag: b'P',
            body: b"s1\0UPDATE products SET name = $1 WHERE id = $2\0\x00\x00".to_vec(),
        },
    )
    .await
    .unwrap();
    write_pg_message(
        &mut client,
        &PgMessage {
            tag: b'B',
            body: b"p1\0s1\0\x00\x00\x00\x00\x00\x00".to_vec(),
        },
    )
    .await
    .unwrap();
    write_pg_message(
        &mut client,
        &PgMessage {
            tag: b'E',
            body: b"p1\0\x00\x00\x00\x00".to_vec(),
        },
    )
    .await
    .unwrap();
    write_pg_message(
        &mut client,
        &PgMessage {
            tag: b'S',
            body: vec![],
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    loop {
        let m = read_pg_message(&mut client).await.unwrap().unwrap();
        if m.is_ready_for_query() {
            break;
        }
    }
    let cdc_ext = tokio::time::timeout(std::time::Duration::from_secs(2), cdc_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ev2: serde_json::Value = serde_json::from_slice(&cdc_ext.payload).unwrap();
    assert_eq!(ev2["table"], "products");
    assert_eq!(ev2["op"], "UPDATE");
    assert_eq!(ev2["affected_rows"], 1);

    // 7. Verify Prometheus metrics & Embedded Kafka-style Partitioned Topic CDC (consume + SEEK 0 replay)
    let prom = metrics_reg.render_prometheus_for_tenant("tenant_a");
    assert!(prom.contains("qorkv_pg_proxy_cache_hits_total{tenant=\"tenant_a\"} 1"));
    assert!(prom.contains("qorkv_pg_proxy_cdc_published_total{tenant=\"tenant_a\"} 2"));

    let topic_recs = engine
        .topic_consume(TenantId(1), "cdc.tenant_a.products", "search_sync", 0, 10)
        .unwrap();
    assert_eq!(topic_recs.len(), 2);
    assert_eq!(
        engine
            .topic_seek(TenantId(1), "cdc.tenant_a.products", "search_sync", 0, 0)
            .unwrap(),
        0
    );
    let replayed = engine
        .topic_consume(TenantId(1), "cdc.tenant_a.products", "search_sync", 0, 1)
        .unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].offset, 0);
}

#[tokio::test]
async fn pg_v3_proxy_read_write_split_and_zero_etl_search_epoch_sync() {
    let (primary_addr, primary_queries) = spawn_mock_postgres().await;
    let (replica_addr, replica_queries) = spawn_mock_postgres().await;

    let tmp_dir = TempDirGuard::new("qorkv_pg_rw_split_test");
    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: tmp_dir.path().to_path_buf(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".into(),
                token: "admin-secret-token".into(),
                ram_limit_bytes: 16 * 1024 * 1024,
                disk_limit_bytes: 32 * 1024 * 1024,
                max_qps: 100_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let broker = Arc::new(PubSubBroker::new());
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let metrics_reg = Arc::new(PgProxyMetricsRegistry::default());

    let mut search_map = HashMap::new();
    search_map.insert("products".to_string(), "ft_products".to_string());

    let metrics = serve_pg_proxy_listener(
        Arc::clone(&engine),
        Arc::clone(&broker),
        Arc::clone(&metrics_reg),
        PgListenerConfig {
            name: Some("pg-ecommerce-rw".into()),
            enabled: true,
            tenant: "tenant_a".into(),
            listen_addr: proxy_addr.to_string(),
            upstream_addr: primary_addr,
            cache_ttl_secs: 60,
            max_cache_bytes: 2 * 1024 * 1024,
            cacheable_tables: vec!["products".into()],
            exclude_tables: vec![],
            table_ttls: HashMap::new(),
            exclude_query_patterns: vec![],
            cdc_tables: vec!["products".into()],
            cdc_stream: false,
            cdc_topic: false,
            cdc_topic_partitions: 4,
            cdc_debezium_format: false,
            cdc_webhooks: vec![],
            cdc_search_indexes: search_map,
            read_replicas: vec![replica_addr],
            replica_strategy: "consistent_hash".into(),
            replica_user: Some("postgres".into()),
            replica_password: None,
            replica_database: Some("app".into()),
            cache_key_prefix: None,
            cdc_channel_prefix: None,
            slow_query_ms: 200,
            singleflight_wait_ms: 1500,
            isolate_by_database: false,
        },
        proxy_listener,
    )
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut startup_body = 196_608u32.to_be_bytes().to_vec();
    startup_body.extend_from_slice(b"user\0postgres\0database\0app\0\0");
    write_startup_packet(&mut client, &PgStartupPacket { body: startup_body })
        .await
        .unwrap();
    client.flush().await.unwrap();
    let _ = read_pg_message(&mut client).await.unwrap().unwrap();
    let _ = read_pg_message(&mut client).await.unwrap().unwrap();

    // 1. Cache-miss SELECT routes to Read-Replica (Primary sees 0 queries!)
    let r1 = send_pg_simple_query(&mut client, "SELECT name FROM products WHERE id = 1").await;
    assert_eq!(r1.len(), 4);
    assert_eq!(replica_queries.load(Ordering::SeqCst), 1);
    assert_eq!(primary_queries.load(Ordering::SeqCst), 0);
    assert_eq!(metrics.snapshot().replica_reads, 1);

    // 2. Second SELECT hits QorKV Hot RAM
    let r2 = send_pg_simple_query(&mut client, "SELECT name FROM products WHERE id = 1").await;
    assert_eq!(r1, r2);
    assert_eq!(replica_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().cache_hits, 1);

    // 3. UPDATE routes to Primary & triggers Zero-ETL Search Sync topic + epoch bump!
    let _ =
        send_pg_simple_query(&mut client, "UPDATE products SET name = 'New' WHERE id = 1").await;
    assert_eq!(primary_queries.load(Ordering::SeqCst), 1);
    assert_eq!(replica_queries.load(Ordering::SeqCst), 1);

    let search_sync_ev = engine
        .topic_consume(TenantId(1), "cdc.search.ft_products", "indexer", 0, 5)
        .unwrap();
    assert_eq!(search_sync_ev.len(), 1);
    assert_eq!(
        engine
            .epoch_bump(TenantId(1), "search:ft_products")
            .unwrap(),
        2
    );
}
