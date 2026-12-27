#![forbid(unsafe_code)]

use qorkv_core::engine::{EngineConfig, QorkvEngine};
use qorkv_core::security::{TenantConfig, TenantId};
use qorkv_server::mysql_proxy::config::MysqlListenerConfig;
use qorkv_server::mysql_proxy::metrics::MysqlProxyMetricsRegistry;
use qorkv_server::mysql_proxy::packet::{
    read_packet, write_packet, MysqlPacket, COM_QUERY, COM_QUIT, COM_STMT_CLOSE, COM_STMT_EXECUTE,
    COM_STMT_PREPARE,
};
use qorkv_server::mysql_proxy::serve_mysql_proxy_listener;
use qorkv_server::pubsub::PubSubBroker;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

fn build_ok_packet(seq_id: u8, affected_rows: u8) -> MysqlPacket {
    MysqlPacket {
        seq_id,
        payload: vec![0x00, affected_rows, 0x00, 0x02, 0x00, 0x00, 0x00],
    }
}

fn build_eof_packet(seq_id: u8) -> MysqlPacket {
    MysqlPacket {
        seq_id,
        payload: vec![0xFE, 0x00, 0x00, 0x02, 0x00],
    }
}

fn build_col_def(seq_id: u8, name: &str, col_type: u8) -> MysqlPacket {
    let mut p = Vec::new();
    for s in ["def", "game_db", "players", "players", name, name] {
        p.push(s.len() as u8);
        p.extend_from_slice(s.as_bytes());
    }
    p.push(0x0C); // filler
    p.extend_from_slice(&[0x21, 0x00]); // utf8_general_ci
    p.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00]); // column length
    p.push(col_type); // 0xFD = VAR_STRING, 0xFC = BLOB
    p.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
    MysqlPacket { seq_id, payload: p }
}

fn build_text_row(seq_id: u8, values: &[&str]) -> MysqlPacket {
    let mut p = Vec::new();
    for v in values {
        p.push(v.len() as u8);
        p.extend_from_slice(v.as_bytes());
    }
    MysqlPacket { seq_id, payload: p }
}

/// Spawns a minimal MySQL 5.5 Wire-Protocol mock server (HandshakeV10 + mysql_native_password).
async fn spawn_mock_mysql5() -> (String, Arc<AtomicU64>) {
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
                // 1. Send MySQL 5.5.62 HandshakeV10 greeting (seq=0)
                let mut greeting = vec![0x0A]; // protocol v10
                greeting.extend_from_slice(b"5.5.62-mock\0");
                greeting.extend_from_slice(&1u32.to_le_bytes()); // conn_id
                greeting.extend_from_slice(b"12345678\0"); // auth plugin data part 1
                greeting.extend_from_slice(&[0xFF, 0xF7]); // capability flags lower
                greeting.push(0x21); // utf8
                greeting.extend_from_slice(&[0x02, 0x00]); // status
                greeting.extend_from_slice(&[0x00, 0x00]); // capability upper
                greeting.push(0x15); // auth plugin data len
                greeting.extend_from_slice(&[0u8; 10]); // reserved
                greeting.extend_from_slice(b"abcdefghijkl\0"); // auth data part 2
                greeting.extend_from_slice(b"mysql_native_password\0");
                let _ = write_packet(
                    &mut sock,
                    &MysqlPacket {
                        seq_id: 0,
                        payload: greeting,
                    },
                )
                .await;
                let _ = sock.flush().await;

                // 2. Read client HandshakeResponse41 (seq=1) -> reply OK (seq=2)
                if read_packet(&mut sock).await.ok().flatten().is_none() {
                    return;
                }
                let _ = write_packet(&mut sock, &build_ok_packet(2, 0)).await;
                let _ = sock.flush().await;

                // 3. Command loop
                let mut next_stmt_id: u32 = 1;
                let mut stmt_is_select: std::collections::HashMap<u32, bool> =
                    std::collections::HashMap::new();
                loop {
                    let Ok(Some(cmd)) = read_packet(&mut sock).await else {
                        break;
                    };
                    let Some(&cbyte) = cmd.payload.first() else {
                        break;
                    };
                    if cbyte == COM_QUIT {
                        break;
                    }
                    if cbyte == COM_STMT_PREPARE {
                        let sql = String::from_utf8_lossy(&cmd.payload[1..]).to_uppercase();
                        let sid = next_stmt_id;
                        next_stmt_id += 1;
                        let is_sel = sql.trim_start().starts_with("SELECT");
                        stmt_is_select.insert(sid, is_sel);
                        // COM_STMT_PREPARE_OK: 0x00, stmt_id(4), num_cols(2), num_params(2), filler(1), warnings(2)
                        let mut ok = vec![0x00];
                        ok.extend_from_slice(&sid.to_le_bytes());
                        ok.extend_from_slice(&(if is_sel { 2u16 } else { 0u16 }).to_le_bytes());
                        ok.extend_from_slice(&1u16.to_le_bytes()); // 1 param
                        ok.push(0x00);
                        ok.extend_from_slice(&0u16.to_le_bytes());
                        let _ = write_packet(
                            &mut sock,
                            &MysqlPacket {
                                seq_id: 1,
                                payload: ok,
                            },
                        )
                        .await;
                        // 1 param def + EOF
                        let _ = write_packet(&mut sock, &build_col_def(2, "?", 0xFD)).await;
                        let _ = write_packet(&mut sock, &build_eof_packet(3)).await;
                        if is_sel {
                            let _ = write_packet(&mut sock, &build_col_def(4, "id", 0xFD)).await;
                            let _ = write_packet(&mut sock, &build_col_def(5, "name", 0xFD)).await;
                            let _ = write_packet(&mut sock, &build_eof_packet(6)).await;
                        }
                        let _ = sock.flush().await;
                        continue;
                    }
                    if cbyte == COM_STMT_CLOSE {
                        if cmd.payload.len() >= 5 {
                            let sid = u32::from_le_bytes([
                                cmd.payload[1],
                                cmd.payload[2],
                                cmd.payload[3],
                                cmd.payload[4],
                            ]);
                            stmt_is_select.remove(&sid);
                        }
                        continue;
                    }
                    if cbyte == COM_STMT_EXECUTE {
                        qc_conn.fetch_add(1, Ordering::SeqCst);
                        let sid = if cmd.payload.len() >= 5 {
                            u32::from_le_bytes([
                                cmd.payload[1],
                                cmd.payload[2],
                                cmd.payload[3],
                                cmd.payload[4],
                            ])
                        } else {
                            0
                        };
                        if stmt_is_select.get(&sid).copied().unwrap_or(false) {
                            let _ = write_packet(
                                &mut sock,
                                &MysqlPacket {
                                    seq_id: 1,
                                    payload: vec![2],
                                },
                            )
                            .await;
                            let _ = write_packet(&mut sock, &build_col_def(2, "id", 0xFD)).await;
                            let _ = write_packet(&mut sock, &build_col_def(3, "name", 0xFD)).await;
                            let _ = write_packet(&mut sock, &build_eof_packet(4)).await;
                            let _ =
                                write_packet(&mut sock, &build_text_row(5, &["42", "WidgetPro"]))
                                    .await;
                            let _ = write_packet(&mut sock, &build_eof_packet(6)).await;
                            let _ = sock.flush().await;
                        } else {
                            let _ = write_packet(&mut sock, &build_ok_packet(1, 1)).await;
                            let _ = sock.flush().await;
                        }
                        continue;
                    }
                    if cbyte == COM_QUERY {
                        qc_conn.fetch_add(1, Ordering::SeqCst);
                        let sql = String::from_utf8_lossy(&cmd.payload[1..]).to_uppercase();
                        if sql.starts_with("SELECT") {
                            let _ = write_packet(
                                &mut sock,
                                &MysqlPacket {
                                    seq_id: 1,
                                    payload: vec![2], // 2 columns
                                },
                            )
                            .await;
                            let _ = write_packet(&mut sock, &build_col_def(2, "id", 0xFD)).await;
                            let _ = write_packet(&mut sock, &build_col_def(3, "name", 0xFD)).await;
                            let _ = write_packet(&mut sock, &build_eof_packet(4)).await;
                            let _ = write_packet(&mut sock, &build_text_row(5, &["1", "HeroOne"]))
                                .await;
                            let _ = write_packet(&mut sock, &build_eof_packet(6)).await;
                            let _ = sock.flush().await;
                        } else if sql.starts_with("UPDATE") || sql.starts_with("INSERT") {
                            let _ = write_packet(&mut sock, &build_ok_packet(1, 1)).await;
                            let _ = sock.flush().await;
                        } else {
                            let _ = write_packet(&mut sock, &build_ok_packet(1, 0)).await;
                            let _ = sock.flush().await;
                        }
                    } else {
                        let _ = write_packet(&mut sock, &build_ok_packet(1, 0)).await;
                        let _ = sock.flush().await;
                    }
                }
            });
        }
    });

    (addr, query_count)
}

async fn send_com_query(client: &mut TcpStream, sql: &str) -> Vec<MysqlPacket> {
    let mut payload = vec![COM_QUERY];
    payload.extend_from_slice(sql.as_bytes());
    write_packet(client, &MysqlPacket { seq_id: 0, payload })
        .await
        .unwrap();
    client.flush().await.unwrap();

    let first = read_packet(client).await.unwrap().unwrap();
    if first.is_ok() || first.is_err() {
        return vec![first];
    }
    let col_count = first.payload[0] as usize;
    let mut out = vec![first];
    for _ in 0..col_count {
        out.push(read_packet(client).await.unwrap().unwrap());
    }
    // Column EOF
    out.push(read_packet(client).await.unwrap().unwrap());
    // Rows until EOF
    loop {
        let p = read_packet(client).await.unwrap().unwrap();
        let done = p.is_eof() || p.is_err();
        out.push(p);
        if done {
            break;
        }
    }
    out
}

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

#[tokio::test]
async fn mysql5_proxy_handshake_cache_invalidation_cdc_and_tx_passthrough() {
    let (mock_addr, mock_queries) = spawn_mock_mysql5().await;

    let tmp_dir = TempDirGuard::new("qorkv_mysql_proxy_test");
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
    let mut cdc_rx = broker.subscribe(TenantId(1), "tenant_a:cdc:players");

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let metrics_reg = Arc::new(MysqlProxyMetricsRegistry::default());

    let metrics = serve_mysql_proxy_listener(
        Arc::clone(&engine),
        Arc::clone(&broker),
        Arc::clone(&metrics_reg),
        MysqlListenerConfig {
            name: Some("test-app-profile".into()),
            enabled: true,
            tenant: "tenant_a".into(),
            listen_addr: proxy_addr.to_string(),
            upstream_addr: mock_addr,
            cache_ttl_secs: 60,
            max_cache_bytes: 2 * 1024 * 1024,
            cacheable_tables: vec!["players".into()],
            exclude_tables: vec!["audit_logs".into()],
            table_ttls: std::collections::HashMap::new(),
            exclude_query_patterns: vec!["SQL_NO_CACHE".into()],
            cdc_tables: vec!["players".into()],
            cdc_stream: true,
            cdc_topic: false,
            cdc_topic_partitions: 4,
            cdc_debezium_format: false,
            cdc_webhooks: vec![],
            cdc_search_indexes: std::collections::HashMap::new(),
            cache_key_prefix: None,
            cdc_channel_prefix: None,
            read_replicas: vec![],
            replica_strategy: String::new(),
            replica_user: None,
            replica_password: None,
            cache_prepared_statements: true,
            slow_query_ms: 200,
            singleflight_wait_ms: 1500,
            isolate_by_database: false,
        },
        proxy_listener,
    )
    .await;

    // 1. Connect & perform MySQL 5.x HandshakeV10 passthrough
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let greeting = read_packet(&mut client).await.unwrap().unwrap();
    assert_eq!(greeting.payload[0], 0x0A);
    assert!(String::from_utf8_lossy(&greeting.payload).contains("5.5.62-mock"));

    // Send HandshakeResponse41 (legacy MySQL 5.x flags, no SSL, no CLIENT_DEPRECATE_EOF)
    let mut auth_resp = vec![0x05, 0xA6, 0x03, 0x00]; // flags
    auth_resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // max packet
    auth_resp.push(0x21); // utf8
    auth_resp.extend_from_slice(&[0u8; 23]);
    auth_resp.extend_from_slice(b"gameuser\0\x00");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 1,
            payload: auth_resp,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let auth_ok = read_packet(&mut client).await.unwrap().unwrap();
    assert!(auth_ok.is_ok(), "Handshake auth must succeed");

    // 2. First SELECT -> Cache MISS (hits mock MySQL)
    let r1 = send_com_query(&mut client, "SELECT id, name FROM players WHERE id = 1").await;
    assert_eq!(mock_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().cache_misses, 1);
    assert_eq!(metrics.snapshot().cache_hits, 0);

    // 3. Second identical SELECT -> Cache HIT (zero upstream MySQL queries, byte-identical response)
    let r2 = send_com_query(&mut client, "SELECT id, name FROM players WHERE id = 1").await;
    assert_eq!(r1, r2, "Cached resultset must match byte-for-byte");
    assert_eq!(
        mock_queries.load(Ordering::SeqCst),
        1,
        "Cache HIT must NOT hit upstream MySQL"
    );
    assert_eq!(metrics.snapshot().cache_hits, 1);

    // 4. UPDATE -> Write-Through to MySQL + automatic invalidation + Pub/Sub CDC + Stream CDC
    let upd = send_com_query(
        &mut client,
        "UPDATE players SET name = 'HeroTwo' WHERE id = 1",
    )
    .await;
    assert!(upd[0].is_ok());
    assert_eq!(mock_queries.load(Ordering::SeqCst), 2);
    assert_eq!(metrics.snapshot().invalidations, 1);
    assert_eq!(metrics.snapshot().cdc_published, 1);

    // Verify real-time Pub/Sub CDC JSON event
    let msg = tokio::time::timeout(std::time::Duration::from_secs(2), cdc_rx.recv())
        .await
        .expect("expected CDC event")
        .unwrap();
    assert_eq!(msg.channel, "tenant_a:cdc:players");
    let ev: serde_json::Value = serde_json::from_slice(&msg.payload).unwrap();
    assert_eq!(ev["tenant"], "tenant_a");
    assert_eq!(ev["table"], "players");
    assert_eq!(ev["op"], "UPDATE");
    assert_eq!(ev["affected_rows"], 1);

    // Verify durable Stream CDC also recorded the event
    assert_eq!(
        engine
            .xlen(TenantId(1), "tenant_a:cdc:stream:players")
            .unwrap(),
        1
    );

    // Next SELECT after UPDATE must be a Cache MISS (invalidated!)
    let _ = send_com_query(&mut client, "SELECT id, name FROM players WHERE id = 1").await;
    assert_eq!(mock_queries.load(Ordering::SeqCst), 3);
    assert_eq!(metrics.snapshot().cache_misses, 2);

    // 5. Transaction fail-open passthrough (BEGIN -> SELECT -> COMMIT must NEVER use cache)
    let _ = send_com_query(&mut client, "BEGIN").await;
    let _ = send_com_query(&mut client, "SELECT id, name FROM players WHERE id = 1").await;
    let _ = send_com_query(&mut client, "COMMIT").await;
    assert_eq!(
        mock_queries.load(Ordering::SeqCst),
        6,
        "Transaction SELECT must bypass cache and hit upstream MySQL"
    );

    // 6. Non-whitelisted table & CALL always pass through
    let _ = send_com_query(&mut client, "SELECT * FROM audit_logs").await;
    let _ = send_com_query(&mut client, "CALL sp_recalc()").await;
    assert_eq!(mock_queries.load(Ordering::SeqCst), 8);

    // 7. Verify Prometheus metrics output for tenant
    let prom = metrics_reg.render_prometheus_for_tenant("tenant_a");
    assert!(prom.contains("qorkv_mysql_proxy_cache_hits_total{tenant=\"tenant_a\"} 1"));
    assert!(prom.contains("qorkv_mysql_proxy_invalidations_total{tenant=\"tenant_a\"} 1"));
    assert!(prom.contains("qorkv_mysql_proxy_cdc_published_total{tenant=\"tenant_a\"} 1"));
}

#[tokio::test]
async fn mysql_proxy_v24_read_write_split_and_prepared_statement_cache() {
    let (primary_addr, primary_queries) = spawn_mock_mysql5().await;
    let (replica_addr, replica_queries) = spawn_mock_mysql5().await;

    let tmp_dir = TempDirGuard::new("qorkv_mysql_proxy_v24_test");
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
    let metrics_reg = Arc::new(MysqlProxyMetricsRegistry::default());

    let metrics = serve_mysql_proxy_listener(
        Arc::clone(&engine),
        Arc::clone(&broker),
        Arc::clone(&metrics_reg),
        MysqlListenerConfig {
            name: Some("modern-web-rw-split".into()),
            enabled: true,
            tenant: "tenant_a".into(),
            listen_addr: proxy_addr.to_string(),
            upstream_addr: primary_addr,
            cache_ttl_secs: 60,
            max_cache_bytes: 2 * 1024 * 1024,
            cacheable_tables: vec!["products".into()],
            exclude_tables: vec![],
            table_ttls: std::collections::HashMap::new(),
            exclude_query_patterns: vec![],
            cdc_tables: vec!["products".into()],
            cdc_stream: true,
            cdc_topic: false,
            cdc_topic_partitions: 4,
            cdc_debezium_format: false,
            cdc_webhooks: vec![],
            cdc_search_indexes: std::collections::HashMap::new(),
            cache_key_prefix: None,
            cdc_channel_prefix: None,
            read_replicas: vec![replica_addr],
            replica_strategy: "rendezvous".into(),
            replica_user: Some("ro_user".into()),
            replica_password: Some("ro_pass".into()),
            cache_prepared_statements: true,
            slow_query_ms: 200,
            singleflight_wait_ms: 1500,
            isolate_by_database: false,
        },
        proxy_listener,
    )
    .await;

    // Connect & complete HandshakeV10
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let greeting = read_packet(&mut client).await.unwrap().unwrap();
    assert_eq!(greeting.payload[0], 0x0A);
    let mut auth = vec![0x0D, 0xA2, 0x00, 0x00];
    auth.extend_from_slice(&[0u8; 28]);
    auth.extend_from_slice(b"app_user\0\0");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 1,
            payload: auth,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let auth_ok = read_packet(&mut client).await.unwrap().unwrap();
    assert!(auth_ok.is_ok());

    // 1. Read/Write Split: first COM_QUERY SELECT misses cache -> served by Read-Replica (NOT Primary!)
    let r1 = send_com_query(&mut client, "SELECT id, name FROM products WHERE id = 42").await;
    assert_eq!(r1.len(), 6);
    assert_eq!(replica_queries.load(Ordering::SeqCst), 1);
    assert_eq!(primary_queries.load(Ordering::SeqCst), 0);
    assert_eq!(metrics.snapshot().replica_reads, 1);

    // 2. Second identical SELECT hits QorKV Hot RAM -> neither Primary nor Replica is touched
    let r2 = send_com_query(&mut client, "SELECT id, name FROM products WHERE id = 42").await;
    assert_eq!(r1, r2);
    assert_eq!(replica_queries.load(Ordering::SeqCst), 1);
    assert_eq!(primary_queries.load(Ordering::SeqCst), 0);
    assert_eq!(metrics.snapshot().cache_hits, 1);

    // 3. Modern Binary Prepared Statement: COM_STMT_PREPARE SELECT
    let mut prep_sel = vec![COM_STMT_PREPARE];
    prep_sel.extend_from_slice(b"SELECT id, name FROM products WHERE id = ?");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: prep_sel,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let prep_ok = read_packet(&mut client).await.unwrap().unwrap();
    let (sel_stmt_id, num_cols, num_params) = prep_ok.parse_stmt_prepare_ok().unwrap();
    assert_eq!(num_cols, 2);
    assert_eq!(num_params, 1);
    // Drain 1 param def + EOF + 2 col defs + EOF (5 packets)
    for _ in 0..5 {
        let _ = read_packet(&mut client).await.unwrap().unwrap();
    }

    // 4. First COM_STMT_EXECUTE -> MISS on Primary (populates QorKV cache)
    let mut exec_sel = vec![COM_STMT_EXECUTE];
    exec_sel.extend_from_slice(&sel_stmt_id.to_le_bytes());
    exec_sel.extend_from_slice(&[
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 42, 0, 0, 0,
    ]);
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: exec_sel.clone(),
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let mut stmt_r1 = Vec::new();
    for _ in 0..6 {
        stmt_r1.push(read_packet(&mut client).await.unwrap().unwrap());
    }
    assert_eq!(primary_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().stmt_cache_misses, 1);

    // 5. Second identical COM_STMT_EXECUTE -> HIT from QorKV Hot RAM!
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: exec_sel.clone(),
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let mut stmt_r2 = Vec::new();
    for _ in 0..6 {
        stmt_r2.push(read_packet(&mut client).await.unwrap().unwrap());
    }
    assert_eq!(stmt_r1, stmt_r2);
    assert_eq!(primary_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().stmt_cache_hits, 1);

    // 6. Prepared UPDATE on products -> routes to Primary, invalidates BOTH text & stmt caches, emits CDC!
    let mut prep_upd = vec![COM_STMT_PREPARE];
    prep_upd.extend_from_slice(b"UPDATE products SET name = ? WHERE id = ?");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: prep_upd,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let upd_ok = read_packet(&mut client).await.unwrap().unwrap();
    let (upd_stmt_id, _, _) = upd_ok.parse_stmt_prepare_ok().unwrap();
    // Drain 1 param def + EOF (2 packets)
    for _ in 0..2 {
        let _ = read_packet(&mut client).await.unwrap().unwrap();
    }

    let mut exec_upd = vec![COM_STMT_EXECUTE];
    exec_upd.extend_from_slice(&upd_stmt_id.to_le_bytes());
    exec_upd.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00]);
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: exec_upd,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let upd_res = read_packet(&mut client).await.unwrap().unwrap();
    assert!(upd_res.is_ok());
    assert_eq!(primary_queries.load(Ordering::SeqCst), 2);
    assert_eq!(replica_queries.load(Ordering::SeqCst), 1);

    // Verify CDC event published on tenant_a:cdc:products
    let cdc_msg = tokio::time::timeout(std::time::Duration::from_secs(2), cdc_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ev: serde_json::Value = serde_json::from_slice(&cdc_msg.payload).unwrap();
    assert_eq!(ev["table"], "products");
    assert_eq!(ev["op"], "UPDATE");
    assert_eq!(ev["profile"], "modern-web-rw-split");

    // 7. Re-executing prepared SELECT after UPDATE must be a Cache MISS (invalidated!)
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: exec_sel,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    for _ in 0..6 {
        let _ = read_packet(&mut client).await.unwrap().unwrap();
    }
    assert_eq!(primary_queries.load(Ordering::SeqCst), 3);
    assert_eq!(metrics.snapshot().stmt_cache_misses, 2);

    // Verify Prometheus metrics include v2.4.0 counters
    let prom = metrics_reg.render_prometheus_for_tenant("tenant_a");
    assert!(prom.contains("qorkv_mysql_proxy_replica_reads_total{tenant=\"tenant_a\"} 1"));
    assert!(prom.contains("qorkv_mysql_proxy_stmt_cache_hits_total{tenant=\"tenant_a\"} 1"));
    assert!(prom.contains("qorkv_mysql_proxy_stmt_cache_misses_total{tenant=\"tenant_a\"} 2"));
}

#[tokio::test]
async fn mysql_proxy_v210_dynamic_saas_multi_db_isolation_and_live_routes() {
    use qorkv_server::dynamic_routes::{DynamicDbRoute, DynamicRouteRegistry};
    use qorkv_server::mysql_proxy::packet::COM_INIT_DB;
    use qorkv_server::mysql_proxy::serve_mysql_proxy_listener_with_routes;

    let (mock_addr, mock_queries) = spawn_mock_mysql5().await;
    let tmp_dir = TempDirGuard::new("qorkv_mysql_saas_test");
    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: tmp_dir.path().to_path_buf(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "saas_platform".into(),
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
    let metrics_reg = Arc::new(MysqlProxyMetricsRegistry::default());
    let routes = Arc::new(DynamicRouteRegistry::default());
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let metrics = serve_mysql_proxy_listener_with_routes(
        Arc::clone(&engine),
        Arc::clone(&broker),
        Arc::clone(&metrics_reg),
        Arc::clone(&routes),
        MysqlListenerConfig {
            name: Some("saas-shared-port".into()),
            enabled: true,
            tenant: "saas_platform".into(),
            listen_addr: proxy_addr.to_string(),
            upstream_addr: mock_addr,
            cache_ttl_secs: 60,
            max_cache_bytes: 2 * 1024 * 1024,
            cacheable_tables: vec!["products".into()],
            exclude_tables: vec![],
            table_ttls: std::collections::HashMap::new(),
            exclude_query_patterns: vec![],
            cdc_tables: vec![],
            cdc_stream: false,
            cdc_topic: false,
            cdc_topic_partitions: 4,
            cdc_debezium_format: false,
            cdc_webhooks: vec![],
            cdc_search_indexes: std::collections::HashMap::new(),
            cache_key_prefix: None,
            cdc_channel_prefix: None,
            read_replicas: vec![],
            replica_strategy: String::new(),
            replica_user: None,
            replica_password: None,
            cache_prepared_statements: true,
            slow_query_ms: 200,
            singleflight_wait_ms: 1500,
            isolate_by_database: true,
        },
        proxy_listener,
    )
    .await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let _ = read_packet(&mut client).await.unwrap().unwrap();
    let mut auth = vec![0x0D, 0xA2, 0x00, 0x00];
    auth.extend_from_slice(&[0u8; 28]);
    auth.extend_from_slice(b"shop_user\0\0");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 1,
            payload: auth,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    let _ = read_packet(&mut client).await.unwrap().unwrap();

    // Helper: send COM_INIT_DB (USE <db>)
    let mut use_alpha = vec![COM_INIT_DB];
    use_alpha.extend_from_slice(b"shop_alpha_db");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: use_alpha,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    assert!(read_packet(&mut client).await.unwrap().unwrap().is_ok());

    // 1. shop_alpha_db SELECT -> MISS, then HIT
    let _ = send_com_query(&mut client, "SELECT id, name FROM products WHERE id = 1").await;
    let _ = send_com_query(&mut client, "SELECT id, name FROM products WHERE id = 1").await;
    assert_eq!(mock_queries.load(Ordering::SeqCst), 1);
    assert_eq!(metrics.snapshot().cache_hits, 1);

    // 2. Switch to shop_beta_db -> EXACT same SQL MUST MISS (zero cross-tenant DB cache bleed!)
    let mut use_beta = vec![COM_INIT_DB];
    use_beta.extend_from_slice(b"shop_beta_db");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: use_beta,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    assert!(read_packet(&mut client).await.unwrap().unwrap().is_ok());

    let _ = send_com_query(&mut client, "SELECT id, name FROM products WHERE id = 1").await;
    assert_eq!(mock_queries.load(Ordering::SeqCst), 2);
    assert_eq!(metrics.snapshot().cache_misses, 2);

    // 3. Zero-restart dynamic route: register shop_gamma_db with custom table "vip_items"
    routes
        .upsert(
            "saas_platform",
            DynamicDbRoute {
                database: "shop_gamma_db".into(),
                plan: Some("enterprise".into()),
                upstream_addr: None,
                read_replicas: None,
                cache_ttl_secs: Some(120),
                cacheable_tables: Some(vec!["vip_items".into()]),
                exclude_tables: None,
                cdc_tables: None,
                cdc_topic: None,
            },
        )
        .unwrap();

    let mut use_gamma = vec![COM_INIT_DB];
    use_gamma.extend_from_slice(b"shop_gamma_db");
    write_packet(
        &mut client,
        &MysqlPacket {
            seq_id: 0,
            payload: use_gamma,
        },
    )
    .await
    .unwrap();
    client.flush().await.unwrap();
    assert!(read_packet(&mut client).await.unwrap().unwrap().is_ok());

    // vip_items was NOT in static config, but IS now cached dynamically with zero restart!
    let _ = send_com_query(&mut client, "SELECT id, name FROM vip_items WHERE id = 9").await;
    let _ = send_com_query(&mut client, "SELECT id, name FROM vip_items WHERE id = 9").await;
    assert_eq!(mock_queries.load(Ordering::SeqCst), 3);
    assert_eq!(metrics.snapshot().cache_hits, 2);
}
