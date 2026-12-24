#![forbid(unsafe_code)]

use qorkv_core::engine::{EngineConfig, QorkvEngine};
use qorkv_core::security::{TenantConfig, TenantId};
use qorkv_server::mysql_proxy::config::MysqlListenerConfig;
use qorkv_server::mysql_proxy::metrics::MysqlProxyMetricsRegistry;
use qorkv_server::mysql_proxy::packet::{
    read_packet, write_packet, MysqlPacket, COM_QUERY, COM_QUIT,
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
            cache_key_prefix: None,
            cdc_channel_prefix: None,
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
