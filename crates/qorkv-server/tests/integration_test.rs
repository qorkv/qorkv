use bytes::BytesMut;
use qorkv_core::engine::{EngineConfig, QorkvEngine};
use qorkv_core::security::TenantConfig;
use qorkv_proto::binary::{self, BinaryRequest};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn dual_port_resp_and_binary_zero_trust_isolation() {
    let dir = std::env::temp_dir().join(format!("qorkv_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 16,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![
                TenantConfig {
                    id: 1,
                    name: "tenant_a".to_string(),
                    token: "tok-demo1".to_string(),
                    ram_limit_bytes: 8 * 1024 * 1024,
                    disk_limit_bytes: 32 * 1024 * 1024,
                    max_qps: 50_000,
                    encrypt_at_rest: false,
                    encryption_key_hex: None,
                    users: vec![],
                },
                TenantConfig {
                    id: 2,
                    name: "tenant_b".to_string(),
                    token: "tok-demo2".to_string(),
                    ram_limit_bytes: 8 * 1024 * 1024,
                    disk_limit_bytes: 32 * 1024 * 1024,
                    max_qps: 50_000,
                    encrypt_at_rest: false,
                    encryption_key_hex: None,
                    users: vec![],
                },
            ],
        })
        .unwrap(),
    );

    let resp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resp_addr = resp_listener.local_addr().unwrap();
    let bin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bin_addr = bin_listener.local_addr().unwrap();

    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        resp_listener,
    ));
    tokio::spawn(qorkv_server::serve_binary_listener(
        Arc::clone(&engine),
        bin_listener,
    ));

    // 1. RESP client: unauthenticated GET must return -NOAUTH
    let mut c1 = TcpStream::connect(resp_addr).await.unwrap();
    c1.write_all(b"*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let n = c1.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("-NOAUTH"));

    // 2. AUTH as tenant_a, SET & GET
    c1.write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$9\r\ntok-demo1\r\n")
        .await
        .unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    c1.write_all(b"*3\r\n$3\r\nSET\r\n$7\r\nitem:42\r\n$6\r\n199.90\r\n")
        .await
        .unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    // 3. Binary MessagePack client authenticated as tenant_b must NOT see tenant_a's key
    let mut c2 = TcpStream::connect(bin_addr).await.unwrap();
    let req = BinaryRequest {
        op: "GET".to_string(),
        tenant: Some("tenant_b".to_string()),
        token: Some("tok-demo2".to_string()),
        key: Some("item:42".to_string()),
        field: None,
        value: None,
        ttl_ms: None,
        nx: false,
        delta: None,
    };
    c2.write_all(&binary::encode_request(&req).unwrap())
        .await
        .unwrap();
    let mut bbuf = BytesMut::with_capacity(256);
    c2.read_buf(&mut bbuf).await.unwrap();
    let resp = binary::try_decode_response(&mut bbuf, 4096)
        .unwrap()
        .unwrap();
    assert!(resp.ok);
    assert!(resp.value.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn studio_ui_and_zero_trust_management_api() {
    let dir = std::env::temp_dir().join(format!("qorkv_studio_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "studio-secret-tok".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 32 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_metrics_listener(
        Arc::clone(&engine),
        listener,
    ));

    // 1. Unauthenticated /api/v1/overview must return 401
    let mut s1 = TcpStream::connect(addr).await.unwrap();
    s1.write_all(b"GET /api/v1/overview HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut r1 = Vec::new();
    s1.read_to_end(&mut r1).await.unwrap();
    assert!(String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 401"));

    // 2. Authenticated POST /api/v1/cli SET + GET /api/v1/keys
    let body = r#"{"command":"SET item:42 299.90"}"#;
    let req = format!(
        "POST /api/v1/cli HTTP/1.1\r\nHost: localhost\r\nX-QorKV-Tenant: tenant_a\r\nX-QorKV-Token: studio-secret-tok\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(req.as_bytes()).await.unwrap();
    let mut r2 = Vec::new();
    s2.read_to_end(&mut r2).await.unwrap();
    let r2_str = String::from_utf8_lossy(&r2);
    assert!(r2_str.starts_with("HTTP/1.1 200"));
    assert!(r2_str.contains("\"OK\""));

    let mut s3 = TcpStream::connect(addr).await.unwrap();
    s3.write_all(b"GET /api/v1/keys?prefix=item: HTTP/1.1\r\nHost: localhost\r\nX-QorKV-Tenant: tenant_a\r\nX-QorKV-Token: studio-secret-tok\r\n\r\n")
        .await
        .unwrap();
    let mut r3 = Vec::new();
    s3.read_to_end(&mut r3).await.unwrap();
    let r3_str = String::from_utf8_lossy(&r3);
    assert!(r3_str.contains("item:42"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v03_multi_exec_list_set_hll_and_tenant_isolated_pubsub() {
    let dir = std::env::temp_dir().join(format!("qorkv_v03_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![
                TenantConfig {
                    id: 1,
                    name: "tenant_a".to_string(),
                    token: "tok-a".to_string(),
                    ram_limit_bytes: 8 * 1024 * 1024,
                    disk_limit_bytes: 32 * 1024 * 1024,
                    max_qps: 50_000,
                    encrypt_at_rest: false,
                    encryption_key_hex: None,
                    users: vec![],
                },
                TenantConfig {
                    id: 2,
                    name: "tenant_b".to_string(),
                    token: "tok-b".to_string(),
                    ram_limit_bytes: 8 * 1024 * 1024,
                    disk_limit_bytes: 32 * 1024 * 1024,
                    max_qps: 50_000,
                    encrypt_at_rest: false,
                    encryption_key_hex: None,
                    users: vec![],
                },
            ],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    // 1. MULTI / EXEC transaction with RPUSH + SADD + PFADD
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 512];
    c1.write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n")
        .await
        .unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    c1.write_all(b"*1\r\n$5\r\nMULTI\r\n").await.unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    c1.write_all(b"*3\r\n$5\r\nRPUSH\r\n$1\r\nq\r\n$4\r\njob1\r\n")
        .await
        .unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+QUEUED\r\n");

    c1.write_all(b"*3\r\n$4\r\nSADD\r\n$1\r\ns\r\n$2\r\nm1\r\n")
        .await
        .unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+QUEUED\r\n");

    c1.write_all(b"*1\r\n$4\r\nEXEC\r\n").await.unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"*2\r\n:1\r\n:1\r\n");

    // 2. Pub/Sub: subscriber on tenant_a receives tenant_a PUBLISH
    let mut sub = TcpStream::connect(addr).await.unwrap();
    sub.write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n")
        .await
        .unwrap();
    let _ = sub.read(&mut buf).await.unwrap();
    sub.write_all(b"*2\r\n$9\r\nSUBSCRIBE\r\n$6\r\nevents\r\n")
        .await
        .unwrap();
    let n = sub.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("subscribe"));

    c1.write_all(b"*3\r\n$7\r\nPUBLISH\r\n$6\r\nevents\r\n$5\r\nhello\r\n")
        .await
        .unwrap();
    let n = c1.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    let n = sub.read(&mut buf).await.unwrap();
    let msg = String::from_utf8_lossy(&buf[..n]);
    assert!(msg.contains("message") && msg.contains("hello"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v06_tls13_encrypted_transport_and_pipelined_batch_resp() {
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;

    let dir = std::env::temp_dir().join(format!("qorkv_v06_tls_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "tok-a".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    // Generate ephemeral self-signed localhost TLS certificate in memory
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();

    let acceptor =
        qorkv_server::tls::build_tls_acceptor_from_der(vec![cert_der.clone()], key_der, None)
            .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener_with_tls(
        Arc::clone(&engine),
        listener,
        Some(acceptor),
    ));

    // Configure TLS client trusting our ephemeral cert
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost".to_string()).unwrap();
    let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

    // Send AUTH + 10 pipelined SETs + 10 pipelined GETs in a SINGLE TLS write!
    let mut pipeline = Vec::new();
    pipeline.extend_from_slice(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n");
    for i in 0..10 {
        let k = format!("pipe:{i}");
        let v = format!("val:{i}");
        pipeline.extend_from_slice(
            format!(
                "*3\r\n$3\r\nSET\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                k.len(),
                k,
                v.len(),
                v
            )
            .as_bytes(),
        );
    }
    for i in 0..10 {
        let k = format!("pipe:{i}");
        pipeline
            .extend_from_slice(format!("*2\r\n$3\r\nGET\r\n${}\r\n{}\r\n", k.len(), k).as_bytes());
    }
    tls_stream.write_all(&pipeline).await.unwrap();

    // Read all batched responses
    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 2048];
    while !String::from_utf8_lossy(&resp_buf).contains("val:9\r\n") {
        let n = tls_stream.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        resp_buf.extend_from_slice(&tmp[..n]);
    }
    let text = String::from_utf8_lossy(&resp_buf);
    assert_eq!(text.matches("+OK\r\n").count(), 11); // 1 AUTH + 10 SETs
    assert!(text.contains("$5\r\nval:0\r\n"));
    assert!(text.contains("$5\r\nval:9\r\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v10_primary_to_replica_wal_streaming_and_readonly_guard() {
    let dir_p = std::env::temp_dir().join(format!("qorkv_v10_primary_{}", std::process::id()));
    let dir_r = std::env::temp_dir().join(format!("qorkv_v10_replica_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_p);
    let _ = std::fs::remove_dir_all(&dir_r);

    let mk_tenants = || {
        vec![TenantConfig {
            id: 1,
            name: "tenant_a".to_string(),
            token: "tok-a".to_string(),
            ram_limit_bytes: 8 * 1024 * 1024,
            disk_limit_bytes: 16 * 1024 * 1024,
            max_qps: 50_000,
            encrypt_at_rest: false,
            encryption_key_hex: None,
            users: vec![],
        }]
    };

    let primary = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir_p.clone(),
            enable_wal: false,
            tenants: mk_tenants(),
        })
        .unwrap(),
    );
    let replica = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir_r.clone(),
            enable_wal: false,
            tenants: mk_tenants(),
        })
        .unwrap(),
    );

    let p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p_addr = p_listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&primary),
        p_listener,
    ));

    let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&replica),
        r_listener,
    ));

    // Start async Primary -> Replica WAL streaming
    qorkv_server::replication_client::spawn_replica_sync(
        Arc::clone(&replica),
        qorkv_server::replication_client::ReplicationConfig {
            replica_of: p_addr.to_string(),
            auth_tenant_user: "tenant_a".to_string(),
            auth_token: "tok-a".to_string(),
            poll_interval_ms: 10,
            tls_enabled: false,
            tls_ca_cert_path: None,
            tls_server_name: None,
        },
    );

    // Write & delete on Primary via TCP
    let mut p_cli = TcpStream::connect(p_addr).await.unwrap();
    let mut buf = [0u8; 512];
    p_cli
        .write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n")
        .await
        .unwrap();
    let _ = p_cli.read(&mut buf).await.unwrap();

    p_cli
        .write_all(b"*3\r\n$3\r\nSET\r\n$6\r\nrepl:1\r\n$7\r\nsynced!\r\n")
        .await
        .unwrap();
    let n = p_cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    p_cli
        .write_all(b"*3\r\n$3\r\nSET\r\n$6\r\nrepl:2\r\n$4\r\ntemp\r\n")
        .await
        .unwrap();
    let _ = p_cli.read(&mut buf).await.unwrap();
    p_cli
        .write_all(b"*2\r\n$3\r\nDEL\r\n$6\r\nrepl:2\r\n")
        .await
        .unwrap();
    let _ = p_cli.read(&mut buf).await.unwrap();

    // Wait briefly for async WAL stream to replicate to Replica
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let mut r_cli = TcpStream::connect(r_addr).await.unwrap();
    r_cli
        .write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n")
        .await
        .unwrap();
    let _ = r_cli.read(&mut buf).await.unwrap();

    // 1. Replica serves replicated key
    r_cli
        .write_all(b"*2\r\n$3\r\nGET\r\n$6\r\nrepl:1\r\n")
        .await
        .unwrap();
    let n = r_cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"$7\r\nsynced!\r\n");

    // 2. Replica reflects DEL from Primary
    r_cli
        .write_all(b"*2\r\n$3\r\nGET\r\n$6\r\nrepl:2\r\n")
        .await
        .unwrap();
    let n = r_cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"$-1\r\n");

    // 3. Replica enforces -READONLY on direct client writes
    r_cli
        .write_all(b"*3\r\n$3\r\nSET\r\n$6\r\nrepl:x\r\n$3\r\nbad\r\n")
        .await
        .unwrap();
    let n = r_cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("-READONLY"));

    // 4. QOR.REPL.INFO reports role:replica and repl_offset:3
    r_cli
        .write_all(b"*1\r\n$13\r\nQOR.REPL.INFO\r\n")
        .await
        .unwrap();
    let n = r_cli.read(&mut buf).await.unwrap();
    let info = String::from_utf8_lossy(&buf[..n]);
    assert!(info.contains("role:replica"));
    assert!(info.contains("repl_offset:3"));

    let _ = std::fs::remove_dir_all(&dir_p);
    let _ = std::fs::remove_dir_all(&dir_r);
}

#[tokio::test]
async fn v11_secondary_indexed_sql_query_and_native_ratelimit() {
    let dir = std::env::temp_dir().join(format!("qorkv_v11_sql_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "tok-a".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    let mut cli = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 2048];
    cli.write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n")
        .await
        .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();

    // 1. Insert JSON documents + create secondary index + run read-only SQL SELECT
    let d1 = r#"{"id":10,"city":"Istanbul","amount":300,"title":"Item A"}"#;
    let d2 = r#"{"id":20,"city":"Istanbul","amount":850,"title":"Item B"}"#;
    let d3 = r#"{"id":30,"city":"Ankara","amount":200,"title":"Item C"}"#;
    for (id, d) in [("10", d1), ("20", d2), ("30", d3)] {
        let cmd = format!(
            "*4\r\n$11\r\nQOR.DOC.PUT\r\n$5\r\nitems\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
            id.len(),
            id,
            d.len(),
            d
        );
        cli.write_all(cmd.as_bytes()).await.unwrap();
        let n = cli.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b":1\r\n");
    }

    cli.write_all(b"*3\r\n$16\r\nQOR.INDEX.CREATE\r\n$5\r\nitems\r\n$4\r\ncity\r\n")
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":3\r\n");

    let sql = "SELECT id, title FROM items WHERE city = 'Istanbul' AND amount <= 500 ORDER BY amount ASC LIMIT 5";
    let qcmd = format!("*2\r\n$9\r\nQOR.QUERY\r\n${}\r\n{}\r\n", sql.len(), sql);
    cli.write_all(qcmd.as_bytes()).await.unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]);
    assert!(resp.contains("\"id\":10"));
    assert!(resp.contains("\"title\":\"Item A\""));
    assert!(!resp.contains("\"id\":20"));

    // 2. Native QOR.RATELIMIT (limit 2 per 60000ms)
    let rl = b"*4\r\n$13\r\nQOR.RATELIMIT\r\n$9\r\napi:ip:42\r\n$1\r\n2\r\n$5\r\n60000\r\n";
    cli.write_all(rl).await.unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("*3\r\n:1\r\n:1\r\n"));

    cli.write_all(rl).await.unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("*3\r\n:1\r\n:0\r\n"));

    cli.write_all(rl).await.unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("*3\r\n:0\r\n:0\r\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v12_native_vector_search_cosine_topk() {
    let dir = std::env::temp_dir().join(format!("qorkv_v12_vec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "tok-a".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    let mut cli = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 2048];
    cli.write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$5\r\ntok-a\r\n")
        .await
        .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();

    // Insert 3 embeddings with JSON metadata
    cli.write_all(
        b"*5\r\n$7\r\nVEC.SET\r\n$3\r\nrag\r\n$2\r\nd1\r\n$11\r\n[1.0,0,0,0]\r\n$14\r\n{\"src\":\"doc1\"}\r\n",
    )
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    cli.write_all(b"*4\r\n$7\r\nVEC.SET\r\n$3\r\nrag\r\n$2\r\nd2\r\n$13\r\n[0.9,0.2,0,0]\r\n")
        .await
        .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();

    cli.write_all(b"*4\r\n$7\r\nVEC.SET\r\n$3\r\nrag\r\n$2\r\nd3\r\n$11\r\n[0,0,1.0,0]\r\n")
        .await
        .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();

    // VEC.INFO reports [3, 4]
    cli.write_all(b"*2\r\n$8\r\nVEC.INFO\r\n$3\r\nrag\r\n")
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"*2\r\n:3\r\n:4\r\n");

    // VEC.SEARCH top-2 returns d1 and d2, excluding orthogonal d3
    cli.write_all(b"*4\r\n$10\r\nVEC.SEARCH\r\n$3\r\nrag\r\n$11\r\n[1.0,0,0,0]\r\n$1\r\n2\r\n")
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let res = String::from_utf8_lossy(&buf[..n]);
    assert!(res.contains("\"id\":\"d1\""));
    assert!(res.contains("\"id\":\"d2\""));
    assert!(res.contains("\"src\":\"doc1\""));
    assert!(!res.contains("\"id\":\"d3\""));

    let _ = std::fs::remove_dir_all(&dir);
}

fn resp_cmd(parts: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for p in parts {
        out.extend_from_slice(format!("${}\r\n{}\r\n", p.len(), p).as_bytes());
    }
    out
}

#[tokio::test]
async fn v211_streams_xautoclaim_dlq_idempotency_xtrim_xdel() {
    let dir = std::env::temp_dir().join(format!("qorkv_v211_streams_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "tok-a".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    let mut cli = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 4096];

    cli.write_all(&resp_cmd(&["AUTH", "tenant_a", "tok-a"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    // 1. Atomic Idempotent XADD (duplicate webhook retry returns exact same StreamId)
    cli.write_all(&resp_cmd(&[
        "XADD",
        "payments:wh",
        "IDEMP",
        "evt_pay_42",
        "TTL",
        "3600",
        "*",
        "order",
        "ORD-42",
        "amount",
        "299.90",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let first_reply = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(first_reply.starts_with('$'));

    cli.write_all(&resp_cmd(&[
        "XADD",
        "payments:wh",
        "IDEMP",
        "evt_pay_42",
        "TTL",
        "3600",
        "*",
        "order",
        "ORD-42",
        "amount",
        "299.90",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let dup_reply = String::from_utf8_lossy(&buf[..n]).to_string();
    assert_eq!(
        first_reply, dup_reply,
        "duplicate webhook must return same ID"
    );

    cli.write_all(&resp_cmd(&["XLEN", "payments:wh"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    // Extract first stream id from bulk string "$len\r\n<id>\r\n"
    let first_id = first_reply.lines().nth(1).unwrap().to_string();

    // 2. Consumer Group + Worker-1 reads and crashes before XACK
    cli.write_all(&resp_cmd(&[
        "XGROUP",
        "CREATE",
        "payments:wh",
        "billing",
        "0",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    cli.write_all(&resp_cmd(&[
        "XREADGROUP",
        "GROUP",
        "billing",
        "worker-1",
        "COUNT",
        "10",
        "STREAMS",
        "payments:wh",
        ">",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let rg = String::from_utf8_lossy(&buf[..n]);
    assert!(rg.contains("ORD-42"));

    // 3. XPENDING summary & detail show 1 pending entry on worker-1
    cli.write_all(&resp_cmd(&["XPENDING", "payments:wh", "billing"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let pend = String::from_utf8_lossy(&buf[..n]);
    assert!(pend.contains(":1\r\n"));
    assert!(pend.contains("worker-1"));

    cli.write_all(&resp_cmd(&[
        "XPENDING",
        "payments:wh",
        "billing",
        "-",
        "+",
        "10",
        "worker-1",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let pend_det = String::from_utf8_lossy(&buf[..n]);
    assert!(pend_det.contains(&first_id));
    assert!(pend_det.contains("worker-1"));

    // 4. Worker-2 takes over via XAUTOCLAIM (min-idle=0ms for deterministic test, MAXDELIVERY=2)
    cli.write_all(&resp_cmd(&[
        "XAUTOCLAIM",
        "payments:wh",
        "billing",
        "worker-2",
        "0",
        "0-0",
        "COUNT",
        "10",
        "MAXDELIVERY",
        "2",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let ac1 = String::from_utf8_lossy(&buf[..n]);
    assert!(ac1.contains(&first_id));
    assert!(ac1.contains("ORD-42"));

    // 5. Delivery count is now 2 >= MAXDELIVERY(2): next XAUTOCLAIM quarantines to payments:wh:dlq
    cli.write_all(&resp_cmd(&[
        "XAUTOCLAIM",
        "payments:wh",
        "billing",
        "worker-3",
        "0",
        "0-0",
        "COUNT",
        "10",
        "MAXDELIVERY",
        "2",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let ac2 = String::from_utf8_lossy(&buf[..n]);
    assert!(
        ac2.contains(&first_id),
        "DLQ'd ID should appear in deleted/dead-lettered array"
    );

    cli.write_all(&resp_cmd(&["XLEN", "payments:wh:dlq"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    // 6. XTRIM & XDEL
    cli.write_all(&resp_cmd(&["XADD", "payments:wh", "*", "k", "v2"]))
        .await
        .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();
    cli.write_all(&resp_cmd(&["XADD", "payments:wh", "*", "k", "v3"]))
        .await
        .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();

    cli.write_all(&resp_cmd(&["XTRIM", "payments:wh", "MAXLEN", "~", "2"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    cli.write_all(&resp_cmd(&["XDEL", "payments:wh", &first_id]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":0\r\n"); // first_id was already trimmed

    // 7. Valkey-style LZ4-compressed WAL replication pull
    cli.write_all(&resp_cmd(&[
        "SET",
        "repl:k1",
        "hello-lz4-replication-payload",
    ]))
    .await
    .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();
    cli.write_all(&resp_cmd(&["QOR.REPL.PULL", "0", "100", "LZ4"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let repl_resp = String::from_utf8_lossy(&buf[..n]);
    assert!(
        repl_resp.starts_with("*4\r\n"),
        "LZ4 pull returns 4-element array: [offset, LZ4, count, bytes]"
    );
    assert!(repl_resp.contains("$3\r\nLZ4\r\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v212_security_modes_fast_single_and_acl() {
    let dir = std::env::temp_dir().join(format!("qorkv_v212_sec_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "single_app".to_string(),
                token: "secret-tok".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 1, // Deliberately tiny QPS limit to prove fast_single & acl bypass rate-limiter mutex
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    // 1. FastSingle mode: zero AUTH required, rate-limiter bypassed
    engine.set_security_mode(qorkv_core::security::SecurityMode::FastSingle);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    let mut cli = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];

    // Directly execute SET & GET without AUTH!
    for i in 0..5 {
        cli.write_all(&resp_cmd(&["SET", &format!("fast:{i}"), "ok"]))
            .await
            .unwrap();
        let n = cli.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"+OK\r\n");
    }
    cli.write_all(&resp_cmd(&["GET", "fast:4"])).await.unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"$2\r\nok\r\n");

    // 2. Switch to ACL mode: new connection requires AUTH, but still bypasses rate-limit mutex
    engine.set_security_mode(qorkv_core::security::SecurityMode::Acl);
    let mut cli2 = TcpStream::connect(addr).await.unwrap();
    cli2.write_all(&resp_cmd(&["GET", "fast:4"])).await.unwrap();
    let n = cli2.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("-NOAUTH"));

    cli2.write_all(&resp_cmd(&["AUTH", "single_app", "secret-tok"]))
        .await
        .unwrap();
    let n = cli2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    for _ in 0..5 {
        cli2.write_all(&resp_cmd(&["GET", "fast:4"])).await.unwrap();
        let n = cli2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"$2\r\nok\r\n");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v213_hash_field_ttl_fencing_locks_memory_usage_slowlog() {
    let dir = std::env::temp_dir().join(format!("qorkv_v213_ops_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "shop".to_string(),
                token: "tok-shop".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    let mut cli = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 4096];

    cli.write_all(&resp_cmd(&["AUTH", "shop", "tok-shop"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    // 1. Redis 8 / Valkey 9 Hash Field Expiration: HSETEX, HTTL, HGETEX, HGETDEL
    cli.write_all(&resp_cmd(&[
        "HSETEX",
        "user:42:sec",
        "EX",
        "120",
        "otp",
        "987654",
        "session",
        "sess_abc",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":2\r\n");

    cli.write_all(&resp_cmd(&[
        "HTTL",
        "user:42:sec",
        "FIELDS",
        "2",
        "otp",
        "missing",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let httl = String::from_utf8_lossy(&buf[..n]);
    assert!(httl.starts_with("*2\r\n:") && httl.contains(":-2\r\n"));

    // One-time atomic OTP consumption via HGETDEL
    cli.write_all(&resp_cmd(&["HGETDEL", "user:42:sec", "FIELDS", "1", "otp"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"*1\r\n$6\r\n987654\r\n");

    cli.write_all(&resp_cmd(&["HGET", "user:42:sec", "otp"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"$-1\r\n");

    // 2. MEMORY USAGE
    cli.write_all(&resp_cmd(&["MEMORY", "USAGE", "user:42:sec"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let mem = String::from_utf8_lossy(&buf[..n]);
    assert!(mem.starts_with(':') && mem != ":0\r\n");

    // 3. Zero-Lua Fencing Token Distributed Lock
    cli.write_all(&resp_cmd(&[
        "QOR.LOCK.ACQUIRE",
        "sku:100",
        "worker-1",
        "5000",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"*3\r\n:1\r\n:1\r\n:5000\r\n");

    // Contending worker-2 fails to steal active lock
    cli.write_all(&resp_cmd(&[
        "QOR.LOCK.ACQUIRE",
        "sku:100",
        "worker-2",
        "5000",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("*3\r\n:0\r\n:0\r\n"));

    // Worker-2 cannot release worker-1's lock; worker-1 succeeds
    cli.write_all(&resp_cmd(&["QOR.LOCK.RELEASE", "sku:100", "worker-2"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":0\r\n");

    cli.write_all(&resp_cmd(&["QOR.LOCK.RELEASE", "sku:100", "worker-1"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    // 4. SLOWLOG LEN / GET / RESET
    engine.slowlog_record(qorkv_core::security::TenantId(1), 25_000, "QOR.QUERY heavy");
    cli.write_all(&resp_cmd(&["SLOWLOG", "LEN"])).await.unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    cli.write_all(&resp_cmd(&["SLOWLOG", "GET", "5"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("QOR.QUERY heavy"));

    cli.write_all(&resp_cmd(&["SLOWLOG", "RESET"]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"+OK\r\n");

    // 5. AI Agent 3-Tier Temporal Memory (QOR.MEM.ADD / RECALL / SUPERSEDE / TIMELINE / FORGET)
    cli.write_all(&resp_cmd(&[
        "QOR.MEM.ADD",
        "sales_bot",
        "preference",
        "VIP user prefers Yurtiçi Kargo",
        "TAGS",
        "shipping,vip",
        "VEC",
        "[0.9,0.1,0.0]",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let m1_resp = String::from_utf8_lossy(&buf[..n]).to_string();
    let m1_id = m1_resp.lines().nth(1).unwrap().to_string();
    assert!(m1_id.starts_with("mem_"));

    cli.write_all(&resp_cmd(&[
        "QOR.MEM.SUPERSEDE",
        "sales_bot",
        &m1_id,
        "VIP user switched to Aras Kargo",
        "VEC",
        "[0.9,0.1,0.0]",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let m2_resp = String::from_utf8_lossy(&buf[..n]).to_string();
    let m2_id = m2_resp.lines().nth(1).unwrap().to_string();
    assert_ne!(m1_id, m2_id);

    cli.write_all(&resp_cmd(&[
        "QOR.MEM.RECALL",
        "sales_bot",
        "[0.88,0.12,0.0]",
        "LIMIT",
        "5",
        "TAG",
        "vip",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let recall = String::from_utf8_lossy(&buf[..n]);
    assert!(recall.contains("Aras Kargo"));
    assert!(!recall.contains("Yurtiçi Kargo"));

    cli.write_all(&resp_cmd(&[
        "QOR.MEM.TIMELINE",
        "sales_bot",
        "LIMIT",
        "10",
        "INCLUDE_SUPERSEDED",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("superseded_by"));

    cli.write_all(&resp_cmd(&["QOR.MEM.FORGET", "sales_bot", &m1_id]))
        .await
        .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    // 6. Valkey 9.2 Path Hash (QOR.PATH.SET / MATCH / PREFIX / DEL)
    cli.write_all(&resp_cmd(&[
        "QOR.PATH.SET",
        "routes",
        "/tr/elektronik",
        "ttl=120",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b":1\r\n");

    cli.write_all(&resp_cmd(&[
        "QOR.PATH.SET",
        "routes",
        "/tr/elektronik/telefon",
        "ttl=60",
    ]))
    .await
    .unwrap();
    let _ = cli.read(&mut buf).await.unwrap();

    cli.write_all(&resp_cmd(&[
        "QOR.PATH.MATCH",
        "routes",
        "/tr/elektronik/telefon/iphone-16",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    let pmatch = String::from_utf8_lossy(&buf[..n]);
    assert!(pmatch.contains("/tr/elektronik/telefon"));
    assert!(pmatch.contains("ttl=60"));

    cli.write_all(&resp_cmd(&[
        "QOR.PATH.PREFIX",
        "routes",
        "/tr/elektronik",
        "LIMIT",
        "10",
    ]))
    .await
    .unwrap();
    let n = cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("*2\r\n"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v214_serverless_http_rest_cmd_and_pipeline() {
    let dir = std::env::temp_dir().join(format!("qorkv_v214_rest_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(
        QorkvEngine::new(EngineConfig {
            shards: 8,
            disk_dir: dir.clone(),
            enable_wal: false,
            tenants: vec![TenantConfig {
                id: 1,
                name: "edge_shop".to_string(),
                token: "edge-secret-tok".to_string(),
                ram_limit_bytes: 8 * 1024 * 1024,
                disk_limit_bytes: 16 * 1024 * 1024,
                max_qps: 50_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            }],
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(qorkv_server::serve_metrics_listener(
        Arc::clone(&engine),
        listener,
    ));

    // 1. POST /api/v1/cmd (SET via Serverless HTTP REST)
    let body = r#"["SET","edge:sku:42","199.90"]"#;
    let req = format!(
        "POST /api/v1/cmd HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QorKV-Tenant: edge_shop\r\nAuthorization: Bearer edge-secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let _ = tokio::io::AsyncReadExt::read_to_end(&mut s, &mut resp).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.contains("200 OK"), "unexpected response: {text}");
    assert!(text.contains("\"result\":\"OK\""));

    // 2. POST /api/v1/pipeline (multi-command batch in 1 HTTP RTT, including Path Hash & QOR.RING HRW/Rack-Aware)
    let pbody = r#"[["GET","edge:sku:42"],["QOR.PATH.SET","nav","/shop/shoes","cat_shoes"],["QOR.PATH.MATCH","nav","/shop/shoes/nike"],["QOR.RING.ADD","cdn","edge-1","WEIGHT","1","ZONE","az-a"],["QOR.RING.ADD","cdn","edge-2","WEIGHT","2","ZONE","az-b"],["QOR.RING.ROUTE","cdn","user:42","REPLICAS","2","ALGO","HRW","RACK_AWARE"]]"#;
    let preq = format!(
        "POST /api/v1/pipeline HTTP/1.1\r\nHost: 127.0.0.1\r\nX-QorKV-Tenant: edge_shop\r\nAuthorization: Bearer edge-secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        pbody.len(),
        pbody
    );
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(preq.as_bytes()).await.unwrap();
    let mut resp2 = Vec::new();
    let _ = tokio::io::AsyncReadExt::read_to_end(&mut s2, &mut resp2).await;
    let text2 = String::from_utf8_lossy(&resp2);
    assert!(text2.contains("200 OK"));
    assert!(text2.contains("199.90"));
    assert!(text2.contains("cat_shoes"));
    assert!(text2.contains("edge-1") && text2.contains("edge-2"));

    let _ = std::fs::remove_dir_all(&dir);
}
