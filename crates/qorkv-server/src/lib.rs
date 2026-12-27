#![forbid(unsafe_code)]

pub mod dynamic_routes;
pub mod mysql_proxy;
pub mod pg_proxy;
pub mod pubsub;
pub mod replication_client;
pub mod security_guard;
pub mod singleflight;
pub mod studio;
pub mod tls;
pub mod webhook_sink;

use bytes::BytesMut;
use pubsub::PubSubBroker;
use qorkv_core::engine::QorkvEngine;
use qorkv_core::security::{AuthPrincipal, Permission};
use qorkv_proto::binary::{self, BinaryRequest, BinaryResponse};
use qorkv_proto::resp;
use qorkv_proto::{Command, Reply, DEFAULT_MAX_FRAME_BYTES};
use security_guard::{IpAuthGuard, DEFAULT_MAX_CONNECTIONS, IDLE_TIMEOUT_SECS};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
const MAX_MULTI_QUEUE_BYTES: usize = 8 * 1024 * 1024;
const PIPELINE_FLUSH_THRESHOLD: usize = 1024 * 1024;

pub async fn serve_metrics_listener(engine: Arc<QorkvEngine>, listener: TcpListener) {
    serve_metrics_listener_with_guard(engine, listener, Arc::new(IpAuthGuard::default())).await;
}

pub async fn serve_metrics_listener_with_guard(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    guard: Arc<IpAuthGuard>,
) {
    serve_metrics_listener_with_mysql_metrics(
        engine,
        listener,
        guard,
        Arc::new(mysql_proxy::metrics::MysqlProxyMetricsRegistry::default()),
    )
    .await;
}

pub async fn serve_metrics_listener_with_mysql_metrics(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    guard: Arc<IpAuthGuard>,
    mysql_metrics: Arc<mysql_proxy::metrics::MysqlProxyMetricsRegistry>,
) {
    serve_metrics_listener_with_proxy_metrics(
        engine,
        listener,
        guard,
        mysql_metrics,
        Arc::new(pg_proxy::metrics::PgProxyMetricsRegistry::default()),
    )
    .await;
}

pub async fn serve_metrics_listener_with_proxy_metrics(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    guard: Arc<IpAuthGuard>,
    mysql_metrics: Arc<mysql_proxy::metrics::MysqlProxyMetricsRegistry>,
    pg_metrics: Arc<pg_proxy::metrics::PgProxyMetricsRegistry>,
) {
    serve_metrics_listener_full(
        engine,
        listener,
        guard,
        mysql_metrics,
        pg_metrics,
        Arc::new(dynamic_routes::DynamicRouteRegistry::default()),
    )
    .await;
}

pub async fn serve_metrics_listener_full(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    guard: Arc<IpAuthGuard>,
    mysql_metrics: Arc<mysql_proxy::metrics::MysqlProxyMetricsRegistry>,
    pg_metrics: Arc<pg_proxy::metrics::PgProxyMetricsRegistry>,
    route_registry: Arc<dynamic_routes::DynamicRouteRegistry>,
) {
    let sem = Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS));
    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let eng = Arc::clone(&engine);
        let g = Arc::clone(&guard);
        let mm = Arc::clone(&mysql_metrics);
        let pm = Arc::clone(&pg_metrics);
        let rr = Arc::clone(&route_registry);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = studio::handle_http_connection(eng, g, mm, pm, rr, addr.ip(), stream).await;
        });
    }
}

pub async fn serve_resp_listener(engine: Arc<QorkvEngine>, listener: TcpListener) {
    serve_resp_listener_with_tls_and_guard(
        engine,
        listener,
        None,
        Arc::new(IpAuthGuard::default()),
    )
    .await;
}

/// Zero-TCP Unix Domain Socket RESP2/3 listener for local Linux/macOS/FreeBSD IPC.
#[cfg(unix)]
pub async fn serve_unix_resp_listener(
    engine: Arc<QorkvEngine>,
    listener: tokio::net::UnixListener,
    guard: Arc<IpAuthGuard>,
) {
    serve_unix_resp_listener_with_broker(engine, listener, guard, Arc::new(PubSubBroker::new()))
        .await;
}

#[cfg(unix)]
pub async fn serve_unix_resp_listener_with_broker(
    engine: Arc<QorkvEngine>,
    listener: tokio::net::UnixListener,
    guard: Arc<IpAuthGuard>,
    broker: Arc<PubSubBroker>,
) {
    let sem = Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS));
    let local_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let eng = Arc::clone(&engine);
        let g = Arc::clone(&guard);
        let b = Arc::clone(&broker);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_resp_client(eng, g, b, local_ip, stream).await;
        });
    }
}

pub async fn serve_resp_listener_with_tls(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
) {
    serve_resp_listener_with_tls_and_guard(engine, listener, tls, Arc::new(IpAuthGuard::default()))
        .await;
}

pub async fn serve_resp_listener_with_tls_and_guard(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    guard: Arc<IpAuthGuard>,
) {
    serve_resp_listener_with_broker(engine, listener, tls, guard, Arc::new(PubSubBroker::new()))
        .await;
}

pub async fn serve_resp_listener_with_broker(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    guard: Arc<IpAuthGuard>,
    broker: Arc<PubSubBroker>,
) {
    let sem = Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS));
    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let eng = Arc::clone(&engine);
        let g = Arc::clone(&guard);
        let b = Arc::clone(&broker);
        let acceptor = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(acc) = acceptor {
                if let Ok(Ok(tls_stream)) =
                    timeout(Duration::from_secs(10), acc.accept(stream)).await
                {
                    let _ = handle_resp_client(eng, g, b, addr.ip(), tls_stream).await;
                }
            } else {
                let _ = handle_resp_client(eng, g, b, addr.ip(), stream).await;
            }
        });
    }
}

pub async fn serve_binary_listener(engine: Arc<QorkvEngine>, listener: TcpListener) {
    serve_binary_listener_with_tls_and_guard(
        engine,
        listener,
        None,
        Arc::new(IpAuthGuard::default()),
    )
    .await;
}

pub async fn serve_binary_listener_with_tls(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
) {
    serve_binary_listener_with_tls_and_guard(
        engine,
        listener,
        tls,
        Arc::new(IpAuthGuard::default()),
    )
    .await;
}

pub async fn serve_binary_listener_with_tls_and_guard(
    engine: Arc<QorkvEngine>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    guard: Arc<IpAuthGuard>,
) {
    let sem = Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS));
    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let eng = Arc::clone(&engine);
        let g = Arc::clone(&guard);
        let acceptor = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(acc) = acceptor {
                if let Ok(Ok(tls_stream)) =
                    timeout(Duration::from_secs(10), acc.accept(stream)).await
                {
                    let _ = handle_binary_client(eng, g, addr.ip(), tls_stream).await;
                }
            } else {
                let _ = handle_binary_client(eng, g, addr.ip(), stream).await;
            }
        });
    }
}

async fn handle_resp_client<S>(
    engine: Arc<QorkvEngine>,
    guard: Arc<IpAuthGuard>,
    broker: Arc<PubSubBroker>,
    peer_ip: IpAddr,
    mut stream: S,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = BytesMut::with_capacity(65_536);
    let mut write_buf = BytesMut::with_capacity(65_536);
    let mut authed: Option<AuthPrincipal> = engine.default_fast_single_principal();
    let mut tx_queue: Option<(Vec<Command>, usize)> = None;

    loop {
        let n = match timeout(
            Duration::from_secs(IDLE_TIMEOUT_SECS),
            stream.read_buf(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            _ => break,
        };
        if n == 0 {
            break;
        }

        let mut close_after_flush = false;
        loop {
            match resp::try_parse_command(&mut buf, DEFAULT_MAX_FRAME_BYTES) {
                Ok(Some(cmd)) => {
                    // Handle SUBSCRIBE entering streaming Pub/Sub mode
                    if let Command::Subscribe { channels } = cmd {
                        if !write_buf.is_empty() {
                            stream.write_all(&write_buf).await?;
                            write_buf.clear();
                        }
                        let Some(principal) = authed.as_ref() else {
                            resp::encode_reply_bytes(
                                &Reply::Error("NOAUTH Authentication required".to_string()),
                                &mut write_buf,
                            );
                            continue;
                        };
                        if !principal.can_run(Permission::Read) {
                            resp::encode_reply_bytes(
                                &Reply::Error("NOPERM cannot subscribe".to_string()),
                                &mut write_buf,
                            );
                            continue;
                        }
                        let tid = principal.tenant;
                        let first_ch = channels.first().cloned().unwrap_or_default();
                        let mut rx = broker.subscribe(tid, &first_ch);
                        let ack = Reply::Array(vec![
                            Reply::Bulk(b"subscribe".to_vec()),
                            Reply::Bulk(first_ch.into_bytes()),
                            Reply::Integer(1),
                        ]);
                        stream.write_all(&resp::encode_reply(&ack)).await?;

                        // Stream tenant-isolated pub/sub messages until client disconnects or idle timeout
                        loop {
                            tokio::select! {
                                msg = rx.recv() => {
                                    match msg {
                                        Ok(m) => {
                                            let push = Reply::Array(vec![
                                                Reply::Bulk(b"message".to_vec()),
                                                Reply::Bulk(m.channel.into_bytes()),
                                                Reply::Bulk(m.payload),
                                            ]);
                                            if stream.write_all(&resp::encode_reply(&push)).await.is_err() {
                                                return Ok(());
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                read_res = timeout(Duration::from_secs(IDLE_TIMEOUT_SECS), stream.read_buf(&mut buf)) => {
                                    match read_res {
                                        Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return Ok(()),
                                        Ok(Ok(_)) => {
                                            if let Ok(Some(Command::Unsubscribe { .. })) = resp::try_parse_command(&mut buf, DEFAULT_MAX_FRAME_BYTES) {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    // Handle MULTI / EXEC / DISCARD transaction buffering
                    let reply = match cmd {
                        Command::Multi => {
                            if authed.is_none() {
                                Reply::Error("NOAUTH Authentication required".to_string())
                            } else {
                                tx_queue = Some((Vec::new(), 0));
                                Reply::Simple("OK".to_string())
                            }
                        }
                        Command::Discard => {
                            tx_queue = None;
                            Reply::Simple("OK".to_string())
                        }
                        Command::Exec => match tx_queue.take() {
                            None => Reply::Error("ERR EXEC without MULTI".to_string()),
                            Some((queued, _)) => {
                                let mut results = Vec::with_capacity(queued.len());
                                let mut total_bytes = 0usize;
                                for c in queued {
                                    let r = execute_command_with_broker(
                                        &engine,
                                        Some(&broker),
                                        &mut authed,
                                        c,
                                    );
                                    let r_bytes = approx_reply_bytes(&r);
                                    if total_bytes.saturating_add(r_bytes) > MAX_REPLY_BYTES {
                                        results.push(Reply::Error(
                                            "ERR EXEC reply exceeds 16 MiB safety limit"
                                                .to_string(),
                                        ));
                                    } else {
                                        total_bytes = total_bytes.saturating_add(r_bytes);
                                        results.push(r);
                                    }
                                }
                                Reply::Array(results)
                            }
                        },
                        other if tx_queue.is_some() => {
                            if matches!(other, Command::Auth { .. }) {
                                Reply::Error("ERR AUTH is not allowed inside MULTI".to_string())
                            } else if let Some((q, bytes)) = tx_queue.as_mut() {
                                let cmd_bytes = approx_cmd_bytes(&other);
                                if q.len() >= 1024
                                    || bytes.saturating_add(cmd_bytes) > MAX_MULTI_QUEUE_BYTES
                                {
                                    Reply::Error(
                                        "ERR MULTI transaction queue limit exceeded".to_string(),
                                    )
                                } else {
                                    *bytes = bytes.saturating_add(cmd_bytes);
                                    q.push(other);
                                    Reply::Simple("QUEUED".to_string())
                                }
                            } else {
                                Reply::Error("ERR transaction state error".to_string())
                            }
                        }
                        Command::Auth { tenant, token } => {
                            if guard.is_locked(peer_ip) {
                                Reply::Error(
                                    "LOCKED too many failed authentication attempts".to_string(),
                                )
                            } else {
                                match engine
                                    .auth()
                                    .authenticate_principal(tenant.as_deref(), &token)
                                {
                                    Ok(principal) => {
                                        guard.record_success(peer_ip);
                                        engine.audit_record(
                                            principal.tenant.0,
                                            &principal.username,
                                            "AUTH",
                                            "OK",
                                        );
                                        authed = Some(principal);
                                        Reply::Simple("OK".to_string())
                                    }
                                    Err(e) => {
                                        guard.record_failure(peer_ip);
                                        engine.audit_record(
                                            0,
                                            tenant.as_deref().unwrap_or("unknown"),
                                            "AUTH",
                                            "WRONGPASS",
                                        );
                                        Reply::Error(format!("WRONGPASS {e}"))
                                    }
                                }
                            }
                        }
                        Command::Get { key } if tx_queue.is_none() => {
                            if let Some(principal) = authed.as_ref() {
                                if let Some(err) = check_rbac(principal, Permission::Read, &[&key])
                                {
                                    err
                                } else {
                                    // Zero-copy direct-to-RESP-buffer GET (0 heap allocs on inline/raw hits)
                                    match engine.get_with(principal.tenant, &key, |slice| {
                                        use bytes::BufMut;
                                        write_buf.put_u8(b'$');
                                        let mut n = slice.len();
                                        let mut digits = [0u8; 20];
                                        let mut pos = digits.len();
                                        loop {
                                            pos -= 1;
                                            digits[pos] = b'0' + (n % 10) as u8;
                                            n /= 10;
                                            if n == 0 {
                                                break;
                                            }
                                        }
                                        write_buf.extend_from_slice(&digits[pos..]);
                                        write_buf.extend_from_slice(b"\r\n");
                                        write_buf.extend_from_slice(slice);
                                        write_buf.extend_from_slice(b"\r\n");
                                    }) {
                                        Ok(Some(())) => {
                                            if write_buf.len() >= PIPELINE_FLUSH_THRESHOLD {
                                                stream.write_all(&write_buf).await?;
                                                write_buf.clear();
                                            }
                                            continue;
                                        }
                                        Ok(None) => {
                                            write_buf.extend_from_slice(b"$-1\r\n");
                                            if write_buf.len() >= PIPELINE_FLUSH_THRESHOLD {
                                                stream.write_all(&write_buf).await?;
                                                write_buf.clear();
                                            }
                                            continue;
                                        }
                                        Err(e) => Reply::Error(format!("ERR {e}")),
                                    }
                                }
                            } else {
                                Reply::Error("NOAUTH Authentication required".to_string())
                            }
                        }
                        other => {
                            execute_command_with_broker(&engine, Some(&broker), &mut authed, other)
                        }
                    };
                    // Accumulate pipelined replies into reusable write_buf; flush early if > 1 MiB
                    resp::encode_reply_bytes(&reply, &mut write_buf);
                    if write_buf.len() >= PIPELINE_FLUSH_THRESHOLD {
                        stream.write_all(&write_buf).await?;
                        write_buf.clear();
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    resp::encode_reply_bytes(&Reply::Error(format!("ERR {e}")), &mut write_buf);
                    close_after_flush = true;
                    break;
                }
            }
        }

        // Single batched write syscall for all commands parsed in this read
        if !write_buf.is_empty() {
            stream.write_all(&write_buf).await?;
            write_buf.clear();
            if write_buf.capacity() > 64 * 1024 {
                write_buf = BytesMut::with_capacity(8192);
            }
        }
        if buf.is_empty() && buf.capacity() > 64 * 1024 {
            buf = BytesMut::with_capacity(8192);
        }
        if close_after_flush {
            return Ok(());
        }
    }

    Ok(())
}

async fn handle_binary_client<S>(
    engine: Arc<QorkvEngine>,
    guard: Arc<IpAuthGuard>,
    peer_ip: IpAddr,
    mut stream: S,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = BytesMut::with_capacity(65_536);
    let mut write_buf = BytesMut::with_capacity(65_536);
    let mut authed: Option<AuthPrincipal> = engine.default_fast_single_principal();

    loop {
        let n = match timeout(
            Duration::from_secs(IDLE_TIMEOUT_SECS),
            stream.read_buf(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            _ => break,
        };
        if n == 0 {
            break;
        }

        let mut close_after_flush = false;
        loop {
            match binary::try_decode_request(&mut buf, DEFAULT_MAX_FRAME_BYTES) {
                Ok(Some(req)) => {
                    let resp = {
                        let is_auth_attempt = req.op.eq_ignore_ascii_case("AUTH")
                            || req.token.is_some()
                            || authed.is_none();
                        if is_auth_attempt && guard.is_locked(peer_ip) {
                            BinaryResponse {
                                ok: false,
                                value: None,
                                int_value: None,
                                error: Some(
                                    "LOCKED too many failed authentication attempts".to_string(),
                                ),
                            }
                        } else {
                            let (r, auth_failed) = execute_binary(&engine, &mut authed, req);
                            if auth_failed {
                                guard.record_failure(peer_ip);
                            }
                            r
                        }
                    };
                    if let Ok(encoded) = binary::encode_response(&resp) {
                        write_buf.extend_from_slice(&encoded);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let err_resp = BinaryResponse {
                        ok: false,
                        value: None,
                        int_value: None,
                        error: Some(e.to_string()),
                    };
                    if let Ok(encoded) = binary::encode_response(&err_resp) {
                        write_buf.extend_from_slice(&encoded);
                    }
                    close_after_flush = true;
                    break;
                }
            }
        }

        if !write_buf.is_empty() {
            stream.write_all(&write_buf).await?;
            write_buf.clear();
        }
        if close_after_flush {
            return Ok(());
        }
    }

    Ok(())
}

fn check_rbac(principal: &AuthPrincipal, perm: Permission, keys: &[&str]) -> Option<Reply> {
    if !principal.can_run(perm) {
        return Some(Reply::Error(format!(
            "NOPERM role {:?} cannot perform {:?} operation",
            principal.role, perm
        )));
    }
    for k in keys {
        if !principal.can_access_key(k) {
            return Some(Reply::Error(format!(
                "NOPERM user '{}' is not allowed to access key '{}'",
                principal.username, k
            )));
        }
    }
    None
}

pub(crate) fn execute_command(
    engine: &QorkvEngine,
    authed: &mut Option<AuthPrincipal>,
    cmd: Command,
) -> Reply {
    execute_command_with_broker(engine, None, authed, cmd)
}

pub(crate) fn execute_command_with_broker(
    engine: &QorkvEngine,
    broker: Option<&PubSubBroker>,
    authed: &mut Option<AuthPrincipal>,
    cmd: Command,
) -> Reply {
    match cmd {
        Command::Ping(msg) => Reply::Simple(msg.unwrap_or_else(|| "PONG".to_string())),
        Command::Hello { proto_ver } => Reply::Array(vec![
            Reply::Bulk(b"server".to_vec()),
            Reply::Bulk(b"qorkv".to_vec()),
            Reply::Bulk(b"version".to_vec()),
            Reply::Bulk(env!("CARGO_PKG_VERSION").as_bytes().to_vec()),
            Reply::Bulk(b"proto".to_vec()),
            Reply::Integer(i64::from(proto_ver)),
            Reply::Bulk(b"mode".to_vec()),
            Reply::Bulk(b"hybrid".to_vec()),
            Reply::Bulk(b"role".to_vec()),
            Reply::Bulk(if engine.is_read_only() {
                b"replica".to_vec()
            } else {
                b"primary".to_vec()
            }),
        ]),
        Command::Auth { tenant, token } => {
            match engine
                .auth()
                .authenticate_principal(tenant.as_deref(), &token)
            {
                Ok(principal) => {
                    *authed = Some(principal);
                    Reply::Simple("OK".to_string())
                }
                Err(e) => Reply::Error(format!("WRONGPASS {e}")),
            }
        }
        other => {
            let Some(principal) = authed.as_ref() else {
                return Reply::Error("NOAUTH Authentication required".to_string());
            };
            let tid = principal.tenant;
            match other {
                Command::Get { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.get(tid, &key) {
                        Ok(Some(v)) => Reply::Bulk(v),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Set {
                    key,
                    value,
                    ttl_ms,
                    nx,
                } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.set(tid, &key, &value, ttl_ms, nx) {
                        Ok(true) => Reply::Simple("OK".to_string()),
                        Ok(false) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Del { keys } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
                    if let Some(err) = check_rbac(principal, Permission::Write, &key_refs) {
                        return err;
                    }
                    match engine.del(tid, &keys) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Exists { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.exists(tid, &key) {
                        Ok(b) => Reply::Integer(if b { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Expire { key, ttl_ms } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.expire(tid, &key, ttl_ms) {
                        Ok(b) => Reply::Integer(if b { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Ttl { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.ttl_seconds(tid, &key) {
                        Ok(t) => Reply::Integer(t),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Incr { key, by } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.incr(tid, &key, by) {
                        Ok(n) => Reply::Integer(n),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::MGet { keys } => {
                    if keys.len() > 1000 {
                        return Reply::Error(
                            "ERR MGET supports at most 1000 keys per call".to_string(),
                        );
                    }
                    let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();
                    if let Some(err) = check_rbac(principal, Permission::Read, &key_refs) {
                        return err;
                    }
                    let mut total = 0usize;
                    let mut out = Vec::with_capacity(keys.len());
                    for k in &keys {
                        match engine.get(tid, k) {
                            Ok(Some(v)) => {
                                total = total.saturating_add(v.len());
                                if total > MAX_REPLY_BYTES {
                                    return Reply::Error(
                                        "ERR MGET reply exceeds 16 MiB safety limit".to_string(),
                                    );
                                }
                                out.push(Reply::Bulk(v));
                            }
                            Ok(None) => out.push(Reply::Nil),
                            Err(e) => return Reply::Error(format!("ERR {e}")),
                        }
                    }
                    Reply::Array(out)
                }
                Command::HGet { key, field } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.hget(tid, &key, &field) {
                        Ok(Some(v)) => Reply::Bulk(v),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HSet { key, field, value } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.hset(tid, &key, &field, &value) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HGetAll { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.hgetall(tid, &key) {
                        Ok(pairs) => {
                            let mut arr = Vec::with_capacity(pairs.len() * 2);
                            for (k, v) in pairs {
                                arr.push(Reply::Bulk(k.into_bytes()));
                                arr.push(Reply::Bulk(v));
                            }
                            Reply::Array(arr)
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HIncrBy { key, field, by } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.hincrby(tid, &key, &field, by) {
                        Ok(n) => Reply::Integer(n),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ZAdd { key, score, member } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.zadd(tid, &key, score, &member) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ZRange { key, start, stop } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.zrange(tid, &key, start, stop) {
                        Ok(items) => Reply::Array(
                            items
                                .into_iter()
                                .map(|(m, _)| Reply::Bulk(m.into_bytes()))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ZScore { key, member } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.zscore(tid, &key, &member) {
                        Ok(Some(s)) => Reply::Bulk(s.to_string().into_bytes()),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ZRem { key, member } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.zrem(tid, &key, &member) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::BfAdd { key, item } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.bf_add(tid, &key, &item) {
                        Ok(b) => Reply::Integer(if b { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::BfExists { key, item } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.bf_exists(tid, &key, &item) {
                        Ok(b) => Reply::Integer(if b { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorEpochBump { scope } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[]) {
                        return err;
                    }
                    match engine.epoch_bump(tid, &scope) {
                        Ok(v) => Reply::Integer(v),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorIdempotent { key, value, ttl_ms } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.idempotent_claim(tid, &key, &value, ttl_ms) {
                        Ok((claimed, val)) => Reply::Array(vec![
                            Reply::Integer(if claimed { 1 } else { 0 }),
                            Reply::Bulk(val),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorCompact => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        engine.audit_record(tid.0, &principal.username, "QOR.COMPACT", "NOPERM");
                        return err;
                    }
                    match engine.compact_tenant_disk(tid) {
                        Ok((live, bytes)) => {
                            engine.audit_record(tid.0, &principal.username, "QOR.COMPACT", "OK");
                            Reply::Array(vec![
                                Reply::Integer(live as i64),
                                Reply::Integer(bytes as i64),
                            ])
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorRekey { new_key_hex } => {
                    if let Some(err) = check_rbac(principal, Permission::Admin, &[]) {
                        engine.audit_record(tid.0, &principal.username, "QOR.REKEY", "NOPERM");
                        return err;
                    }
                    match engine.rekey_tenant(tid, &new_key_hex) {
                        Ok((rekeyed, bytes)) => {
                            engine.audit_record(tid.0, &principal.username, "QOR.REKEY", "OK");
                            Reply::Array(vec![
                                Reply::Integer(rekeyed as i64),
                                Reply::Integer(bytes as i64),
                            ])
                        }
                        Err(e) => {
                            engine.audit_record(tid.0, &principal.username, "QOR.REKEY", "ERR");
                            Reply::Error(format!("ERR {e}"))
                        }
                    }
                }
                Command::QorSweep => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        engine.audit_record(tid.0, &principal.username, "QOR.SWEEP", "NOPERM");
                        return err;
                    }
                    match engine.sweep_expired_buckets(tid) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorSave => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        engine.audit_record(tid.0, &principal.username, "QOR.SAVE", "NOPERM");
                        return err;
                    }
                    match engine.save_snapshot() {
                        Ok((keys, bytes)) => {
                            engine.audit_record(tid.0, &principal.username, "QOR.SAVE", "OK");
                            Reply::Array(vec![
                                Reply::Integer(keys as i64),
                                Reply::Integer(bytes as i64),
                            ])
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorReplPull {
                    offset,
                    limit,
                    compress_lz4,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        engine.audit_record(tid.0, &principal.username, "QOR.REPL.PULL", "NOPERM");
                        return err;
                    }
                    let (mut new_offset, events) = engine.repl_pull_for_tenant(tid, offset, limit);
                    if compress_lz4 {
                        let mut raw_batch = Vec::new();
                        let mut count = 0u32;
                        for ev in events {
                            if let Ok(encoded) = rmp_serde::to_vec(&ev) {
                                if raw_batch.len().saturating_add(encoded.len() + 4)
                                    > 8 * 1024 * 1024
                                {
                                    break;
                                }
                                raw_batch.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
                                raw_batch.extend_from_slice(&encoded);
                                new_offset = ev.seq;
                                count = count.saturating_add(1);
                            }
                        }
                        let compressed = lz4_flex::compress_prepend_size(&raw_batch);
                        return Reply::Array(vec![
                            Reply::Integer(new_offset as i64),
                            Reply::Bulk(b"LZ4".to_vec()),
                            Reply::Integer(count as i64),
                            Reply::Bulk(compressed),
                        ]);
                    }
                    let mut out = Vec::with_capacity(events.len() + 1);
                    out.push(Reply::Integer(new_offset as i64));
                    let mut total_bytes = 0usize;
                    for ev in events {
                        if let Ok(encoded) = rmp_serde::to_vec(&ev) {
                            if total_bytes.saturating_add(encoded.len()) > 8 * 1024 * 1024 {
                                break;
                            }
                            total_bytes = total_bytes.saturating_add(encoded.len());
                            new_offset = ev.seq;
                            out.push(Reply::Bulk(encoded));
                        }
                    }
                    out[0] = Reply::Integer(new_offset as i64);
                    Reply::Array(out)
                }
                Command::QorReplInfo => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    Reply::Bulk(engine.repl_info().into_bytes())
                }
                Command::QorDocPut {
                    collection,
                    id,
                    json,
                } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&collection]) {
                        return err;
                    }
                    match engine.doc_put(tid, &collection, &id, &json) {
                        Ok(is_new) => Reply::Integer(if is_new { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorDocDel { collection, id } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&collection]) {
                        return err;
                    }
                    match engine.doc_del(tid, &collection, &id) {
                        Ok(deleted) => Reply::Integer(if deleted { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorIndexCreate { collection, field } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&collection]) {
                        return err;
                    }
                    match engine.index_create(tid, &collection, &field) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQuery { sql } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    if !principal.allowed_prefixes.is_empty() {
                        let target_col = extract_sql_from_collection(&sql).unwrap_or("");
                        if target_col.is_empty() || !principal.can_access_key(target_col) {
                            return Reply::Error(format!(
                                "NOPERM user '{}' is not permitted to query collection '{}'",
                                principal.username, target_col
                            ));
                        }
                    }
                    match engine.doc_query(tid, &sql) {
                        Ok(json_bytes) => Reply::Bulk(json_bytes),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorRateLimit {
                    key,
                    limit,
                    window_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.rate_limit(tid, &key, limit, window_ms) {
                        Ok((allowed, remaining, reset_ms)) => Reply::Array(vec![
                            Reply::Integer(if allowed { 1 } else { 0 }),
                            Reply::Integer(remaining as i64),
                            Reply::Integer(reset_ms as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::VecSet {
                    index,
                    id,
                    vector,
                    meta,
                } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&index]) {
                        return err;
                    }
                    match engine.vec_set(tid, &index, &id, &vector, meta.as_deref()) {
                        Ok(is_new) => Reply::Integer(if is_new { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::VecDel { index, id } => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&index]) {
                        return err;
                    }
                    match engine.vec_del(tid, &index, &id) {
                        Ok(deleted) => Reply::Integer(if deleted { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::VecSearch {
                    index,
                    vector,
                    top_k,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    match engine.vec_search(tid, &index, &vector, top_k) {
                        Ok(json_bytes) => Reply::Bulk(json_bytes),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::VecInfo { index } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    match engine.vec_info(tid, &index) {
                        Ok((count, dim)) => Reply::Array(vec![
                            Reply::Integer(count as i64),
                            Reply::Integer(dim as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueWpush {
                    pool,
                    worker_lane,
                    payload,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&pool]) {
                        return err;
                    }
                    match engine.queue_wpush(tid, &pool, &worker_lane, payload) {
                        Ok(id) => Reply::Integer(id as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueSteal {
                    pool,
                    worker_lane,
                    visibility_timeout_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&pool]) {
                        return err;
                    }
                    match engine.queue_steal(tid, &pool, &worker_lane, visibility_timeout_ms) {
                        Ok(Some(out)) => Reply::Array(vec![
                            Reply::Integer(out.job.id as i64),
                            Reply::Bulk(out.job.payload),
                            Reply::Simple(if out.stolen { "STOLEN" } else { "LOCAL" }.to_string()),
                            Reply::Bulk(out.source_lane.into_bytes()),
                        ]),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueWack { pool, job_id } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&pool]) {
                        return err;
                    }
                    match engine.queue_wack(tid, &pool, job_id) {
                        Ok(ok) => Reply::Integer(if ok { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueWstats { pool } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&pool]) {
                        return err;
                    }
                    match engine.queue_wstats(tid, &pool) {
                        Ok(json) => Reply::Bulk(json.into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueuePush {
                    queue,
                    payload,
                    delay_ms,
                    max_retries,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&queue]) {
                        return err;
                    }
                    match engine.queue_push(tid, &queue, payload, delay_ms, max_retries) {
                        Ok(id) => Reply::Integer(id as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueuePop {
                    queue,
                    visibility_timeout_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&queue]) {
                        return err;
                    }
                    match engine.queue_pop(tid, &queue, visibility_timeout_ms) {
                        Ok(Some(job)) => Reply::Array(vec![
                            Reply::Integer(job.id as i64),
                            Reply::Bulk(job.payload),
                            Reply::Integer(job.attempts as i64),
                        ]),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueAck { queue, job_id } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&queue]) {
                        return err;
                    }
                    match engine.queue_ack(tid, &queue, job_id) {
                        Ok(ok) => Reply::Integer(if ok { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueNack { queue, job_id } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&queue]) {
                        return err;
                    }
                    match engine.queue_nack(tid, &queue, job_id) {
                        Ok(Some(state)) => Reply::Simple(state.to_string()),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorQueueInfo { queue } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&queue]) {
                        return err;
                    }
                    match engine.queue_info(tid, &queue) {
                        Ok((ready, delayed, inflight, dlq)) => Reply::Array(vec![
                            Reply::Integer(ready as i64),
                            Reply::Integer(delayed as i64),
                            Reply::Integer(inflight as i64),
                            Reply::Integer(dlq as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFtAdd { index, id, json } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&index]) {
                        return err;
                    }
                    match engine.ft_add(tid, &index, &id, &json) {
                        Ok(()) => Reply::Simple("OK".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFtDel { index, id } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&index]) {
                        return err;
                    }
                    match engine.ft_del(tid, &index, &id) {
                        Ok(deleted) => Reply::Integer(if deleted { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFtSearch {
                    index,
                    query,
                    options,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    let opts = parse_ft_options(&options);
                    match engine.ft_search(tid, &index, &query, &opts) {
                        Ok(json_bytes) => Reply::Bulk(json_bytes),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFtHybrid {
                    index,
                    query,
                    vec_index,
                    vector,
                    options,
                } => {
                    if let Some(err) =
                        check_rbac(principal, Permission::Read, &[&index, &vec_index])
                    {
                        return err;
                    }
                    let opts = parse_ft_options(&options);
                    match engine.ft_hybrid(tid, &index, &query, &vec_index, &vector, &opts) {
                        Ok(json_bytes) => Reply::Bulk(json_bytes),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFtSuggest {
                    index,
                    prefix,
                    limit,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    match engine.ft_suggest(tid, &index, &prefix, limit) {
                        Ok(items) => Reply::Array(
                            items
                                .into_iter()
                                .map(|s| Reply::Bulk(s.into_bytes()))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFtInfo { index } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    match engine.ft_info(tid, &index) {
                        Ok((docs, terms)) => Reply::Array(vec![
                            Reply::Integer(docs as i64),
                            Reply::Integer(terms as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XAdd {
                    stream,
                    id,
                    fields,
                    maxlen,
                    idempotency_key,
                    idempotency_ttl_secs,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    let idemp = idempotency_key.as_deref().map(|k| {
                        (
                            k,
                            idempotency_ttl_secs
                                .unwrap_or(qorkv_core::streams::DEFAULT_IDEMPOTENCY_TTL_SECS),
                        )
                    });
                    match engine.xadd_with_idempotency(tid, &stream, &id, fields, maxlen, idemp) {
                        Ok(new_id) => Reply::Bulk(new_id.into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XLen { stream } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&stream]) {
                        return err;
                    }
                    match engine.xlen(tid, &stream) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XTrim {
                    stream,
                    maxlen,
                    minid,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    let strat = if let Some(cap) = maxlen {
                        Ok(qorkv_core::streams::TrimStrategy::MaxLen(cap))
                    } else if let Some(raw_min) = minid {
                        qorkv_core::streams::StreamId::parse(&raw_min)
                            .map(qorkv_core::streams::TrimStrategy::MinId)
                    } else {
                        Err(qorkv_core::CoreError::Codec(
                            "XTRIM requires MAXLEN or MINID".into(),
                        ))
                    };
                    match strat.and_then(|s| engine.xtrim(tid, &stream, s)) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XDel { stream, ids } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    match engine.xdel(tid, &stream, &ids) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XRange {
                    stream,
                    start,
                    end,
                    count,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&stream]) {
                        return err;
                    }
                    match engine.xrange(tid, &stream, &start, &end, count) {
                        Ok(entries) => {
                            Reply::Array(entries.into_iter().map(stream_entry_to_reply).collect())
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XRead { streams, count } => {
                    let keys: Vec<&str> = streams.iter().map(|(s, _)| s.as_str()).collect();
                    if let Some(err) = check_rbac(principal, Permission::Read, &keys) {
                        return err;
                    }
                    match engine.xread(tid, &streams, count) {
                        Ok(res) if res.is_empty() => Reply::Nil,
                        Ok(res) => Reply::Array(
                            res.into_iter()
                                .map(|(name, entries)| {
                                    Reply::Array(vec![
                                        Reply::Bulk(name.into_bytes()),
                                        Reply::Array(
                                            entries
                                                .into_iter()
                                                .map(stream_entry_to_reply)
                                                .collect(),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XGroupCreate {
                    stream,
                    group,
                    start_id,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    match engine.xgroup_create(tid, &stream, &group, &start_id) {
                        Ok(()) => Reply::Simple("OK".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XReadGroup {
                    group,
                    consumer,
                    streams,
                    count,
                } => {
                    let keys: Vec<&str> = streams.iter().map(|(s, _)| s.as_str()).collect();
                    if let Some(err) = check_rbac(principal, Permission::Write, &keys) {
                        return err;
                    }
                    match engine.xreadgroup(tid, &group, &consumer, &streams, count) {
                        Ok(res) if res.is_empty() => Reply::Nil,
                        Ok(res) => Reply::Array(
                            res.into_iter()
                                .map(|(name, entries)| {
                                    Reply::Array(vec![
                                        Reply::Bulk(name.into_bytes()),
                                        Reply::Array(
                                            entries
                                                .into_iter()
                                                .map(stream_entry_to_reply)
                                                .collect(),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XAck { stream, group, ids } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    match engine.xack(tid, &stream, &group, &ids) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XPending {
                    stream,
                    group,
                    start,
                    end,
                    count,
                    consumer,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&stream]) {
                        return err;
                    }
                    if let (Some(s), Some(e), Some(c)) = (start, end, count) {
                        match engine.xpending_detail(
                            tid,
                            &stream,
                            &group,
                            &s,
                            &e,
                            c,
                            consumer.as_deref(),
                        ) {
                            Ok(rows) => Reply::Array(
                                rows.into_iter()
                                    .map(|r| {
                                        Reply::Array(vec![
                                            Reply::Bulk(r.id.into_bytes()),
                                            Reply::Bulk(r.consumer.into_bytes()),
                                            Reply::Integer(r.idle_ms as i64),
                                            Reply::Integer(r.delivery_count as i64),
                                        ])
                                    })
                                    .collect(),
                            ),
                            Err(e) => Reply::Error(format!("ERR {e}")),
                        }
                    } else {
                        match engine.xpending_summary(tid, &stream, &group) {
                            Ok(sum) => Reply::Array(vec![
                                Reply::Integer(sum.total as i64),
                                sum.min_id
                                    .map(|v| Reply::Bulk(v.into_bytes()))
                                    .unwrap_or(Reply::Nil),
                                sum.max_id
                                    .map(|v| Reply::Bulk(v.into_bytes()))
                                    .unwrap_or(Reply::Nil),
                                Reply::Array(
                                    sum.consumers
                                        .into_iter()
                                        .map(|(c, n)| {
                                            Reply::Array(vec![
                                                Reply::Bulk(c.into_bytes()),
                                                Reply::Bulk(n.to_string().into_bytes()),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ]),
                            Err(e) => Reply::Error(format!("ERR {e}")),
                        }
                    }
                }
                Command::XAutoClaim {
                    stream,
                    group,
                    consumer,
                    min_idle_ms,
                    start,
                    count,
                    just_id,
                    max_delivery,
                    dlq_stream,
                    backoff_base_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    if let Some(ref dlq) = dlq_stream {
                        if let Some(err) = check_rbac(principal, Permission::Write, &[dlq.as_str()])
                        {
                            return err;
                        }
                    }
                    match engine.xautoclaim(
                        tid,
                        &stream,
                        &group,
                        &consumer,
                        min_idle_ms,
                        &start,
                        count,
                        max_delivery,
                        dlq_stream.as_deref(),
                        backoff_base_ms,
                    ) {
                        Ok(res) => {
                            // NATS JetStream-inspired real-time DLQ Advisory Event over Pub/Sub
                            if !res.dead_lettered_ids.is_empty() {
                                if let Some(b) = broker {
                                    let target_dlq = dlq_stream
                                        .clone()
                                        .unwrap_or_else(|| format!("{stream}:dlq"));
                                    let ch = format!("__qorkv__:advisory:dlq:{stream}");
                                    let payload = serde_json::json!({
                                        "event": "dlq.quarantined",
                                        "stream": stream,
                                        "group": group,
                                        "dlq_stream": target_dlq,
                                        "ids": res.dead_lettered_ids,
                                    })
                                    .to_string();
                                    let _ = b.publish(tid, &ch, payload.into_bytes());
                                }
                            }
                            let entries_reply = if just_id {
                                res.entries
                                    .into_iter()
                                    .map(|e| Reply::Bulk(e.id.format().into_bytes()))
                                    .collect()
                            } else {
                                res.entries.into_iter().map(stream_entry_to_reply).collect()
                            };
                            let mut deleted = res.deleted_ids;
                            deleted.extend(res.dead_lettered_ids);
                            Reply::Array(vec![
                                Reply::Bulk(res.next_start_id.into_bytes()),
                                Reply::Array(entries_reply),
                                Reply::Array(
                                    deleted
                                        .into_iter()
                                        .map(|id| Reply::Bulk(id.into_bytes()))
                                        .collect(),
                                ),
                            ])
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::XClaim {
                    stream,
                    group,
                    consumer,
                    min_idle_ms,
                    ids,
                    force,
                    just_id,
                    retry_count,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&stream]) {
                        return err;
                    }
                    match engine.xclaim(
                        tid,
                        &stream,
                        &group,
                        &consumer,
                        min_idle_ms,
                        &ids,
                        force,
                        retry_count,
                    ) {
                        Ok(entries) => {
                            if just_id {
                                Reply::Array(
                                    entries
                                        .into_iter()
                                        .map(|e| Reply::Bulk(e.id.format().into_bytes()))
                                        .collect(),
                                )
                            } else {
                                Reply::Array(
                                    entries.into_iter().map(stream_entry_to_reply).collect(),
                                )
                            }
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HExpire {
                    key,
                    ttl_secs,
                    fields,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.hexpire(tid, &key, ttl_secs, &fields) {
                        Ok(codes) => Reply::Array(codes.into_iter().map(Reply::Integer).collect()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HTtl { key, fields } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.httl(tid, &key, &fields) {
                        Ok(ttls) => Reply::Array(ttls.into_iter().map(Reply::Integer).collect()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HSetEx {
                    key,
                    ttl_secs,
                    pairs,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.hsetex(tid, &key, ttl_secs, &pairs) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HGetEx {
                    key,
                    ttl_secs,
                    persist,
                    fields,
                } => {
                    let perm = if ttl_secs.is_some() || persist {
                        Permission::Write
                    } else {
                        Permission::Read
                    };
                    if let Some(err) = check_rbac(principal, perm, &[&key]) {
                        return err;
                    }
                    match engine.hgetex(tid, &key, ttl_secs, persist, &fields) {
                        Ok(vals) => Reply::Array(
                            vals.into_iter()
                                .map(|v| v.map(Reply::Bulk).unwrap_or(Reply::Nil))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::HGetDel { key, fields } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.hgetdel(tid, &key, &fields) {
                        Ok(vals) => Reply::Array(
                            vals.into_iter()
                                .map(|v| v.map(Reply::Bulk).unwrap_or(Reply::Nil))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::MemoryUsage { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.memory_usage(tid, &key) {
                        Ok(Some(bytes)) => Reply::Integer(bytes as i64),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SlowLogGet { count } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.slowlog_get(tid, count) {
                        Ok(items) => Reply::Array(
                            items
                                .into_iter()
                                .map(|e| {
                                    Reply::Array(vec![
                                        Reply::Integer(e.id as i64),
                                        Reply::Integer(e.timestamp_secs as i64),
                                        Reply::Integer(e.duration_us as i64),
                                        Reply::Bulk(e.command.into_bytes()),
                                    ])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SlowLogLen => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.slowlog_len(tid) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SlowLogReset => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        return err;
                    }
                    match engine.slowlog_reset(tid) {
                        Ok(()) => Reply::Simple("OK".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorLockAcquire {
                    resource,
                    owner,
                    ttl_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&resource]) {
                        return err;
                    }
                    match engine.lock_acquire(tid, &resource, &owner, ttl_ms) {
                        Ok(res) => Reply::Array(vec![
                            Reply::Integer(if res.acquired { 1 } else { 0 }),
                            Reply::Integer(res.fencing_token as i64),
                            Reply::Integer(res.ttl_ms as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorLockRenew {
                    resource,
                    owner,
                    ttl_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&resource]) {
                        return err;
                    }
                    match engine.lock_renew(tid, &resource, &owner, ttl_ms) {
                        Ok(ok) => Reply::Integer(if ok { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorLockRelease { resource, owner } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&resource]) {
                        return err;
                    }
                    match engine.lock_release(tid, &resource, &owner) {
                        Ok(ok) => Reply::Integer(if ok { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorLockInfo { resource } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&resource]) {
                        return err;
                    }
                    match engine.lock_info(tid, &resource) {
                        Ok(Some(info)) => Reply::Array(vec![
                            Reply::Bulk(info.owner.into_bytes()),
                            Reply::Integer(info.fencing_token as i64),
                            Reply::Integer(info.remaining_ms as i64),
                        ]),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorMemAdd {
                    agent_id,
                    kind,
                    content,
                    tags,
                    vec_json,
                    ttl_secs,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&agent_id]) {
                        return err;
                    }
                    let parsed_vec: Option<Vec<f32>> = match vec_json {
                        Some(ref s) => match serde_json::from_str::<Vec<f32>>(s) {
                            Ok(v) => Some(v),
                            Err(e) => {
                                return Reply::Error(format!("ERR invalid memory vector: {e}"));
                            }
                        },
                        None => None,
                    };
                    match engine.mem_add(
                        tid,
                        &agent_id,
                        &kind,
                        content,
                        tags,
                        parsed_vec.as_deref(),
                        ttl_secs,
                    ) {
                        Ok(id) => Reply::Bulk(id.into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorMemRecall {
                    agent_id,
                    query,
                    limit,
                    kind_filter,
                    tag_filter,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&agent_id]) {
                        return err;
                    }
                    match engine.mem_recall(
                        tid,
                        &agent_id,
                        &query,
                        limit,
                        kind_filter.as_deref(),
                        tag_filter.as_deref(),
                    ) {
                        Ok(items) => match serde_json::to_vec(&items) {
                            Ok(bytes) => Reply::Bulk(bytes),
                            Err(e) => Reply::Error(format!("ERR {e}")),
                        },
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorMemSupersede {
                    agent_id,
                    old_id,
                    new_content,
                    vec_json,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&agent_id]) {
                        return err;
                    }
                    let parsed_vec: Option<Vec<f32>> = match vec_json {
                        Some(ref s) => match serde_json::from_str::<Vec<f32>>(s) {
                            Ok(v) => Some(v),
                            Err(e) => {
                                return Reply::Error(format!("ERR invalid memory vector: {e}"));
                            }
                        },
                        None => None,
                    };
                    match engine.mem_supersede(
                        tid,
                        &agent_id,
                        &old_id,
                        new_content,
                        parsed_vec.as_deref(),
                    ) {
                        Ok(new_id) => Reply::Bulk(new_id.into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorMemTimeline {
                    agent_id,
                    limit,
                    include_superseded,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&agent_id]) {
                        return err;
                    }
                    match engine.mem_timeline(tid, &agent_id, limit, include_superseded) {
                        Ok(items) => match serde_json::to_vec(&items) {
                            Ok(bytes) => Reply::Bulk(bytes),
                            Err(e) => Reply::Error(format!("ERR {e}")),
                        },
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorMemForget { agent_id, mem_id } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&agent_id]) {
                        return err;
                    }
                    match engine.mem_forget(tid, &agent_id, &mem_id) {
                        Ok(deleted) => Reply::Integer(if deleted { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorPathSet { ns, path, value } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&ns]) {
                        return err;
                    }
                    match engine.path_set(tid, &ns, &path, value) {
                        Ok(is_new) => Reply::Integer(if is_new { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorPathMatch { ns, query_path } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&ns]) {
                        return err;
                    }
                    match engine.path_match(tid, &ns, &query_path) {
                        Ok(Some((matched, val))) => {
                            Reply::Array(vec![Reply::Bulk(matched.into_bytes()), Reply::Bulk(val)])
                        }
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorPathPrefix { ns, prefix, limit } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&ns]) {
                        return err;
                    }
                    match engine.path_prefix(tid, &ns, &prefix, limit) {
                        Ok(items) => Reply::Array(
                            items
                                .into_iter()
                                .map(|(p, v)| {
                                    Reply::Array(vec![Reply::Bulk(p.into_bytes()), Reply::Bulk(v)])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorPathDel { ns, path } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&ns]) {
                        return err;
                    }
                    match engine.path_del(tid, &ns, &path) {
                        Ok(removed) => Reply::Integer(if removed { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorRingAdd {
                    ring,
                    node,
                    weight,
                    vnodes,
                    zone,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&ring]) {
                        return err;
                    }
                    match engine.ring_add(tid, &ring, &node, weight, vnodes, zone) {
                        Ok(placed) => Reply::Integer(placed as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorRingRemove { ring, node } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&ring]) {
                        return err;
                    }
                    match engine.ring_remove(tid, &ring, &node) {
                        Ok(removed) => Reply::Integer(if removed { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorRingRoute {
                    ring,
                    key,
                    replicas,
                    use_hrw,
                    rack_aware,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&ring]) {
                        return err;
                    }
                    let algo = if use_hrw {
                        qorkv_core::hash_ring::RingAlgorithm::Hrw
                    } else {
                        qorkv_core::hash_ring::RingAlgorithm::Ring
                    };
                    match engine.ring_route(tid, &ring, &key, replicas, algo, rack_aware) {
                        Ok(nodes) => Reply::Array(
                            nodes
                                .into_iter()
                                .map(|n| Reply::Bulk(n.into_bytes()))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorRingNodes { ring } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&ring]) {
                        return err;
                    }
                    match engine.ring_nodes(tid, &ring) {
                        Ok(nodes) => Reply::Array(
                            nodes
                                .into_iter()
                                .map(|info| {
                                    Reply::Array(vec![
                                        Reply::Bulk(info.node_id.into_bytes()),
                                        Reply::Integer(info.weight as i64),
                                        Reply::Integer(info.vnodes as i64),
                                        match info.zone {
                                            Some(z) => Reply::Bulk(z.into_bytes()),
                                            None => Reply::Nil,
                                        },
                                    ])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ClientTracking { enabled, prefix } => {
                    if let Some(ref p) = prefix {
                        if let Some(err) = check_rbac(principal, Permission::Read, &[p.as_str()]) {
                            return err;
                        }
                    }
                    if enabled {
                        // Subscribe tenant clients to invalidation channel via Pub/Sub prefix
                        let ch = match prefix {
                            Some(p) => format!("__qorkv__:invalidate:{p}"),
                            None => "__qorkv__:invalidate:*".to_string(),
                        };
                        if let Some(b) = broker {
                            let _ = b.publish(tid, &ch, b"TRACKING_ON".to_vec());
                        }
                    }
                    Reply::Simple("OK".to_string())
                }
                Command::TsAdd {
                    key,
                    ts_ms,
                    value,
                    retention_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.ts_add(tid, &key, ts_ms, value, retention_ms) {
                        Ok(ts) => Reply::Integer(ts as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::TsGet { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.ts_get(tid, &key) {
                        Ok(Some(sample)) => Reply::Array(vec![
                            Reply::Integer(sample.ts_ms as i64),
                            Reply::Bulk(sample.value.to_string().into_bytes()),
                        ]),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::TsRange {
                    key,
                    from_ms,
                    to_ms,
                    agg,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    let parsed_agg = match agg {
                        Some((ref kind, bucket_ms)) => {
                            match qorkv_core::timeseries::TsAgg::parse(kind) {
                                Ok(a) => Some((a, bucket_ms)),
                                Err(e) => return Reply::Error(format!("ERR {e}")),
                            }
                        }
                        None => None,
                    };
                    match engine.ts_range(tid, &key, from_ms, to_ms, parsed_agg) {
                        Ok(samples) => Reply::Array(
                            samples
                                .into_iter()
                                .map(|s| {
                                    Reply::Array(vec![
                                        Reply::Integer(s.ts_ms as i64),
                                        Reply::Bulk(s.value.to_string().into_bytes()),
                                    ])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::TsInfo { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.ts_info(tid, &key) {
                        Ok((count, ret)) => Reply::Array(vec![
                            Reply::Integer(count as i64),
                            Reply::Integer(ret as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ClusterKeySlot { key } => {
                    Reply::Integer(qorkv_core::cluster::key_slot(&key) as i64)
                }
                Command::ClusterInfo => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.cluster_info() {
                        Ok(info) => Reply::Bulk(info.into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::ClusterSlots => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.cluster_slots_json() {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorClusterAddSlots {
                    node_id,
                    addr,
                    start,
                    end,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Admin, &[]) {
                        return err;
                    }
                    match engine.cluster_assign_slots(node_id, addr, start, end) {
                        Ok(true) => Reply::Simple("OK".to_string()),
                        Ok(false) => Reply::Error("ERR invalid slot range".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorClusterRoute { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.cluster_route(&key) {
                        Ok(Ok(slot)) => Reply::Integer(slot as i64),
                        Ok(Err((slot, addr))) => Reply::Error(format!("MOVED {slot} {addr}")),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorHaStatus => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.ha_status_json() {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorHaElect { votes, total_nodes } => {
                    if let Some(err) = check_rbac(principal, Permission::Admin, &[]) {
                        return err;
                    }
                    match engine.ha_elect(votes, total_nodes) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorBackupCreate { label } => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        return err;
                    }
                    match engine.backup_create(&label) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorBackupList => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        return err;
                    }
                    match engine.backup_list() {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorBackupVerify { label } => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        return err;
                    }
                    match engine.backup_verify(&label) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorHnswAdd { index, id, vector } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&index, &id]) {
                        return err;
                    }
                    match engine.hnsw_add(tid, &index, &id, &vector) {
                        Ok(inserted) => Reply::Integer(i64::from(inserted)),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorHnswSearch {
                    index,
                    query,
                    k,
                    ef,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    match engine.hnsw_search(tid, &index, &query, k, ef) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorHnswDel { index, id } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&index, &id]) {
                        return err;
                    }
                    match engine.hnsw_del(tid, &index, &id) {
                        Ok(removed) => Reply::Integer(i64::from(removed)),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorHnswInfo { index } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&index]) {
                        return err;
                    }
                    match engine.hnsw_info(tid, &index) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFnRegister { spec_json } => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        return err;
                    }
                    match engine.fn_register(tid, &spec_json) {
                        Ok(()) => Reply::Simple("OK".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFnCall { name, args } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[]) {
                        return err;
                    }
                    match engine.fn_call(tid, &name, &args) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFnList => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.fn_list(tid) {
                        Ok(list) => Reply::Array(
                            list.into_iter()
                                .map(|s| Reply::Bulk(s.into_bytes()))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorFnDel { name } => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        return err;
                    }
                    match engine.fn_del(tid, &name) {
                        Ok(removed) => Reply::Integer(i64::from(removed)),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorSemanticSet {
                    id,
                    vector,
                    response,
                    ttl_ms,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&id]) {
                        return err;
                    }
                    match engine.semantic_set(tid, &id, &vector, response, ttl_ms) {
                        Ok(()) => Reply::Simple("OK".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorSemanticGet { query, threshold } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.semantic_get(tid, &query, threshold) {
                        Ok(Some(json)) => Reply::Bulk(json),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::GeoAdd {
                    key,
                    lon,
                    lat,
                    member,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.geo_add(tid, &key, lon, lat, &member) {
                        Ok(is_new) => Reply::Integer(i64::from(is_new)),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::GeoDist { key, m1, m2 } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.geo_dist(tid, &key, &m1, &m2) {
                        Ok(Some(d)) => Reply::Bulk(format!("{d:.4}").into_bytes()),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::GeoSearch {
                    key,
                    lon,
                    lat,
                    radius_km,
                    limit,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.geo_search(tid, &key, lon, lat, radius_km, limit) {
                        Ok(json) => Reply::Bulk(json),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::JsonSet {
                    key,
                    path,
                    value_json,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.json_set_path(tid, &key, &path, &value_json) {
                        Ok(()) => Reply::Simple("OK".to_string()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::JsonGet { key, path } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.json_get_path(tid, &key, &path) {
                        Ok(Some(json)) => Reply::Bulk(json),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::JsonNumIncrBy { key, path, delta } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.json_numincrby_path(tid, &key, &path, delta) {
                        Ok(val) => Reply::Bulk(format!("{val}").into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorTopicCreate {
                    topic,
                    partitions,
                    retention_max,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&topic]) {
                        return err;
                    }
                    match engine.topic_create(tid, &topic, partitions, retention_max) {
                        Ok((p, r)) => Reply::Array(vec![
                            Reply::Simple("OK".to_string()),
                            Reply::Integer(p as i64),
                            Reply::Integer(r as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorTopicProduce {
                    topic,
                    key,
                    payload,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&topic]) {
                        return err;
                    }
                    match engine.topic_produce(
                        tid,
                        &topic,
                        key.as_deref(),
                        payload,
                        qorkv_core::topics::DEFAULT_PARTITIONS,
                    ) {
                        Ok((part, off)) => Reply::Array(vec![
                            Reply::Integer(part as i64),
                            Reply::Integer(off as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorTopicConsume {
                    topic,
                    group,
                    partition,
                    count,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&topic]) {
                        return err;
                    }
                    match engine.topic_consume(tid, &topic, &group, partition, count) {
                        Ok(recs) => Reply::Array(
                            recs.into_iter()
                                .map(|r| {
                                    Reply::Array(vec![
                                        Reply::Integer(r.partition as i64),
                                        Reply::Integer(r.offset as i64),
                                        Reply::Integer(r.timestamp_ms as i64),
                                        r.key
                                            .map(|k| Reply::Bulk(k.into_bytes()))
                                            .unwrap_or(Reply::Nil),
                                        Reply::Bulk(r.payload),
                                    ])
                                })
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorTopicSeek {
                    topic,
                    group,
                    partition,
                    offset,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&topic]) {
                        return err;
                    }
                    match engine.topic_seek(tid, &topic, &group, partition, offset) {
                        Ok(new_off) => Reply::Integer(new_off as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorTopicDlq {
                    topic,
                    group,
                    partition,
                    offset,
                    reason,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&topic]) {
                        return err;
                    }
                    match engine.topic_dlq(tid, &topic, &group, partition, offset, &reason) {
                        Ok((p, o)) => {
                            Reply::Array(vec![Reply::Integer(p as i64), Reply::Integer(o as i64)])
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorTopicInfo { topic } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&topic]) {
                        return err;
                    }
                    match engine.topic_info(tid, &topic) {
                        Ok(val) => Reply::Bulk(val.to_string().into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorAuditVerify => {
                    if let Some(err) = check_rbac(principal, Permission::Ops, &[]) {
                        engine.audit_record(
                            tid.0,
                            &principal.username,
                            "QOR.AUDIT.VERIFY",
                            "NOPERM",
                        );
                        return err;
                    }
                    match engine.audit_verify() {
                        Ok((valid, count)) => Reply::Array(vec![
                            Reply::Simple(if valid {
                                "VALID".to_string()
                            } else {
                                "TAMPERED".to_string()
                            }),
                            Reply::Integer(count as i64),
                        ]),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::QorMetrics => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    Reply::Bulk(engine.prometheus_metrics_for_tenant(tid).into_bytes())
                }
                Command::QorHotKeys { top_n } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.hot_keys(tid, top_n) {
                        Ok(snap) => {
                            let mut out = Vec::new();
                            for (k, c) in snap.top_hot_keys {
                                if principal.can_access_key(&k) {
                                    out.push(Reply::Bulk(k.into_bytes()));
                                    out.push(Reply::Integer(c as i64));
                                }
                            }
                            Reply::Array(out)
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::LPush { key, values } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.lpush(tid, &key, &values) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::RPush { key, values } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.rpush(tid, &key, &values) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::LPop { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.lpop(tid, &key) {
                        Ok(Some(v)) => Reply::Bulk(v),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::RPop { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.rpop(tid, &key) {
                        Ok(Some(v)) => Reply::Bulk(v),
                        Ok(None) => Reply::Nil,
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::LRange { key, start, stop } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.lrange(tid, &key, start, stop) {
                        Ok(items) => Reply::Array(items.into_iter().map(Reply::Bulk).collect()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::LLen { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.llen(tid, &key) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SAdd { key, members } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.sadd(tid, &key, &members) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SRem { key, members } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.srem(tid, &key, &members) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SMembers { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.smembers(tid, &key) {
                        Ok(items) => Reply::Array(
                            items
                                .into_iter()
                                .map(|s| Reply::Bulk(s.into_bytes()))
                                .collect(),
                        ),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SIsMember { key, member } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.sismember(tid, &key, &member) {
                        Ok(b) => Reply::Integer(if b { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::SCard { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.scard(tid, &key) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::PfAdd { key, items } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&key]) {
                        return err;
                    }
                    match engine.pfadd(tid, &key, &items) {
                        Ok(b) => Reply::Integer(if b { 1 } else { 0 }),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::PfCount { key } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[&key]) {
                        return err;
                    }
                    match engine.pfcount(tid, &key) {
                        Ok(n) => Reply::Integer(n as i64),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Scan {
                    cursor,
                    pattern,
                    count,
                } => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.scan_cursor(tid, cursor, pattern.as_deref(), count) {
                        Ok((next, keys)) => {
                            let visible: Vec<Reply> = keys
                                .into_iter()
                                .filter(|k| principal.can_access_key(k))
                                .map(|k| Reply::Bulk(k.into_bytes()))
                                .collect();
                            Reply::Array(vec![
                                Reply::Bulk(next.to_string().into_bytes()),
                                Reply::Array(visible),
                            ])
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Publish { channel, payload } => {
                    if let Some(err) = check_rbac(principal, Permission::Write, &[&channel]) {
                        return err;
                    }
                    let receivers = broker
                        .map(|b| b.publish(tid, &channel, payload))
                        .unwrap_or(0);
                    Reply::Integer(receivers as i64)
                }
                Command::Subscribe { .. }
                | Command::Unsubscribe { .. }
                | Command::Multi
                | Command::Exec
                | Command::Discard => {
                    Reply::Error("ERR command not supported in this context".to_string())
                }
                Command::FlushDb => {
                    if engine.is_read_only() {
                        return Reply::Error(
                            "READONLY You can't write against a read only replica.".to_string(),
                        );
                    }
                    if let Some(err) = check_rbac(principal, Permission::Admin, &[]) {
                        engine.audit_record(tid.0, &principal.username, "FLUSHDB", "NOPERM");
                        return err;
                    }
                    match engine.flush_tenant(tid) {
                        Ok(_) => {
                            engine.audit_record(tid.0, &principal.username, "FLUSHDB", "OK");
                            Reply::Simple("OK".to_string())
                        }
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Info => {
                    if let Some(err) = check_rbac(principal, Permission::Read, &[]) {
                        return err;
                    }
                    match engine.info(tid) {
                        Ok(s) => Reply::Bulk(s.into_bytes()),
                        Err(e) => Reply::Error(format!("ERR {e}")),
                    }
                }
                Command::Ping(_) | Command::Hello { .. } | Command::Auth { .. } => unreachable!(),
            }
        }
    }
}

fn approx_reply_bytes(r: &Reply) -> usize {
    match r {
        Reply::Simple(s) | Reply::Error(s) => s.len() + 4,
        Reply::Integer(_) | Reply::Nil => 16,
        Reply::Bulk(b) => b.len() + 16,
        Reply::Array(items) => items.iter().map(approx_reply_bytes).sum::<usize>() + 16,
    }
}

fn approx_cmd_bytes(c: &Command) -> usize {
    match c {
        Command::Set { key, value, .. } => key.len() + value.len() + 64,
        Command::HSet { key, field, value } => key.len() + field.len() + value.len() + 64,
        Command::LPush { key, values } | Command::RPush { key, values } => {
            key.len() + values.iter().map(|v| v.len() + 24).sum::<usize>() + 64
        }
        Command::SAdd { key, members } | Command::SRem { key, members } => {
            key.len() + members.iter().map(|m| m.len() + 24).sum::<usize>() + 64
        }
        Command::PfAdd { key, items } => {
            key.len() + items.iter().map(|i| i.len() + 24).sum::<usize>() + 64
        }
        Command::MGet { keys } | Command::Del { keys } => {
            keys.iter().map(|k| k.len() + 24).sum::<usize>() + 64
        }
        Command::ZAdd { key, member, .. } => key.len() + member.len() + 64,
        Command::QorIdempotent { key, value, .. } => key.len() + value.len() + 64,
        Command::QorQuery { sql } => sql.len() + 64,
        Command::QorDocPut {
            collection,
            id,
            json,
        } => collection.len() + id.len() + json.len() + 64,
        Command::VecSet {
            index,
            id,
            vector,
            meta,
        } => index.len() + id.len() + vector.len() + meta.as_ref().map(Vec::len).unwrap_or(0) + 64,
        Command::VecSearch { index, vector, .. } => index.len() + vector.len() + 64,
        Command::Publish { channel, payload } => channel.len() + payload.len() + 64,
        Command::QorQueuePush { queue, payload, .. } => queue.len() + payload.len() + 64,
        Command::QorQueueWpush {
            pool,
            worker_lane,
            payload,
        } => pool.len() + worker_lane.len() + payload.len() + 64,
        Command::QorFtAdd { index, id, json } => index.len() + id.len() + json.len() + 64,
        Command::QorFtHybrid {
            index,
            query,
            vec_index,
            vector,
            ..
        } => index.len() + query.len() + vec_index.len() + vector.len() + 64,
        Command::XAdd { stream, fields, .. } => {
            stream.len()
                + fields
                    .iter()
                    .map(|(k, v)| k.len() + v.len() + 16)
                    .sum::<usize>()
                + 64
        }
        _ => 128,
    }
}

fn stream_entry_to_reply(entry: qorkv_core::streams::StreamEntry) -> Reply {
    let mut kv = Vec::with_capacity(entry.fields.len() * 2);
    for (k, v) in entry.fields {
        kv.push(Reply::Bulk(k.into_bytes()));
        kv.push(Reply::Bulk(v));
    }
    Reply::Array(vec![
        Reply::Bulk(entry.id.format().into_bytes()),
        Reply::Array(kv),
    ])
}

fn parse_ft_options(options: &[String]) -> qorkv_core::search::SearchOptions {
    let mut opts = qorkv_core::search::SearchOptions::default();
    let mut i = 0;
    while i < options.len() {
        let key = options[i].to_uppercase();
        if i + 1 >= options.len() {
            break;
        }
        let val = &options[i + 1];
        match key.as_str() {
            "LIMIT" => {
                if let Ok(n) = val.parse::<usize>() {
                    opts.limit = n;
                }
                i += 2;
            }
            "OFFSET" => {
                if let Ok(n) = val.parse::<usize>() {
                    opts.offset = n;
                }
                i += 2;
            }
            "FILTER" => {
                if let Some((f, v)) = val.split_once('=') {
                    opts.filters.push((f.to_string(), v.to_string()));
                }
                i += 2;
            }
            "RANGE" => {
                if let Some((f, bounds)) = val.split_once(':') {
                    if let Some((lo, hi)) = bounds.split_once("..") {
                        let min_v = if lo.is_empty() {
                            None
                        } else {
                            lo.parse::<f64>().ok()
                        };
                        let max_v = if hi.is_empty() {
                            None
                        } else {
                            hi.parse::<f64>().ok()
                        };
                        opts.ranges.push((f.to_string(), min_v, max_v));
                    }
                }
                i += 2;
            }
            "SORT" => {
                if let Some((f, dir)) = val.split_once(':') {
                    opts.sort_by = Some((f.to_string(), !dir.eq_ignore_ascii_case("desc")));
                } else {
                    opts.sort_by = Some((val.clone(), true));
                }
                i += 2;
            }
            "FACETS" => {
                for f in val.split(',').filter(|s| !s.trim().is_empty()) {
                    opts.facet_fields.push(f.trim().to_string());
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    opts
}

/// Returns `(response, auth_failed)` so caller always updates `IpAuthGuard` accurately.
fn execute_binary(
    engine: &QorkvEngine,
    authed: &mut Option<AuthPrincipal>,
    req: BinaryRequest,
) -> (BinaryResponse, bool) {
    let op = req.op.to_uppercase();
    if op == "AUTH" {
        let token = req.token.unwrap_or_default();
        return match engine
            .auth()
            .authenticate_principal(req.tenant.as_deref(), &token)
        {
            Ok(principal) => {
                let tid = principal.tenant.0 as i64;
                engine.audit_record(principal.tenant.0, &principal.username, "BIN.AUTH", "OK");
                *authed = Some(principal);
                (
                    BinaryResponse {
                        ok: true,
                        value: None,
                        int_value: Some(tid),
                        error: None,
                    },
                    false,
                )
            }
            Err(e) => {
                *authed = None;
                engine.audit_record(
                    0,
                    req.tenant.as_deref().unwrap_or("unknown"),
                    "BIN.AUTH",
                    "WRONGPASS",
                );
                (
                    BinaryResponse {
                        ok: false,
                        value: None,
                        int_value: None,
                        error: Some(e.to_string()),
                    },
                    true,
                )
            }
        };
    }

    // Always honor explicit per-request credentials (prevents confused-deputy tenant mismatch)
    if let Some(tok) = req.token.as_deref() {
        match engine
            .auth()
            .authenticate_principal(req.tenant.as_deref(), tok)
        {
            Ok(principal) => {
                *authed = Some(principal);
            }
            Err(e) => {
                *authed = None;
                return (
                    BinaryResponse {
                        ok: false,
                        value: None,
                        int_value: None,
                        error: Some(e.to_string()),
                    },
                    true,
                );
            }
        }
    }

    let Some(principal) = authed.as_ref() else {
        return (
            BinaryResponse {
                ok: false,
                value: None,
                int_value: None,
                error: Some("NOAUTH Authentication required".to_string()),
            },
            true,
        );
    };
    let tid = principal.tenant;

    let resp = match op.as_str() {
        "SET" => {
            let key = req.key.unwrap_or_default();
            if !principal.can_run(Permission::Write) || !principal.can_access_key(&key) {
                BinaryResponse {
                    ok: false,
                    value: None,
                    int_value: None,
                    error: Some("NOPERM".to_string()),
                }
            } else {
                let val = req.value.unwrap_or_default();
                match engine.set(tid, &key, &val, req.ttl_ms, req.nx) {
                    Ok(written) => BinaryResponse {
                        ok: written,
                        value: None,
                        int_value: None,
                        error: None,
                    },
                    Err(e) => BinaryResponse {
                        ok: false,
                        value: None,
                        int_value: None,
                        error: Some(e.to_string()),
                    },
                }
            }
        }
        "GET" => {
            let key = req.key.unwrap_or_default();
            if !principal.can_run(Permission::Read) || !principal.can_access_key(&key) {
                BinaryResponse {
                    ok: false,
                    value: None,
                    int_value: None,
                    error: Some("NOPERM".to_string()),
                }
            } else {
                match engine.get(tid, &key) {
                    Ok(v) => BinaryResponse {
                        ok: true,
                        value: v,
                        int_value: None,
                        error: None,
                    },
                    Err(e) => BinaryResponse {
                        ok: false,
                        value: None,
                        int_value: None,
                        error: Some(e.to_string()),
                    },
                }
            }
        }
        "INCR" => {
            let key = req.key.unwrap_or_default();
            if !principal.can_run(Permission::Write) || !principal.can_access_key(&key) {
                BinaryResponse {
                    ok: false,
                    value: None,
                    int_value: None,
                    error: Some("NOPERM".to_string()),
                }
            } else {
                match engine.incr(tid, &key, req.delta.unwrap_or(1)) {
                    Ok(n) => BinaryResponse {
                        ok: true,
                        value: None,
                        int_value: Some(n),
                        error: None,
                    },
                    Err(e) => BinaryResponse {
                        ok: false,
                        value: None,
                        int_value: None,
                        error: Some(e.to_string()),
                    },
                }
            }
        }
        _ => BinaryResponse {
            ok: false,
            value: None,
            int_value: None,
            error: Some(format!("unsupported binary op: {op}")),
        },
    };
    (resp, false)
}

fn extract_sql_from_collection(sql: &str) -> Option<&str> {
    let mut iter = sql.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok.eq_ignore_ascii_case("FROM") {
            return iter
                .next()
                .map(|c| c.trim_matches(|ch| ch == ';' || ch == '"' || ch == '`'));
        }
    }
    None
}
