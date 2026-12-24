use qorkv_core::engine::QorkvEngine;
use qorkv_core::replication::ReplEvent;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Deserialize)]
pub struct ReplicationConfig {
    /// Primary RESP host:port (e.g. "127.0.0.1:6381"). When set, this node runs in Read-Only Replica mode.
    pub replica_of: String,
    /// Authenticated tenant or `tenant:ops_user` credential used to pull WAL deltas.
    pub auth_tenant_user: String,
    pub auth_token: String,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    /// Enable TLS 1.3 encrypted replication transport to the Primary node.
    #[serde(default)]
    pub tls_enabled: bool,
    /// Optional PEM CA certificate path to trust when `tls_enabled = true`.
    #[serde(default)]
    pub tls_ca_cert_path: Option<String>,
    /// Optional SNI hostname override (defaults to host part of `replica_of`).
    #[serde(default)]
    pub tls_server_name: Option<String>,
}

fn default_poll_ms() -> u64 {
    25
}

/// Spawns a resilient asynchronous Primary -> Replica WAL streaming task (TCP or TLS 1.3).
pub fn spawn_replica_sync(engine: Arc<QorkvEngine>, cfg: ReplicationConfig) {
    engine.set_read_only(true);
    tokio::spawn(async move {
        let mut offset: u64 = 0;
        let poll = Duration::from_millis(cfg.poll_interval_ms.max(5));

        loop {
            match run_sync_session(&engine, &cfg, &mut offset, poll).await {
                Ok(()) => {}
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    });
}

fn build_tls_connector(ca_path: Option<&str>) -> std::io::Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_path {
        let iter = CertificateDer::pem_file_iter(path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let certs: Vec<_> = iter
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        for c in certs {
            roots.add(c).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
            })?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

async fn run_sync_session(
    engine: &QorkvEngine,
    cfg: &ReplicationConfig,
    offset: &mut u64,
    poll: Duration,
) -> Result<(), std::io::Error> {
    let stream = TcpStream::connect(&cfg.replica_of).await?;
    let _ = stream.set_nodelay(true);

    if cfg.tls_enabled {
        let connector = build_tls_connector(cfg.tls_ca_cert_path.as_deref())?;
        let host = cfg
            .tls_server_name
            .as_deref()
            .or_else(|| cfg.replica_of.split(':').next())
            .unwrap_or("localhost")
            .to_string();
        let server_name = ServerName::try_from(host)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let tls_stream = connector.connect(server_name, stream).await?;
        run_sync_on_stream(engine, cfg, offset, poll, tls_stream).await
    } else {
        run_sync_on_stream(engine, cfg, offset, poll, stream).await
    }
}

async fn run_sync_on_stream<S>(
    engine: &QorkvEngine,
    cfg: &ReplicationConfig,
    offset: &mut u64,
    poll: Duration,
    stream: S,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    // 1. Zero-Trust AUTH
    let auth_cmd = format!(
        "*3\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
        cfg.auth_tenant_user.len(),
        cfg.auth_tenant_user,
        cfg.auth_token.len(),
        cfg.auth_token
    );
    write_half.write_all(auth_cmd.as_bytes()).await?;
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if !line.starts_with("+OK") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("replication AUTH rejected: {}", line.trim()),
        ));
    }

    // 2. Continuous QOR.REPL.PULL loop
    loop {
        let off_s = offset.to_string();
        let pull_cmd = format!(
            "*3\r\n$13\r\nQOR.REPL.PULL\r\n${}\r\n{}\r\n$3\r\n500\r\n",
            off_s.len(),
            off_s
        );
        write_half.write_all(pull_cmd.as_bytes()).await?;

        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "primary closed replication stream",
            ));
        }
        let trimmed = line.trim();
        let Some(count_str) = trimmed.strip_prefix('*') else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected REPL reply: {trimmed}"),
            ));
        };
        let count: usize = count_str.parse().unwrap_or(0);
        if count == 0 {
            tokio::time::sleep(poll).await;
            continue;
        }

        // First element is integer `:new_offset`
        line.clear();
        reader.read_line(&mut line).await?;
        let new_offset = line
            .trim()
            .strip_prefix(':')
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(*offset);

        let mut applied = 0usize;
        for _ in 1..count {
            line.clear();
            reader.read_line(&mut line).await?;
            let bulk_len: usize = line
                .trim()
                .strip_prefix('$')
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "malformed replication bulk frame",
                    )
                })?;
            if bulk_len > qorkv_proto::DEFAULT_MAX_FRAME_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "replication frame exceeds max allowed size",
                ));
            }
            let mut payload = vec![0u8; bulk_len + 2]; // +2 for trailing CRLF
            reader.read_exact(&mut payload).await?;
            if let Ok(ev) = rmp_serde::from_slice::<ReplEvent>(&payload[..bulk_len]) {
                let _ = engine.apply_repl_event(&ev);
                applied += 1;
            }
        }

        if new_offset > *offset {
            *offset = new_offset;
        }
        if applied < 500 {
            tokio::time::sleep(poll).await;
        }
    }
}
