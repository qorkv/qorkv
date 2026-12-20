use qorkv_core::engine::QorkvEngine;
use qorkv_core::replication::ReplEvent;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Deserialize)]
pub struct ReplicationConfig {
    /// Primary RESP host:port (e.g. "127.0.0.1:6381"). When set, this node runs in Read-Only Replica mode.
    pub replica_of: String,
    /// Authenticated tenant or `tenant:ops_user` credential used to pull WAL deltas.
    pub auth_tenant_user: String,
    pub auth_token: String,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
}

fn default_poll_ms() -> u64 {
    25
}

/// Spawns a resilient asynchronous Primary -> Replica WAL streaming task.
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

async fn run_sync_session(
    engine: &QorkvEngine,
    cfg: &ReplicationConfig,
    offset: &mut u64,
    poll: Duration,
) -> Result<(), std::io::Error> {
    let stream = TcpStream::connect(&cfg.replica_of).await?;
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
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
