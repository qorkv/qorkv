#![forbid(unsafe_code)]

//! Pure-Rust PostgreSQL Wire v3 Read-Replica connector for Read/Write Split.
//! Supports Trust (`auth=0`) and CleartextPassword (`auth=3`) replica handshakes;
//! automatically fails back to Primary if a replica is down or requires unsupported auth.

use super::packet::{
    read_pg_message, write_pg_message, write_startup_packet, PgMessage, PgStartupPacket,
};
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Parses `user` and `database` key/value pairs from a client PostgreSQL v3 `StartupMessage` body.
pub fn parse_pg_startup_user_db(body: &[u8]) -> (Option<String>, Option<String>) {
    if body.len() <= 4 {
        return (None, None);
    }
    let mut user = None;
    let mut database = None;
    let parts: Vec<&[u8]> = body[4..].split(|&b| b == 0).collect();
    let mut i = 0;
    while i + 1 < parts.len() {
        let k = String::from_utf8_lossy(parts[i]);
        let v = String::from_utf8_lossy(parts[i + 1]);
        if k.is_empty() {
            break;
        }
        if k == "user" && !v.is_empty() {
            user = Some(v.to_string());
        } else if k == "database" && !v.is_empty() {
            database = Some(v.to_string());
        }
        i += 2;
    }
    (user, database)
}

/// Connects to a PostgreSQL Read-Replica and completes Wire v3 Startup + Auth.
pub async fn connect_and_authenticate_pg_replica(
    addr: &str,
    user: &str,
    password: Option<&str>,
    database: Option<&str>,
) -> io::Result<TcpStream> {
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pg replica connect timeout"))??;
    let _ = stream.set_nodelay(true);

    // Protocol 3.0 = 196608 (0x00030000)
    let mut body = 196_608u32.to_be_bytes().to_vec();
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    if let Some(db) = database.filter(|s| !s.is_empty()) {
        body.extend_from_slice(b"database\0");
        body.extend_from_slice(db.as_bytes());
        body.push(0);
    }
    body.push(0); // terminator

    write_startup_packet(&mut stream, &PgStartupPacket { body }).await?;
    stream.flush().await?;

    loop {
        let msg = read_pg_message(&mut stream).await?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "pg replica closed during auth",
            )
        })?;
        if msg.is_ready_for_query() {
            return Ok(stream);
        }
        if msg.is_error() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pg replica rejected authentication",
            ));
        }
        if msg.tag == b'R' && msg.body.len() >= 4 {
            let auth_type =
                u32::from_be_bytes([msg.body[0], msg.body[1], msg.body[2], msg.body[3]]);
            match auth_type {
                0 => {} // AuthenticationOk
                3 => {
                    // CleartextPassword
                    let mut pw = password.unwrap_or("").as_bytes().to_vec();
                    pw.push(0);
                    write_pg_message(
                        &mut stream,
                        &PgMessage {
                            tag: b'p',
                            body: pw,
                        },
                    )
                    .await?;
                    stream.flush().await?;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("pg replica auth type {auth_type} requires primary fallback"),
                    ));
                }
            }
        }
    }
}
