#![forbid(unsafe_code)]

//! Pure-Rust PostgreSQL Wire Protocol v3.0 Packet Framing (PostgreSQL 9.x – 17.x).

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PG_SSL_REQUEST_CODE: u32 = 80_877_103; // 0x04D2162F
pub const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102; // 0x04D2162E
pub const PG_MAX_MSG_LEN: usize = 64 * 1024 * 1024; // 64 MiB safety cap

/// PostgreSQL startup-phase packet (no leading 1-byte type tag): `[len: u32 BE][body]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgStartupPacket {
    pub body: Vec<u8>,
}

impl PgStartupPacket {
    pub fn protocol_code(&self) -> Option<u32> {
        if self.body.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            self.body[0],
            self.body[1],
            self.body[2],
            self.body[3],
        ]))
    }

    pub fn is_ssl_request(&self) -> bool {
        self.body.len() == 4 && self.protocol_code() == Some(PG_SSL_REQUEST_CODE)
    }

    pub fn is_cancel_request(&self) -> bool {
        self.body.len() == 12 && self.protocol_code() == Some(PG_CANCEL_REQUEST_CODE)
    }
}

/// Standard PostgreSQL v3 Frontend or Backend message: `[tag: u8][len: u32 BE][body: len-4 bytes]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgMessage {
    pub tag: u8,
    pub body: Vec<u8>,
}

impl PgMessage {
    /// Returns true if this is a Backend `ReadyForQuery ('Z')` message.
    pub fn is_ready_for_query(&self) -> bool {
        self.tag == b'Z'
    }

    /// Returns true if this is a Backend `ErrorResponse ('E')` message.
    pub fn is_error(&self) -> bool {
        self.tag == b'E'
    }

    /// Returns the transaction indicator byte from `ReadyForQuery ('Z')`:
    /// `'I'` = idle, `'T'` = in transaction, `'E'` = failed transaction.
    pub fn ready_tx_status(&self) -> Option<u8> {
        if self.tag == b'Z' {
            self.body.first().copied()
        } else {
            None
        }
    }

    /// Returns true if a Backend `Authentication ('R')` message requests a client response
    /// (i.e., auth type != 0 `AuthenticationOk`).
    pub fn auth_needs_client_reply(&self) -> bool {
        if self.tag != b'R' || self.body.len() < 4 {
            return false;
        }
        let code = u32::from_be_bytes([self.body[0], self.body[1], self.body[2], self.body[3]]);
        // 0 = AuthOk, 12 = AuthSASLFinal (server final data, no client reply)
        code != 0 && code != 12
    }

    /// Parses affected row count from a `CommandComplete ('C')` tag such as:
    /// `"UPDATE 3\0"`, `"INSERT 0 1\0"`, `"DELETE 2\0"`.
    pub fn command_complete_rows(&self) -> u64 {
        if self.tag != b'C' {
            return 0;
        }
        let s = String::from_utf8_lossy(&self.body);
        let trimmed = s.trim_end_matches('\0').trim();
        trimmed
            .split_whitespace()
            .last()
            .and_then(|tok| tok.parse::<u64>().ok())
            .unwrap_or(0)
    }

    /// Checks whether a `RowDescription ('T')` message contains a binary `bytea` column (OID 17).
    pub fn row_description_has_bytea(&self) -> bool {
        if self.tag != b'T' || self.body.len() < 2 {
            return false;
        }
        let field_count = u16::from_be_bytes([self.body[0], self.body[1]]) as usize;
        let mut pos = 2usize;
        for _ in 0..field_count {
            let Some(rel_nul) = self
                .body
                .get(pos..)
                .and_then(|s| s.iter().position(|&b| b == 0))
            else {
                return false;
            };
            pos += rel_nul + 1;
            // table_oid(4) + attr_num(2) + type_oid(4) + type_size(2) + type_mod(4) + format_code(2) = 18 bytes
            if pos + 18 > self.body.len() {
                return false;
            }
            let type_oid = u32::from_be_bytes([
                self.body[pos + 6],
                self.body[pos + 7],
                self.body[pos + 8],
                self.body[pos + 9],
            ]);
            if type_oid == 17 {
                return true;
            }
            pos += 18;
        }
        false
    }
}

pub async fn read_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<PgStartupPacket>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let total_len = u32::from_be_bytes(len_buf) as usize;
    if !(4..=PG_MAX_MSG_LEN).contains(&total_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL startup packet length",
        ));
    }
    let mut body = vec![0u8; total_len - 4];
    if !body.is_empty() {
        reader.read_exact(&mut body).await?;
    }
    Ok(Some(PgStartupPacket { body }))
}

pub async fn write_startup_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &PgStartupPacket,
) -> io::Result<()> {
    let total_len = (pkt.body.len() + 4) as u32;
    writer.write_all(&total_len.to_be_bytes()).await?;
    if !pkt.body.is_empty() {
        writer.write_all(&pkt.body).await?;
    }
    Ok(())
}

pub async fn read_pg_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<PgMessage>> {
    let mut hdr = [0u8; 5];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=PG_MAX_MSG_LEN).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PostgreSQL message length",
        ));
    }
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        reader.read_exact(&mut body).await?;
    }
    Ok(Some(PgMessage { tag, body }))
}

pub async fn write_pg_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &PgMessage,
) -> io::Result<()> {
    let len = (msg.body.len() + 4) as u32;
    let mut hdr = [0u8; 5];
    hdr[0] = msg.tag;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&hdr).await?;
    if !msg.body.is_empty() {
        writer.write_all(&msg.body).await?;
    }
    Ok(())
}

/// Parses a Frontend `Parse ('P')` body: `stmt_name\0 query\0 num_params(2) ...`.
pub fn parse_frontend_parse(body: &[u8]) -> Option<(String, String)> {
    let nul1 = body.iter().position(|&b| b == 0)?;
    let stmt_name = String::from_utf8_lossy(&body[..nul1]).to_string();
    let rest = body.get(nul1 + 1..)?;
    let nul2 = rest.iter().position(|&b| b == 0)?;
    let sql = String::from_utf8_lossy(&rest[..nul2]).to_string();
    Some((stmt_name, sql))
}

/// Parses a Frontend `Bind ('B')` body: `portal_name\0 stmt_name\0 ...`.
pub fn parse_frontend_bind(body: &[u8]) -> Option<(String, String)> {
    let nul1 = body.iter().position(|&b| b == 0)?;
    let portal_name = String::from_utf8_lossy(&body[..nul1]).to_string();
    let rest = body.get(nul1 + 1..)?;
    let nul2 = rest.iter().position(|&b| b == 0)?;
    let stmt_name = String::from_utf8_lossy(&rest[..nul2]).to_string();
    Some((portal_name, stmt_name))
}

/// Parses a Frontend `Execute ('E')` body: `portal_name\0 max_rows(4)`.
pub fn parse_frontend_execute(body: &[u8]) -> Option<String> {
    let nul = body.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&body[..nul]).to_string())
}

/// Serializes cached PostgreSQL Backend messages directly into ready-to-send Wire v3 frames
/// (`[msg_type: 1 byte][len: 4 bytes BE][body]`) for single-syscall zero-allocation cache HITs.
pub fn encode_pg_wire_frames(msgs: &[PgMessage]) -> Vec<u8> {
    let total: usize = msgs.iter().map(|m| 5 + m.body.len()).sum();
    let mut out = Vec::with_capacity(total);
    for m in msgs {
        out.push(m.tag);
        let len = (m.body.len() + 4) as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&m.body);
    }
    out
}

/// Serializes cached PostgreSQL Backend messages into a compact buffer for QorKV Hot RAM.
#[allow(dead_code)]
pub fn encode_cached_pg_messages(msgs: &[PgMessage]) -> Vec<u8> {
    let total: usize = 4 + msgs.iter().map(|m| 5 + m.body.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(msgs.len() as u32).to_le_bytes());
    for m in msgs {
        out.push(m.tag);
        out.extend_from_slice(&(m.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&m.body);
    }
    out
}

/// Deserializes cached PostgreSQL Backend messages from QorKV Hot RAM.
#[allow(dead_code)]
pub fn decode_cached_pg_messages(buf: &[u8]) -> Option<Vec<PgMessage>> {
    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut out = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        let tag = *buf.get(pos)?;
        pos += 1;
        if pos + 4 > buf.len() {
            return None;
        }
        let len = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + len > buf.len() {
            return None;
        }
        out.push(PgMessage {
            tag,
            body: buf[pos..pos + len].to_vec(),
        });
        pos += len;
    }
    Some(out)
}
