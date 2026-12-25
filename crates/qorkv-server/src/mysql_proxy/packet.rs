#![forbid(unsafe_code)]

//! Pure-Rust MySQL Wire-Protocol Packet Framing (MySQL 5.x through 8.x & MariaDB 10/11).

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_PACKET_PAYLOAD: usize = 0x00FF_FFFF;
pub const CLIENT_SSL: u32 = 0x0000_0800;
pub const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

pub const COM_QUIT: u8 = 0x01;
pub const COM_INIT_DB: u8 = 0x02;
pub const COM_QUERY: u8 = 0x03;
pub const COM_STMT_PREPARE: u8 = 0x16;
pub const COM_STMT_EXECUTE: u8 = 0x17;
pub const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
pub const COM_STMT_CLOSE: u8 = 0x19;
pub const COM_STMT_RESET: u8 = 0x1A;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MysqlPacket {
    pub seq_id: u8,
    pub payload: Vec<u8>,
}

impl MysqlPacket {
    pub fn is_ok(&self) -> bool {
        self.payload.first() == Some(&0x00) && self.payload.len() >= 7
    }

    pub fn is_err(&self) -> bool {
        self.payload.first() == Some(&0xFF)
    }

    pub fn is_eof(&self) -> bool {
        self.payload.first() == Some(&0xFE) && self.payload.len() < 9
    }

    /// Parses `affected_rows` from an OK packet (`0x00 <lenenc_int affected_rows> ...`).
    pub fn ok_affected_rows(&self) -> u64 {
        if !self.is_ok() {
            return 0;
        }
        read_lenenc_int(&self.payload, 1)
            .map(|(v, _)| v)
            .unwrap_or(0)
    }

    /// Parses a `COM_STMT_PREPARE_OK` packet (`0x00`, 4-byte `stmt_id`, 2-byte `num_columns`, 2-byte `num_params`).
    pub fn parse_stmt_prepare_ok(&self) -> Option<(u32, u16, u16)> {
        if self.payload.first() != Some(&0x00) || self.payload.len() < 12 {
            return None;
        }
        let stmt_id = u32::from_le_bytes([
            self.payload[1],
            self.payload[2],
            self.payload[3],
            self.payload[4],
        ]);
        let num_columns = u16::from_le_bytes([self.payload[5], self.payload[6]]);
        let num_params = u16::from_le_bytes([self.payload[7], self.payload[8]]);
        Some((stmt_id, num_columns, num_params))
    }
}

pub async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<MysqlPacket>> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    let seq_id = header[3];
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(MysqlPacket { seq_id, payload }))
}

pub async fn write_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt: &MysqlPacket,
) -> io::Result<()> {
    let len = pkt.payload.len();
    if len > MAX_PACKET_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MySQL packet exceeds 16 MiB",
        ));
    }
    let header = [
        (len & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        ((len >> 16) & 0xFF) as u8,
        pkt.seq_id,
    ];
    writer.write_all(&header).await?;
    if !pkt.payload.is_empty() {
        writer.write_all(&pkt.payload).await?;
    }
    Ok(())
}

/// Parses a MySQL length-encoded integer starting at `offset`.
/// Returns `(value, next_offset)`.
pub fn read_lenenc_int(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *buf.get(offset)?;
    match first {
        0x00..=0xFA => Some((first as u64, offset + 1)),
        0xFC => {
            let b0 = *buf.get(offset + 1)? as u64;
            let b1 = *buf.get(offset + 2)? as u64;
            Some((b0 | (b1 << 8), offset + 3))
        }
        0xFD => {
            let b0 = *buf.get(offset + 1)? as u64;
            let b1 = *buf.get(offset + 2)? as u64;
            let b2 = *buf.get(offset + 3)? as u64;
            Some((b0 | (b1 << 8) | (b2 << 16), offset + 4))
        }
        0xFE => {
            if offset + 9 > buf.len() {
                return None;
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&buf[offset + 1..offset + 9]);
            Some((u64::from_le_bytes(arr), offset + 9))
        }
        _ => None,
    }
}

/// Checks if a MySQL ColumnDefinition41 packet declares a BLOB/GEOMETRY column type
/// (`0xF9` TINY_BLOB, `0xFA` MEDIUM_BLOB, `0xFB` LONG_BLOB, `0xFC` BLOB, `0xFF` GEOMETRY).
pub fn column_def_is_blob(payload: &[u8]) -> bool {
    // Skip 6 length-encoded strings: catalog, schema, table, org_table, name, org_name
    let mut pos = 0usize;
    for _ in 0..6 {
        let Some((slen, next)) = read_lenenc_int(payload, pos) else {
            return false;
        };
        pos = next.saturating_add(slen as usize);
        if pos > payload.len() {
            return false;
        }
    }
    // Fixed-length fields marker (0x0C), charset (2 bytes), column_length (4 bytes), column_type (1 byte)
    let type_offset = pos + 1 + 2 + 4;
    let Some(&col_type) = payload.get(type_offset) else {
        return false;
    };
    matches!(col_type, 0xF9..=0xFC | 0xFF)
}

/// Serializes a list of MySQL packets directly into ready-to-send MySQL wire frames
/// (`[len: 3 bytes LE][seq: 1 byte][payload]`) so cache HITs can flush in a single zero-allocation `write_all`.
pub fn encode_wire_frames(packets: &[MysqlPacket]) -> Vec<u8> {
    let total: usize = packets.iter().map(|p| 4 + p.payload.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in packets {
        let len = p.payload.len();
        out.push((len & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(p.seq_id);
        out.extend_from_slice(&p.payload);
    }
    out
}

/// Serializes a list of MySQL packets into a compact byte buffer for QorKV RAM caching.
#[allow(dead_code)]
pub fn encode_cached_packets(packets: &[MysqlPacket]) -> Vec<u8> {
    let total: usize = 4 + packets.iter().map(|p| 5 + p.payload.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(packets.len() as u32).to_le_bytes());
    for p in packets {
        out.push(p.seq_id);
        out.extend_from_slice(&(p.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.payload);
    }
    out
}

/// Deserializes cached MySQL packets from QorKV hot RAM.
#[allow(dead_code)]
pub fn decode_cached_packets(buf: &[u8]) -> Option<Vec<MysqlPacket>> {
    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        if pos + 5 > buf.len() {
            return None;
        }
        let seq_id = buf[pos];
        let len =
            u32::from_le_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
        pos += 5;
        if pos + len > buf.len() {
            return None;
        }
        out.push(MysqlPacket {
            seq_id,
            payload: buf[pos..pos + len].to_vec(),
        });
        pos += len;
    }
    Some(out)
}
