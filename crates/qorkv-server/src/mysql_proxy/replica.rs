#![forbid(unsafe_code)]

//! Pure-Rust MySQL 5.x–8.x / MariaDB Read-Replica client connector for Read/Write Split.
//! Implements RFC 3174 SHA-1 (`mysql_native_password`) with zero `unsafe` code and zero external crates.

use super::packet::{read_packet, write_packet, MysqlPacket, CLIENT_DEPRECATE_EOF, COM_INIT_DB};
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;

/// Extracts the client username and optional initial database from a client `HandshakeResponse41` payload.
pub fn parse_client_handshake_user_db(payload: &[u8]) -> (Option<String>, Option<String>) {
    // 4 bytes flags + 4 bytes max_packet + 1 byte charset + 23 bytes reserved = 32 bytes
    if payload.len() <= 32 {
        return (None, None);
    }
    let flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let rest = &payload[32..];
    let Some(nul_pos) = rest.iter().position(|&b| b == 0) else {
        return (None, None);
    };
    let user = String::from_utf8_lossy(&rest[..nul_pos]).to_string();
    let mut pos = nul_pos + 1;

    // Skip auth response bytes
    if (flags & CLIENT_SECURE_CONNECTION) != 0 {
        if let Some(&auth_len) = rest.get(pos) {
            pos = pos.saturating_add(1 + auth_len as usize);
        }
    } else if let Some(rel_nul) = rest.get(pos..).and_then(|s| s.iter().position(|&b| b == 0)) {
        pos = pos.saturating_add(rel_nul + 1);
    }

    let db = if (flags & CLIENT_CONNECT_WITH_DB) != 0 {
        rest.get(pos..).and_then(|slice| {
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            if end > 0 {
                Some(String::from_utf8_lossy(&slice[..end]).to_string())
            } else {
                None
            }
        })
    } else {
        None
    };

    (if user.is_empty() { None } else { Some(user) }, db)
}

/// Extracts the 20-byte auth scramble from a server `HandshakeV10` packet.
pub fn parse_handshake_v10_scramble(payload: &[u8]) -> Option<[u8; 20]> {
    if payload.first() != Some(&10) {
        return None;
    }
    let nul_pos = payload[1..].iter().position(|&b| b == 0)? + 1;
    // After server_version\0: 4 bytes conn_id, 8 bytes auth_plugin_data_part_1, 1 byte filler
    let part1_start = nul_pos + 1 + 4;
    if payload.len() < part1_start + 8 + 1 + 2 {
        return None;
    }
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&payload[part1_start..part1_start + 8]);

    // After part1 (8) + filler (1) + cap_low (2) + charset (1) + status (2) + cap_high (2) + auth_len (1) + reserved (10) = 27 bytes
    let part2_start = part1_start + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    if payload.len() >= part2_start + 12 {
        scramble[8..20].copy_from_slice(&payload[part2_start..part2_start + 12]);
    }
    Some(scramble)
}

/// Computes the MySQL `mysql_native_password` token:
/// `SHA1(password) XOR SHA1(scramble || SHA1(SHA1(password)))`.
pub fn mysql_native_password_token(password: &str, scramble: &[u8; 20]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = sha1_digest(password.as_bytes());
    let stage2 = sha1_digest(&stage1);
    let mut combined = [0u8; 40];
    combined[..20].copy_from_slice(scramble);
    combined[20..40].copy_from_slice(&stage2);
    let mask = sha1_digest(&combined);
    let mut token = Vec::with_capacity(20);
    for i in 0..20 {
        token.push(stage1[i] ^ mask[i]);
    }
    token
}

/// Connects to a Read-Replica MySQL/MariaDB server and completes `HandshakeV10` authentication.
pub async fn connect_and_authenticate_replica(
    addr: &str,
    user: &str,
    password: &str,
    database: Option<&str>,
    deprecate_eof: bool,
) -> io::Result<TcpStream> {
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "replica connect timeout"))??;
    let _ = stream.set_nodelay(true);

    let greeting = read_packet(&mut stream).await?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "replica closed on greeting")
    })?;
    if greeting.is_err() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "replica returned ERR on greeting",
        ));
    }

    let scramble = parse_handshake_v10_scramble(&greeting.payload).unwrap_or([0u8; 20]);
    let auth_token = mysql_native_password_token(password, &scramble);

    let mut flags = CLIENT_LONG_PASSWORD
        | CLIENT_LONG_FLAG
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH;
    if deprecate_eof {
        flags |= CLIENT_DEPRECATE_EOF;
    }
    if database.is_some() {
        flags |= CLIENT_CONNECT_WITH_DB;
    }

    let mut resp = Vec::with_capacity(96);
    resp.extend_from_slice(&flags.to_le_bytes());
    resp.extend_from_slice(&(0x00FF_FFFFu32).to_le_bytes());
    resp.push(0x21); // utf8_general_ci
    resp.extend_from_slice(&[0u8; 23]);
    resp.extend_from_slice(user.as_bytes());
    resp.push(0);
    resp.push(auth_token.len() as u8);
    resp.extend_from_slice(&auth_token);
    if let Some(db) = database {
        resp.extend_from_slice(db.as_bytes());
        resp.push(0);
    }
    resp.extend_from_slice(b"mysql_native_password\0");

    write_packet(
        &mut stream,
        &MysqlPacket {
            seq_id: greeting.seq_id.wrapping_add(1),
            payload: resp,
        },
    )
    .await?;
    stream.flush().await?;

    let auth_result = read_packet(&mut stream)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "replica closed on auth"))?;
    if !auth_result.is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replica authentication rejected",
        ));
    }
    Ok(stream)
}

/// Synchronizes the active database (`COM_INIT_DB`) on an existing replica connection.
pub async fn sync_replica_db(replica: &mut TcpStream, db: &str) -> io::Result<()> {
    let mut payload = Vec::with_capacity(1 + db.len());
    payload.push(COM_INIT_DB);
    payload.extend_from_slice(db.as_bytes());
    write_packet(replica, &MysqlPacket { seq_id: 0, payload }).await?;
    replica.flush().await?;
    let resp = read_packet(replica)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "replica closed on USE db"))?;
    if resp.is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "replica rejected COM_INIT_DB",
        ));
    }
    Ok(())
}

/// Pure-Rust RFC 3174 SHA-1 implementation (used exclusively for MySQL `mysql_native_password` handshake).
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_rfc3174_test_vector() {
        let digest = sha1_digest(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
    }
}
