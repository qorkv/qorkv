#![forbid(unsafe_code)]

//! Lightweight synchronous TCP RESP client for QorKV delta-hash deduplication
//! and Work-Stealing queue batch ingestion (`QOR.QUEUE.WPUSH`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct RespClient {
    reader: BufReader<TcpStream>,
}

impl RespClient {
    pub fn connect(addr: &str, tenant: &str, token: &str) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr} failed: {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let mut client = Self {
            reader: BufReader::new(stream),
        };
        let auth_reply = client.cmd(&[b"AUTH", tenant.as_bytes(), token.as_bytes()])?;
        if !auth_reply.starts_with(b"+OK") {
            return Err(format!(
                "QorKV AUTH failed: {}",
                String::from_utf8_lossy(&auth_reply).trim()
            ));
        }
        Ok(client)
    }

    pub fn cmd(&mut self, args: &[&[u8]]) -> Result<Vec<u8>, String> {
        let mut wire = Vec::with_capacity(128);
        wire.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for a in args {
            wire.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            wire.extend_from_slice(a);
            wire.extend_from_slice(b"\r\n");
        }
        self.reader
            .get_mut()
            .write_all(&wire)
            .map_err(|e| format!("RESP write error: {e}"))?;
        self.read_reply()
    }

    fn read_reply(&mut self) -> Result<Vec<u8>, String> {
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .map_err(|e| format!("RESP read error: {e}"))?;
        if line.is_empty() {
            return Err("RESP EOF".into());
        }
        if let Some(rest) = line.strip_prefix('$') {
            let len: isize = rest.trim().parse().unwrap_or(-1);
            if len < 0 {
                return Ok(b"$-1\r\n".to_vec());
            }
            let mut body = vec![0u8; (len as usize) + 2];
            self.reader
                .read_exact(&mut body)
                .map_err(|e| format!("RESP bulk read error: {e}"))?;
            body.truncate(len as usize);
            return Ok(body);
        }
        Ok(line.into_bytes())
    }

    /// Returns `true` if the product's `delta_hash` is new or changed in QorKV,
    /// updating the stored hash with TTL on change.
    pub fn check_and_update_delta(
        &mut self,
        hash_key: &str,
        delta_hash: &str,
        ttl_secs: u64,
    ) -> Result<bool, String> {
        let existing = self.cmd(&[b"GET", hash_key.as_bytes()])?;
        if existing == delta_hash.as_bytes() {
            return Ok(false);
        }
        let ttl_str = ttl_secs.to_string();
        let _ = self.cmd(&[
            b"SET",
            hash_key.as_bytes(),
            delta_hash.as_bytes(),
            b"EX",
            ttl_str.as_bytes(),
        ])?;
        Ok(true)
    }

    /// Pushes a JSON batch into QorKV's distributed Work-Stealing queue (`QOR.QUEUE.WPUSH`).
    pub fn wpush_batch(
        &mut self,
        pool: &str,
        worker_lane: &str,
        batch_json: &[u8],
    ) -> Result<(), String> {
        let rep = self.cmd(&[
            b"QOR.QUEUE.WPUSH",
            pool.as_bytes(),
            worker_lane.as_bytes(),
            batch_json,
        ])?;
        if rep.starts_with(b"-ERR") {
            return Err(format!(
                "QOR.QUEUE.WPUSH error: {}",
                String::from_utf8_lossy(&rep).trim()
            ));
        }
        Ok(())
    }
}
