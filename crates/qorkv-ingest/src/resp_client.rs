#![forbid(unsafe_code)]

//! Pipelined TCP RESP client for QorKV:
//! - Batched 1-RTT pipelined delta-hash & previous-price lookups (`GET` pipeline)
//! - Batched 1-RTT pipelined hash/price updates (`SET EX` pipeline)
//! - Work-Stealing queue batch ingestion (`QOR.QUEUE.WPUSH`) + Quarantine lane
//! - Optional real-time BM25/Facet search index sync (`QOR.FT.ADD`)
//! - Missing-SKU tombstone diffing & live progress status key (`feed:<id>:status`)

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
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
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

    fn encode_cmd(out: &mut Vec<u8>, args: &[&[u8]]) {
        out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for a in args {
            out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
            out.extend_from_slice(a);
            out.extend_from_slice(b"\r\n");
        }
    }

    pub fn cmd(&mut self, args: &[&[u8]]) -> Result<Vec<u8>, String> {
        let mut wire = Vec::with_capacity(128);
        Self::encode_cmd(&mut wire, args);
        self.reader
            .get_mut()
            .write_all(&wire)
            .map_err(|e| format!("RESP write error: {e}"))?;
        self.read_reply()
    }

    /// Sends N RESP commands in a single TCP write and reads N replies (true pipelining).
    pub fn pipeline(&mut self, cmds: &[Vec<Vec<u8>>]) -> Result<Vec<Vec<u8>>, String> {
        if cmds.is_empty() {
            return Ok(Vec::new());
        }
        let mut wire = Vec::with_capacity(cmds.len() * 64);
        for c in cmds {
            let refs: Vec<&[u8]> = c.iter().map(|b| b.as_slice()).collect();
            Self::encode_cmd(&mut wire, &refs);
        }
        self.reader
            .get_mut()
            .write_all(&wire)
            .map_err(|e| format!("RESP pipeline write error: {e}"))?;
        let mut replies = Vec::with_capacity(cmds.len());
        for _ in 0..cmds.len() {
            replies.push(self.read_reply()?);
        }
        Ok(replies)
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

    /// Fetches previous `<hash>|<price>` strings for a batch of keys in 1 pipelined round-trip.
    pub fn pipeline_get(&mut self, keys: &[String]) -> Result<Vec<Option<String>>, String> {
        let cmds: Vec<Vec<Vec<u8>>> = keys
            .iter()
            .map(|k| vec![b"GET".to_vec(), k.as_bytes().to_vec()])
            .collect();
        let replies = self.pipeline(&cmds)?;
        Ok(replies
            .into_iter()
            .map(|r| {
                if r == b"$-1\r\n" {
                    None
                } else {
                    Some(String::from_utf8_lossy(&r).to_string())
                }
            })
            .collect())
    }

    /// Writes `(key, value)` pairs with TTL in 1 pipelined round-trip.
    pub fn pipeline_set_ex(
        &mut self,
        pairs: &[(String, String)],
        ttl_secs: u64,
    ) -> Result<(), String> {
        if pairs.is_empty() {
            return Ok(());
        }
        let ttl_b = ttl_secs.to_string().into_bytes();
        let cmds: Vec<Vec<Vec<u8>>> = pairs
            .iter()
            .map(|(k, v)| {
                vec![
                    b"SET".to_vec(),
                    k.as_bytes().to_vec(),
                    v.as_bytes().to_vec(),
                    b"EX".to_vec(),
                    ttl_b.clone(),
                ]
            })
            .collect();
        let _ = self.pipeline(&cmds)?;
        Ok(())
    }

    /// Indexes changed products into QorKV native BM25/Facet search index (`QOR.FT.ADD`).
    pub fn pipeline_ft_add(
        &mut self,
        index: &str,
        docs: &[(String, String)],
    ) -> Result<(), String> {
        if docs.is_empty() {
            return Ok(());
        }
        let idx_b = index.as_bytes().to_vec();
        let cmds: Vec<Vec<Vec<u8>>> = docs
            .iter()
            .map(|(sku, json)| {
                vec![
                    b"QOR.FT.ADD".to_vec(),
                    idx_b.clone(),
                    sku.as_bytes().to_vec(),
                    json.as_bytes().to_vec(),
                ]
            })
            .collect();
        let _ = self.pipeline(&cmds)?;
        Ok(())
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

    pub fn get_string(&mut self, key: &str) -> Result<Option<String>, String> {
        let r = self.cmd(&[b"GET", key.as_bytes()])?;
        if r == b"$-1\r\n" {
            Ok(None)
        } else {
            Ok(Some(String::from_utf8_lossy(&r).to_string()))
        }
    }

    pub fn set_string(&mut self, key: &str, val: &str, ttl_secs: u64) -> Result<(), String> {
        let ttl = ttl_secs.to_string();
        let _ = self.cmd(&[
            b"SET",
            key.as_bytes(),
            val.as_bytes(),
            b"EX",
            ttl.as_bytes(),
        ])?;
        Ok(())
    }
}
