#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::TcpStream;

#[derive(Debug, Clone, PartialEq)]
pub enum RespValue {
    SimpleString(String),
    BulkString(String),
    Integer(i64),
    Array(Vec<RespValue>),
    Map(BTreeMap<String, RespValue>),
    Null,
}

impl RespValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RespValue::SimpleString(s) | RespValue::BulkString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            RespValue::Integer(n) => Some(*n),
            _ => None,
        }
    }
}

/// Zero-dependency, `#![forbid(unsafe_code)]` Rust client for QorKV.
pub struct QorkvClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
}

impl QorkvClient {
    pub fn connect(addr: &str) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        let writer_stream = stream.try_clone()?;
        Ok(Self {
            reader: BufReader::with_capacity(65536, stream),
            writer: BufWriter::with_capacity(65536, writer_stream),
        })
    }

    pub fn auth(&mut self, token: &str) -> io::Result<RespValue> {
        self.command(&["AUTH", token])
    }

    pub fn hello(&mut self, proto_version: u8) -> io::Result<RespValue> {
        let v = proto_version.to_string();
        self.command(&["HELLO", &v])
    }

    pub fn get(&mut self, key: &str) -> io::Result<Option<String>> {
        match self.command(&["GET", key])? {
            RespValue::BulkString(s) | RespValue::SimpleString(s) => Ok(Some(s)),
            RespValue::Null => Ok(None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GET reply: {other:?}"),
            )),
        }
    }

    pub fn set(&mut self, key: &str, value: &str, ttl_secs: Option<u64>) -> io::Result<bool> {
        let reply = if let Some(ttl) = ttl_secs {
            let t = ttl.to_string();
            self.command(&["SET", key, value, "EX", &t])?
        } else {
            self.command(&["SET", key, value])?
        };
        Ok(reply.as_str() == Some("OK"))
    }

    pub fn del(&mut self, keys: &[&str]) -> io::Result<i64> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut args = Vec::with_capacity(keys.len() + 1);
        args.push("DEL");
        args.extend_from_slice(keys);
        Ok(self.command(&args)?.as_i64().unwrap_or(0))
    }

    pub fn query(&mut self, sql: &str) -> io::Result<RespValue> {
        self.command(&["QOR.SQL", sql])
    }

    pub fn vec_search(
        &mut self,
        index: &str,
        vector: &[f32],
        top_k: usize,
    ) -> io::Result<RespValue> {
        let csv = vector
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let k = top_k.to_string();
        self.command(&["VEC.SEARCH", index, &csv, &k])
    }

    pub fn queue_push(
        &mut self,
        queue: &str,
        payload: &str,
        delay_secs: u64,
    ) -> io::Result<RespValue> {
        let d = delay_secs.to_string();
        self.command(&["QOR.QUEUE.PUSH", queue, payload, &d])
    }

    pub fn command(&mut self, args: &[&str]) -> io::Result<RespValue> {
        write!(self.writer, "*{}\r\n", args.len())?;
        for arg in args {
            write!(self.writer, "${}\r\n{}\r\n", arg.len(), arg)?;
        }
        self.writer.flush()?;
        self.read_resp()
    }

    fn read_resp(&mut self) -> io::Result<RespValue> {
        let mut prefix = [0u8; 1];
        self.reader.read_exact(&mut prefix)?;
        match prefix[0] {
            b'+' => Ok(RespValue::SimpleString(self.read_line()?)),
            b'-' => Err(io::Error::other(format!(
                "QorKV error: {}",
                self.read_line()?
            ))),
            b':' => {
                let line = self.read_line()?;
                let n = line
                    .parse::<i64>()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                Ok(RespValue::Integer(n))
            }
            b'$' => {
                let len = self
                    .read_line()?
                    .parse::<isize>()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let mut buf = vec![0u8; len as usize];
                self.reader.read_exact(&mut buf)?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf)?;
                let s = String::from_utf8(buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                Ok(RespValue::BulkString(s))
            }
            b'*' => {
                let count = self
                    .read_line()?
                    .parse::<isize>()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if count < 0 {
                    return Ok(RespValue::Null);
                }
                let mut items = Vec::with_capacity(count as usize);
                let mut first_err: Option<io::Error> = None;
                for _ in 0..count {
                    match self.read_resp() {
                        Ok(v) => items.push(v),
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            items.push(RespValue::Null);
                        }
                    }
                }
                if let Some(err) = first_err {
                    return Err(err);
                }
                Ok(RespValue::Array(items))
            }
            b'%' => {
                let pairs = self
                    .read_line()?
                    .parse::<isize>()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if pairs < 0 {
                    return Ok(RespValue::Null);
                }
                let mut map = BTreeMap::new();
                for _ in 0..pairs {
                    let k = self.read_resp()?.as_str().unwrap_or_default().to_string();
                    let v = self.read_resp()?;
                    map.insert(k, v);
                }
                Ok(RespValue::Map(map))
            }
            b'_' => {
                let _ = self.read_line()?;
                Ok(RespValue::Null)
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected RESP prefix: {}", other as char),
            )),
        }
    }

    fn read_line(&mut self) -> io::Result<String> {
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }
}
