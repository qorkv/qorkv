use crate::{Command, ProtoError, Reply};
use bytes::{Buf, BytesMut};

/// Streaming RESP2/RESP3 array command parser. Returns Ok(None) if buffer has an incomplete frame.
pub fn try_parse_command(
    buf: &mut BytesMut,
    max_frame_bytes: usize,
) -> Result<Option<Command>, ProtoError> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf.len() > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge(max_frame_bytes));
    }

    if buf[0] != b'*' {
        // Support inline PING/QUIT for redis-cli / telnet convenience
        if let Some(pos) = find_crlf(buf, 0) {
            let line = String::from_utf8_lossy(&buf[..pos]).trim().to_string();
            buf.advance(pos + 2);
            let parts: Vec<Vec<u8>> = line
                .split_whitespace()
                .map(|s| s.as_bytes().to_vec())
                .collect();
            if parts.is_empty() {
                return Ok(None);
            }
            return parse_args(parts).map(Some);
        }
        return Ok(None);
    }

    let Some(first_crlf) = find_crlf(buf, 1) else {
        return Ok(None);
    };
    let count_str = std::str::from_utf8(&buf[1..first_crlf])
        .map_err(|_| ProtoError::Malformed("non-utf8 array length".to_string()))?;
    let arg_count: usize = count_str
        .parse()
        .map_err(|_| ProtoError::Malformed("invalid array length".to_string()))?;
    if arg_count == 0 || arg_count > 10_000 {
        return Err(ProtoError::Malformed("invalid argument count".to_string()));
    }

    let mut cursor = first_crlf + 2;
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(arg_count);

    // Zero-allocation scan pass: verify the entire frame is present before copying any bulk slices.
    for _ in 0..arg_count {
        if cursor >= buf.len() {
            return Ok(None);
        }
        if buf[cursor] != b'$' {
            return Err(ProtoError::Malformed(
                "expected bulk string '$'".to_string(),
            ));
        }
        let Some(len_crlf) = find_crlf(buf, cursor + 1) else {
            return Ok(None);
        };
        let len_str = std::str::from_utf8(&buf[cursor + 1..len_crlf])
            .map_err(|_| ProtoError::Malformed("non-utf8 bulk length".to_string()))?;
        let bulk_len: usize = len_str
            .parse()
            .map_err(|_| ProtoError::Malformed("invalid bulk length".to_string()))?;
        if bulk_len > max_frame_bytes {
            return Err(ProtoError::FrameTooLarge(max_frame_bytes));
        }

        let data_start = len_crlf + 2;
        let Some(data_end) = data_start.checked_add(bulk_len) else {
            return Err(ProtoError::FrameTooLarge(max_frame_bytes));
        };
        let Some(next_cursor) = data_end.checked_add(2) else {
            return Err(ProtoError::FrameTooLarge(max_frame_bytes));
        };
        if buf.len() < next_cursor {
            return Ok(None);
        }
        if &buf[data_end..next_cursor] != b"\r\n" {
            return Err(ProtoError::Malformed(
                "missing bulk trailing CRLF".to_string(),
            ));
        }
        spans.push((data_start, data_end));
        cursor = next_cursor;
    }

    let mut args = Vec::with_capacity(arg_count);
    for (s, e) in spans {
        args.push(buf[s..e].to_vec());
    }
    buf.advance(cursor);
    parse_args(args).map(Some)
}

pub fn encode_reply(reply: &Reply) -> Vec<u8> {
    let mut out = Vec::new();
    encode_reply_into(reply, &mut out);
    out
}

fn sanitize_resp_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

/// Zero-allocation pipelined encoder that appends directly into a reusable `BytesMut` buffer.
pub fn encode_reply_bytes(reply: &Reply, out: &mut BytesMut) {
    use bytes::BufMut;
    match reply {
        Reply::Simple(s) => {
            out.put_u8(b'+');
            out.put_slice(sanitize_resp_line(s).as_bytes());
            out.put_slice(b"\r\n");
        }
        Reply::Error(e) => {
            out.put_u8(b'-');
            out.put_slice(sanitize_resp_line(e).as_bytes());
            out.put_slice(b"\r\n");
        }
        Reply::Integer(n) => {
            out.put_u8(b':');
            out.put_slice(n.to_string().as_bytes());
            out.put_slice(b"\r\n");
        }
        Reply::Nil => {
            out.put_slice(b"$-1\r\n");
        }
        Reply::Bulk(b) => {
            out.put_u8(b'$');
            out.put_slice(b.len().to_string().as_bytes());
            out.put_slice(b"\r\n");
            out.put_slice(b);
            out.put_slice(b"\r\n");
        }
        Reply::Array(items) => {
            out.put_u8(b'*');
            out.put_slice(items.len().to_string().as_bytes());
            out.put_slice(b"\r\n");
            for item in items {
                encode_reply_bytes(item, out);
            }
        }
    }
}

fn encode_reply_into(reply: &Reply, out: &mut Vec<u8>) {
    match reply {
        Reply::Simple(s) => {
            out.push(b'+');
            out.extend_from_slice(sanitize_resp_line(s).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        Reply::Error(e) => {
            out.push(b'-');
            out.extend_from_slice(sanitize_resp_line(e).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        Reply::Integer(n) => {
            out.push(b':');
            out.extend_from_slice(n.to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        Reply::Nil => {
            out.extend_from_slice(b"$-1\r\n");
        }
        Reply::Bulk(b) => {
            out.push(b'$');
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n");
        }
        Reply::Array(items) => {
            out.push(b'*');
            out.extend_from_slice(items.len().to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
            for item in items {
                encode_reply_into(item, out);
            }
        }
    }
}

/// Zero-bounds-check fast CRLF scanner using slice slicing so LLVM eliminates inner bounds checks.
#[inline]
fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    let slice = buf.get(start..)?;
    let mut pos = 0usize;
    while pos + 1 < slice.len() {
        let rel = slice[pos..slice.len() - 1]
            .iter()
            .position(|&b| b == b'\r')?;
        let idx = pos + rel;
        if slice[idx + 1] == b'\n' {
            return Some(start + idx);
        }
        pos = idx + 1;
    }
    None
}

fn as_str(bytes: &[u8]) -> Result<String, ProtoError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| ProtoError::Malformed("expected UTF-8 string".to_string()))
}

fn parse_args(args: Vec<Vec<u8>>) -> Result<Command, ProtoError> {
    let cmd = as_str(&args[0])?.to_uppercase();
    match cmd.as_str() {
        "PING" => Ok(Command::Ping(
            args.get(1).map(|b| String::from_utf8_lossy(b).to_string()),
        )),
        "HELLO" => {
            let ver = match args.get(1) {
                None => 2u8,
                Some(b) => match as_str(b)?.as_str() {
                    "2" => 2u8,
                    "3" => 3u8,
                    other => {
                        return Err(ProtoError::Malformed(format!(
                            "NOPROTO unsupported protocol version '{other}'"
                        )));
                    }
                },
            };
            Ok(Command::Hello { proto_ver: ver })
        }
        "AUTH" => match args.len() {
            2 => Ok(Command::Auth {
                tenant: None,
                token: as_str(&args[1])?,
            }),
            3 => Ok(Command::Auth {
                tenant: Some(as_str(&args[1])?),
                token: as_str(&args[2])?,
            }),
            _ => Err(ProtoError::WrongArity("AUTH".to_string())),
        },
        "GET" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("GET".to_string()));
            }
            Ok(Command::Get {
                key: as_str(&args[1])?,
            })
        }
        "SET" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("SET".to_string()));
            }
            let key = as_str(&args[1])?;
            let value = args[2].clone();
            let mut ttl_ms = None;
            let mut nx = false;
            let mut i = 3;
            while i < args.len() {
                let flag = as_str(&args[i])?.to_uppercase();
                match flag.as_str() {
                    "EX" if i + 1 < args.len() => {
                        let secs: u64 = as_str(&args[i + 1])?
                            .parse()
                            .map_err(|_| ProtoError::Malformed("invalid EX seconds".to_string()))?;
                        ttl_ms = Some(secs.saturating_mul(1000));
                        i += 2;
                    }
                    "PX" if i + 1 < args.len() => {
                        let ms: u64 = as_str(&args[i + 1])?
                            .parse()
                            .map_err(|_| ProtoError::Malformed("invalid PX ms".to_string()))?;
                        ttl_ms = Some(ms);
                        i += 2;
                    }
                    "NX" => {
                        nx = true;
                        i += 1;
                    }
                    _ => {
                        return Err(ProtoError::Malformed(format!(
                            "unsupported SET option: {flag}"
                        )))
                    }
                }
            }
            Ok(Command::Set {
                key,
                value,
                ttl_ms,
                nx,
            })
        }
        "SETEX" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("SETEX".to_string()));
            }
            let secs: u64 = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid SETEX seconds".to_string()))?;
            Ok(Command::Set {
                key: as_str(&args[1])?,
                value: args[3].clone(),
                ttl_ms: Some(secs.saturating_mul(1000)),
                nx: false,
            })
        }
        "DEL" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("DEL".to_string()));
            }
            let keys = args[1..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::Del { keys })
        }
        "EXISTS" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("EXISTS".to_string()));
            }
            Ok(Command::Exists {
                key: as_str(&args[1])?,
            })
        }
        "EXPIRE" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("EXPIRE".to_string()));
            }
            let secs: u64 = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid EXPIRE seconds".to_string()))?;
            Ok(Command::Expire {
                key: as_str(&args[1])?,
                ttl_ms: secs.saturating_mul(1000),
            })
        }
        "TTL" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("TTL".to_string()));
            }
            Ok(Command::Ttl {
                key: as_str(&args[1])?,
            })
        }
        "INCR" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("INCR".to_string()));
            }
            Ok(Command::Incr {
                key: as_str(&args[1])?,
                by: 1,
            })
        }
        "INCRBY" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("INCRBY".to_string()));
            }
            let by: i64 = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid INCRBY delta".to_string()))?;
            Ok(Command::Incr {
                key: as_str(&args[1])?,
                by,
            })
        }
        "MGET" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("MGET".to_string()));
            }
            let keys = args[1..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::MGet { keys })
        }
        "HGET" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("HGET".to_string()));
            }
            Ok(Command::HGet {
                key: as_str(&args[1])?,
                field: as_str(&args[2])?,
            })
        }
        "HSET" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("HSET".to_string()));
            }
            Ok(Command::HSet {
                key: as_str(&args[1])?,
                field: as_str(&args[2])?,
                value: args[3].clone(),
            })
        }
        "HGETALL" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("HGETALL".to_string()));
            }
            Ok(Command::HGetAll {
                key: as_str(&args[1])?,
            })
        }
        "HINCRBY" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("HINCRBY".to_string()));
            }
            let by: i64 = as_str(&args[3])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid HINCRBY delta".to_string()))?;
            Ok(Command::HIncrBy {
                key: as_str(&args[1])?,
                field: as_str(&args[2])?,
                by,
            })
        }
        "ZADD" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("ZADD".to_string()));
            }
            let score: f64 = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid ZADD score".to_string()))?;
            Ok(Command::ZAdd {
                key: as_str(&args[1])?,
                score,
                member: as_str(&args[3])?,
            })
        }
        "ZRANGE" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("ZRANGE".to_string()));
            }
            let start: isize = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid ZRANGE start".to_string()))?;
            let stop: isize = as_str(&args[3])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid ZRANGE stop".to_string()))?;
            Ok(Command::ZRange {
                key: as_str(&args[1])?,
                start,
                stop,
            })
        }
        "ZSCORE" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("ZSCORE".to_string()));
            }
            Ok(Command::ZScore {
                key: as_str(&args[1])?,
                member: as_str(&args[2])?,
            })
        }
        "ZREM" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("ZREM".to_string()));
            }
            Ok(Command::ZRem {
                key: as_str(&args[1])?,
                member: as_str(&args[2])?,
            })
        }
        "BF.ADD" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("BF.ADD".to_string()));
            }
            Ok(Command::BfAdd {
                key: as_str(&args[1])?,
                item: args[2].clone(),
            })
        }
        "BF.EXISTS" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("BF.EXISTS".to_string()));
            }
            Ok(Command::BfExists {
                key: as_str(&args[1])?,
                item: args[2].clone(),
            })
        }
        "QOR.EPOCH.BUMP" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.EPOCH.BUMP".to_string()));
            }
            Ok(Command::QorEpochBump {
                scope: as_str(&args[1])?,
            })
        }
        "QOR.IDEMPOTENT" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.IDEMPOTENT".to_string()));
            }
            let secs: u64 = as_str(&args[3])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid QOR.IDEMPOTENT ttl".to_string()))?;
            Ok(Command::QorIdempotent {
                key: as_str(&args[1])?,
                value: args[2].clone(),
                ttl_ms: secs.saturating_mul(1000),
            })
        }
        "QOR.COMPACT" => Ok(Command::QorCompact),
        "QOR.REKEY" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.REKEY".to_string()));
            }
            Ok(Command::QorRekey {
                new_key_hex: as_str(&args[1])?,
            })
        }
        "QOR.SWEEP" => Ok(Command::QorSweep),
        "QOR.SAVE" | "SAVE" => Ok(Command::QorSave),
        "QOR.REPL.PULL" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("QOR.REPL.PULL".to_string()));
            }
            let offset: u64 = as_str(&args[1])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid QOR.REPL.PULL offset".to_string()))?;
            let mut limit: usize = 500;
            let mut compress_lz4 = false;
            for arg in &args[2..] {
                if let Ok(s) = std::str::from_utf8(arg) {
                    if s.eq_ignore_ascii_case("LZ4") {
                        compress_lz4 = true;
                    } else if let Ok(n) = s.parse::<usize>() {
                        limit = n;
                    }
                }
            }
            Ok(Command::QorReplPull {
                offset,
                limit,
                compress_lz4,
            })
        }
        "QOR.REPL.INFO" => Ok(Command::QorReplInfo),
        "QOR.DOC.PUT" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.DOC.PUT".to_string()));
            }
            Ok(Command::QorDocPut {
                collection: as_str(&args[1])?,
                id: as_str(&args[2])?,
                json: args[3].clone(),
            })
        }
        "QOR.DOC.DEL" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.DOC.DEL".to_string()));
            }
            Ok(Command::QorDocDel {
                collection: as_str(&args[1])?,
                id: as_str(&args[2])?,
            })
        }
        "QOR.INDEX.CREATE" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.INDEX.CREATE".to_string()));
            }
            Ok(Command::QorIndexCreate {
                collection: as_str(&args[1])?,
                field: as_str(&args[2])?,
            })
        }
        "QOR.QUERY" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.QUERY".to_string()));
            }
            Ok(Command::QorQuery {
                sql: as_str(&args[1])?,
            })
        }
        "QOR.RATELIMIT" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.RATELIMIT".to_string()));
            }
            let limit: u64 = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid QOR.RATELIMIT limit".to_string()))?;
            let window_ms: u64 = as_str(&args[3])?.parse().map_err(|_| {
                ProtoError::Malformed("invalid QOR.RATELIMIT window_ms".to_string())
            })?;
            Ok(Command::QorRateLimit {
                key: as_str(&args[1])?,
                limit,
                window_ms,
            })
        }
        "VEC.SET" => {
            if args.len() < 4 || args.len() > 5 {
                return Err(ProtoError::WrongArity("VEC.SET".to_string()));
            }
            Ok(Command::VecSet {
                index: as_str(&args[1])?,
                id: as_str(&args[2])?,
                vector: as_str(&args[3])?,
                meta: args.get(4).cloned(),
            })
        }
        "VEC.DEL" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("VEC.DEL".to_string()));
            }
            Ok(Command::VecDel {
                index: as_str(&args[1])?,
                id: as_str(&args[2])?,
            })
        }
        "VEC.SEARCH" => {
            if args.len() < 3 || args.len() > 4 {
                return Err(ProtoError::WrongArity("VEC.SEARCH".to_string()));
            }
            let top_k: usize = args
                .get(3)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10);
            Ok(Command::VecSearch {
                index: as_str(&args[1])?,
                vector: as_str(&args[2])?,
                top_k,
            })
        }
        "VEC.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("VEC.INFO".to_string()));
            }
            Ok(Command::VecInfo {
                index: as_str(&args[1])?,
            })
        }
        "QOR.AUDIT.VERIFY" => Ok(Command::QorAuditVerify),
        "QOR.METRICS" => Ok(Command::QorMetrics),
        "QOR.HOTKEYS" => {
            let top_n = args
                .get(1)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10);
            Ok(Command::QorHotKeys { top_n })
        }
        "LPUSH" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("LPUSH".to_string()));
            }
            Ok(Command::LPush {
                key: as_str(&args[1])?,
                values: args[2..].to_vec(),
            })
        }
        "RPUSH" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("RPUSH".to_string()));
            }
            Ok(Command::RPush {
                key: as_str(&args[1])?,
                values: args[2..].to_vec(),
            })
        }
        "LPOP" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("LPOP".to_string()));
            }
            Ok(Command::LPop {
                key: as_str(&args[1])?,
            })
        }
        "RPOP" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("RPOP".to_string()));
            }
            Ok(Command::RPop {
                key: as_str(&args[1])?,
            })
        }
        "LRANGE" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("LRANGE".to_string()));
            }
            let start: isize = as_str(&args[2])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid LRANGE start".to_string()))?;
            let stop: isize = as_str(&args[3])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid LRANGE stop".to_string()))?;
            Ok(Command::LRange {
                key: as_str(&args[1])?,
                start,
                stop,
            })
        }
        "LLEN" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("LLEN".to_string()));
            }
            Ok(Command::LLen {
                key: as_str(&args[1])?,
            })
        }
        "SADD" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("SADD".to_string()));
            }
            let members = args[2..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::SAdd {
                key: as_str(&args[1])?,
                members,
            })
        }
        "SREM" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("SREM".to_string()));
            }
            let members = args[2..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::SRem {
                key: as_str(&args[1])?,
                members,
            })
        }
        "SMEMBERS" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("SMEMBERS".to_string()));
            }
            Ok(Command::SMembers {
                key: as_str(&args[1])?,
            })
        }
        "SISMEMBER" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("SISMEMBER".to_string()));
            }
            Ok(Command::SIsMember {
                key: as_str(&args[1])?,
                member: as_str(&args[2])?,
            })
        }
        "SCARD" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("SCARD".to_string()));
            }
            Ok(Command::SCard {
                key: as_str(&args[1])?,
            })
        }
        "PFADD" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("PFADD".to_string()));
            }
            Ok(Command::PfAdd {
                key: as_str(&args[1])?,
                items: args[2..].to_vec(),
            })
        }
        "PFCOUNT" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("PFCOUNT".to_string()));
            }
            Ok(Command::PfCount {
                key: as_str(&args[1])?,
            })
        }
        "SCAN" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("SCAN".to_string()));
            }
            let cursor: usize = as_str(&args[1])?
                .parse()
                .map_err(|_| ProtoError::Malformed("invalid SCAN cursor".to_string()))?;
            let mut pattern = None;
            let mut count = 100usize;
            let mut i = 2;
            while i < args.len() {
                let opt = as_str(&args[i])?.to_uppercase();
                match opt.as_str() {
                    "MATCH" if i + 1 < args.len() => {
                        pattern = Some(as_str(&args[i + 1])?);
                        i += 2;
                    }
                    "COUNT" if i + 1 < args.len() => {
                        count = as_str(&args[i + 1])?
                            .parse()
                            .map_err(|_| ProtoError::Malformed("invalid SCAN COUNT".to_string()))?;
                        i += 2;
                    }
                    _ => {
                        return Err(ProtoError::Malformed(format!(
                            "unsupported SCAN option: {opt}"
                        )))
                    }
                }
            }
            Ok(Command::Scan {
                cursor,
                pattern,
                count,
            })
        }
        "PUBLISH" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("PUBLISH".to_string()));
            }
            Ok(Command::Publish {
                channel: as_str(&args[1])?,
                payload: args[2].clone(),
            })
        }
        "QOR.QUEUE.WPUSH" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.WPUSH".to_string()));
            }
            Ok(Command::QorQueueWpush {
                pool: as_str(&args[1])?,
                worker_lane: as_str(&args[2])?,
                payload: args[3].clone(),
            })
        }
        "QOR.QUEUE.STEAL" => {
            if args.len() < 3 || args.len() > 4 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.STEAL".to_string()));
            }
            let visibility_timeout_ms = if args.len() == 4 {
                as_str(&args[3])?
                    .parse::<u64>()
                    .map_err(|_| ProtoError::Malformed("invalid visibility_ms".to_string()))?
            } else {
                30_000
            };
            Ok(Command::QorQueueSteal {
                pool: as_str(&args[1])?,
                worker_lane: as_str(&args[2])?,
                visibility_timeout_ms,
            })
        }
        "QOR.QUEUE.WACK" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.WACK".to_string()));
            }
            let job_id = as_str(&args[2])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid job_id".to_string()))?;
            Ok(Command::QorQueueWack {
                pool: as_str(&args[1])?,
                job_id,
            })
        }
        "QOR.QUEUE.WSTATS" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.WSTATS".to_string()));
            }
            Ok(Command::QorQueueWstats {
                pool: as_str(&args[1])?,
            })
        }
        "QOR.QUEUE.PUSH" => {
            if args.len() < 3 || args.len() > 5 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.PUSH".to_string()));
            }
            let delay_ms = if args.len() >= 4 {
                as_str(&args[3])?
                    .parse::<u64>()
                    .map_err(|_| ProtoError::Malformed("invalid delay_ms".to_string()))?
            } else {
                0
            };
            let max_retries = if args.len() == 5 {
                as_str(&args[4])?
                    .parse::<u32>()
                    .map_err(|_| ProtoError::Malformed("invalid max_retries".to_string()))?
            } else {
                3
            };
            Ok(Command::QorQueuePush {
                queue: as_str(&args[1])?,
                payload: args[2].clone(),
                delay_ms,
                max_retries,
            })
        }
        "QOR.QUEUE.POP" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.POP".to_string()));
            }
            let visibility_timeout_ms = if args.len() == 3 {
                as_str(&args[2])?.parse::<u64>().map_err(|_| {
                    ProtoError::Malformed("invalid visibility_timeout_ms".to_string())
                })?
            } else {
                30_000
            };
            Ok(Command::QorQueuePop {
                queue: as_str(&args[1])?,
                visibility_timeout_ms,
            })
        }
        "QOR.QUEUE.ACK" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.ACK".to_string()));
            }
            let job_id = as_str(&args[2])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid job_id".to_string()))?;
            Ok(Command::QorQueueAck {
                queue: as_str(&args[1])?,
                job_id,
            })
        }
        "QOR.QUEUE.NACK" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.NACK".to_string()));
            }
            let job_id = as_str(&args[2])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid job_id".to_string()))?;
            Ok(Command::QorQueueNack {
                queue: as_str(&args[1])?,
                job_id,
            })
        }
        "QOR.QUEUE.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.QUEUE.INFO".to_string()));
            }
            Ok(Command::QorQueueInfo {
                queue: as_str(&args[1])?,
            })
        }
        "QOR.FT.ADD" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.FT.ADD".to_string()));
            }
            Ok(Command::QorFtAdd {
                index: as_str(&args[1])?,
                id: as_str(&args[2])?,
                json: args[3].clone(),
            })
        }
        "QOR.FT.DEL" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.FT.DEL".to_string()));
            }
            Ok(Command::QorFtDel {
                index: as_str(&args[1])?,
                id: as_str(&args[2])?,
            })
        }
        "QOR.FT.SEARCH" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("QOR.FT.SEARCH".to_string()));
            }
            let mut options = Vec::with_capacity(args.len().saturating_sub(3));
            for a in &args[3..] {
                options.push(as_str(a)?);
            }
            Ok(Command::QorFtSearch {
                index: as_str(&args[1])?,
                query: as_str(&args[2])?,
                options,
            })
        }
        "QOR.FT.HYBRID" => {
            if args.len() < 5 {
                return Err(ProtoError::WrongArity("QOR.FT.HYBRID".to_string()));
            }
            let mut options = Vec::with_capacity(args.len().saturating_sub(5));
            for a in &args[5..] {
                options.push(as_str(a)?);
            }
            Ok(Command::QorFtHybrid {
                index: as_str(&args[1])?,
                query: as_str(&args[2])?,
                vec_index: as_str(&args[3])?,
                vector: as_str(&args[4])?,
                options,
            })
        }
        "QOR.FT.SUGGEST" => {
            if args.len() < 3 || args.len() > 4 {
                return Err(ProtoError::WrongArity("QOR.FT.SUGGEST".to_string()));
            }
            let limit = if args.len() == 4 {
                as_str(&args[3])?
                    .parse::<usize>()
                    .map_err(|_| ProtoError::Malformed("invalid suggest limit".to_string()))?
            } else {
                10
            };
            Ok(Command::QorFtSuggest {
                index: as_str(&args[1])?,
                prefix: as_str(&args[2])?,
                limit,
            })
        }
        "QOR.FT.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.FT.INFO".to_string()));
            }
            Ok(Command::QorFtInfo {
                index: as_str(&args[1])?,
            })
        }
        "XADD" => {
            // XADD key [MAXLEN [~|=] n] [IDEMP key [TTL secs]] id field value [field value ...]
            if args.len() < 5 {
                return Err(ProtoError::WrongArity("XADD".to_string()));
            }
            let stream = as_str(&args[1])?;
            let mut idx = 2;
            let mut maxlen = None;
            let mut idempotency_key = None;
            let mut idempotency_ttl_secs = None;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("MAXLEN") {
                    idx += 1;
                    if idx < args.len()
                        && (as_str(&args[idx])? == "~" || as_str(&args[idx])? == "=")
                    {
                        idx += 1;
                    }
                    if idx >= args.len() {
                        return Err(ProtoError::WrongArity("XADD".to_string()));
                    }
                    maxlen =
                        Some(as_str(&args[idx])?.parse::<usize>().map_err(|_| {
                            ProtoError::Malformed("invalid XADD MAXLEN".to_string())
                        })?);
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("IDEMP") {
                    idx += 1;
                    if idx >= args.len() {
                        return Err(ProtoError::WrongArity("XADD".to_string()));
                    }
                    idempotency_key = Some(as_str(&args[idx])?);
                    idx += 1;
                    if idx + 1 < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("TTL") {
                        idempotency_ttl_secs =
                            Some(as_str(&args[idx + 1])?.parse::<u64>().map_err(|_| {
                                ProtoError::Malformed("invalid XADD IDEMP TTL".to_string())
                            })?);
                        idx += 2;
                    }
                } else {
                    break;
                }
            }
            if idx >= args.len() {
                return Err(ProtoError::WrongArity("XADD".to_string()));
            }
            let id = as_str(&args[idx])?;
            idx += 1;
            let rem = args.len().saturating_sub(idx);
            if rem < 2 || !rem.is_multiple_of(2) {
                return Err(ProtoError::WrongArity("XADD".to_string()));
            }
            let mut fields = Vec::with_capacity(rem / 2);
            while idx + 1 < args.len() {
                fields.push((as_str(&args[idx])?, args[idx + 1].clone()));
                idx += 2;
            }
            Ok(Command::XAdd {
                stream,
                id,
                fields,
                maxlen,
                idempotency_key,
                idempotency_ttl_secs,
            })
        }
        "XLEN" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("XLEN".to_string()));
            }
            Ok(Command::XLen {
                stream: as_str(&args[1])?,
            })
        }
        "XTRIM" => {
            // XTRIM key MAXLEN|MINID [~|=] threshold
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("XTRIM".to_string()));
            }
            let stream = as_str(&args[1])?;
            let mode = as_str(&args[2])?;
            let mut idx = 3;
            if idx < args.len() && (as_str(&args[idx])? == "~" || as_str(&args[idx])? == "=") {
                idx += 1;
            }
            if idx >= args.len() {
                return Err(ProtoError::WrongArity("XTRIM".to_string()));
            }
            if mode.eq_ignore_ascii_case("MAXLEN") {
                let n = as_str(&args[idx])?
                    .parse::<usize>()
                    .map_err(|_| ProtoError::Malformed("invalid XTRIM MAXLEN".to_string()))?;
                Ok(Command::XTrim {
                    stream,
                    maxlen: Some(n),
                    minid: None,
                })
            } else if mode.eq_ignore_ascii_case("MINID") {
                Ok(Command::XTrim {
                    stream,
                    maxlen: None,
                    minid: Some(as_str(&args[idx])?),
                })
            } else {
                Err(ProtoError::Malformed(
                    "XTRIM requires MAXLEN or MINID".to_string(),
                ))
            }
        }
        "XDEL" => {
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("XDEL".to_string()));
            }
            let stream = as_str(&args[1])?;
            let mut ids = Vec::with_capacity(args.len() - 2);
            for a in &args[2..] {
                ids.push(as_str(a)?);
            }
            Ok(Command::XDel { stream, ids })
        }
        "XRANGE" => {
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("XRANGE".to_string()));
            }
            let stream = as_str(&args[1])?;
            let start = as_str(&args[2])?;
            let end = as_str(&args[3])?;
            let mut count = None;
            if args.len() >= 6 && as_str(&args[4])?.eq_ignore_ascii_case("COUNT") {
                count = Some(
                    as_str(&args[5])?
                        .parse::<usize>()
                        .map_err(|_| ProtoError::Malformed("invalid XRANGE COUNT".to_string()))?,
                );
            }
            Ok(Command::XRange {
                stream,
                start,
                end,
                count,
            })
        }
        "XREAD" => {
            // XREAD [COUNT n] STREAMS key [key ...] id [id ...]
            let mut idx = 1;
            let mut count = None;
            if idx + 1 < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("COUNT") {
                count = Some(
                    as_str(&args[idx + 1])?
                        .parse::<usize>()
                        .map_err(|_| ProtoError::Malformed("invalid XREAD COUNT".to_string()))?,
                );
                idx += 2;
            }
            if idx >= args.len() || !as_str(&args[idx])?.eq_ignore_ascii_case("STREAMS") {
                return Err(ProtoError::Malformed(
                    "XREAD requires STREAMS keyword".to_string(),
                ));
            }
            idx += 1;
            let rem = args.len().saturating_sub(idx);
            if rem < 2 || !rem.is_multiple_of(2) {
                return Err(ProtoError::WrongArity("XREAD".to_string()));
            }
            let half = rem / 2;
            let mut streams = Vec::with_capacity(half);
            for i in 0..half {
                streams.push((as_str(&args[idx + i])?, as_str(&args[idx + half + i])?));
            }
            Ok(Command::XRead { streams, count })
        }
        "XGROUP" => {
            // XGROUP CREATE key groupname id [MKSTREAM]
            if args.len() < 5 || !as_str(&args[1])?.eq_ignore_ascii_case("CREATE") {
                return Err(ProtoError::WrongArity("XGROUP CREATE".to_string()));
            }
            Ok(Command::XGroupCreate {
                stream: as_str(&args[2])?,
                group: as_str(&args[3])?,
                start_id: as_str(&args[4])?,
            })
        }
        "XREADGROUP" => {
            // XREADGROUP GROUP group consumer [COUNT n] STREAMS key [key ...] id [id ...]
            if args.len() < 7 || !as_str(&args[1])?.eq_ignore_ascii_case("GROUP") {
                return Err(ProtoError::WrongArity("XREADGROUP".to_string()));
            }
            let group = as_str(&args[2])?;
            let consumer = as_str(&args[3])?;
            let mut idx = 4;
            let mut count = None;
            if idx + 1 < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("COUNT") {
                count =
                    Some(as_str(&args[idx + 1])?.parse::<usize>().map_err(|_| {
                        ProtoError::Malformed("invalid XREADGROUP COUNT".to_string())
                    })?);
                idx += 2;
            }
            if idx >= args.len() || !as_str(&args[idx])?.eq_ignore_ascii_case("STREAMS") {
                return Err(ProtoError::Malformed(
                    "XREADGROUP requires STREAMS keyword".to_string(),
                ));
            }
            idx += 1;
            let rem = args.len().saturating_sub(idx);
            if rem < 2 || !rem.is_multiple_of(2) {
                return Err(ProtoError::WrongArity("XREADGROUP".to_string()));
            }
            let half = rem / 2;
            let mut streams = Vec::with_capacity(half);
            for i in 0..half {
                streams.push((as_str(&args[idx + i])?, as_str(&args[idx + half + i])?));
            }
            Ok(Command::XReadGroup {
                group,
                consumer,
                streams,
                count,
            })
        }
        "XACK" => {
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("XACK".to_string()));
            }
            let stream = as_str(&args[1])?;
            let group = as_str(&args[2])?;
            let mut ids = Vec::with_capacity(args.len() - 3);
            for a in &args[3..] {
                ids.push(as_str(a)?);
            }
            Ok(Command::XAck { stream, group, ids })
        }
        "XPENDING" => {
            // XPENDING key group [start end count [consumer]]
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("XPENDING".to_string()));
            }
            let stream = as_str(&args[1])?;
            let group = as_str(&args[2])?;
            if args.len() == 3 {
                return Ok(Command::XPending {
                    stream,
                    group,
                    start: None,
                    end: None,
                    count: None,
                    consumer: None,
                });
            }
            if args.len() < 6 {
                return Err(ProtoError::WrongArity("XPENDING".to_string()));
            }
            let start = Some(as_str(&args[3])?);
            let end = Some(as_str(&args[4])?);
            let count = Some(
                as_str(&args[5])?
                    .parse::<usize>()
                    .map_err(|_| ProtoError::Malformed("invalid XPENDING count".to_string()))?,
            );
            let consumer = if args.len() >= 7 {
                Some(as_str(&args[6])?)
            } else {
                None
            };
            Ok(Command::XPending {
                stream,
                group,
                start,
                end,
                count,
                consumer,
            })
        }
        "XAUTOCLAIM" => {
            // XAUTOCLAIM key group consumer min-idle-time start [COUNT n] [JUSTID] [MAXDELIVERY n [DLQ stream]]
            if args.len() < 6 {
                return Err(ProtoError::WrongArity("XAUTOCLAIM".to_string()));
            }
            let stream = as_str(&args[1])?;
            let group = as_str(&args[2])?;
            let consumer = as_str(&args[3])?;
            let min_idle_ms = as_str(&args[4])?.parse::<u64>().map_err(|_| {
                ProtoError::Malformed("invalid XAUTOCLAIM min-idle-time".to_string())
            })?;
            let start = as_str(&args[5])?;
            let mut idx = 6;
            let mut count = None;
            let mut just_id = false;
            let mut max_delivery = None;
            let mut dlq_stream = None;
            let mut backoff_base_ms = None;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("COUNT") && idx + 1 < args.len() {
                    count = Some(as_str(&args[idx + 1])?.parse::<usize>().map_err(|_| {
                        ProtoError::Malformed("invalid XAUTOCLAIM COUNT".to_string())
                    })?);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("JUSTID") {
                    just_id = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("MAXDELIVERY") && idx + 1 < args.len() {
                    max_delivery = Some(as_str(&args[idx + 1])?.parse::<u64>().map_err(|_| {
                        ProtoError::Malformed("invalid XAUTOCLAIM MAXDELIVERY".to_string())
                    })?);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("DLQ") && idx + 1 < args.len() {
                    dlq_stream = Some(as_str(&args[idx + 1])?);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("BACKOFF") && idx + 1 < args.len() {
                    backoff_base_ms =
                        Some(as_str(&args[idx + 1])?.parse::<u64>().map_err(|_| {
                            ProtoError::Malformed("invalid XAUTOCLAIM BACKOFF".to_string())
                        })?);
                    idx += 2;
                } else {
                    return Err(ProtoError::Malformed(format!(
                        "unknown XAUTOCLAIM option: {tok}"
                    )));
                }
            }
            Ok(Command::XAutoClaim {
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
            })
        }
        "XCLAIM" => {
            // XCLAIM key group consumer min-idle-time id [id ...] [RETRYCOUNT n] [FORCE] [JUSTID]
            if args.len() < 6 {
                return Err(ProtoError::WrongArity("XCLAIM".to_string()));
            }
            let stream = as_str(&args[1])?;
            let group = as_str(&args[2])?;
            let consumer = as_str(&args[3])?;
            let min_idle_ms = as_str(&args[4])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid XCLAIM min-idle-time".to_string()))?;
            let mut idx = 5;
            let mut ids = Vec::new();
            let mut force = false;
            let mut just_id = false;
            let mut retry_count = None;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("FORCE") {
                    force = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("JUSTID") {
                    just_id = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("RETRYCOUNT") && idx + 1 < args.len() {
                    retry_count = Some(as_str(&args[idx + 1])?.parse::<u64>().map_err(|_| {
                        ProtoError::Malformed("invalid XCLAIM RETRYCOUNT".to_string())
                    })?);
                    idx += 2;
                } else {
                    ids.push(tok);
                    idx += 1;
                }
            }
            if ids.is_empty() {
                return Err(ProtoError::WrongArity("XCLAIM".to_string()));
            }
            Ok(Command::XClaim {
                stream,
                group,
                consumer,
                min_idle_ms,
                ids,
                force,
                just_id,
                retry_count,
            })
        }
        "CLIENT" => {
            // CLIENT TRACKING ON|OFF [PREFIX p]
            if args.len() >= 3 && as_str(&args[1])?.eq_ignore_ascii_case("TRACKING") {
                let mode = as_str(&args[2])?;
                let enabled = if mode.eq_ignore_ascii_case("ON") {
                    true
                } else if mode.eq_ignore_ascii_case("OFF") {
                    false
                } else {
                    return Err(ProtoError::Malformed(
                        "CLIENT TRACKING expects ON or OFF".to_string(),
                    ));
                };
                let mut prefix = None;
                if args.len() >= 5 && as_str(&args[3])?.eq_ignore_ascii_case("PREFIX") {
                    prefix = Some(as_str(&args[4])?);
                }
                Ok(Command::ClientTracking { enabled, prefix })
            } else {
                Err(ProtoError::UnknownCommand("CLIENT".to_string()))
            }
        }
        "TS.ADD" => {
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("TS.ADD".to_string()));
            }
            let key = as_str(&args[1])?;
            let raw_ts = as_str(&args[2])?;
            let ts_ms =
                if raw_ts == "*" {
                    None
                } else {
                    Some(raw_ts.parse::<u64>().map_err(|_| {
                        ProtoError::Malformed("invalid TS.ADD timestamp".to_string())
                    })?)
                };
            let value = as_str(&args[3])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid TS.ADD float value".to_string()))?;
            let mut retention_ms = None;
            if args.len() >= 6 && as_str(&args[4])?.eq_ignore_ascii_case("RETENTION") {
                retention_ms =
                    Some(as_str(&args[5])?.parse::<u64>().map_err(|_| {
                        ProtoError::Malformed("invalid TS.ADD RETENTION".to_string())
                    })?);
            }
            Ok(Command::TsAdd {
                key,
                ts_ms,
                value,
                retention_ms,
            })
        }
        "TS.GET" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("TS.GET".to_string()));
            }
            Ok(Command::TsGet {
                key: as_str(&args[1])?,
            })
        }
        "TS.RANGE" => {
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("TS.RANGE".to_string()));
            }
            let key = as_str(&args[1])?;
            let from_raw = as_str(&args[2])?;
            let to_raw = as_str(&args[3])?;
            let from_ms = if from_raw == "-" {
                0
            } else {
                from_raw
                    .parse::<u64>()
                    .map_err(|_| ProtoError::Malformed("invalid TS.RANGE from".to_string()))?
            };
            let to_ms = if to_raw == "+" {
                u64::MAX
            } else {
                to_raw
                    .parse::<u64>()
                    .map_err(|_| ProtoError::Malformed("invalid TS.RANGE to".to_string()))?
            };
            let mut agg = None;
            if args.len() >= 7 && as_str(&args[4])?.eq_ignore_ascii_case("AGGREGATION") {
                let agg_type = as_str(&args[5])?;
                let bucket_ms = as_str(&args[6])?
                    .parse::<u64>()
                    .map_err(|_| ProtoError::Malformed("invalid TS.RANGE bucket_ms".to_string()))?;
                agg = Some((agg_type, bucket_ms));
            }
            Ok(Command::TsRange {
                key,
                from_ms,
                to_ms,
                agg,
            })
        }
        "TS.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("TS.INFO".to_string()));
            }
            Ok(Command::TsInfo {
                key: as_str(&args[1])?,
            })
        }
        "CLUSTER" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("CLUSTER".to_string()));
            }
            let sub = as_str(&args[1])?.to_uppercase();
            match sub.as_str() {
                "KEYSLOT" => {
                    if args.len() != 3 {
                        return Err(ProtoError::WrongArity("CLUSTER KEYSLOT".to_string()));
                    }
                    Ok(Command::ClusterKeySlot {
                        key: as_str(&args[2])?,
                    })
                }
                "INFO" => Ok(Command::ClusterInfo),
                "SLOTS" => Ok(Command::ClusterSlots),
                _ => Err(ProtoError::UnknownCommand(format!("CLUSTER {sub}"))),
            }
        }
        "QOR.CLUSTER.ADDSLOTS" => {
            if args.len() != 5 {
                return Err(ProtoError::WrongArity("QOR.CLUSTER.ADDSLOTS".to_string()));
            }
            let start = as_str(&args[3])?
                .parse::<u16>()
                .map_err(|_| ProtoError::Malformed("invalid slot start".to_string()))?;
            let end = as_str(&args[4])?
                .parse::<u16>()
                .map_err(|_| ProtoError::Malformed("invalid slot end".to_string()))?;
            Ok(Command::QorClusterAddSlots {
                node_id: as_str(&args[1])?,
                addr: as_str(&args[2])?,
                start,
                end,
            })
        }
        "QOR.CLUSTER.ROUTE" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.CLUSTER.ROUTE".to_string()));
            }
            Ok(Command::QorClusterRoute {
                key: as_str(&args[1])?,
            })
        }
        "QOR.HA.STATUS" => Ok(Command::QorHaStatus),
        "QOR.HA.ELECT" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.HA.ELECT".to_string()));
            }
            let votes = as_str(&args[1])?
                .parse::<usize>()
                .map_err(|_| ProtoError::Malformed("invalid votes".to_string()))?;
            let total_nodes = as_str(&args[2])?
                .parse::<usize>()
                .map_err(|_| ProtoError::Malformed("invalid total_nodes".to_string()))?;
            Ok(Command::QorHaElect { votes, total_nodes })
        }
        "QOR.BACKUP.CREATE" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.BACKUP.CREATE".to_string()));
            }
            Ok(Command::QorBackupCreate {
                label: as_str(&args[1])?,
            })
        }
        "QOR.BACKUP.LIST" => Ok(Command::QorBackupList),
        "QOR.BACKUP.VERIFY" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.BACKUP.VERIFY".to_string()));
            }
            Ok(Command::QorBackupVerify {
                label: as_str(&args[1])?,
            })
        }
        "QOR.HNSW.ADD" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.HNSW.ADD".to_string()));
            }
            let vector = parse_f32_vector(&args[3])?;
            Ok(Command::QorHnswAdd {
                index: as_str(&args[1])?,
                id: as_str(&args[2])?,
                vector,
            })
        }
        "QOR.HNSW.SEARCH" => {
            if args.len() < 4 || args.len() > 5 {
                return Err(ProtoError::WrongArity("QOR.HNSW.SEARCH".to_string()));
            }
            let query = parse_f32_vector(&args[2])?;
            let k = as_str(&args[3])?
                .parse::<usize>()
                .map_err(|_| ProtoError::Malformed("invalid k".to_string()))?;
            let ef = if args.len() == 5 {
                Some(
                    as_str(&args[4])?
                        .parse::<usize>()
                        .map_err(|_| ProtoError::Malformed("invalid ef".to_string()))?,
                )
            } else {
                None
            };
            Ok(Command::QorHnswSearch {
                index: as_str(&args[1])?,
                query,
                k,
                ef,
            })
        }
        "QOR.HNSW.DEL" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.HNSW.DEL".to_string()));
            }
            Ok(Command::QorHnswDel {
                index: as_str(&args[1])?,
                id: as_str(&args[2])?,
            })
        }
        "QOR.HNSW.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.HNSW.INFO".to_string()));
            }
            Ok(Command::QorHnswInfo {
                index: as_str(&args[1])?,
            })
        }
        "QOR.FN.REGISTER" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.FN.REGISTER".to_string()));
            }
            Ok(Command::QorFnRegister {
                spec_json: args[1].clone(),
            })
        }
        "QOR.FN.CALL" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("QOR.FN.CALL".to_string()));
            }
            let name = as_str(&args[1])?;
            let fn_args = args[2..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::QorFnCall {
                name,
                args: fn_args,
            })
        }
        "QOR.FN.LIST" => Ok(Command::QorFnList),
        "QOR.FN.DEL" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.FN.DEL".to_string()));
            }
            Ok(Command::QorFnDel {
                name: as_str(&args[1])?,
            })
        }
        "QOR.SEMANTIC.SET" => {
            if args.len() < 4 || args.len() > 5 {
                return Err(ProtoError::WrongArity("QOR.SEMANTIC.SET".to_string()));
            }
            let vector = parse_f32_vector(&args[2])?;
            let ttl_ms = if args.len() == 5 {
                Some(
                    as_str(&args[4])?
                        .parse::<u64>()
                        .map_err(|_| ProtoError::Malformed("invalid ttl_ms".to_string()))?,
                )
            } else {
                None
            };
            Ok(Command::QorSemanticSet {
                id: as_str(&args[1])?,
                vector,
                response: as_str(&args[3])?,
                ttl_ms,
            })
        }
        "QOR.SEMANTIC.GET" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(ProtoError::WrongArity("QOR.SEMANTIC.GET".to_string()));
            }
            let query = parse_f32_vector(&args[1])?;
            let threshold = if args.len() == 3 {
                as_str(&args[2])?
                    .parse::<f32>()
                    .map_err(|_| ProtoError::Malformed("invalid threshold".to_string()))?
            } else {
                0.94
            };
            Ok(Command::QorSemanticGet { query, threshold })
        }
        "GEOADD" => {
            if args.len() != 5 {
                return Err(ProtoError::WrongArity("GEOADD".to_string()));
            }
            let lon = as_str(&args[2])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid lon".to_string()))?;
            let lat = as_str(&args[3])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid lat".to_string()))?;
            Ok(Command::GeoAdd {
                key: as_str(&args[1])?,
                lon,
                lat,
                member: as_str(&args[4])?,
            })
        }
        "GEODIST" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("GEODIST".to_string()));
            }
            Ok(Command::GeoDist {
                key: as_str(&args[1])?,
                m1: as_str(&args[2])?,
                m2: as_str(&args[3])?,
            })
        }
        "GEOSEARCH" => {
            if args.len() < 5 || args.len() > 6 {
                return Err(ProtoError::WrongArity("GEOSEARCH".to_string()));
            }
            let lon = as_str(&args[2])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid lon".to_string()))?;
            let lat = as_str(&args[3])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid lat".to_string()))?;
            let radius_km = as_str(&args[4])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid radius_km".to_string()))?;
            let limit = if args.len() == 6 {
                as_str(&args[5])?
                    .parse::<usize>()
                    .map_err(|_| ProtoError::Malformed("invalid limit".to_string()))?
            } else {
                20
            };
            Ok(Command::GeoSearch {
                key: as_str(&args[1])?,
                lon,
                lat,
                radius_km,
                limit,
            })
        }
        "JSON.SET" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("JSON.SET".to_string()));
            }
            Ok(Command::JsonSet {
                key: as_str(&args[1])?,
                path: as_str(&args[2])?,
                value_json: args[3].clone(),
            })
        }
        "HEXPIRE" => {
            // HEXPIRE key seconds FIELDS numfields field [field ...]  OR  HEXPIRE key seconds FIELDS field [field ...]
            if args.len() < 5 {
                return Err(ProtoError::WrongArity("HEXPIRE".to_string()));
            }
            let key = as_str(&args[1])?;
            let ttl_secs = as_str(&args[2])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid HEXPIRE seconds".to_string()))?;
            let mut idx = 3;
            if idx < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("FIELDS") {
                idx += 1;
            }
            // Optional Redis-standard numfields count token
            if idx + 1 < args.len() {
                if let Ok(n) = as_str(&args[idx])?.parse::<usize>() {
                    if n == args.len() - idx - 1 {
                        idx += 1;
                    }
                }
            }
            let mut fields = Vec::new();
            for a in &args[idx..] {
                fields.push(as_str(a)?);
            }
            if fields.is_empty() {
                return Err(ProtoError::WrongArity("HEXPIRE".to_string()));
            }
            Ok(Command::HExpire {
                key,
                ttl_secs,
                fields,
            })
        }
        "HTTL" => {
            // HTTL key FIELDS [numfields] field [field ...]
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("HTTL".to_string()));
            }
            let key = as_str(&args[1])?;
            let mut idx = 2;
            if idx < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("FIELDS") {
                idx += 1;
            }
            if idx + 1 < args.len() {
                if let Ok(n) = as_str(&args[idx])?.parse::<usize>() {
                    if n == args.len() - idx - 1 {
                        idx += 1;
                    }
                }
            }
            let mut fields = Vec::new();
            for a in &args[idx..] {
                fields.push(as_str(a)?);
            }
            if fields.is_empty() {
                return Err(ProtoError::WrongArity("HTTL".to_string()));
            }
            Ok(Command::HTtl { key, fields })
        }
        "HSETEX" => {
            // HSETEX key EX seconds [FIELDS numfields] field value [field value ...]
            if args.len() < 6 {
                return Err(ProtoError::WrongArity("HSETEX".to_string()));
            }
            let key = as_str(&args[1])?;
            if !as_str(&args[2])?.eq_ignore_ascii_case("EX") {
                return Err(ProtoError::Malformed(
                    "HSETEX requires EX <seconds>".to_string(),
                ));
            }
            let ttl_secs = as_str(&args[3])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid HSETEX seconds".to_string()))?;
            let mut idx = 4;
            if idx < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("FIELDS") {
                idx += 1;
                if idx < args.len() && as_str(&args[idx])?.parse::<usize>().is_ok() {
                    idx += 1;
                }
            }
            let rem = args.len().saturating_sub(idx);
            if rem < 2 || !rem.is_multiple_of(2) {
                return Err(ProtoError::WrongArity("HSETEX".to_string()));
            }
            let mut pairs = Vec::with_capacity(rem / 2);
            while idx + 1 < args.len() {
                pairs.push((as_str(&args[idx])?, args[idx + 1].clone()));
                idx += 2;
            }
            Ok(Command::HSetEx {
                key,
                ttl_secs,
                pairs,
            })
        }
        "HGETEX" => {
            // HGETEX key [EX seconds | PERSIST] FIELDS [numfields] field [field ...]
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("HGETEX".to_string()));
            }
            let key = as_str(&args[1])?;
            let mut idx = 2;
            let mut ttl_secs = None;
            let mut persist = false;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("EX") && idx + 1 < args.len() {
                    ttl_secs = Some(as_str(&args[idx + 1])?.parse::<u64>().map_err(|_| {
                        ProtoError::Malformed("invalid HGETEX EX seconds".to_string())
                    })?);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("PERSIST") {
                    persist = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("FIELDS") {
                    idx += 1;
                    break;
                } else {
                    break;
                }
            }
            if idx + 1 < args.len() {
                if let Ok(n) = as_str(&args[idx])?.parse::<usize>() {
                    if n == args.len() - idx - 1 {
                        idx += 1;
                    }
                }
            }
            let mut fields = Vec::new();
            for a in &args[idx..] {
                fields.push(as_str(a)?);
            }
            if fields.is_empty() {
                return Err(ProtoError::WrongArity("HGETEX".to_string()));
            }
            Ok(Command::HGetEx {
                key,
                ttl_secs,
                persist,
                fields,
            })
        }
        "HGETDEL" => {
            // HGETDEL key FIELDS [numfields] field [field ...]
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("HGETDEL".to_string()));
            }
            let key = as_str(&args[1])?;
            let mut idx = 2;
            if idx < args.len() && as_str(&args[idx])?.eq_ignore_ascii_case("FIELDS") {
                idx += 1;
            }
            if idx + 1 < args.len() {
                if let Ok(n) = as_str(&args[idx])?.parse::<usize>() {
                    if n == args.len() - idx - 1 {
                        idx += 1;
                    }
                }
            }
            let mut fields = Vec::new();
            for a in &args[idx..] {
                fields.push(as_str(a)?);
            }
            if fields.is_empty() {
                return Err(ProtoError::WrongArity("HGETDEL".to_string()));
            }
            Ok(Command::HGetDel { key, fields })
        }
        "MEMORY" => {
            if args.len() >= 3 && as_str(&args[1])?.eq_ignore_ascii_case("USAGE") {
                Ok(Command::MemoryUsage {
                    key: as_str(&args[2])?,
                })
            } else {
                Err(ProtoError::WrongArity("MEMORY USAGE".to_string()))
            }
        }
        "SLOWLOG" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("SLOWLOG".to_string()));
            }
            let sub = as_str(&args[1])?.to_ascii_uppercase();
            match sub.as_str() {
                "GET" => {
                    let count = if args.len() >= 3 {
                        as_str(&args[2])?.parse::<usize>().unwrap_or(10)
                    } else {
                        10
                    };
                    Ok(Command::SlowLogGet { count })
                }
                "LEN" => Ok(Command::SlowLogLen),
                "RESET" => Ok(Command::SlowLogReset),
                _ => Err(ProtoError::Malformed(format!(
                    "unknown SLOWLOG subcommand: {sub}"
                ))),
            }
        }
        "QOR.LOCK.ACQUIRE" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.LOCK.ACQUIRE".to_string()));
            }
            let ttl_ms = as_str(&args[3])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid lock ttl_ms".to_string()))?;
            Ok(Command::QorLockAcquire {
                resource: as_str(&args[1])?,
                owner: as_str(&args[2])?,
                ttl_ms,
            })
        }
        "QOR.LOCK.RENEW" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.LOCK.RENEW".to_string()));
            }
            let ttl_ms = as_str(&args[3])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid lock ttl_ms".to_string()))?;
            Ok(Command::QorLockRenew {
                resource: as_str(&args[1])?,
                owner: as_str(&args[2])?,
                ttl_ms,
            })
        }
        "QOR.LOCK.RELEASE" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.LOCK.RELEASE".to_string()));
            }
            Ok(Command::QorLockRelease {
                resource: as_str(&args[1])?,
                owner: as_str(&args[2])?,
            })
        }
        "QOR.LOCK.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.LOCK.INFO".to_string()));
            }
            Ok(Command::QorLockInfo {
                resource: as_str(&args[1])?,
            })
        }
        "QOR.MEM.ADD" => {
            // QOR.MEM.ADD agent_id kind content [TAGS a,b] [VEC [...]] [TTL secs]
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("QOR.MEM.ADD".to_string()));
            }
            let agent_id = as_str(&args[1])?;
            let kind = as_str(&args[2])?;
            let content = as_str(&args[3])?;
            let mut idx = 4;
            let mut tags = Vec::new();
            let mut vec_json = None;
            let mut ttl_secs = None;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("TAGS") && idx + 1 < args.len() {
                    tags = as_str(&args[idx + 1])?
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("VEC") && idx + 1 < args.len() {
                    vec_json = Some(as_str(&args[idx + 1])?);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("TTL") && idx + 1 < args.len() {
                    ttl_secs = Some(as_str(&args[idx + 1])?.parse::<u64>().map_err(|_| {
                        ProtoError::Malformed("invalid QOR.MEM.ADD TTL".to_string())
                    })?);
                    idx += 2;
                } else {
                    return Err(ProtoError::Malformed(format!(
                        "unknown QOR.MEM.ADD option: {tok}"
                    )));
                }
            }
            Ok(Command::QorMemAdd {
                agent_id,
                kind,
                content,
                tags,
                vec_json,
                ttl_secs,
            })
        }
        "QOR.MEM.RECALL" => {
            // QOR.MEM.RECALL agent_id query [LIMIT k] [KIND k] [TAG t]
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("QOR.MEM.RECALL".to_string()));
            }
            let agent_id = as_str(&args[1])?;
            let query = as_str(&args[2])?;
            let mut idx = 3;
            let mut limit = 10;
            let mut kind_filter = None;
            let mut tag_filter = None;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("LIMIT") && idx + 1 < args.len() {
                    limit = as_str(&args[idx + 1])?.parse::<usize>().map_err(|_| {
                        ProtoError::Malformed("invalid QOR.MEM.RECALL LIMIT".to_string())
                    })?;
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("KIND") && idx + 1 < args.len() {
                    kind_filter = Some(as_str(&args[idx + 1])?);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("TAG") && idx + 1 < args.len() {
                    tag_filter = Some(as_str(&args[idx + 1])?);
                    idx += 2;
                } else {
                    return Err(ProtoError::Malformed(format!(
                        "unknown QOR.MEM.RECALL option: {tok}"
                    )));
                }
            }
            Ok(Command::QorMemRecall {
                agent_id,
                query,
                limit,
                kind_filter,
                tag_filter,
            })
        }
        "QOR.MEM.SUPERSEDE" => {
            // QOR.MEM.SUPERSEDE agent_id old_id new_content [VEC [...]]
            if args.len() < 4 {
                return Err(ProtoError::WrongArity("QOR.MEM.SUPERSEDE".to_string()));
            }
            let agent_id = as_str(&args[1])?;
            let old_id = as_str(&args[2])?;
            let new_content = as_str(&args[3])?;
            let mut vec_json = None;
            if args.len() >= 6 && as_str(&args[4])?.eq_ignore_ascii_case("VEC") {
                vec_json = Some(as_str(&args[5])?);
            }
            Ok(Command::QorMemSupersede {
                agent_id,
                old_id,
                new_content,
                vec_json,
            })
        }
        "QOR.MEM.TIMELINE" => {
            // QOR.MEM.TIMELINE agent_id [LIMIT k] [INCLUDE_SUPERSEDED]
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("QOR.MEM.TIMELINE".to_string()));
            }
            let agent_id = as_str(&args[1])?;
            let mut idx = 2;
            let mut limit = 50;
            let mut include_superseded = false;
            while idx < args.len() {
                let tok = as_str(&args[idx])?;
                if tok.eq_ignore_ascii_case("LIMIT") && idx + 1 < args.len() {
                    limit = as_str(&args[idx + 1])?.parse::<usize>().unwrap_or(50);
                    idx += 2;
                } else if tok.eq_ignore_ascii_case("INCLUDE_SUPERSEDED") {
                    include_superseded = true;
                    idx += 1;
                } else {
                    idx += 1;
                }
            }
            Ok(Command::QorMemTimeline {
                agent_id,
                limit,
                include_superseded,
            })
        }
        "QOR.MEM.FORGET" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.MEM.FORGET".to_string()));
            }
            Ok(Command::QorMemForget {
                agent_id: as_str(&args[1])?,
                mem_id: as_str(&args[2])?,
            })
        }
        "QOR.PATH.SET" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.PATH.SET".to_string()));
            }
            Ok(Command::QorPathSet {
                ns: as_str(&args[1])?,
                path: as_str(&args[2])?,
                value: args[3].clone(),
            })
        }
        "QOR.PATH.MATCH" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.PATH.MATCH".to_string()));
            }
            Ok(Command::QorPathMatch {
                ns: as_str(&args[1])?,
                query_path: as_str(&args[2])?,
            })
        }
        "QOR.PATH.PREFIX" => {
            // QOR.PATH.PREFIX ns prefix [LIMIT k]
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("QOR.PATH.PREFIX".to_string()));
            }
            let ns = as_str(&args[1])?;
            let prefix = as_str(&args[2])?;
            let limit = if args.len() >= 5 && as_str(&args[3])?.eq_ignore_ascii_case("LIMIT") {
                as_str(&args[4])?.parse::<usize>().unwrap_or(20)
            } else if args.len() >= 4 {
                as_str(&args[3])?.parse::<usize>().unwrap_or(20)
            } else {
                20
            };
            Ok(Command::QorPathPrefix { ns, prefix, limit })
        }
        "QOR.PATH.DEL" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.PATH.DEL".to_string()));
            }
            Ok(Command::QorPathDel {
                ns: as_str(&args[1])?,
                path: as_str(&args[2])?,
            })
        }
        "JSON.GET" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(ProtoError::WrongArity("JSON.GET".to_string()));
            }
            let path = if args.len() == 3 {
                as_str(&args[2])?
            } else {
                "$".to_string()
            };
            Ok(Command::JsonGet {
                key: as_str(&args[1])?,
                path,
            })
        }
        "JSON.NUMINCRBY" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("JSON.NUMINCRBY".to_string()));
            }
            let delta = as_str(&args[3])?
                .parse::<f64>()
                .map_err(|_| ProtoError::Malformed("invalid delta".to_string()))?;
            Ok(Command::JsonNumIncrBy {
                key: as_str(&args[1])?,
                path: as_str(&args[2])?,
                delta,
            })
        }
        "QOR.TOPIC.CREATE" => {
            if args.len() < 2 || args.len() > 4 {
                return Err(ProtoError::WrongArity("QOR.TOPIC.CREATE".to_string()));
            }
            let partitions = if args.len() >= 3 {
                as_str(&args[2])?
                    .parse::<u32>()
                    .map_err(|_| ProtoError::Malformed("invalid partitions".to_string()))?
            } else {
                4
            };
            let retention_max = if args.len() == 4 {
                as_str(&args[3])?
                    .parse::<usize>()
                    .map_err(|_| ProtoError::Malformed("invalid retention_max".to_string()))?
            } else {
                10_000
            };
            Ok(Command::QorTopicCreate {
                topic: as_str(&args[1])?,
                partitions,
                retention_max,
            })
        }
        "QOR.TOPIC.PRODUCE" => {
            if args.len() != 4 {
                return Err(ProtoError::WrongArity("QOR.TOPIC.PRODUCE".to_string()));
            }
            let raw_key = as_str(&args[2])?;
            let key = if raw_key == "-" || raw_key.is_empty() {
                None
            } else {
                Some(raw_key)
            };
            Ok(Command::QorTopicProduce {
                topic: as_str(&args[1])?,
                key,
                payload: args[3].clone(),
            })
        }
        "QOR.TOPIC.CONSUME" => {
            if args.len() < 4 || args.len() > 5 {
                return Err(ProtoError::WrongArity("QOR.TOPIC.CONSUME".to_string()));
            }
            let partition = as_str(&args[3])?
                .parse::<u32>()
                .map_err(|_| ProtoError::Malformed("invalid partition".to_string()))?;
            let count = if args.len() == 5 {
                as_str(&args[4])?
                    .parse::<usize>()
                    .map_err(|_| ProtoError::Malformed("invalid count".to_string()))?
            } else {
                10
            };
            Ok(Command::QorTopicConsume {
                topic: as_str(&args[1])?,
                group: as_str(&args[2])?,
                partition,
                count,
            })
        }
        "QOR.TOPIC.SEEK" => {
            if args.len() != 5 {
                return Err(ProtoError::WrongArity("QOR.TOPIC.SEEK".to_string()));
            }
            let partition = as_str(&args[3])?
                .parse::<u32>()
                .map_err(|_| ProtoError::Malformed("invalid partition".to_string()))?;
            let offset = as_str(&args[4])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid offset".to_string()))?;
            Ok(Command::QorTopicSeek {
                topic: as_str(&args[1])?,
                group: as_str(&args[2])?,
                partition,
                offset,
            })
        }
        "QOR.TOPIC.DLQ" => {
            if args.len() < 5 || args.len() > 6 {
                return Err(ProtoError::WrongArity("QOR.TOPIC.DLQ".to_string()));
            }
            let partition = as_str(&args[3])?
                .parse::<u32>()
                .map_err(|_| ProtoError::Malformed("invalid partition".to_string()))?;
            let offset = as_str(&args[4])?
                .parse::<u64>()
                .map_err(|_| ProtoError::Malformed("invalid offset".to_string()))?;
            let reason = if args.len() == 6 {
                as_str(&args[5])?
            } else {
                "processing_failed".to_string()
            };
            Ok(Command::QorTopicDlq {
                topic: as_str(&args[1])?,
                group: as_str(&args[2])?,
                partition,
                offset,
                reason,
            })
        }
        "QOR.TOPIC.INFO" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.TOPIC.INFO".to_string()));
            }
            Ok(Command::QorTopicInfo {
                topic: as_str(&args[1])?,
            })
        }
        "QOR.RING.ADD" => {
            // QOR.RING.ADD <ring> <node> [WEIGHT w] [VNODES v] [ZONE az]
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("QOR.RING.ADD".to_string()));
            }
            let ring = as_str(&args[1])?;
            let node = as_str(&args[2])?;
            let mut weight: u32 = 1;
            let mut vnodes: u32 = 128;
            let mut zone: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                let opt = as_str(&args[i])?.to_ascii_uppercase();
                match opt.as_str() {
                    "WEIGHT" if i + 1 < args.len() => {
                        weight = as_str(&args[i + 1])?
                            .parse::<u32>()
                            .map_err(|_| ProtoError::Malformed("invalid WEIGHT".to_string()))?;
                        i += 2;
                    }
                    "VNODES" if i + 1 < args.len() => {
                        vnodes = as_str(&args[i + 1])?
                            .parse::<u32>()
                            .map_err(|_| ProtoError::Malformed("invalid VNODES".to_string()))?;
                        i += 2;
                    }
                    "ZONE" | "RACK" if i + 1 < args.len() => {
                        zone = Some(as_str(&args[i + 1])?);
                        i += 2;
                    }
                    _ => return Err(ProtoError::Malformed(format!("unknown option {opt}"))),
                }
            }
            Ok(Command::QorRingAdd {
                ring,
                node,
                weight,
                vnodes,
                zone,
            })
        }
        "QOR.RING.REMOVE" => {
            if args.len() != 3 {
                return Err(ProtoError::WrongArity("QOR.RING.REMOVE".to_string()));
            }
            Ok(Command::QorRingRemove {
                ring: as_str(&args[1])?,
                node: as_str(&args[2])?,
            })
        }
        "QOR.RING.ROUTE" => {
            // QOR.RING.ROUTE <ring> <key> [replicas | REPLICAS n] [ALGO RING|HRW] [RACK_AWARE]
            if args.len() < 3 {
                return Err(ProtoError::WrongArity("QOR.RING.ROUTE".to_string()));
            }
            let mut replicas: usize = 1;
            let mut use_hrw = false;
            let mut rack_aware = false;
            let mut i = 3;
            while i < args.len() {
                let tok = as_str(&args[i])?;
                let upper = tok.to_ascii_uppercase();
                match upper.as_str() {
                    "REPLICAS" if i + 1 < args.len() => {
                        replicas = as_str(&args[i + 1])?
                            .parse::<usize>()
                            .map_err(|_| ProtoError::Malformed("invalid replicas".to_string()))?;
                        i += 2;
                    }
                    "ALGO" if i + 1 < args.len() => {
                        let a = as_str(&args[i + 1])?.to_ascii_uppercase();
                        use_hrw = match a.as_str() {
                            "HRW" | "RENDEZVOUS" => true,
                            "RING" | "CONSISTENT" => false,
                            _ => return Err(ProtoError::Malformed(format!("unknown ALGO {a}"))),
                        };
                        i += 2;
                    }
                    "HRW" | "RENDEZVOUS" => {
                        use_hrw = true;
                        i += 1;
                    }
                    "RACK_AWARE" | "ZONE_AWARE" => {
                        rack_aware = true;
                        i += 1;
                    }
                    _ => {
                        if let Ok(n) = tok.parse::<usize>() {
                            replicas = n;
                            i += 1;
                        } else {
                            return Err(ProtoError::Malformed(format!("unknown option {tok}")));
                        }
                    }
                }
            }
            Ok(Command::QorRingRoute {
                ring: as_str(&args[1])?,
                key: as_str(&args[2])?,
                replicas,
                use_hrw,
                rack_aware,
            })
        }
        "QOR.RING.NODES" => {
            if args.len() != 2 {
                return Err(ProtoError::WrongArity("QOR.RING.NODES".to_string()));
            }
            Ok(Command::QorRingNodes {
                ring: as_str(&args[1])?,
            })
        }
        "SUBSCRIBE" => {
            if args.len() < 2 {
                return Err(ProtoError::WrongArity("SUBSCRIBE".to_string()));
            }
            let channels = args[1..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::Subscribe { channels })
        }
        "UNSUBSCRIBE" => {
            let channels = args[1..]
                .iter()
                .map(|b| as_str(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Command::Unsubscribe { channels })
        }
        "MULTI" => Ok(Command::Multi),
        "EXEC" => Ok(Command::Exec),
        "DISCARD" => Ok(Command::Discard),
        "FLUSHDB" => Ok(Command::FlushDb),
        "INFO" => Ok(Command::Info),
        other => Err(ProtoError::UnknownCommand(other.to_string())),
    }
}

fn parse_f32_vector(bytes: &[u8]) -> Result<Vec<f32>, ProtoError> {
    let s = as_str(bytes)?;
    let trimmed = s
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if trimmed.is_empty() {
        return Err(ProtoError::Malformed("empty vector".to_string()));
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let v = part
            .trim()
            .parse::<f32>()
            .map_err(|_| ProtoError::Malformed("invalid float in vector".to_string()))?;
        if !v.is_finite() {
            return Err(ProtoError::Malformed(
                "non-finite float in vector".to_string(),
            ));
        }
        out.push(v);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_and_pipelined_resp_frames() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(b"*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n");
        assert!(try_parse_command(&mut buf, 1024).unwrap().is_none());

        buf.extend_from_slice(b"$2\r\nv1\r\n*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n");
        let c1 = try_parse_command(&mut buf, 1024).unwrap().unwrap();
        let c2 = try_parse_command(&mut buf, 1024).unwrap().unwrap();

        assert_eq!(
            c1,
            Command::Set {
                key: "k1".to_string(),
                value: b"v1".to_vec(),
                ttl_ms: None,
                nx: false
            }
        );
        assert_eq!(
            c2,
            Command::Get {
                key: "k1".to_string()
            }
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_oversized_resp_frame() {
        let mut buf = BytesMut::from(&b"*2\r\n$3\r\nGET\r\n$99999\r\n"[..]);
        assert!(matches!(
            try_parse_command(&mut buf, 64),
            Err(ProtoError::FrameTooLarge(64))
        ));
    }

    #[test]
    fn resp_parser_never_panics_on_10k_adversarial_inputs() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let alphabet: &[u8] = b"*$0123456789-\r\nPINGETSAU\x00\xff";
        for i in 0..10_000usize {
            let len = (i % 64) + 1;
            let mut buf = BytesMut::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let byte = alphabet[((state >> 32) as usize) % alphabet.len()];
                buf.extend_from_slice(&[byte]);
            }
            let _ = try_parse_command(&mut buf, 1024);
        }
    }
}
