use crate::security_guard::{IpAuthGuard, HTTP_READ_TIMEOUT_SECS};
use qorkv_core::engine::QorkvEngine;
use qorkv_core::security::{AuthPrincipal, Permission};
use qorkv_proto::{Command, Reply};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const STUDIO_HTML: &str = include_str!("studio.html");

#[derive(Deserialize)]
struct CliRequest {
    command: String,
}

pub async fn handle_http_connection(
    engine: Arc<QorkvEngine>,
    guard: Arc<IpAuthGuard>,
    mysql_metrics: Arc<crate::mysql_proxy::metrics::MysqlProxyMetricsRegistry>,
    pg_metrics: Arc<crate::pg_proxy::metrics::PgProxyMetricsRegistry>,
    route_registry: Arc<crate::dynamic_routes::DynamicRouteRegistry>,
    peer_ip: IpAddr,
    mut stream: TcpStream,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 65_536];
    let n = match timeout(
        Duration::from_secs(HTTP_READ_TIMEOUT_SECS),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Ok(()),
    };
    let raw = String::from_utf8_lossy(&buf[..n]);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_uppercase();
    let full_target = parts.next().unwrap_or("/");
    let (path, query_str) = full_target.split_once('?').unwrap_or((full_target, ""));

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }

    let (status, content_type, resp_body) = match (method.as_str(), path) {
        ("GET", "/") | ("GET", "/studio") => (
            "200 OK",
            "text/html; charset=utf-8",
            STUDIO_HTML.to_string(),
        ),
        ("GET", "/metrics") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) if !principal.can_run(Permission::Read) => (
                "403 Forbidden",
                "text/plain; charset=utf-8",
                "NOPERM read permission required\n".to_string(),
            ),
            Ok(principal) => {
                let mut body = engine.prometheus_metrics_for_tenant(principal.tenant);
                if let Some(tname) = engine.tenant_name(principal.tenant) {
                    body.push_str(&mysql_metrics.render_prometheus_for_tenant(tname));
                    body.push_str(&pg_metrics.render_prometheus_for_tenant(tname));
                }
                ("200 OK", "text/plain; version=0.0.4; charset=utf-8", body)
            }
            Err((code, msg)) => (code, "text/plain; charset=utf-8", format!("{msg}\n")),
        },
        ("GET", "/api/v1/overview") => {
            match authenticate_http(&engine, &guard, peer_ip, &headers) {
                Ok(principal) => match engine.tenant_overview(principal.tenant) {
                    Ok(mut ov) => {
                        ov.top_hot_keys.retain(|k| principal.can_access_key(&k.0));
                        ov.big_keys.retain(|k| principal.can_access_key(&k.0));
                        (
                            "200 OK",
                            "application/json",
                            json!({ "ok": true, "role": principal.role, "username": principal.username, "data": ov }).to_string(),
                        )
                    }
                    Err(e) => (
                        "500 Internal Server Error",
                        "application/json",
                        json!({ "ok": false, "error": e.to_string() }).to_string(),
                    ),
                },
                Err((code, msg)) => (
                    code,
                    "application/json",
                    json!({ "ok": false, "error": msg }).to_string(),
                ),
            }
        }
        ("GET", "/api/v1/proxy/routes") => {
            match authenticate_http(&engine, &guard, peer_ip, &headers) {
                Ok(principal) if !principal.can_run(Permission::Read) => (
                    "403 Forbidden",
                    "application/json",
                    json!({ "ok": false, "error": "NOPERM read permission required" }).to_string(),
                ),
                Ok(principal) => {
                    let tname = engine.tenant_name(principal.tenant).unwrap_or("");
                    let routes = route_registry.list(tname);
                    (
                    "200 OK",
                    "application/json",
                    json!({ "ok": true, "tenant": tname, "count": routes.len(), "routes": routes })
                        .to_string(),
                )
                }
                Err((code, msg)) => (
                    code,
                    "application/json",
                    json!({ "ok": false, "error": msg }).to_string(),
                ),
            }
        }
        ("POST", "/api/v1/proxy/routes") => {
            match authenticate_http(&engine, &guard, peer_ip, &headers) {
                Ok(principal) if !principal.can_run(Permission::Ops) => (
                    "403 Forbidden",
                    "application/json",
                    json!({ "ok": false, "error": "NOPERM ops/admin permission required" })
                        .to_string(),
                ),
                Ok(principal) => {
                    let tname = engine.tenant_name(principal.tenant).unwrap_or("");
                    match serde_json::from_str::<crate::dynamic_routes::DynamicDbRoute>(body) {
                        Ok(route) => match route_registry.upsert(tname, route) {
                            Ok(saved) => (
                                "200 OK",
                                "application/json",
                                json!({ "ok": true, "route": saved }).to_string(),
                            ),
                            Err(e) => (
                                "400 Bad Request",
                                "application/json",
                                json!({ "ok": false, "error": e }).to_string(),
                            ),
                        },
                        Err(e) => (
                            "400 Bad Request",
                            "application/json",
                            json!({ "ok": false, "error": format!("invalid route JSON: {e}") })
                                .to_string(),
                        ),
                    }
                }
                Err((code, msg)) => (
                    code,
                    "application/json",
                    json!({ "ok": false, "error": msg }).to_string(),
                ),
            }
        }
        ("DELETE", "/api/v1/proxy/routes") => {
            match authenticate_http(&engine, &guard, peer_ip, &headers) {
                Ok(principal) if !principal.can_run(Permission::Ops) => (
                    "403 Forbidden",
                    "application/json",
                    json!({ "ok": false, "error": "NOPERM ops/admin permission required" })
                        .to_string(),
                ),
                Ok(principal) => {
                    let tname = engine.tenant_name(principal.tenant).unwrap_or("");
                    let q = parse_query(query_str);
                    let db = q.get("database").map(String::as_str).unwrap_or("");
                    if db.is_empty() {
                        (
                            "400 Bad Request",
                            "application/json",
                            json!({ "ok": false, "error": "missing ?database=<name> parameter" })
                                .to_string(),
                        )
                    } else {
                        let removed = route_registry.remove(tname, db);
                        (
                            "200 OK",
                            "application/json",
                            json!({ "ok": true, "removed": removed, "database": db }).to_string(),
                        )
                    }
                }
                Err((code, msg)) => (
                    code,
                    "application/json",
                    json!({ "ok": false, "error": msg }).to_string(),
                ),
            }
        }
        ("POST", "/api/v1/cmd") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) => match serde_json::from_str::<Vec<String>>(body.trim()) {
                Ok(parts) if !parts.is_empty() => {
                    match exec_http_rest_command(&engine, &principal, &parts) {
                        Ok(val) => (
                            "200 OK",
                            "application/json",
                            json!({ "ok": true, "result": val }).to_string(),
                        ),
                        Err(msg) => (
                            "400 Bad Request",
                            "application/json",
                            json!({ "ok": false, "error": msg }).to_string(),
                        ),
                    }
                }
                _ => (
                    "400 Bad Request",
                    "application/json",
                    json!({ "ok": false, "error": "expected non-empty JSON string array, e.g. [\"GET\",\"mykey\"]" })
                        .to_string(),
                ),
            },
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "ok": false, "error": msg }).to_string(),
            ),
        },
        ("POST", "/api/v1/pipeline") => {
            match authenticate_http(&engine, &guard, peer_ip, &headers) {
                Ok(principal) => match serde_json::from_str::<Vec<Vec<String>>>(body.trim()) {
                    Ok(batch) if !batch.is_empty() && batch.len() <= 100 => {
                        let mut results = Vec::with_capacity(batch.len());
                        for parts in &batch {
                            match exec_http_rest_command(&engine, &principal, parts) {
                                Ok(v) => results.push(json!({ "result": v })),
                                Err(e) => results.push(json!({ "error": e })),
                            }
                        }
                        (
                            "200 OK",
                            "application/json",
                            json!({ "ok": true, "results": results }).to_string(),
                        )
                    }
                    _ => (
                        "400 Bad Request",
                        "application/json",
                        json!({ "ok": false, "error": "expected JSON array of 1..=100 command arrays" })
                            .to_string(),
                    ),
                },
                Err((code, msg)) => (
                    code,
                    "application/json",
                    json!({ "ok": false, "error": msg }).to_string(),
                ),
            }
        }
        ("GET", "/api/v1/proxies") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) if !principal.can_run(Permission::Read) => (
                "403 Forbidden",
                "application/json",
                json!({ "ok": false, "error": "NOPERM read permission required" }).to_string(),
            ),
            Ok(principal) => {
                let tname = engine.tenant_name(principal.tenant).unwrap_or("");
                let mysql = mysql_metrics.snapshot_for_tenant(tname);
                let postgres = pg_metrics.snapshot_for_tenant(tname);
                (
                    "200 OK",
                    "application/json",
                    json!({ "ok": true, "tenant": tname, "mysql": mysql, "postgres": postgres })
                        .to_string(),
                )
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "ok": false, "error": msg }).to_string(),
            ),
        },
        ("GET", "/api/v1/topics") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) if !principal.can_run(Permission::Read) => (
                "403 Forbidden",
                "application/json",
                json!({ "ok": false, "error": "NOPERM read permission required" }).to_string(),
            ),
            Ok(principal) => {
                let q = parse_query(query_str);
                let name = q.get("name").map(String::as_str).unwrap_or("");
                if name.is_empty() {
                    (
                        "400 Bad Request",
                        "application/json",
                        json!({ "ok": false, "error": "missing ?name=<topic> query parameter" })
                            .to_string(),
                    )
                } else if !principal.can_access_key(name) {
                    (
                        "403 Forbidden",
                        "application/json",
                        json!({ "ok": false, "error": "NOPERM topic prefix restricted" })
                            .to_string(),
                    )
                } else {
                    match engine.topic_info(principal.tenant, name) {
                        Ok(info) => (
                            "200 OK",
                            "application/json",
                            json!({ "ok": true, "data": info }).to_string(),
                        ),
                        Err(e) => (
                            "500 Internal Server Error",
                            "application/json",
                            json!({ "ok": false, "error": e.to_string() }).to_string(),
                        ),
                    }
                }
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "ok": false, "error": msg }).to_string(),
            ),
        },
        ("GET", "/api/v1/keys") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) if !principal.can_run(Permission::Read) => (
                "403 Forbidden",
                "application/json",
                json!({ "ok": false, "error": "NOPERM read permission required" }).to_string(),
            ),
            Ok(principal) => {
                let q = parse_query(query_str);
                let prefix = q.get("prefix").map(String::as_str).unwrap_or("");
                let limit = q
                    .get("limit")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(50);
                match engine.scan_keys(principal.tenant, prefix, limit) {
                    Ok(keys) => {
                        let visible: Vec<_> = keys
                            .into_iter()
                            .filter(|k| principal.can_access_key(&k.key))
                            .collect();
                        (
                            "200 OK",
                            "application/json",
                            json!({ "ok": true, "keys": visible }).to_string(),
                        )
                    }
                    Err(e) => (
                        "500 Internal Server Error",
                        "application/json",
                        json!({ "ok": false, "error": e.to_string() }).to_string(),
                    ),
                }
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "ok": false, "error": msg }).to_string(),
            ),
        },
        ("GET", "/api/v1/key") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) if !principal.can_run(Permission::Read) => (
                "403 Forbidden",
                "application/json",
                json!({ "ok": false, "error": "NOPERM read permission required" }).to_string(),
            ),
            Ok(principal) => {
                let q = parse_query(query_str);
                let key = q.get("k").cloned().unwrap_or_default();
                if !principal.can_access_key(&key) {
                    (
                        "403 Forbidden",
                        "application/json",
                        json!({ "ok": false, "error": "NOPERM key prefix restricted" }).to_string(),
                    )
                } else {
                    let resp = inspect_key_json(&engine, principal.tenant, &key);
                    ("200 OK", "application/json", resp.to_string())
                }
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "ok": false, "error": msg }).to_string(),
            ),
        },
        ("POST", "/api/v1/cli") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) => match serde_json::from_str::<CliRequest>(body) {
                Ok(req) => {
                    let result = run_studio_cli(&engine, principal, &req.command);
                    ("200 OK", "application/json", result.to_string())
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    json!({ "ok": false, "error": e.to_string() }).to_string(),
                ),
            },
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "ok": false, "error": msg }).to_string(),
            ),
        },
        ("POST", "/mcp") => match authenticate_http(&engine, &guard, peer_ip, &headers) {
            Ok(principal) => {
                let resp = handle_mcp_jsonrpc(&engine, &principal, body);
                ("200 OK", "application/json", resp.to_string())
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "jsonrpc": "2.0", "error": { "code": -32001, "message": msg } })
                    .to_string(),
            ),
        },
        _ => (
            "404 Not Found",
            "application/json",
            json!({ "ok": false, "error": "not found" }).to_string(),
        ),
    };

    let http_resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        resp_body
    );
    stream.write_all(http_resp.as_bytes()).await
}

fn authenticate_http(
    engine: &QorkvEngine,
    guard: &IpAuthGuard,
    peer_ip: IpAddr,
    headers: &HashMap<String, String>,
) -> Result<AuthPrincipal, (&'static str, String)> {
    if guard.is_locked(peer_ip) {
        return Err((
            "429 Too Many Requests",
            "LOCKED: too many failed authentication attempts".to_string(),
        ));
    }

    let token = headers
        .get("x-qorkv-token")
        .cloned()
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.strip_prefix("Bearer ").map(str::to_string))
        })
        .unwrap_or_default();
    if token.is_empty() {
        return Err((
            "401 Unauthorized",
            "NOAUTH: provide X-QorKV-Token header".to_string(),
        ));
    }
    let tenant = headers
        .get("x-qorkv-tenant")
        .map(String::as_str)
        .filter(|s| !s.is_empty());

    match engine.auth().authenticate_principal(tenant, &token) {
        Ok(principal) => {
            guard.record_success(peer_ip);
            Ok(principal)
        }
        Err(e) => {
            guard.record_failure(peer_ip);
            Err(("401 Unauthorized", e.to_string()))
        }
    }
}

fn inspect_key_json(
    engine: &QorkvEngine,
    tid: qorkv_core::security::TenantId,
    key: &str,
) -> serde_json::Value {
    let ttl = engine.ttl_seconds(tid, key).unwrap_or(-2);
    if let Ok(Some(bytes)) = engine.get(tid, key) {
        let text = String::from_utf8_lossy(&bytes).to_string();
        return json!({ "ok": true, "key": key, "type": "string", "ttl_secs": ttl, "value": text, "size_bytes": bytes.len() });
    }
    if let Ok(pairs) = engine.hgetall(tid, key) {
        if !pairs.is_empty() {
            let map: HashMap<String, String> = pairs
                .into_iter()
                .map(|(k, v)| (k, String::from_utf8_lossy(&v).to_string()))
                .collect();
            return json!({ "ok": true, "key": key, "type": "hash", "ttl_secs": ttl, "value": map });
        }
    }
    if let Ok(items) = engine.zrange(tid, key, 0, 99) {
        if !items.is_empty() {
            return json!({ "ok": true, "key": key, "type": "zset", "ttl_secs": ttl, "value": items });
        }
    }
    json!({ "ok": false, "key": key, "error": "key not found or binary/bloom type" })
}

fn run_studio_cli(
    engine: &QorkvEngine,
    principal: AuthPrincipal,
    raw_cmd: &str,
) -> serde_json::Value {
    let tokens = split_cli_tokens(raw_cmd);
    if tokens.is_empty() {
        return json!({ "ok": false, "error": "empty command" });
    }
    let mut resp_bytes = format!("*{}\r\n", tokens.len()).into_bytes();
    for t in &tokens {
        resp_bytes.extend_from_slice(format!("${}\r\n{}\r\n", t.len(), t).as_bytes());
    }
    let mut b = bytes::BytesMut::from(&resp_bytes[..]);
    let cmd = match qorkv_proto::resp::try_parse_command(&mut b, 1024 * 1024) {
        Ok(Some(c)) => c,
        Ok(None) => return json!({ "ok": false, "error": "incomplete command" }),
        Err(e) => return json!({ "ok": false, "error": e.to_string() }),
    };

    if matches!(cmd, Command::Auth { .. }) {
        return json!({ "ok": true, "output": "Already authenticated via Zero-Trust header" });
    }

    let mut authed = Some(principal);
    let reply = crate::execute_command(engine, &mut authed, cmd);
    json!({ "ok": !matches!(reply, Reply::Error(_)), "output": format_reply(&reply) })
}

fn format_reply(reply: &Reply) -> serde_json::Value {
    match reply {
        Reply::Simple(s) => json!(s),
        Reply::Error(e) => json!(format!("ERR: {e}")),
        Reply::Integer(n) => json!(n),
        Reply::Nil => json!(null),
        Reply::Bulk(b) => json!(String::from_utf8_lossy(b).to_string()),
        Reply::Array(arr) => json!(arr.iter().map(format_reply).collect::<Vec<_>>()),
    }
}

fn split_cli_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_query(qs: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Zero-Trust JSON-RPC 2.0 Model Context Protocol (MCP) server for AI Agents.
/// Enforces tenant isolation, RBAC permissions, and key prefix ACLs on every tool call.
fn handle_mcp_jsonrpc(
    engine: &QorkvEngine,
    principal: &AuthPrincipal,
    body: &str,
) -> serde_json::Value {
    let req: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            });
        }
    };
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "qorkv-mcp", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "qorkv_get",
                        "description": "Read a UTF-8 memory value by key from the authenticated QorKV tenant.",
                        "inputSchema": {
                            "type": "object",
                            "properties": { "key": { "type": "string" } },
                            "required": ["key"]
                        }
                    },
                    {
                        "name": "qorkv_set",
                        "description": "Store a key-value memory entry with optional TTL in seconds.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "key": { "type": "string" },
                                "value": { "type": "string" },
                                "ttl_seconds": { "type": "integer" }
                            },
                            "required": ["key", "value"]
                        }
                    },
                    {
                        "name": "qorkv_search",
                        "description": "Run BM25 full-text, typo-tolerant & faceted search on a QorKV index.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "index": { "type": "string" },
                                "query": { "type": "string" },
                                "limit": { "type": "integer" }
                            },
                            "required": ["index", "query"]
                        }
                    },
                    {
                        "name": "qorkv_ts_range",
                        "description": "Query time-series metrics with optional downsampling aggregation (avg/sum/min/max/count).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "key": { "type": "string" },
                                "from_ms": { "type": "integer" },
                                "to_ms": { "type": "integer" },
                                "agg": { "type": "string" },
                                "bucket_ms": { "type": "integer" }
                            },
                            "required": ["key"]
                        }
                    }
                ]
            }
        }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let text_res: Result<String, String> = match tool_name {
                "qorkv_get" => {
                    let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("");
                    if !principal.can_run(Permission::Read) || !principal.can_access_key(key) {
                        Err("NOPERM read or key prefix restricted".to_string())
                    } else {
                        match engine.get(principal.tenant, key) {
                            Ok(Some(bytes)) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
                            Ok(None) => Ok("null".to_string()),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                }
                "qorkv_set" => {
                    let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("");
                    let val = args.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let ttl_ms = args
                        .get("ttl_seconds")
                        .and_then(|v| v.as_u64())
                        .map(|s| s.saturating_mul(1000));
                    if !principal.can_run(Permission::Write) || !principal.can_access_key(key) {
                        Err("NOPERM write or key prefix restricted".to_string())
                    } else {
                        match engine.set(principal.tenant, key, val.as_bytes(), ttl_ms, false) {
                            Ok(_) => Ok("OK".to_string()),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                }
                "qorkv_search" => {
                    let index = args.get("index").and_then(|v| v.as_str()).unwrap_or("");
                    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("*");
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
                    if !principal.can_run(Permission::Read) || !principal.can_access_key(index) {
                        Err("NOPERM read or index prefix restricted".to_string())
                    } else {
                        let opts = qorkv_core::search::SearchOptions {
                            limit,
                            ..Default::default()
                        };
                        match engine.ft_search(principal.tenant, index, query, &opts) {
                            Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                }
                "qorkv_ts_range" => {
                    let key = args.get("key").and_then(|v| v.as_str()).unwrap_or("");
                    let from_ms = args.get("from_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                    let to_ms = args
                        .get("to_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(u64::MAX);
                    if !principal.can_run(Permission::Read) || !principal.can_access_key(key) {
                        Err("NOPERM read or key prefix restricted".to_string())
                    } else {
                        let agg = match (
                            args.get("agg").and_then(|v| v.as_str()),
                            args.get("bucket_ms").and_then(|v| v.as_u64()),
                        ) {
                            (Some(a), Some(b)) => qorkv_core::timeseries::TsAgg::parse(a)
                                .ok()
                                .map(|parsed| (parsed, b)),
                            _ => None,
                        };
                        match engine.ts_range(principal.tenant, key, from_ms, to_ms, agg) {
                            Ok(samples) => {
                                serde_json::to_string(&samples).map_err(|e| e.to_string())
                            }
                            Err(e) => Err(e.to_string()),
                        }
                    }
                }
                other => Err(format!("Unknown MCP tool: {other}")),
            };

            match text_res {
                Ok(text) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": text }] }
                }),
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "isError": true, "content": [{ "type": "text", "text": msg }] }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    }
}

/// Upstash/Momento-compatible Serverless HTTP REST command executor.
/// Converts a JSON string array (`["SET", "k", "v"]`) into a RESP command, enforces
/// the authenticated HTTP `AuthPrincipal`'s RBAC/prefix rules, and returns JSON.
fn exec_http_rest_command(
    engine: &QorkvEngine,
    principal: &AuthPrincipal,
    parts: &[String],
) -> Result<serde_json::Value, String> {
    if parts.is_empty() {
        return Err("empty command".to_string());
    }
    let cmd_upper = parts[0].to_ascii_uppercase();
    if matches!(
        cmd_upper.as_str(),
        "AUTH" | "SUBSCRIBE" | "MULTI" | "EXEC" | "DISCARD"
    ) {
        return Err(format!(
            "command '{cmd_upper}' is not allowed over HTTP REST"
        ));
    }
    let mut frame = bytes::BytesMut::new();
    frame.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for p in parts {
        frame.extend_from_slice(format!("${}\r\n{}\r\n", p.len(), p).as_bytes());
    }
    let cmd = qorkv_proto::resp::try_parse_command(&mut frame, 1024 * 1024)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "incomplete command frame".to_string())?;
    let mut authed = Some(principal.clone());
    let reply = crate::execute_command_with_broker(engine, None, &mut authed, cmd);
    match reply {
        qorkv_proto::Reply::Error(e) => Err(e),
        other => Ok(reply_to_json(other)),
    }
}

fn reply_to_json(reply: qorkv_proto::Reply) -> serde_json::Value {
    match reply {
        qorkv_proto::Reply::Simple(s) => serde_json::Value::String(s),
        qorkv_proto::Reply::Integer(i) => serde_json::Value::Number(i.into()),
        qorkv_proto::Reply::Bulk(b) => {
            serde_json::Value::String(String::from_utf8_lossy(&b).into_owned())
        }
        qorkv_proto::Reply::Nil => serde_json::Value::Null,
        qorkv_proto::Reply::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(reply_to_json).collect())
        }
        qorkv_proto::Reply::Error(e) => json!({ "error": e }),
    }
}
