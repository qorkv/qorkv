#![forbid(unsafe_code)]

//! Non-blocking HMAC-SHA256 signed HTTP/1.1 Webhook Push Sink for DB Proxy & Topic CDC events.
//! - Zero external HTTP client dependencies (uses Tokio TCP directly; keeps supply-chain 100% minimal)
//! - Bounded concurrency semaphore so slow external webhooks never impact SQL proxy latency
//! - Exponential backoff retry + automatic routing to `<topic>.webhook.dlq` on permanent failure.

use qorkv_core::engine::QorkvEngine;
use qorkv_core::security::TenantId;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

const MAX_INFLIGHT_WEBHOOKS: usize = 64;

fn webhook_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_INFLIGHT_WEBHOOKS)))
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookSinkConfig {
    /// Target HTTP endpoint URL (e.g. `http://127.0.0.1:8080/webhooks/qorkv-cdc`).
    pub url: String,
    /// Optional shared HMAC-SHA256 secret; when set, attaches `X-QorKV-Signature: sha256=<hex>`.
    #[serde(default)]
    pub secret: Option<String>,
    /// Maximum retry attempts on non-2xx or network error (default 3).
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Per-attempt connect/read timeout in milliseconds (default 3000).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_max_retries() -> u32 {
    3
}

fn default_timeout_ms() -> u64 {
    3000
}

/// Pure-Rust RFC 2104 HMAC-SHA256 returning lowercase 64-char hex digest.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let final_hash = outer.finalize();

    let mut hex = String::with_capacity(64);
    for b in final_hash {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Spawns a bounded background delivery task for every configured webhook.
/// If all retries fail, routes the envelope to `<dlq_topic>` inside QorKV.
pub fn dispatch_cdc_webhooks(
    engine: Arc<QorkvEngine>,
    tenant_id: TenantId,
    event_name: String,
    dlq_topic: String,
    payload: String,
    webhooks: Vec<WebhookSinkConfig>,
) {
    if webhooks.is_empty() {
        return;
    }
    for wh in webhooks {
        let eng = Arc::clone(&engine);
        let ev = event_name.clone();
        let dlq = dlq_topic.clone();
        let body = payload.clone();
        tokio::spawn(async move {
            let Ok(_permit) = webhook_semaphore().clone().acquire_owned().await else {
                return;
            };
            let max_attempts = wh.max_retries.clamp(1, 5);
            let timeout = Duration::from_millis(wh.timeout_ms.clamp(250, 15_000));
            let mut last_err = String::new();

            for attempt in 0..max_attempts {
                if attempt > 0 {
                    let backoff_ms = 100u64.saturating_mul(3u64.saturating_pow(attempt - 1));
                    tokio::time::sleep(Duration::from_millis(backoff_ms.min(2000))).await;
                }
                match send_http_post(&wh.url, wh.secret.as_deref(), &ev, &body, timeout).await {
                    Ok(status) if (200..300).contains(&status) => return,
                    Ok(status) => last_err = format!("HTTP {status}"),
                    Err(e) => last_err = e,
                }
            }

            // Permanent failure -> route to embedded QorKV DLQ topic so zero events are lost
            let dlq_payload = serde_json::json!({
                "webhook_url": wh.url,
                "event": ev,
                "error": last_err,
                "attempts": max_attempts,
                "payload": body,
            })
            .to_string()
            .into_bytes();
            let _ = eng.topic_produce(tenant_id, &dlq, Some(&wh.url), dlq_payload, 1);
        });
    }
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// URLs are supported by built-in webhook sink".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in webhook url '{url}'"))?,
        ),
        None => (host_port.to_string(), 80),
    };
    if host.is_empty() {
        return Err("empty host in webhook url".to_string());
    }
    Ok((host, port, path.to_string()))
}

async fn send_http_post(
    url: &str,
    secret: Option<&str>,
    event_name: &str,
    body: &str,
    timeout: Duration,
) -> Result<u16, String> {
    let (host, port, path) = parse_http_url(url)?;
    let addr = format!("{host}:{port}");
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect error: {e}"))?;

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: QorKV-Webhook/2.7\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-QorKV-Event: {event_name}\r\nX-QorKV-Timestamp: {ts_ms}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        let sig = hmac_sha256_hex(sec.as_bytes(), body.as_bytes());
        req.push_str(&format!("X-QorKV-Signature: sha256={sig}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write error: {e}"))?;

    let mut resp_buf = [0u8; 512];
    let n = tokio::time::timeout(timeout, stream.read(&mut resp_buf))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|e| format!("read error: {e}"))?;
    let head = String::from_utf8_lossy(&resp_buf[..n]);
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: '{status_line}'"))?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qorkv_core::engine::EngineConfig;
    use qorkv_core::security::TenantConfig;
    use tokio::net::TcpListener;

    #[test]
    fn hmac_sha256_matches_rfc4231_case_2() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let hex = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[tokio::test]
    async fn webhook_delivers_signed_post_and_routes_failures_to_dlq() {
        // 1. Healthy receiver asserting HMAC signature
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut s, _) = ok_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await;
            let _ = tx.send(req);
        });

        // 2. Failing receiver (HTTP 500) -> should trigger DLQ
        let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fail_addr = fail_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = fail_listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("qorkv_wh_test_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let engine = Arc::new(
            QorkvEngine::new(EngineConfig {
                shards: 4,
                disk_dir: tmp.clone(),
                enable_wal: false,
                tenants: vec![TenantConfig {
                    id: 1,
                    name: "tenant_a".into(),
                    token: "secret".into(),
                    ram_limit_bytes: 8 * 1024 * 1024,
                    disk_limit_bytes: 16 * 1024 * 1024,
                    max_qps: 100_000,
                    encrypt_at_rest: false,
                    encryption_key_hex: None,
                    users: vec![],
                }],
            })
            .unwrap(),
        );

        let payload = r#"{"table":"orders","op":"INSERT"}"#.to_string();
        let expected_sig = hmac_sha256_hex(b"whsec_123", payload.as_bytes());
        dispatch_cdc_webhooks(
            Arc::clone(&engine),
            TenantId(1),
            "tenant_a:cdc:orders".into(),
            "cdc.tenant_a.orders.webhook.dlq".into(),
            payload,
            vec![
                WebhookSinkConfig {
                    url: format!("http://{ok_addr}/hook"),
                    secret: Some("whsec_123".into()),
                    max_retries: 2,
                    timeout_ms: 1000,
                },
                WebhookSinkConfig {
                    url: format!("http://{fail_addr}/broken"),
                    secret: None,
                    max_retries: 2,
                    timeout_ms: 1000,
                },
            ],
        );

        let received = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(received.contains(&format!("X-QorKV-Signature: sha256={expected_sig}")));

        // Wait briefly for failing webhook retries (2 attempts -> ~100ms backoff) to land in DLQ
        tokio::time::sleep(Duration::from_millis(350)).await;
        let dlq = engine
            .topic_consume(TenantId(1), "cdc.tenant_a.orders.webhook.dlq", "ops", 0, 5)
            .unwrap();
        assert_eq!(dlq.len(), 1);
        assert!(String::from_utf8_lossy(&dlq[0].payload).contains("HTTP 500"));

        let _ = std::fs::remove_dir_all(tmp);
    }
}
