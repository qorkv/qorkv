# QorKV Deployment & Operations Guide

## 1. Docker / Docker Compose (Recommended for Staging & Shadow Testing)

```bash
cp config/qorkv.example.toml config/qorkv.toml
# Edit tenant tokens and 64-hex AES-256-GCM keys in config/qorkv.toml
docker compose up -d --build
```

Exposed ports:
- `127.0.0.1:6381` — RESP2/3 protocol
- `127.0.0.1:6382` — Native Binary MessagePack protocol
- `127.0.0.1:9121` — Prometheus `/metrics`

## 2. Zero-Risk Shadow Testing with multi-tenant SaaS (`ShadowMirror`)
Before promoting QorKV to primary production traffic, connect it to multi-tenant SaaS's `ShadowMirror` (Kulvar 1) on demo tenants:

```env
NLK_CACHE_SHADOW_ENABLED=true
NLK_CACHE_SHADOW_SAMPLE_RATE=0.10
NLK_CACHE_SHADOW_HOST=127.0.0.1
NLK_CACHE_SHADOW_PORT=6381
NLK_CACHE_SHADOW_PASSWORD=your-demo1-token
```

## 3. Prometheus Scrape Configuration
```yaml
scrape_configs:
  - job_name: 'qorkv'
    static_configs:
      - targets: ['127.0.0.1:9121']
```

## 4. Periodic Warm Disk Compaction
Trigger per-tenant compaction on a cron schedule or when `qorkv_tenant_disk_bytes` exceeds target threshold:
```bash
redis-cli -p 6381 -a "your-demo1-token" QOR.COMPACT
```
