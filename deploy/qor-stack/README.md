# QorStack — Unified Single-Server Edge + Data Stack (QorKV + QorWeb)

QorStack combines **QorKV (`v2.9.0`)** (Hot RAM + AES-256-GCM Warm Disk, MySQL & PostgreSQL Transparent Proxy with Singleflight Stampede Protection, Embedded Partitioned Topics, BM25/HNSW Search, and HMAC Webhook CDC) with **QorWeb** (Nginx/Apache HTTP/3, ModSecurity WAF, PHP 8.2–8.6, and Unix Socket Edge FPC).

## Quick Start

```bash
docker compose -f deploy/qor-stack/docker-compose.yml up -d
```

- **QorKV Studio & Metrics:** `http://127.0.0.1:9121/studio` (`GET /metrics`, `GET /api/v1/proxies`, `GET /api/v1/topics?name=...`)
- **RESP2/3 (Redis/Laravel/PHP/Go/Node):** `127.0.0.1:6381` (or zero-TCP Unix socket `/run/qorkv/qorkv.sock`)
- **MySQL Transparent Proxy:** `127.0.0.1:3306` (configure via `config/mysql_profiles/*.{yml,json,toml}`)
- **PostgreSQL Transparent Proxy:** `127.0.0.1:5432` (configure via `config/pg_profiles/*.{yml,json,toml}`)
