# QorKV — Core Key-Value Engine

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18685/badge)](https://www.bestpractices.dev/projects/18685)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/qorkv/qorkv?label=openssf%20scorecard&style=flat)](https://scorecard.dev/viewer/?uri=github.com/qorkv/qorkv)

**Website:** [https://qorkv.com](https://qorkv.com) · **GitHub:** [github.com/qorkv/qorkv](https://github.com/qorkv/qorkv)

**QorKV** (*Core Key-Value Engine*) is a memory-safe (`#![forbid(unsafe_code)]`), low-RAM, hybrid (Hot RAM + AES-256-GCM Warm Disk Slab), Zero-Trust, multi-tenant in-memory data store written in Rust. It speaks both **Redis/Valkey RESP2/3** (`:6381`) and a **Native Binary MessagePack** protocol (`:6382`), and ships with an embedded web management console (**QorKV Studio**, `:9121/studio`).

---

## Table of Contents

- [What is QorKV?](#what-is-qorkv)
- [Supported Operating Systems & Platforms](#supported-operating-systems--platforms)
- [Building QorKV from Source](#building-qorkv-from-source)
- [Running QorKV](#running-qorkv)
- [Configuration & TLS 1.3 / mTLS](#configuration--tls-13--mtls)
- [MySQL 5.x–8.x / MariaDB Wire-Protocol Proxy & CDC](#mysql-5x8x--mariadb-wire-protocol-proxy--cdc)
- [Supported Data Structures & Commands](#supported-data-structures--commands)
- [Official Client SDKs](#official-client-sdks)
- [Running Tests & Benchmarks](#running-tests--benchmarks)
- [Security Architecture](#security-architecture)
- [Documentation Index](#documentation-index)
- [Contributing & License](#contributing--license)

---

## What is QorKV?

QorKV is designed for modern multi-tenant SaaS workloads, high-concurrency caches, distributed locks, and low-footprint deployments where traditional single-threaded in-memory stores hit RAM ceilings or lack native tenant isolation:

- **64-Shard Lock-Partitioned Engine:** Built on `hashbrown` SwissTables with 24-byte zero-allocation inline values and automatic LZ4 compression.
- **Hybrid Hot RAM + Encrypted Warm Disk:** Enforces strict per-tenant RAM limits; at 80% utilization, cold keys transparently spill to an **AES-256-GCM** encrypted Warm Disk Slab (with per-slab derived subkeys and live `QOR.REKEY` key rotation) and promote back to RAM on read.
- **Academic Cache Algorithms:** Combines **S3-FIFO (SOSP'23)** O(1) eviction, **W-TinyLFU (ACM TOS'17)** 4-bit Count-Min Sketch frequency estimation (4 KiB/tenant), and **Segcache (NSDI'21)** 1-second TTL buckets with a background sweeper.
- **Zero-Trust Multi-Tenant RBAC:** Default-deny `AUTH` with constant-time token verification, per-tenant roles (`readonly`, `app`, `ops`, `admin`), key-prefix ACLs, IP brute-force lockout, and a tamper-evident hash-chained audit log (`qorkv_audit.jsonl`).
- **Dual Protocol + Embedded Studio:** Compatible with existing Redis/Valkey clients (`redis-cli`, `predis`, `ioredis`, `phpredis`) over RESP2/3, plus Native Binary MessagePack and a built-in Prometheus `/metrics` & **QorKV Studio** dashboard.

---

## Supported Operating Systems & Platforms

QorKV is written in pure safe Rust with zero OpenSSL or CMake runtime dependencies (`rustls` + `ring`), enabling native builds across all major server and developer operating systems:

| Platform | Architectures | Status | CI Verified |
|---|---|---|---|
| **Linux** (Ubuntu, Debian, RHEL, Alpine) | `x86_64`, `aarch64` (ARM64) | Production | `ubuntu-latest` |
| **macOS** (Apple Silicon & Intel) | `aarch64`, `x86_64` | Full Support | `macos-latest` |
| **Windows** (Windows 10/11, Server, WSL2) | `x86_64`, `aarch64` | Native Support | `windows-latest` |
| **Containers** (Docker / Kubernetes) | `linux/amd64`, `linux/arm64` | Production | `Dockerfile` / `docker-compose.yml` |
| **BSD** (FreeBSD / OpenBSD) | `x86_64`, `aarch64` | Source Build | Community |

---

## Building QorKV from Source

### Prerequisites
- **Rust toolchain** (`1.80+`, stable): install via [rustup.rs](https://rustup.rs/)
- No C compiler, OpenSSL, or CMake installation required for standard builds.

### Linux / macOS
```bash
git clone https://github.com/qorkv/qorkv.git
cd qorkv
cargo build --release
```

### Windows (PowerShell)
```powershell
git clone https://github.com/qorkv/qorkv.git
cd qorkv
cargo build --release
```

> **Windows Antivirus / Heuristic False-Positive Note:** Local unsigned Rust test binaries under `target/` bind loopback TCP sockets (`127.0.0.1`) and run AES-256-GCM encryption, which can trigger heuristic alerts in some AV engines (e.g., Kaspersky `VHO:*.gen` or Windows Defender `os error 5`). Add `<repo>/target` to your local AV exclusion list or run tests inside WSL2/Docker. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

The compiled binaries will be placed in `target/release/`:
- `qorkv-server` — the main server binary
- `qorkv-bench` — engine & real TCP pipelined benchmark suite

---

## Running QorKV

### Quick Start (Local)
```bash
./target/release/qorkv-server --config config/qorkv.example.toml
```

### Docker Compose
```bash
docker compose up -d
```

Once running, QorKV exposes:
- **RESP2/3 Protocol:** `127.0.0.1:6381` (compatible with `redis-cli -p 6381`)
- **Native Binary (MessagePack):** `127.0.0.1:6382`
- **QorKV Studio Web UI:** `http://127.0.0.1:9121/studio`
- **Prometheus Metrics:** `http://127.0.0.1:9121/metrics`

### Testing with `redis-cli`
```bash
redis-cli -p 6381
127.0.0.1:6381> AUTH tenant_a:app_worker change-me-tenant-a-app-token
OK
127.0.0.1:6381> SET cache:item:42 "hello-qorkv" EX 300
OK
127.0.0.1:6381> GET cache:item:42
"hello-qorkv"
```

---

## Configuration & TLS 1.3 / mTLS

See [config/qorkv.example.toml](config/qorkv.example.toml) for a complete configuration example. To enable native **TLS 1.3** (and optional **mTLS** client certificate verification) on both RESP and Binary ports, add a `[tls]` block:

```toml
[tls]
cert_path = "/etc/qorkv/server.crt"
key_path = "/etc/qorkv/server.key"
# Optional: enforce strict mutual TLS (mTLS) client certificate verification
client_ca_path = "/etc/qorkv/client-ca.crt"
```

---

## MySQL 5.x–8.x / MariaDB Wire-Protocol Proxy & CDC

QorKV includes an optional, `#![forbid(unsafe_code)]`, transparent **MySQL Wire-Protocol Proxy** supporting **MySQL 5.x** (including legacy `mysql_native_password`), **MySQL 8.x** (`caching_sha2_password`), and **MariaDB** without modifying a single line of application code:

- **Fail-Open Passthrough:** `HandshakeV10` / auth negotiation, TLS upgrades, transactions (`BEGIN`/`START TRANSACTION`/`SET autocommit=0` → `COMMIT`/`ROLLBACK`), `CALL`, `LAST_INSERT_ID()`, `FOR UPDATE`, `BLOB` columns, and oversized resultsets bypass the cache byte-for-byte directly to Primary MySQL.
- **Selective Read-Through Cache (Legacy + Modern):** Pure `SELECT` queries—both legacy text `COM_QUERY` and modern binary Prepared Statements (`COM_STMT_PREPARE` / `COM_STMT_EXECUTE` used by Go, Node.js, Java, Python, .NET, PHP)—are served directly from QorKV Hot RAM with a shared table reverse index (`<ns>:tbl:<table>`).
- **Read/Write Split with Automatic Primary Failback:** Configure `read_replicas` to route cache-miss `SELECT` queries round-robin to Read-Replicas (with native `mysql_native_password` auth and `USE <db>` sync) while keeping writes and transactions on Primary; if any replica is unreachable, QorKV seamlessly falls back to Primary.
- **Write-Through Invalidation & Real-Time CDC:** `INSERT`, `UPDATE`, `DELETE`, and `REPLACE` queries always execute on real MySQL first. Only after MySQL returns an `OK` packet does QorKV invalidate the table's cached queries and publish a JSON event (`{tenant, table, op, timestamp, affected_rows}`) to Pub/Sub channel `<tenant>:cdc:<table>` (and optionally durable stream `<tenant>:cdc:stream:<table>`).
- **Multi-Tenant & Pluggable Profiles (JSON / YAML / TOML):** Works with any legacy web app (PHP/ASP/CMS), desktop software (ERP/Delphi/C++/.NET), or real-time game server. Configure inline or load external `.json`, `.yml`/`.yaml`, or `.toml` profile files via `mysql_proxy.profile_files` or `--mysql-proxy-config`, with per-table TTLs (`table_ttls`), blacklists (`exclude_tables`), query passthrough patterns (`exclude_query_patterns`), and custom key/CDC prefixes. Monitor all counters on `/metrics`.

```bash
# Main config supports .toml, .yml/.yaml, or .json; attach any number of MySQL or PostgreSQL profiles:
qorkv-server --config config/qorkv.example.toml \
  --mysql-proxy-config config/mysql_profiles/legacy_web_app.yml \
  --mysql-proxy-config config/mysql_profiles/desktop_erp.json \
  --mysql-proxy-config config/mysql_profiles/realtime_app.toml \
  --pg-proxy-config config/pg_profiles/postgres_web_app.yml
```

See ready-to-use profile templates in [`config/mysql_profiles/`](config/mysql_profiles/) and [`config/pg_profiles/`](config/pg_profiles/) (`postgres_web_app.yml`). PostgreSQL Wire Protocol v3.0 (`pg_proxy`) supports SCRAM-SHA-256 / MD5 / TLS passthrough, exact `ReadyForQuery` transaction tracking, Read-Through Cache, Extended Query (`Parse`/`Bind`/`Execute`/`Sync`) mutation invalidation, and live Pub/Sub + Stream CDC.

---

## Supported Data Structures & Commands

| Category | Commands |
|---|---|
| **Auth & Connection** | `PING`, `AUTH <tenant[:user]> <token>`, `INFO`, `FLUSHDB` *(tenant-isolated)* |
| **Strings & Counters** | `GET`, `SET [EX s \| PX ms] [NX]`, `SETEX`, `DEL`, `EXISTS`, `EXPIRE`, `TTL`, `INCR`, `INCRBY`, `MGET` |
| **Hashes** | `HGET`, `HSET`, `HGETALL`, `HINCRBY` |
| **Lists** | `LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LRANGE`, `LLEN` |
| **Sets** | `SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SCARD` |
| **Sorted Sets** | `ZADD`, `ZRANGE`, `ZSCORE`, `ZREM` |
| **Probabilistic** | `BF.ADD`, `BF.EXISTS` *(Bloom Filter)*, `PFADD`, `PFCOUNT` *(16 KiB HyperLogLog)* |
| **Transactions & Scan** | `MULTI`, `EXEC`, `DISCARD`, `SCAN cursor [MATCH pat] [COUNT n]` *(RBAC-filtered)* |
| **Pub/Sub** | `PUBLISH`, `SUBSCRIBE`, `UNSUBSCRIBE` *(strictly tenant-isolated)* |
| **Document SQL & Indexes** | `QOR.DOC.PUT`, `QOR.DOC.DEL`, `QOR.INDEX.CREATE`, `QOR.QUERY "SELECT ... FROM ... WHERE ... ORDER BY ... LIMIT ..."` |
| **Vector Search (AI/RAG)** | `VEC.SET <idx> <id> <vec> [meta]`, `VEC.DEL <idx> <id>`, `VEC.SEARCH <idx> <vec> [top_k]`, `VEC.INFO <idx>` |
| **Native QorKV Primitives** | `QOR.RATELIMIT`, `QOR.EPOCH.BUMP`, `QOR.IDEMPOTENT`, `QOR.SAVE` (`SAVE`), `QOR.REPL.PULL`, `QOR.REPL.INFO`, `QOR.COMPACT`, `QOR.REKEY`, `QOR.SWEEP`, `QOR.AUDIT.VERIFY`, `QOR.HOTKEYS`, `QOR.METRICS` |

---

## Official Client SDKs

Zero-dependency official clients are included directly in this repository:

- **PHP 8.1+ & Laravel Cache Store:** [`clients/php/`](clients/php/) (`qorkv/qorkv-php`) — pure TCP/TLS 1.3 client with pipelining and drop-in `QorkvStore` for Laravel.
- **Node.js 18+ & TypeScript:** [`clients/node/`](clients/node/) (`@qorkv/client`) — pure async ESM client with TypeScript `.d.ts` definitions, TLS 1.3/mTLS, and pipelining.
- **Python 3.9+:** [`clients/python/`](clients/python/) (`qorkv-client`) — zero-dependency TCP/TLS 1.3/mTLS client with context manager & pipelining.
- **Go 1.21+:** [`clients/go/`](clients/go/) (`github.com/qorkv/qorkv/clients/go`) — zero-dependency stdlib `net`/`crypto/tls` client with pipelining.
- **Quick Examples:** [`examples/php_laravel.php`](examples/php_laravel.php), [`examples/node_quickstart.js`](examples/node_quickstart.js).

---

## Running Tests & Benchmarks

### Full Test Suite (Unit + Integration + Security Pentest)
```bash
cargo test --workspace --release
```

### Real TCP Pipelined Network Benchmark (200K ops, 8 clients, pipeline=32)
```bash
cargo run --release -p qorkv-bench -- --mode network --keys 200000 --threads 8 --pipeline 32
```

### Engine Hybrid Spill & RAM Saving Benchmark (100K keys, AES-256-GCM disk)
```bash
cargo run --release -p qorkv-bench -- --keys 100000 --threads 8 --ram-limit-mib 16
```

### Verified Reference Results (`v0.7`, 8 threads)
| Benchmark | Metric | Measured Result |
|---|---|---|
| **TCP Pipelined Network (`pipeline=32`)** | `SET` Throughput | **423,589 req/sec** |
| **TCP Pipelined Network (`pipeline=32`)** | `GET` Throughput | **407,763 req/sec** |
| **TCP Pipelined Network (`pipeline=32`)** | Batch RTT `p50` (32 cmds) | **360 µs** (~11 µs/cmd) |
| **Hybrid Engine (16 MiB limit, AES-256-GCM)** | Hot RAM `GET p50` | **11 µs** |
| **Hybrid Engine (16 MiB limit, AES-256-GCM)** | Effective RAM Saving | **62.5% – 66.4%** vs raw payload |

---

## Security Architecture

- **`#![forbid(unsafe_code)]`** enforced by CI across every crate in the workspace.
- **Transport:** Native TLS 1.3 & optional mTLS (`rustls`) + 10s handshake timeout + 60s idle connection timeout + 2048 max connection semaphore.
- **Storage:** Domain-separated per-slab AES-256-GCM encryption at rest, `ZeroizingKey` RAM wipe on `Drop`, and live `QOR.REKEY` rotation.
- **Auditability:** Cryptographically hash-chained `qorkv_audit.jsonl` verifiable via `QOR.AUDIT.VERIFY`.
- **Vulnerability Disclosure:** See [SECURITY.md](SECURITY.md).

---

## Documentation Index

- [Installation Guide (Docker, APT, YUM/DNF, Source, Windows)](docs/INSTALL.md)
- [Architecture Deep Dive](docs/ARCHITECTURE.md)
- [Protocol Specification (RESP2/3 & Native Binary)](docs/PROTOCOL.md)
- [RBAC & Zero-Trust Security Guide](docs/RBAC_AND_SECURITY.md)
- [Benchmarks & Tuning](docs/BENCHMARKS.md)
- [Production Deployment (Docker, Systemd, Grafana)](docs/DEPLOYMENT.md)
- [Migrating from Redis / Valkey](docs/MIGRATION_FROM_REDIS.md)
- [Academic Research Integration Plan](docs/RESEARCH_INTEGRATION_PLAN.md)
- [Security Research & Hardening Roadmap](docs/SECURITY_RESEARCH.md)
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request. All commits require DCO sign-off (`git commit -s`).

Licensed under the [Apache License 2.0](LICENSE).

---

*Created & Sponsored by **[nlksoft™](https://nlksoft.com)**.*
