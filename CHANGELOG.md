# Changelog

All notable changes to **QorKV** will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.14.0] - 2026-12-26
### Added
- **Valkey 9.2-Inspired Hierarchical Path Hash (`QOR.PATH.SET`, `MATCH`, `PREFIX`, `DEL`):**
  - Segment-compressed trie engine (`crates/qorkv-core/src/path_hash.rs`) enabling `O(depth)` longest-prefix routing (multi-tenant e-commerce category/URL routing, API gateway path rules, feature flags) and fast prefix/autocomplete scans inside a single per-tenant key.
- **Upstash / Momento-Compatible Serverless HTTP REST & Pipeline API (`POST /api/v1/cmd`, `POST /api/v1/pipeline`):**
  - Built directly into the Studio/Metrics listener (`:9121`) for connectionless edge runtimes (Cloudflare Workers, Vercel Edge, AWS Lambda) without TCP connection pools.
  - Supports single-command execution (`["SET","key","val"]`) and atomic batched pipelines (up to 100 commands in 1 HTTP RTT) enforced by full Zero-Trust `X-QorKV-Tenant` + `Authorization: Bearer` RBAC/key-prefix authentication and IP brute-force lockout.

## [2.13.0] - 2026-12-26
### Added
- **AI Agent 3-Tier Temporal Memory Engine (`QOR.MEM.ADD`, `RECALL`, `SUPERSEDE`, `TIMELINE`, `FORGET`):**
  - Unifies working/episodic memory (optional TTL), semantic long-term recall (hybrid L2-normalized cosine vector + lexical + recency decay + tag/kind filtering), and temporal truth tracking (`QOR.MEM.SUPERSEDE` marks outdated facts with `superseded_by` so active `RECALL` never hallucinates stale facts while `TIMELINE` preserves full provenance; `QOR.MEM.FORGET` provides KVKK/GDPR hard erasure).
- **Redis 8 / Valkey 9 Hash Field Expiration (`HEXPIRE`, `HTTL`, `HSETEX`, `HGETEX`, `HGETDEL`):**
  - Per-field TTLs inside Hashes and atomic one-time OTP/token consumption via `HGETDEL`, with zero overhead on non-expiring hashes (`AtomicBool` fast-path guard).
- **Zero-Lua Atomic Distributed Locks with Monotonic Fencing Tokens (`QOR.LOCK.ACQUIRE`, `RENEW`, `RELEASE`, `INFO`):**
  - Prevents split-brain and stale-owner unlock races in flash sales, billing, and cron jobs in a single atomic command without Lua.
- **Production Diagnostics (`MEMORY USAGE <key>`, `SLOWLOG GET|LEN|RESET`):**
  - Zero-allocation `KeyRef` per-key RAM reporting and bounded per-tenant 128-entry Slowlog ring buffer.
- **CI/CD Fix:** Fixed PyPI SDK staging (`/tmp/baipp/dist/*.whl` & `*.tar.gz` -> `dist/`) so all 7 official SDKs (PyPI, crates.io, npm, NuGet, RubyGems, Packagist, Go) publish cleanly on every release tag.

## [2.12.0] - 2026-12-26
### Added & Improved
- **Zero-Allocation Hot Path (`10.76×` Faster TCP GET → `5,266,445 req/s`):**
  - Borrowed `KeyRef<'a>` (`hashbrown::Equivalent`) eliminates per-`GET` `Box<str>` heap allocations and enables in-place `SET` updates without re-allocating existing keys.
  - Zero-copy `get_with()` + `CompactValue::as_raw_slice()` writes RESP bulk replies directly into the connection `BytesMut` write buffer with stack decimal length formatting (0 heap allocations on inline/raw hits).
  - Lazy `SystemTime::now()` skips clock syscalls on non-expiring keys; sampled `hot_keys` telemetry (`(ops & 15) == 0`, bypassed in `FastSingle`) eliminates multi-core lock contention; power-of-2 shard bitmask (`h & (len - 1)`).
  - Verified on Ubuntu 24.04 Linux (`100K keys`, 8 threads, pipeline 32): Engine GET `479K → 5.01M ops/s` (`p95 103 µs → 4 µs`), Real TCP RESP GET `489K → 5.26M req/s` (`p50 528 µs → 40 µs`), TCP SET `2.00M → 2.24M req/s`.
- **3-Tier Configurable Security Profile (`security_mode = zero_trust | acl | fast_single`):**
  - `zero_trust` (default): full multi-tenant RBAC, key-prefix ACL, brute-force IP lockout, QPS rate limiter, and hash-chained Audit Log.
  - `acl`: lightweight Redis/Valkey-compatible ACL mode bypassing hot-path rate-limit mutexes and audit-chain hashing.
  - `fast_single`: zero-AUTH single-tenant loopback/private-VPC mode with startup guardrail refusing public `0.0.0.0` bind unless `allow_public_fast_single = true` is explicitly configured.
- **NSDI'24 SIEVE 1-Bit Lock-Free Eviction (`crates/qorkv-core/src/sieve.rs`):** Turn-key SIEVE cache (`AtomicBool` visited bit, read-only hot-path hits) integrated into `SemanticCacheStore` to protect hot LLM prompts and quickly demote one-hit wonders.
- **NATS JetStream-Inspired `XAUTOCLAIM BACKOFF <base_ms>` & Real-Time DLQ Advisory:** Exponential retry delay (`base_ms * 2^(delivery-1)`) + instant Pub/Sub alert on `__qorkv__:advisory:dlq:<stream>` when poison messages are quarantined.
- **Valkey 8/9-Inspired LZ4 WAL Replication (`QOR.REPL.PULL <offset> [limit] [LZ4]`):** Compresses replication batches with `lz4_flex` (60–80% cross-AZ/DC bandwidth savings, 100% backwards-compatible when `LZ4` is omitted).

## [2.11.0] - 2026-12-26
### Added
- **Production Streams Crash-Recovery, Auto-DLQ & Atomic Idempotency:**
  - Rich Pending Entries List (`PendingEntry`) tracking `consumer`, `delivered_at_ms`, and `delivery_count` per unacknowledged message.
  - Redis-compatible **`XPENDING`** (summary & detailed range), **`XAUTOCLAIM`** (with built-in poison-message **`MAXDELIVERY n [DLQ stream]`** quarantine), **`XCLAIM`**, **`XTRIM`** (`MAXLEN`/`MINID`), and **`XDEL`**.
  - Atomic 1-RTT **`XADD ... IDEMP <key> [TTL <secs>]`** deduplication so duplicate payment/order webhook retries return the original `StreamId` without appending duplicates.
- **Universal O(1)-RAM Multi-Format Catalog Ingester (`crates/qorkv-ingest/`):**
  - Pure-Rust (`#![forbid(unsafe_code)]`, zero new external crates) streaming ingester for **XML**, **CSV** (RFC 4180), and **JSONL** feeds.
  - Tiered pricing rules, VAT, psychological `.90`/`.99` rounding, multi-image extraction, 1-RTT pipelined SHA-256 delta-hash deduplication, price-drop anomaly quarantine, missing-SKU tombstones, and optional `QOR.FT.ADD` search sync.
  - 6 ready-to-use global YAML profiles (`google_merchant.yml`, `generic_supplier.yml`, `b2b_catalog.yml`, `shopify_csv.yml`, `woocommerce_xml.yml`, `meta_catalog.yml`) + `docs/XML_FEED_INGESTION.md`.
- **Pure-Rust Work-Stealing Engine & Distributed Queue (`QOR.QUEUE.WPUSH`, `STEAL`, `WACK`, `WSTATS`):** Per-worker LIFO local deque + FIFO remote stealing across 64 shards (`scan_prefix_work_stealing`) and distributed worker pools.
- **Zero-Copy Single-Syscall Wire-Frame SQL Proxy (`mysql_proxy` & `pg_proxy`):** Pre-encoded wire frames flush cache HITs in 1 `write_all` syscall (`26,754 QPS`, `0.642 ms p95` on 584K-row real catalog benchmark — **208.85×** faster than direct MySQL).
- **Security & Supply-Chain Hardening:** Added ClusterFuzzLite (`fuzz/fuzz_targets/resp_parser.rs`) raising OpenSSF Scorecard to **7.9/10** (`Fuzzing: 10/10`, `CI-Tests: 10/10`, `Signed-Releases: 8/10`) and redesigned QorKV Studio UI with zero external CDNs and zero `innerHTML`.

## [1.2.0] - 2026-12-20
### Added
- **Native Tenant-Isolated Vector Search Engine (`VEC.SET`, `VEC.DEL`, `VEC.SEARCH`, `VEC.INFO`):** Stores L2 pre-normalized `f32` embeddings (up to 4,096 dims) with optional JSON metadata per tenant index; executes SIMD-friendly dot-product cosine similarity Top-K search using a bounded min-heap (max `top_k = 100`).
- Added `vecSet`, `vecDel`, `vecSearch`, and `vecInfo` helpers to official PHP, Node.js/TypeScript, and Python SDKs.

## [1.1.0] - 2026-12-20
### Added
- **Secondary-Indexed Read-Only SQL Document Engine (`QOR.DOC.PUT`, `QOR.DOC.DEL`, `QOR.INDEX.CREATE`, `QOR.QUERY`):** Per-tenant JSON document collections with automatic `HashMap` equality and `BTreeMap` numeric range secondary indexes, supporting safe read-only `SELECT` / `COUNT(*)` / `WHERE (=, !=, >, >=, <, <=, LIKE, AND)` / `ORDER BY` / `LIMIT` / `OFFSET` queries (bounded to 1,000 rows, multi-statement and destructive SQL blocked).
- **Native Atomic Sliding-Window Rate Limiter (`QOR.RATELIMIT <key> <limit> <window_ms>`):** Zero-Lua single-command rate limiter returning `[allowed, remaining, reset_ms]`.
- Added `docPut`, `docDel`, `indexCreate`, `query`, and `rateLimit` helpers to official PHP and Node.js/TypeScript SDKs.

## [1.0.0] - 2026-12-20
### Added
- **Primary → Replica Asynchronous WAL Streaming (`[replication]`):** Added bounded 65,536-op in-memory `ReplicationLog` backlog, Zero-Trust authenticated `QOR.REPL.PULL <offset> [limit]` & `QOR.REPL.INFO` commands, resilient auto-reconnecting Replica sync client (`replication_client.rs`), and `-READONLY` write protection on Replica nodes.
- **End-to-End 2-Node Replication Verification:** Added live two-node Primary → Replica TCP integration test validating async `SET`/`DEL` replication, `QOR.REPL.INFO` offset tracking, and `-READONLY` enforcement.

## [0.9.0] - 2026-12-20
### Added
- **Atomic Point-in-Time LZ4 Snapshots (`QOR.SAVE` / `SAVE`):** Added checksummed, LZ4-compressed MessagePack snapshot store (`qorkv_snapshot.nlks`) written via atomic `tmp -> sync_all -> rename` with automatic WAL truncation and hybrid `Snapshot + WAL delta` startup recovery.
- **Official Zero-Dependency Python SDK (`clients/python/`):** Pure stdlib Python 3.9+ TCP/TLS 1.3/mTLS client (`qorkv-client`) with pipelining and native `QOR.*` helpers.
- **Official Zero-Dependency Go SDK (`clients/go/`):** Pure stdlib Go 1.21+ TCP/TLS 1.3/mTLS client (`github.com/qorkv/qorkv/clients/go`) with pipelining and native `QOR.*` helpers.

## [0.8.0] - 2026-12-20
### Added
- **Native Linux Packaging (`.deb` & `.rpm`):** Added `[package.metadata.deb]` (`cargo-deb`) and `[package.metadata.generate-rpm]` (`cargo-generate-rpm`) metadata plus hardened systemd unit (`deploy/packaging/qorkv.service`) and `postinst`/`prerm` scripts.
- **Native Build `Makefile`:** Added Redis-style `make`, `make test`, `make bench`, `sudo make install`, `make deb`, and `make rpm` targets.
- **Automated Multi-OS Release Pipeline (`.github/workflows/release.yml`):** Tag-triggered builds for Linux (`x86_64`/`aarch64`), macOS (`aarch64`), Windows (`x86_64`), `SHA256SUMS.txt`, multi-arch Docker images (`ghcr.io/qorkv/qorkv`), **Option A** GitHub Pages APT (`apt-get`) & YUM/DNF (`yum`/`dnf`) repository publishing with optional GPG signing, and **Option B** Cloudsmith mirror auto-upload.
- Added [docs/INSTALL.md](docs/INSTALL.md) covering Docker, `apt-get`, `yum`/`dnf`, source builds, and Windows.

## [0.7.0] - 2026-12-20
### Added
- **Real TCP Pipelined Network Benchmark (`qorkv-bench --mode network --pipeline 32`):** Verified **423,589 req/sec SET** and **407,763 req/sec GET** over real loopback TCP sockets (`p50` batch RTT `360 µs`).
- **Official Zero-Dependency PHP & Laravel Client SDK (`clients/php/`):** PSR-4 `qorkv/qorkv-php` (`QorkvClient` with TCP/TLS 1.3/mTLS, pipelining, native `QOR.*` commands + drop-in Laravel `QorkvStore`).
- **Official Zero-Dependency Node.js & TypeScript SDK (`clients/node/`):** `@qorkv/client` ESM client + full `.d.ts` TypeScript definitions.
- **Multi-OS CI Matrix & Redis-Grade Documentation:** Added `macos-latest` alongside `ubuntu-latest` and `windows-latest` in `.github/workflows/ci.yml`, and expanded `README.md` with full multi-OS build instructions, command reference, and benchmark tables.

## [0.6.0] - 2026-12-20
### Added
- **Native TLS 1.3 & Optional mTLS (`rustls`, `#![forbid(unsafe_code)]`):** Added `[tls]` server configuration (`cert_path`, `key_path`, optional `client_ca_path` for strict mutual TLS client certificate verification) across both RESP (`:6381`) and Native Binary (`:6382`) listeners with 10-second handshake timeouts.
- **Zero-Allocation Pipelined Batch Flushing:** Added `resp::encode_reply_bytes()` directly into a reusable per-connection `BytesMut` write buffer; pipelined commands parsed in a single read are flushed in one batched write syscall.
- **Developer Documentation:** Added Windows antivirus heuristic false-positive guidance to `README.md` and `CONTRIBUTING.md`.

## [0.5.0] - 2026-12-20
### Added
- **Tamper-Evident Hash-Chained Audit Log (`qorkv_audit.jsonl`):** Records security-sensitive events (`AUTH`, `LOCKED`, `NOPERM`, `FLUSHDB`, `QOR.COMPACT`, `QOR.REKEY`) with cryptographic chain hashes and live verification via `QOR.AUDIT.VERIFY` (`ops`/`admin`).
- **Live Zero-Downtime Key Rotation (`QOR.REKEY <64-hex-key>`):** Admin-only command that re-encrypts all live Warm Disk Slab entries under a new domain-separated AES-256-GCM subkey, zeroizes the previous master key in memory on `Drop`, and removes the old slab file without downtime.
- **W-TinyLFU 4-Bit Count-Min Sketch (ACM TOS'17):** Fixed 4 KiB per-tenant frequency sketch with periodic halving (`aging`) integrated with non-blocking `try_lock` updates and S3-FIFO spill protection.
- **Fast Response & Proactive TTL Sweeper:** Enabled `TCP_NODELAY` across all RESP, Binary, and Studio/Metrics TCP listeners; added background 5-second Segcache TTL bucket sweeper and manual `QOR.SWEEP` command.

## [0.4.0] - 2026-12-20
### Added
- **S3-FIFO Eviction & Spill Engine (SOSP'23):** Replaced `O(N log N)` shard scan with `O(1)` Small/Main/Ghost queues and lock-free `AtomicU8` hit counters, increasing `SET` throughput by **+91.8%** (`57K -> 110K ops/s`) and `GET` throughput by **+49.7%** (`135K -> 203K ops/s`) while cutting `p99` latency by 41%.
- **Segcache Coarse-Grained TTL Buckets (NSDI'21):** 1-second TTL bucket index enabling `O(expired_buckets)` proactive expiration.
- **Crypto & Memory Hardening:** Domain-separated per-slab AES-256-GCM subkey derivation (`derive_slab_subkey`), `ZeroizingKey` RAM wipe on `Drop`, and `[REDACTED]` `Debug` formatting for tokens and keys.
- Added academic & security research plans (`docs/RESEARCH_INTEGRATION_PLAN.md`, `docs/SECURITY_RESEARCH.md`).

## [0.3.0] - 2026-12-20
### Added
- Full Redis / Valkey 8 queue & set compatibility: `LIST` (`LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LRANGE`, `LLEN`), `SET` (`SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SCARD`), and fixed-16 KiB `HyperLogLog` (`PFADD`, `PFCOUNT`).
- Strictly tenant-isolated real-time `PUBLISH` / `SUBSCRIBE` / `UNSUBSCRIBE` broker.
- Atomic per-connection `MULTI` / `EXEC` / `DISCARD` transactions and RBAC-filtered cursor `SCAN`.
- Embedded **QorKV Studio** DB Management UI (`:9121/studio`), Multi-User RBAC (`readonly`, `app`, `ops`, `admin`) with key-prefix ACLs, IP brute-force lockout, Slowloris/connection-limit DoS guards, and automated adversarial pentest suite.

## [0.2.0] - 2026-12-20
### Added
- Crash-safe checksummed Write-Ahead Log (`qorkv.wal`) with torn-tail recovery on startup.
- Live Warm Disk Slab Compaction (`QOR.COMPACT`) reclaiming dead disk space per tenant.
- Sorted Sets (`ZADD`, `ZRANGE`, `ZSCORE`, `ZREM`) for leaderboards, price ranges, and delayed queues.
- Built-in low-RAM Bloom Filter (`BF.ADD`, `BF.EXISTS`) for cache penetration protection.
- Native atomic SaaS primitives: `QOR.EPOCH.BUMP` and `QOR.IDEMPOTENT` (zero Lua required).
- Per-tenant Hot-Key & Big-Key detector (`QOR.HOTKEYS`) and Prometheus `/metrics` HTTP endpoint (`:9121`).
- Full documentation suite (`docs/ARCHITECTURE.md`, `PROTOCOL.md`, `BENCHMARKS.md`, `DEPLOYMENT.md`), `Dockerfile`, `docker-compose.yml`, and open-source governance templates.

## [0.1.0] - 2026-12-20
### Added
- Initial `#![forbid(unsafe_code)]` Rust 4-crate workspace (`qorkv-core`, `qorkv-proto`, `qorkv-server`, `qorkv-bench`).
- 64-shard `hashbrown` SwissTable keyed by `(TenantId(u32), Box<str>)` with 24B zero-malloc `Inline` values and automatic LZ4 compression.
- Hybrid Hot RAM + Warm Disk Slab (`80%` soft watermark spill + promote-on-read) with optional AES-256-GCM encryption at rest.
- Zero-Trust default-deny `AUTH` (constant-time token verification) and per-tenant RAM/Disk/QPS limits.
- Dual-port Tokio TCP server: RESP2/3 (`:6381`) + Native Binary MessagePack (`:6382`).
- GitHub Actions CI contributor gates (`fmt`, `clippy -D warnings`, cross-platform tests, CVE audit, release benchmark smoke).
