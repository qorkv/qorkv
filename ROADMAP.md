# QorKV Roadmap

## v0.1 (Completed)
- `#![forbid(unsafe_code)]` Rust 4-crate workspace (`qorkv-core`, `qorkv-proto`, `qorkv-server`, `qorkv-bench`)
- 64-shard SwissTable + 24B zero-malloc `Inline` values + automatic LZ4 compression
- Hybrid Hot RAM + Warm Disk Slab (`80%` soft watermark spill-to-disk + promote-on-read) + optional AES-256-GCM encryption at rest
- Zero-Trust default-deny `AUTH` (constant-time token verification) + per-tenant RAM/Disk/QPS isolation
- Dual protocol: RESP2/3 (`:6381`) + Native Binary MessagePack (`:6382`)
- GitHub Actions CI contributor gates (`fmt`, `clippy -D warnings`, cross-platform tests, CVE audit, release benchmark smoke)

## v0.2 (Completed)
- Crash-safe checksummed Write-Ahead Log (`qorkv.wal`) with torn-tail recovery on restart
- Live Warm Disk Slab Compaction (`QOR.COMPACT`) reclaiming dead disk space per tenant
- Sorted Sets (`ZADD`, `ZRANGE`, `ZSCORE`, `ZREM`) for leaderboards, price ranges, and delayed jobs
- Built-in low-RAM Bloom Filter (`BF.ADD`, `BF.EXISTS`) for cache penetration protection
- Native atomic SaaS primitives (`QOR.EPOCH.BUMP`, `QOR.IDEMPOTENT`) — zero Lua required
- Per-tenant Hot-Key & Big-Key detector (`QOR.HOTKEYS`) + Prometheus `/metrics` HTTP endpoint (`:9121`)

## v0.3 (Next)
- Mandatory TLS 1.3 / mTLS (`rustls`) + fine-grained per-token namespace ACLs (`readonly`, `cache`, `lock`, `sec`)
- W-TinyLFU / S3-FIFO eviction policy + Zstd trained dictionary compression for repetitive JSON payloads
- Pub/Sub (`PUBLISH`/`SUBSCRIBE`) + RESP3 Client-Side Caching invalidation push
- Apache Parquet cold archive export (`QOR.EXPORT.PARQUET`)

## v1.0 (Long-Term)
- Primary–Replica WAL streaming replication + Raft metadata failover
- Linux `io_uring` thread-per-core mode
- Sandboxed WebAssembly (WASM) server-side functions replacing unsafe C modules / Lua
