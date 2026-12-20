# QorKV Benchmarks & Methodology

QorKV ships with a built-in reproducible benchmark suite (`qorkv-bench`) designed around realistic multi-tenant multi-tenant payloads (~640B JSON product objects with variants, pricing, badges, and SEO metadata).

## Running the Benchmark

```bash
# 100,000 keys, 8 threads, 16 MiB Hot RAM cap + AES-256-GCM Warm Disk
cargo run --release -p qorkv-bench -- --keys 100000 --threads 8 --ram-limit-mib 16

# 1,000,000 keys large stress test
cargo run --release -p qorkv-bench -- --keys 1000000 --threads 8 --ram-limit-mib 64
```

## v0.2 Baseline Results (Windows 11, 8 Worker Threads, AES-256-GCM Disk Enabled)

| Metric | Result |
| :--- | :--- |
| Keys Tested | `100,000` structured JSON payloads (~640B each) |
| Raw Uncompressed Size | `39.39 MiB` |
| **QorKV Hot RAM Used** | **`13.44 MiB`** (strictly under 16 MiB tenant cap) |
| **Effective RAM Saving** | **`65.9%`** vs raw payload |
| **Warm Disk Slab (AES-256-GCM)** | `33.19 MiB` (cold keys transparently spilled & encrypted) |
| **SET Throughput** (LZ4 + encrypted spill) | **`57,339 ops/sec`** (`1.74s`) |
| **GET Throughput** (decrypt + promote-on-read) | **`135,853 ops/sec`** (`736 ms`) |
| **GET Latency (`p50 / p95 / p99`)** | **`66 µs / 132 µs / 181 µs`** |
| Multi-Tenant `FLUSHDB` Isolation | **PASS** (0 cross-tenant impact) |
