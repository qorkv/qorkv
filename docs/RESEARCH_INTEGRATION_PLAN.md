# QorKV Academic Research Integration Plan (`v0.4` → `v1.0`)

This document maps peer-reviewed systems research (SOSP, NSDI, SIGMOD, VLDB) directly onto QorKV's Rust architecture (`#![forbid(unsafe_code)]`) so every optimization is grounded in proven algorithms rather than ad-hoc heuristics.

---

## 1. Landmark Papers & Direct QorKV Mapping

| # | Paper & Venue | Core Breakthrough | Target QorKV Module | Expected Gain |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **S3-FIFO** — *FIFO Queues are All You Need for Cache Eviction* (ACM SOSP 2023, Yang et al.) | 3 static FIFO queues (`Small 10%`, `Main 90%`, `Ghost`) + 2-bit hit counter; eliminates LRU pointer locks and filters one-hit wonders via quick demotion. | `qorkv-core::eviction::S3Fifo` (replaces `O(N log N)` tick sort in `spill_cold_entries()`) | **`O(1)` spill/evict**, lock-free read hits, up to **6× multi-thread throughput** & lower miss ratio |
| **2** | **Segcache** — *Memory-Efficient and Scalable In-Memory Cache for Small Objects* (USENIX NSDI 2021, Yang et al.) | Groups objects with similar TTLs into fixed segments; bulk-expires an entire segment in `O(1)` without scanning individual keys. | `qorkv-core::ttl_segments` | **`O(1)` proactive TTL reclamation**, zero fragmentation under bursty TTL workloads |
| **3** | **Kangaroo** — *Caching Billions of Tiny Objects on Flash* (ACM SOSP 2021 Best Paper, McAllister et al.) | Combines a small write-optimized flash log with a large set-associative flash cache (`KSet`) using 1-byte DRAM fingerprints. | `qorkv-core::disk_slab::KangarooTier` | Shrinks DRAM index for spilled disk keys from **~48 B/key → ~4 B/key** with minimal flash write amplification |
| **4** | **FASTER** — *A Concurrent Key-Value Store with In-Place Updates* (ACM SIGMOD 2018, Microsoft Research) | 3-region HybridLog (Mutable RAM tail → Read-Only flushing zone → Stable Disk head) with epoch protection. | `qorkv-core::hybrid_log` | Zero-stall background spilling and in-place hot updates without stop-the-world locks |
| **5** | **Dash** — *Scalable Hashing on Persistent Memory* (PVLDB / VLDB 2020, Lu et al. — used in DragonflyDB) | Extendible segmented hash table with incremental per-segment splitting and 1-byte tag fingerprints. | `qorkv-core::dash_table` | Eliminates `p99` resize spikes at millions of keys + achieves ~90% load factor |
| **6** | **W-TinyLFU** — *TinyLFU: A Highly Efficient Cache Admission Policy* (ACM TOS 2017, Einziger et al.) | 4-bit Count-Min Sketch frequency admission gate preventing one-time scans from polluting hot RAM. | `qorkv-core::eviction::AdmissionSketch` | Higher cache hit rate under scan-heavy & bot traffic |

---

## 2. Phased Integration Roadmap

### Phase A (`v0.4` — Highest ROI, Pure Safe Rust)
1. **S3-FIFO Eviction & Spill Selector:** Replace `spill_cold_entries()` candidate sorting with per-tenant `Small` (10%), `Main` (90%), and `Ghost` FIFO ring buffers + atomic 2-bit access counter on `Entry`.
2. **Segcache TTL Buckets:** Group short-lived keys into coarse TTL buckets for `O(1)` background expiry sweeps.
3. **Benchmark Gate (`qorkv-bench --zipf`):** Add Zipfian skewed workload + scan-pollution trace to `qorkv-bench` to prove miss-ratio reduction before merging.

### Phase B (`v0.5` — Flash/NVMe Scale)
1. **Kangaroo Hybrid Flash Tier:** Add set-associative 4 KiB `KSet` warm pages behind the existing append-only `WarmDiskSlab` log so cold datasets can scale to 100M+ keys on minimal DRAM.
2. **FASTER-Inspired Async Flush Region:** Move disk slab writes off the hot `SET` critical path onto an async background flusher per tenant.

### Phase C (`v0.6+` — Zero Tail-Latency Spikes)
1. **Dash Segmented Hashing:** Replace monolithic `hashbrown` shard resizing with incremental Dash segments.
2. **Zstd Trained Dictionary Compression:** Auto-train a small 16–32 KiB per-tenant Zstd dictionary on sampled JSON/MessagePack payloads for **75–85%** RAM reduction.
