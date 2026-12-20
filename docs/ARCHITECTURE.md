# QorKV Architecture

QorKV is a `#![forbid(unsafe_code)]` Rust in-memory and warm-disk hybrid key-value engine designed from the ground up for **multi-tenant SaaS** and **multi-tenant** workloads.

## High-Level System Diagram

```mermaid
flowchart LR
    subgraph Clients
        PHP["PHP / Laravel (phpredis)"]
        BIN["Native Binary Clients (MessagePack)"]
        PROM["Prometheus Scraper"]
    end

    subgraph QorKV Server
        RESP["RESP2/3 Listener :6381"]
        MSG["Binary MsgPack Listener :6382"]
        HTTP["Metrics HTTP :9121"]
        AUTH["Zero-Trust Auth & QPS Limiter\n(Constant-Time Token Verify)"]
    end

    subgraph QorKV Core Engine
        SHARDS["64 Sharded SwissTables\n(TenantId(u32), Box<str>)"]
        VAL["CompactValue\nInline <=24B | Raw | LZ4 | ZSet | Bloom"]
        WAL["Crash-Safe WAL\n(FNV-1a Checksum + MsgPack)"]
        DISK["Per-Tenant WarmDiskSlab\n(80% Watermark Spill + AES-256-GCM + Compaction)"]
    end

    PHP --> RESP --> AUTH --> SHARDS
    BIN --> MSG --> AUTH
    PROM --> HTTP --> SHARDS
    SHARDS --> VAL
    SHARDS --> WAL
    VAL -->|"Cold @ 80% RAM"| DISK
    DISK -->|"Promote-on-Read"| VAL
```

## Core Design Pillars

### 1. Low-RAM Value Representation (`CompactValue`)
- **Tenant Prefix Deduplication:** Keys are indexed as `(TenantId(u32), Box<str>)`. Long multi-tenant prefixes (`app:service:tenant_a:...`) are never duplicated in RAM across millions of keys.
- **Zero-Malloc Inline Storage (`<= 24 B`):** Counters, epoch versions, prices, flags, and short IDs live directly inside the enum slot without any heap allocation.
- **Automatic LZ4 Compression (`> 256 B`):** Values larger than 256 bytes are compressed with LZ4 and stored compressed only when at least 10% RAM is saved.
- **No Pointer Bloat:** Uses `hashbrown` SwissTable and `Box<[u8]>` / `Box<str>` (no `Vec` excess capacity).

### 2. Hybrid Hot-RAM + Warm-Disk Tier (`WarmDiskSlab`)
- Each tenant has an explicit `ram_limit_bytes` and `disk_limit_bytes` quota.
- When a tenant's hot RAM exceeds **80% (soft watermark)**, the coldest `Raw`/`Compressed` entries belonging **only to that tenant** are spilled to an append-only `tenant_{id}_slab_{n}.qorkv` file.
- In RAM, a spilled entry shrinks to a tiny `DiskPointer` struct; reading it decrypts, decompresses, and promotes it back to hot RAM (*promote-on-read*).
- If `encrypt_at_rest = true`, every spilled block is encrypted with a fresh 96-bit random nonce using **AES-256-GCM**.
- `QOR.COMPACT` rewrites live pointers into a fresh slab file and deletes the old slab, reclaiming dead space without touching other tenants.

### 3. Crash-Safe Persistence (`WriteAheadLog`)
- Every mutating command (`SET`, `DEL`, `FLUSHDB`) is framed as `[4B len][4B FNV-1a checksum][MessagePack WalOp]`.
- On startup, `QorkvEngine::new()` replays all valid frames and gracefully ignores any torn tail record left by an abrupt power loss.

### 4. Zero-Trust Security Model
- `#![forbid(unsafe_code)]` eliminates memory-safety CVE classes at compile time.
- Default-deny authentication: unauthenticated connections can only issue `PING` and `AUTH`.
- Constant-time credential comparison (`subtle::ConstantTimeEq`) prevents timing side channels.
- Strict physical isolation: every shard lookup, spill, compaction, and `FLUSHDB` is scoped to the authenticated `TenantId`.
