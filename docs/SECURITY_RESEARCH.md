# QorKV Security Research & Cryptographic Architecture

This document details the security research principles, threat model, and cryptographic guarantees implemented in QorKV (`v0.4`).

## 1. Memory Safety & Eliminating C/C++ CVE Classes
- **Invariant:** `#![forbid(unsafe_code)]` is enforced across all crates and verified in CI.
- **Impact:** Eliminates buffer overflows, use-after-free, double-free, and out-of-bounds memory disclosure vulnerabilities historically prevalent in C-based key-value engines.

## 2. Cryptographic Storage & Key Hygiene (NIST SP 800-38D Alignment)
- **Per-Slab Domain-Separated Key Derivation (`derive_slab_subkey`):** Rather than reusing a tenant's master AES-256-GCM key across slab compaction generations (`slab_0`, `slab_1`, ...), QorKV derives a unique 256-bit subkey per `(tenant_id, file_id)` and re-encrypts live blocks with fresh 96-bit random nonces during `QOR.COMPACT`. This bounds AEAD nonce wear-out well below NIST SP 800-38D limits (`2^32` random nonces per key).
- **Zero-Unsafe Key Zeroization (`ZeroizingKey`):** Raw key buffers are explicitly wiped on `Drop` (`std::hint::black_box`) so key material is not left resident in freed stack/heap pages.
- **Secret Redaction in `Debug`:** `TenantConfig` and `UserConfig` implement custom `Debug` formatting that always prints `[REDACTED]` for tokens and `encryption_key_hex`, preventing accidental secret leaks into crash logs.

## 3. Side-Channel, DoS & Hash-Flooding Defenses
- **Timing Attack Resistance:** All credential checks use constant-time byte comparison (`subtle::ConstantTimeEq`).
- **Hash-DoS Resistance:** Each `QorkvEngine` instance initializes a randomized `hashbrown::DefaultHashBuilder` seed at boot, preventing precomputed hash-collision flooding attacks across shards.
- **Slowloris & Connection Flood Defense:** All TCP/HTTP listeners enforce a `2048`-permit `Semaphore` and bounded read timeouts (`60s` TCP, `10s` HTTP) plus an `8 MiB` max frame guard.
- **Per-IP Brute-Force Lockout (`IpAuthGuard`):** 10 consecutive failed auth attempts lock the offending IP for 5 minutes across RESP, Binary, and Studio HTTP.

## 4. Multi-Tenant Isolation & Least-Privilege RBAC
- Physical namespace separation via `(TenantId(u32), Box<str>)` across shards, WAL, Pub/Sub broker, and Warm Disk Slabs.
- 4 built-in roles (`readonly`, `app`, `ops`, `admin`) + key-prefix ACLs (`allowed_prefixes`), continuously verified by the adversarial pentest suite (`crates/qorkv-server/tests/security_pentest.rs`).
