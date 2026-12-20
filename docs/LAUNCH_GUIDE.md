# QorKV Open-Source Public Launch Kit

Use this checklist and launch template when transitioning `qorkv/qorkv` from **Private** to **Public** on GitHub.

## 1. Pre-Public GitHub Checklist
- [ ] Enable **Branch Protection** on `main` (Require PR + Require CI checks: `Safety, Format & Clippy Gate`, `Test Matrix`, `Release Stress & RAM Quota Smoke`, `Dependency CVE Audit` + Require `@snowsoft` `CODEOWNERS` approval).
- [ ] Enable **GitHub Security Advisories** & **Dependabot Alerts**.
- [ ] Add GitHub repository topics: `rust`, `redis-alternative`, `in-memory-database`, `multi-tenant`, `zero-trust`, `cache`, `lz4`, `aes-256-gcm`, `messagepack`, `prometheus`.
- [ ] Tag first public release (`git tag -a v0.2.0 -m "QorKV v0.2.0"` + attach Linux/Windows release binaries from `cargo build --release`).
- [ ] Flip repository visibility from **Private → Public** in Settings.

## 2. Launch Announcement Draft (Hacker News / `r/rust` / Dev.to)

> **Title:** Show HN: QorKV – A `#![forbid(unsafe_code)]` Rust Redis-class engine with 65% lower RAM, encrypted hybrid disk spill, RBAC, and built-in Studio UI
>
> We built **QorKV** in Rust for our multi-tenant SaaS & cloud-native platforms because classic Redis gave us three recurring headaches:
> 1. **RAM overhead** from pointer-heavy objects and repeated tenant key prefixes (`tenant:123:...`).
> 2. **Noisy-neighbor isolation & root-like single tokens** across tenants and workers.
> 3. **Hitting the RAM wall** without transparent encrypted warm-disk spillover.
>
> **What QorKV ships today (`v0.2`):**
> - `#![forbid(unsafe_code)]` across all 4 crates (`qorkv-core`, `qorkv-proto`, `qorkv-server`, `qorkv-bench`)
> - 64-shard SwissTable + 24B zero-malloc inline values + automatic LZ4 + 80% watermark spill to **AES-256-GCM** encrypted warm disk slabs + live compaction (`QOR.COMPACT`) + crash-safe WAL
> - Dual protocol: **RESP2/3 (`:6381`)** for drop-in `phpredis`/`redis-cli` compatibility + **Native Binary MessagePack (`:6382`)**
> - Zero-Trust default-deny **Multi-User RBAC** (`readonly`, `app`, `ops`, `admin`) + key prefix ACLs + IP brute-force lockout + automated pentest suite in CI
> - Embedded single-binary **QorKV Studio** management UI (`:9121/studio`) + Prometheus `/metrics`
>
> On 100K realistic structured JSON keys with AES-256-GCM disk enabled, QorKV cuts hot RAM by **65.9%** (`13.4 MiB` vs `39.4 MiB` raw) at **135K GET/s** (`p50 = 66 µs`).
>
> Repo: https://github.com/qorkv/qorkv — feedback, benchmarks, and PRs welcome!
