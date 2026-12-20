# Contributing to QorKV

Thank you for your interest in contributing to **QorKV**!

## Core Engineering Rules (Enforced by CI)
1. **Zero `unsafe` Code:** Every crate must keep `#![forbid(unsafe_code)]`.
2. **Zero-Trust by Default:** No command except `PING` and `AUTH` may ever run without constant-time tenant authentication.
3. **Strict Multi-Tenant Isolation:** Tenant A must never read, overwrite, flush, or evict Tenant B's keys or RAM quota.
4. **TDD & Verification:** Every feature or bugfix must include failing-first unit or integration tests.
5. **Developer Certificate of Origin (DCO):** Sign off all commits with `git commit -s`.

## Local Pre-PR Verification Commands
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --release -p qorkv-bench -- --keys 100000 --threads 8 --ram-limit-mib 16
```

## Windows Antivirus / Heuristic False-Positive Note
When building or running `cargo test` locally on Windows, unsigned test binaries (such as `target/debug/.../integration_test-*.exe`) bind local TCP listeners (`127.0.0.1`) and exercise AES-256-GCM encryption. Some heuristic antivirus engines (e.g., Kaspersky `VHO:*.gen`, Windows Defender) may temporarily lock or flag freshly compiled binaries under `target/` (`os error 5` / `os error 32`).

- **Recommended fix for local development:** Add your local build directory (`<repo>/target`) to your antivirus exclusion list, or run tests inside Docker/WSL2/Linux CI.
- **Supply-chain guarantee:** QorKV contains zero `unsafe` code (`#![forbid(unsafe_code)]`), zero hidden network callbacks, and all release binaries are built reproducibly via GitHub Actions with verifiable source provenance.
