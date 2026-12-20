## Summary
<!-- Describe what this PR changes and why -->

## Contributor Verification Checklist
- [ ] Every crate keeps `#![forbid(unsafe_code)]` (no `unsafe` blocks introduced)
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes (new unit/integration tests added for this change)
- [ ] Multi-tenant isolation & Zero-Trust default-deny auth remain intact
- [ ] Commits are signed off (`git commit -s` — DCO 1.1)

## Benchmark Impact (if touching `qorkv-core` or `qorkv-proto`)
<!-- Paste `cargo run --release -p qorkv-bench -- --keys 100000 --threads 8 --ram-limit-mib 16` output -->
