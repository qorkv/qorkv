# QorKV — Cross-Model Security Audit & Red-Team Playbook

Use this portable audit playbook with **any external AI model** (Claude Opus/Sonnet, GPT, DeepSeek, Gemini, etc.) or human security researcher to perform an independent pre-release security review of **QorKV**.

---

## 1. Automated Local Verification Commands (Run First)

```bash
# 1. Verify #![forbid(unsafe_code)] across all Rust entrypoints
grep -L '#!\[forbid(unsafe_code)\]' crates/*/src/lib.rs crates/*/src/main.rs

# 2. Strict compiler, Clippy, format & 42-test release suite (includes 5 adversarial pentests)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release

# 3. Dependency CVE audit
cargo audit

# 4. Client SDK syntax verification
php -l clients/php/src/QorkvClient.php
php -l clients/php/src/Laravel/QorkvStore.php
node --check clients/node/src/index.mjs
python3 -B -c "import ast; ast.parse(open('clients/python/qorkv/client.py').read())"
```

---

## 2. Copy-Paste Prompt for Independent AI Security Review (Claude / GPT / etc.)

```text
You are an independent Red-Team Security Auditor reviewing QorKV (a #![forbid(unsafe_code)] Rust multi-tenant hybrid KV, SQL Document, and Vector Search server) before public open-source release.

Audit the repository across these 7 attack surfaces and report ONLY concrete, exploitable findings with exact file paths, line numbers, attack steps, and minimal fixes (grouped by CRITICAL / HIGH / MEDIUM / LOW):

1. Multi-Tenant Isolation & Auth:
   - Can Tenant A read, modify, flush, replicate (QOR.REPL.PULL), or enumerate metrics/keys (QOR.METRICS, QOR.HOTKEYS, SCAN) of Tenant B?
   - Can AUTH be bypassed via MULTI/EXEC, Binary (:6382), Studio HTTP (:9121), or SUBSCRIBE?
   - Does IpAuthGuard enforce brute-force lockout consistently across all listeners?
   - Are key-prefix ACLs (`allowed_prefixes`) enforced on KV, DocStore, VectorStore, Pub/Sub, and Studio?

2. Read-Only Replica Integrity:
   - Can any mutating command over RESP, Binary, or Studio bypass `ensure_writable()` / `-READONLY` on a Replica node?

3. Cryptography & Persistence:
   - Audit `crates/qorkv-core/src/disk_slab.rs` (SHA-256 KDF, AES-256-GCM nonces, `QOR.REKEY`, `ZeroizingKey`).
   - Audit `crates/qorkv-core/src/audit.rs` (SHA-256 chain integrity, concurrency during `verify_chain`).
   - Audit `crates/qorkv-core/src/snapshot.rs` & `wal.rs` (atomicity, checksum verification, `encrypt_at_rest` boundaries).
   - Audit `crates/qorkv-server/src/tls.rs` (TLS 1.3 & mTLS `WebPkiClientVerifier`).

4. Protocol & Injection Safety:
   - Check `crates/qorkv-proto/src/resp.rs` and `binary.rs` for CRLF response splitting, integer overflow, frame-size bypass, and O(N^2) parsing DoS.
   - Check `crates/qorkv-core/src/doc_query.rs` for destructive SQL bypass (`;`, `DROP`, `UPDATE`) or memory/CPU exhaustion.
   - Check `crates/qorkv-core/src/vector.rs` for NaN/Inf/zero-norm/huge-dimension DoS.

5. Memory & DoS Resilience:
   - Check unbounded maps/queues in `PubSubBroker`, `SlidingWindowRateLimiter`, `IpAuthGuard`, `DocStore`, `VectorStore`, `TtlBucketIndex`, `S3Fifo`, and `MULTI` `tx_queue`.

6. Studio Web UI & HTTP Parser (`crates/qorkv-server/src/studio.rs`, `studio.html`):
   - Check for Stored/Reflected XSS, CSP gaps, UTF-8 percent-decoding bugs, and HTTP request smuggling/truncation.

7. Official Client SDKs (`clients/{php,node,python,go}`):
   - Check PHP `unserialize` (`allowed_classes => false`), Node unhandled socket errors & concurrent `connect()` races, Go negative-length slice panics (`*-1`), Python short-read EOF handling, and pipeline desync on errors.
```
