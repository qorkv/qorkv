# Migrating from Redis / Valkey to QorKV (Zero-Downtime Guide)

## Phase 1 — Parallel Shadow Validation (Zero Risk)
Run QorKV alongside your existing Redis/Valkey instance on port `6381` (RESP) and `9121` (QorKV Studio + Prometheus).
Enable `ShadowMirror` in your application (e.g. multi-tenant SaaS `NLK_CACHE_SHADOW_ENABLED=true`) to mirror 10% of live traffic and inspect RAM savings, spill behavior, and latency in **QorKV Studio** (`http://127.0.0.1:9121/studio`).

## Phase 2 — Tenant-by-Tenant Cutover
1. Configure dedicated per-tenant `ram_limit_bytes`, `disk_limit_bytes`, `max_qps`, and `token` in `qorkv.toml`.
2. Enable `encrypt_at_rest = true` with a 64-hex AES-256-GCM key for sensitive/financial tenants (e.g. `fintech-api`).
3. Switch one pilot tenant's connection port (`6379` → `6381`) and authenticate with `AUTH <tenant> <token>`.
4. Monitor `qorkv_tenant_ram_bytes`, `qorkv_tenant_disk_bytes`, and `p99` latency via Grafana (`deploy/grafana/qorkv-dashboard.json`).

## Phase 3 — Native SaaS Acceleration (Optional)
Replace multi-step Lua scripts with native single-command QorKV primitives:
- `QOR.EPOCH.BUMP <scope>` for O(1) tenant invalidation
- `QOR.IDEMPOTENT <key> <value> <ttl_s>` for payment/stock safety
- `BF.ADD` / `BF.EXISTS` for cache penetration protection
