# QorKV RBAC, ACL & Zero-Trust Security Guide

QorKV enforces **Zero-Trust** and **Principle of Least Privilege** across all 3 interfaces: RESP2/3 (`:6381`), Native Binary MessagePack (`:6382`), and QorKV Studio HTTP (`:9121`).

## 1. Per-Tenant Multi-User RBAC Roles

Instead of sharing a single root-like master token across application workers, analytics jobs, and operators, define dedicated accounts under `[[tenants.users]]`:

| Role | Allowed Permissions | Blocked (`-NOPERM`) | Typical Use Case |
| :--- | :--- | :--- | :--- |
| `readonly` | `GET`, `MGET`, `EXISTS`, `TTL`, `HGET*`, `ZRANGE`, `ZSCORE`, `BF.EXISTS`, `INFO`, `QOR.METRICS`, `QOR.HOTKEYS` | All writes, `DEL`, `FLUSHDB`, `QOR.COMPACT` | Grafana/Studio viewers, analytics readers |
| `app` | `Read` + `SET`, `DEL`, `EXPIRE`, `INCR`, `HSET`, `HINCRBY`, `ZADD`, `ZREM`, `BF.ADD`, `QOR.EPOCH.BUMP`, `QOR.IDEMPOTENT` | `FLUSHDB`, `QOR.COMPACT`, restricted key prefixes | Laravel / Node / Go application workers |
| `ops` | `Read` + `QOR.COMPACT` | Data mutations (`SET`/`DEL`), `FLUSHDB` | Cron compaction & SRE automation |
| `admin` | Full tenant access (`FLUSHDB` included) | Any other tenant's data (physically isolated) | Tenant administrator |

## 2. Key Prefix ACLs (`allowed_prefixes`)
Restrict application workers so a compromised web worker can **never** touch security/rate-limit keys (`sec:*`):

```toml
[[tenants.users]]
username = "app_worker"
token = "your-app-token"
role = "app"
allowed_prefixes = ["cache:", "lock:", "item:", "record:", "epochs"]
```

Authenticate using `<tenant>:<username>`:
```text
AUTH tenant_a:app_worker your-app-token
```
Or in QorKV Studio HTTP headers:
```text
X-QorKV-Tenant: tenant_a:app_worker
X-QorKV-Token: your-app-token
```

## 3. Built-in Defense-in-Depth Protections
- **`#![forbid(unsafe_code)]`** enforced by CI across every crate.
- **Constant-Time Token Verification (`subtle`)** against timing attacks.
- **Per-IP Brute-Force Lockout (`IpAuthGuard`):** 10 failed `AUTH` attempts lock the source IP for 5 minutes (`-LOCKED` / HTTP `429`).
- **Slowloris & Flood Protection:** Bounded concurrent connections (`2048` Semaphore) + `60s` TCP / `10s` HTTP idle timeouts + `8 MiB` max frame limit.
- **AES-256-GCM Warm Disk Encryption:** Tampering with a single byte on disk fails cryptographic authentication.
- **Automated Adversarial Pentest Suite:** `crates/qorkv-server/tests/security_pentest.rs` runs on every commit and PR.
