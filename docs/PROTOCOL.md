# QorKV Protocol Specification

QorKV exposes two simultaneous TCP protocols plus an HTTP Prometheus metrics endpoint.

## 1. RESP2/RESP3 Port (Default `:6381`)

Compatible with `phpredis`, `predis`, `redis-cli`, `go-redis`, and `ioredis`.

### Authentication (Mandatory — Default Deny)
```text
AUTH <tenant_name> <token>
AUTH <token>
```
Unauthenticated clients attempting any command other than `PING` or `AUTH` receive `-NOAUTH Authentication required`.

### Standard Commands
| Command | Signature | Notes |
| :--- | :--- | :--- |
| `PING` | `PING [msg]` | Allowed pre-auth |
| `GET` / `SET` | `SET key val [EX s \| PX ms] [NX]` | Triggers 80% tenant spill if needed |
| `SETEX` | `SETEX key seconds val` | Shorthand for `SET ... EX` |
| `DEL` / `EXISTS` / `MGET` | `DEL k1 [k2 ...]` | Strictly tenant-scoped |
| `EXPIRE` / `TTL` | `EXPIRE key seconds` | Lazy + TTL-aware across RAM & Warm Disk |
| `INCR` / `INCRBY` | `INCR key` | Atomic shard-locked 64-bit integer |
| `HGET` / `HSET` / `HGETALL` / `HINCRBY` | `HINCRBY key field delta` | Ideal for `EpochManager` fixed-scope hashes |
| `ZADD` / `ZRANGE` / `ZSCORE` / `ZREM` | `ZRANGE key start stop` | Leaderboards, price ranges, delayed jobs |
| `BF.ADD` / `BF.EXISTS` | `BF.EXISTS key item` | Built-in Bloom Filter (10K cap, 1% FP) |
| `FLUSHDB` / `INFO` | `FLUSHDB` | Scoped strictly to authenticated tenant |

### Native QorKV SaaS Commands (Zero Lua Required)
| Command | Signature | Description |
| :--- | :--- | :--- |
| `QOR.EPOCH.BUMP` | `QOR.EPOCH.BUMP <scope>` | Atomically increments tenant scope epoch (`O(1)`) |
| `QOR.IDEMPOTENT` | `QOR.IDEMPOTENT <key> <val> <ttl_s>` | Returns `[1, val]` on first claim or `[0, existing_val]` on duplicate |
| `QOR.COMPACT` | `QOR.COMPACT` | Compacts authenticated tenant's Warm Disk Slab; returns `[live_keys, new_disk_bytes]` |
| `QOR.HOTKEYS` | `QOR.HOTKEYS [top_n]` | Returns top-N most frequently accessed keys for the tenant |
| `QOR.METRICS` | `QOR.METRICS` | Returns Prometheus exposition text over RESP |

---

## 2. Native Binary MessagePack Port (Default `:6382`)

Designed for ultra-low parsing overhead and stateless or stateful binary RPC.

### Frame Layout
```text
+--------------------+------------------+----------------------------------+
| Payload Len (4B BE)| Version (1B = 1) | MessagePack Named Payload (N B)  |
+--------------------+------------------+----------------------------------+
```
Maximum frame size is bounded by `DEFAULT_MAX_FRAME_BYTES` (8 MiB) to prevent OOM attacks.

### Request Schema (`BinaryRequest`)
```json
{
  "op": "SET | GET | INCR | AUTH",
  "tenant": "tenant_a",
  "token": "secret-token",
  "key": "item:42",
  "value": "<bytes>",
  "ttl_ms": 60000,
  "nx": false,
  "delta": 1
}
```

### Response Schema (`BinaryResponse`)
```json
{
  "ok": true,
  "value": "<optional bytes>",
  "int_value": 42,
  "error": null
}
```

---

## 3. Prometheus Metrics HTTP Endpoint (Default `:9121`)
`GET http://127.0.0.1:9121/metrics` returns Prometheus v0.0.4 text format with per-tenant `ram_bytes`, `disk_bytes`, `keys`, `ops_total`, `spilled_keys_total`, and `promoted_keys_total`.
