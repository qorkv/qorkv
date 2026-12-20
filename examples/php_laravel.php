<?php
/**
 * QorKV + PHP (phpredis) Multi-Tenant RBAC & Native Commands Example
 *
 * Run QorKV first:
 *   cargo run --release -p qorkv-server -- --config config/qorkv.example.toml
 */

$redis = new Redis();
$redis->connect('127.0.0.1', 6381, 0.5);

// Authenticate with least-privilege RBAC account (cannot run FLUSHDB or touch sec:*)
$redis->rawCommand('AUTH', 'tenant_a:app_worker', 'change-me-tenant-a-app-token');

// 1. Standard cache SET/GET (LZ4 auto-compressed if > 256B)
$redis->setex('cache:item:42', 300, json_encode(['id' => 42, 'status' => 'active', 'score' => 98.5]));
var_dump($redis->get('cache:item:42'));

// 2. Native O(1) Namespace Epoch Bump (zero Lua required)
$newEpoch = $redis->rawCommand('QOR.EPOCH.BUMP', 'config');
echo "Config epoch bumped to: {$newEpoch}\n";

// 3. Native Atomic Idempotency Claim
$claim = $redis->rawCommand('QOR.IDEMPOTENT', 'lock:job_1001', 'processed', 600);
var_dump($claim); // [1, "processed"] on first call, [0, "processed"] on duplicate

// 4. Built-in Bloom Filter (cache penetration guard)
$redis->rawCommand('BF.ADD', 'cache:seen_ids', 'req-2026-001');
var_dump($redis->rawCommand('BF.EXISTS', 'cache:seen_ids', 'req-2026-001')); // 1
var_dump($redis->rawCommand('BF.EXISTS', 'cache:seen_ids', 'req-unknown'));  // 0
