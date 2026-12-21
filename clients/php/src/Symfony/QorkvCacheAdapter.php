<?php

declare(strict_types=1);

namespace QorKV\Client\Symfony;

use QorKV\Client\QorkvClient;

/**
 * Lightweight Symfony 6/7/8 cache service wrapper for QorKV with O(1) Epoch tag invalidation.
 * Register in config/services.yaml as a standard service without requiring symfony/cache-redis.
 */
final class QorkvCacheAdapter
{
    public function __construct(
        private readonly QorkvClient $client,
        private readonly string $namespace = 'sf:',
    ) {}

    /**
     * Symfony CacheInterface-style compute-on-miss helper.
     *
     * @template T
     * @param  callable(): T $callback
     * @return T
     */
    public function get(string $key, callable $callback, int $ttlSeconds = 300, ?string $epochScope = null): mixed
    {
        $fullKey = $this->buildKey($key, $epochScope);
        $cached = $this->client->get($fullKey);
        if ($cached !== null) {
            $decoded = json_decode($cached, true);
            if (json_last_error() === JSON_ERROR_NONE) {
                return $decoded;
            }
            return $cached;
        }

        $value = $callback();
        $payload = is_string($value) ? $value : json_encode($value, JSON_THROW_ON_ERROR);
        $this->client->set($fullKey, $payload, $ttlSeconds);
        return $value;
    }

    public function delete(string $key, ?string $epochScope = null): bool
    {
        $this->client->del($this->buildKey($key, $epochScope));
        return true;
    }

    /**
     * Invalidates all cached entries under an epoch scope in O(1) without SCAN/KEYS.
     */
    public function invalidateScope(string $epochScope): int
    {
        return $this->client->epochBump($this->namespace . $epochScope);
    }

    private function buildKey(string $key, ?string $epochScope): string
    {
        if ($epochScope === null || $epochScope === '') {
            return $this->namespace . $key;
        }
        $ep = (int) ($this->client->get('__ep:' . $this->namespace . $epochScope) ?? '1');
        return sprintf('%sv%d:%s:%s', $this->namespace, $ep, $epochScope, $key);
    }
}
