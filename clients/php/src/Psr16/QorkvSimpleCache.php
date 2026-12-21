<?php

declare(strict_types=1);

namespace QorKV\Client\Psr16;

use DateInterval;
use DateTimeImmutable;
use QorKV\Client\QorkvClient;

/**
 * Zero-dependency PSR-16 SimpleCache-compatible adapter for QorKV.
 * Compatible with Symfony, Yii3, Slim, Mezzio, CakePHP, Spiral, and standalone PHP apps.
 */
final class QorkvSimpleCache
{
    public function __construct(
        private readonly QorkvClient $client,
        private readonly string $prefix = 'app:',
        private readonly int $defaultTtl = 3600,
    ) {}

    public function get(string $key, mixed $default = null): mixed
    {
        $raw = $this->client->get($this->prefix . $key);
        if ($raw === null) {
            return $default;
        }
        $decoded = json_decode($raw, true);
        return json_last_error() === JSON_ERROR_NONE ? $decoded : $raw;
    }

    public function set(string $key, mixed $value, null|int|DateInterval $ttl = null): bool
    {
        $seconds = $this->normalizeTtl($ttl);
        if ($seconds !== null && $seconds <= 0) {
            return $this->delete($key);
        }
        $payload = is_string($value) ? $value : json_encode($value, JSON_THROW_ON_ERROR);
        return $this->client->set($this->prefix . $key, $payload, $seconds ?? $this->defaultTtl);
    }

    public function delete(string $key): bool
    {
        $this->client->del($this->prefix . $key);
        return true;
    }

    public function clear(): bool
    {
        return $this->client->flushDb();
    }

    /**
     * @param  iterable<string> $keys
     * @return iterable<string, mixed>
     */
    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        $list = [];
        $prefixed = [];
        foreach ($keys as $k) {
            $list[] = (string) $k;
            $prefixed[] = $this->prefix . $k;
        }
        if ($list === []) {
            return [];
        }
        $rawMap = $this->client->mGet($prefixed);
        $out = [];
        foreach ($list as $i => $k) {
            $raw = $rawMap[$prefixed[$i]] ?? null;
            if ($raw === null) {
                $out[$k] = $default;
                continue;
            }
            $decoded = json_decode($raw, true);
            $out[$k] = json_last_error() === JSON_ERROR_NONE ? $decoded : $raw;
        }
        return $out;
    }

    /**
     * @param iterable<string, mixed> $values
     */
    public function setMultiple(iterable $values, null|int|DateInterval $ttl = null): bool
    {
        $seconds = $this->normalizeTtl($ttl) ?? $this->defaultTtl;
        $batch = [];
        foreach ($values as $k => $v) {
            $batch[$this->prefix . $k] = is_string($v) ? $v : json_encode($v, JSON_THROW_ON_ERROR);
        }
        return $this->client->mSet($batch, $seconds);
    }

    /**
     * @param iterable<string> $keys
     */
    public function deleteMultiple(iterable $keys): bool
    {
        $prefixed = [];
        foreach ($keys as $k) {
            $prefixed[] = $this->prefix . $k;
        }
        if ($prefixed !== []) {
            $this->client->del(...$prefixed);
        }
        return true;
    }

    public function has(string $key): bool
    {
        return $this->client->get($this->prefix . $key) !== null;
    }

    private function normalizeTtl(null|int|DateInterval $ttl): ?int
    {
        if ($ttl === null) {
            return null;
        }
        if ($ttl instanceof DateInterval) {
            $now = new DateTimeImmutable();
            return $now->add($ttl)->getTimestamp() - $now->getTimestamp();
        }
        return $ttl;
    }
}
