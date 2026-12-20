<?php

declare(strict_types=1);

namespace QorKV\Client\Laravel;

use QorKV\Client\QorkvClient;

/**
 * Drop-in Laravel Cache Store backed by QorKV.
 * Register via `Cache::extend('qorkv', fn ($app, $cfg) => Cache::repository(new QorkvStore(...)))`.
 */
final class QorkvStore
{
    public function __construct(
        private readonly QorkvClient $client,
        private readonly string $prefix = '',
    ) {}

    public function get(string $key): mixed
    {
        $raw = $this->client->get($this->prefixed($key));
        if ($raw === null) {
            return null;
        }
        if (is_numeric($raw)) {
            return $raw + 0;
        }
        return @unserialize($raw, ['allowed_classes' => false]);
    }

    /**
     * @param array<int, string> $keys
     * @return array<string, mixed>
     */
    public function many(array $keys): array
    {
        if ($keys === []) {
            return [];
        }
        $cmds = [];
        foreach ($keys as $k) {
            $cmds[] = ['GET', $this->prefixed($k)];
        }
        $rawList = $this->client->pipeline($cmds);
        $out = [];
        foreach ($keys as $idx => $k) {
            $raw = $rawList[$idx] ?? null;
            if ($raw === null) {
                $out[$k] = null;
            } elseif (is_numeric($raw)) {
                $out[$k] = $raw + 0;
            } else {
                $out[$k] = @unserialize((string) $raw, ['allowed_classes' => false]);
            }
        }
        return $out;
    }

    public function put(string $key, mixed $value, int $seconds): bool
    {
        $encoded = is_int($value) || is_float($value) ? (string) $value : serialize($value);
        return $this->client->set($this->prefixed($key), $encoded, max(1, $seconds));
    }

    /** @param array<string, mixed> $values */
    public function putMany(array $values, int $seconds): bool
    {
        $cmds = [];
        $ttl = (string) max(1, $seconds);
        foreach ($values as $k => $v) {
            $encoded = is_int($v) || is_float($v) ? (string) $v : serialize($v);
            $cmds[] = ['SET', $this->prefixed($k), $encoded, 'EX', $ttl];
        }
        $this->client->pipeline($cmds);
        return true;
    }

    public function increment(string $key, mixed $value = 1): int
    {
        return $this->client->incr($this->prefixed($key), (int) $value);
    }

    public function decrement(string $key, mixed $value = 1): int
    {
        return $this->client->incr($this->prefixed($key), -((int) $value));
    }

    public function forever(string $key, mixed $value): bool
    {
        $encoded = is_int($value) || is_float($value) ? (string) $value : serialize($value);
        return $this->client->set($this->prefixed($key), $encoded, null);
    }

    public function forget(string $key): bool
    {
        return $this->client->del($this->prefixed($key)) > 0;
    }

    public function flush(): bool
    {
        return $this->client->flushDb();
    }

    /** Laravel 13+ Store::touch() TTL renewal support. */
    public function touch(string $key, int $seconds): bool
    {
        return $this->client->expire($this->prefixed($key), max(1, $seconds));
    }

    public function getPrefix(): string
    {
        return $this->prefix;
    }

    private function prefixed(string $key): string
    {
        return $this->prefix !== '' ? $this->prefix . $key : $key;
    }
}
