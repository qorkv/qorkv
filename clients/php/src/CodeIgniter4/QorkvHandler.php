<?php

declare(strict_types=1);

namespace QorKV\Client\CodeIgniter4;

use QorKV\Client\QorkvClient;

/**
 * CodeIgniter 4 Cache Handler drop-in for QorKV (Zero-Trust RESP2/3).
 * Register in app/Config/Cache.php under $validHandlers['qorkv'] = QorkvHandler::class.
 */
final class QorkvHandler
{
    private readonly QorkvClient $client;
    private readonly string $prefix;

    /** @param array<string, mixed> $config */
    public function __construct(array $config = [])
    {
        $this->prefix = (string) ($config['prefix'] ?? 'ci4:');
        $this->client = new QorkvClient(
            host: (string) ($config['host'] ?? '127.0.0.1'),
            port: (int) ($config['port'] ?? 6381),
            tenantUser: isset($config['tenantUser']) ? (string) $config['tenantUser'] : null,
            token: isset($config['token']) ? (string) $config['token'] : null,
            tls: (bool) ($config['tls'] ?? false),
            timeoutSeconds: (float) ($config['timeout'] ?? 1.5),
            persistent: (bool) ($config['persistent'] ?? true),
        );
    }

    public function initialize(): void
    {
        $this->client->connect();
    }

    public function get(string $key): mixed
    {
        $raw = $this->client->get($this->prefix . $key);
        if ($raw === null) {
            return null;
        }
        $decoded = json_decode($raw, true);
        return json_last_error() === JSON_ERROR_NONE ? $decoded : $raw;
    }

    public function save(string $key, mixed $value, int $ttl = 60): bool
    {
        $payload = is_string($value) ? $value : json_encode($value, JSON_THROW_ON_ERROR);
        return $this->client->set($this->prefix . $key, $payload, $ttl > 0 ? $ttl : null);
    }

    public function delete(string $key): bool
    {
        return $this->client->del($this->prefix . $key) > 0;
    }

    public function increment(string $key, int $offset = 1): int|false
    {
        try {
            return $this->client->incr($this->prefix . $key, $offset);
        } catch (\Throwable) {
            return false;
        }
    }

    public function decrement(string $key, int $offset = 1): int|false
    {
        return $this->increment($key, -$offset);
    }

    public function clean(): bool
    {
        return $this->client->flushDb();
    }

    public function isSupported(): bool
    {
        return true;
    }
}
