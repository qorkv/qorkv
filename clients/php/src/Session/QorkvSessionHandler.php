<?php

declare(strict_types=1);

namespace QorKV\Client\Session;

use QorKV\Client\QorkvClient;
use SessionHandlerInterface;

/**
 * Native PHP SessionHandlerInterface backed by QorKV.
 * Works with Raw PHP, Slim, CodeIgniter, Symfony, CakePHP, or any custom PHP app:
 *
 *   $qor = new QorkvClient('127.0.0.1', 6381, 'tenant_a:app', 'secret', persistent: true);
 *   session_set_save_handler(new QorkvSessionHandler($qor, ttlSeconds: 3600), true);
 *   session_start();
 */
final class QorkvSessionHandler implements SessionHandlerInterface
{
    public function __construct(
        private readonly QorkvClient $client,
        private readonly int $ttlSeconds = 3600,
        private readonly string $prefix = 'phpsess:',
    ) {}

    public function open(string $path, string $name): bool
    {
        return true;
    }

    public function close(): bool
    {
        return true;
    }

    public function read(string $id): string|false
    {
        try {
            $val = $this->client->get($this->prefix . $id);
            return $val ?? '';
        } catch (\Throwable) {
            return '';
        }
    }

    public function write(string $id, string $data): bool
    {
        try {
            return $this->client->set($this->prefix . $id, $data, $this->ttlSeconds);
        } catch (\Throwable) {
            return false;
        }
    }

    public function destroy(string $id): bool
    {
        try {
            $this->client->del($this->prefix . $id);
            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    public function gc(int $max_lifetime): int|false
    {
        // QorKV expires session keys automatically via native Segcache TTL buckets.
        return 0;
    }
}
