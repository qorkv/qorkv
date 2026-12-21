<?php

declare(strict_types=1);

/**
 * QorKV Persistent Object Cache Drop-In for WordPress / WooCommerce.
 * Copy to wp-content/object-cache.php and define QORKV_HOST, QORKV_PORT, QORKV_TENANT, QORKV_TOKEN in wp-config.php.
 */

use QorKV\Client\QorkvClient;

final class QorkvWordPressObjectCache
{
    private ?QorkvClient $client = null;
    /** @var array<string, mixed> */
    private array $local = [];
    private string $prefix;

    public function __construct()
    {
        $this->prefix = defined('QORKV_WP_PREFIX') ? (string) QORKV_WP_PREFIX : 'wp:';
        $host = defined('QORKV_HOST') ? (string) QORKV_HOST : '127.0.0.1';
        $port = defined('QORKV_PORT') ? (int) QORKV_PORT : 6381;
        $tenant = defined('QORKV_TENANT') ? (string) QORKV_TENANT : null;
        $token = defined('QORKV_TOKEN') ? (string) QORKV_TOKEN : null;

        if (class_exists(QorkvClient::class)) {
            $this->client = new QorkvClient($host, $port, $tenant, $token, persistent: true);
        }
    }

    private function k(string|int $key, string $group): string
    {
        $g = $group !== '' ? $group : 'default';
        return $this->prefix . $g . ':' . $key;
    }

    public function get(string|int $key, string $group = 'default', bool $force = false, ?bool &$found = null): mixed
    {
        $full = $this->k($key, $group);
        if (!$force && array_key_exists($full, $this->local)) {
            $found = true;
            return $this->local[$full];
        }
        if ($this->client === null) {
            $found = false;
            return false;
        }
        try {
            $raw = $this->client->get($full);
            if ($raw === null) {
                $found = false;
                return false;
            }
            $val = json_decode($raw, true);
            $val = (json_last_error() === JSON_ERROR_NONE) ? $val : $raw;
            $this->local[$full] = $val;
            $found = true;
            return $val;
        } catch (\Throwable) {
            $found = false;
            return false;
        }
    }

    public function set(string|int $key, mixed $data, string $group = 'default', int $expire = 0): bool
    {
        $full = $this->k($key, $group);
        $this->local[$full] = $data;
        if ($this->client === null) {
            return true;
        }
        try {
            $payload = is_string($data) ? $data : json_encode($data, JSON_THROW_ON_ERROR);
            return $this->client->set($full, $payload, $expire > 0 ? $expire : 3600);
        } catch (\Throwable) {
            return false;
        }
    }

    public function delete(string|int $key, string $group = 'default'): bool
    {
        $full = $this->k($key, $group);
        unset($this->local[$full]);
        if ($this->client === null) {
            return true;
        }
        try {
            $this->client->del($full);
            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    public function flush(): bool
    {
        $this->local = [];
        if ($this->client === null) {
            return true;
        }
        try {
            return $this->client->flushDb();
        } catch (\Throwable) {
            return false;
        }
    }
}
