<?php

declare(strict_types=1);

namespace QorKV\Client;

use RuntimeException;

final class QorkvException extends RuntimeException {}

/**
 * Zero-dependency PHP client for QorKV over TCP or TLS 1.3 (RESP2/3).
 * Supports Multi-User RBAC (`tenant:user`), pipelined batching, and native QorKV commands.
 */
final class QorkvClient
{
    /** @var resource|null */
    private $socket = null;

    public function __construct(
        private readonly string $host = '127.0.0.1',
        private readonly int $port = 6381,
        private readonly ?string $tenantUser = null,
        private readonly ?string $token = null,
        private readonly bool $tls = false,
        private readonly ?string $caFile = null,
        private readonly ?string $clientCertFile = null,
        private readonly ?string $clientKeyFile = null,
        private readonly float $timeoutSeconds = 2.0,
        private readonly bool $persistent = false,
    ) {}

    public function connect(): self
    {
        if (is_resource($this->socket)) {
            return $this;
        }

        $scheme = $this->tls ? 'tls' : 'tcp';
        $contextOptions = [];
        if ($this->tls) {
            $ssl = [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ];
            if ($this->caFile !== null) {
                $ssl['cafile'] = $this->caFile;
            }
            if ($this->clientCertFile !== null) {
                $ssl['local_cert'] = $this->clientCertFile;
            }
            if ($this->clientKeyFile !== null) {
                $ssl['local_pk'] = $this->clientKeyFile;
            }
            $contextOptions['ssl'] = $ssl;
        }

        $context = stream_context_create($contextOptions);
        $errno = 0;
        $errstr = '';
        $flags = STREAM_CLIENT_CONNECT | ($this->persistent ? STREAM_CLIENT_PERSISTENT : 0);
        $socket = @stream_socket_client(
            sprintf('%s://%s:%d', $scheme, $this->host, $this->port),
            $errno,
            $errstr,
            $this->timeoutSeconds,
            $flags,
            $context
        );

        if (!is_resource($socket)) {
            throw new QorkvException("QorKV connection failed ({$errno}): {$errstr}");
        }

        stream_set_timeout($socket, (int) floor($this->timeoutSeconds), (int) (($this->timeoutSeconds - floor($this->timeoutSeconds)) * 1_000_000));
        $this->socket = $socket;

        if ($this->token !== null) {
            $this->auth($this->tenantUser, $this->token);
        }

        return $this;
    }

    public function auth(?string $tenantUser, string $token): string
    {
        $args = $tenantUser !== null ? ['AUTH', $tenantUser, $token] : ['AUTH', $token];
        return (string) $this->command($args);
    }

    public function ping(?string $message = null): string
    {
        return (string) $this->command($message !== null ? ['PING', $message] : ['PING']);
    }

    /**
     * Fetches multiple keys in a single MGET round-trip, keyed by input key name.
     * @param list<string> $keys
     * @return array<string, string|null>
     */
    public function mGet(array $keys): array
    {
        if ($keys === []) {
            return [];
        }
        /** @var list<string|null> $vals */
        $vals = (array) $this->command(array_merge(['MGET'], array_values($keys)));
        $out = [];
        foreach (array_values($keys) as $i => $k) {
            $out[$k] = isset($vals[$i]) ? (string) $vals[$i] : null;
        }
        return $out;
    }

    /**
     * Writes multiple key/value pairs in a single pipelined TCP/TLS flush.
     * @param array<string, string> $values
     */
    public function mSet(array $values, ?int $ttlSeconds = null): bool
    {
        if ($values === []) {
            return true;
        }
        $cmds = [];
        foreach ($values as $k => $v) {
            $cmd = ['SET', (string) $k, (string) $v];
            if ($ttlSeconds !== null && $ttlSeconds > 0) {
                $cmd[] = 'EX';
                $cmd[] = (string) $ttlSeconds;
            }
            $cmds[] = $cmd;
        }
        $replies = $this->pipeline($cmds);
        foreach ($replies as $r) {
            if ($r !== 'OK') {
                return false;
            }
        }
        return true;
    }

    public function get(string $key): ?string
    {
        $res = $this->command(['GET', $key]);
        return $res === null ? null : (string) $res;
    }

    public function set(string $key, string $value, ?int $ttlSeconds = null, bool $nx = false): bool
    {
        $args = ['SET', $key, $value];
        if ($ttlSeconds !== null && $ttlSeconds > 0) {
            $args[] = 'EX';
            $args[] = (string) $ttlSeconds;
        }
        if ($nx) {
            $args[] = 'NX';
        }
        return $this->command($args) === 'OK';
    }

    public function del(string ...$keys): int
    {
        if ($keys === []) {
            return 0;
        }
        return (int) $this->command(array_merge(['DEL'], $keys));
    }

    public function expire(string $key, int $ttlSeconds): bool
    {
        return ((int) $this->command(['EXPIRE', $key, (string) max(1, $ttlSeconds)])) === 1;
    }

    public function incr(string $key, int $by = 1): int
    {
        return $by === 1
            ? (int) $this->command(['INCR', $key])
            : (int) $this->command(['INCRBY', $key, (string) $by]);
    }

    public function hGet(string $key, string $field): ?string
    {
        $res = $this->command(['HGET', $key, $field]);
        return $res === null ? null : (string) $res;
    }

    public function hSet(string $key, string $field, string $value): int
    {
        return (int) $this->command(['HSET', $key, $field, $value]);
    }

    public function hIncrBy(string $key, string $field, int $by = 1): int
    {
        return (int) $this->command(['HINCRBY', $key, $field, (string) $by]);
    }

    /** Native O(1) epoch invalidation counter bump. */
    public function epochBump(string $scope): int
    {
        return (int) $this->command(['QOR.EPOCH.BUMP', $scope]);
    }

    /**
     * Native atomic idempotency claim.
     * @return array{claimed: bool, value: string}
     */
    public function idempotentClaim(string $key, string $value, int $ttlSeconds = 300): array
    {
        /** @var array<int, mixed> $res */
        $res = $this->command(['QOR.IDEMPOTENT', $key, $value, (string) $ttlSeconds]);
        return [
            'claimed' => ((int) ($res[0] ?? 0)) === 1,
            'value' => (string) ($res[1] ?? ''),
        ];
    }

    public function bfAdd(string $key, string $item): bool
    {
        return ((int) $this->command(['BF.ADD', $key, $item])) === 1;
    }

    public function bfExists(string $key, string $item): bool
    {
        return ((int) $this->command(['BF.EXISTS', $key, $item])) === 1;
    }

    /** @return array{valid: bool, entries: int} */
    public function auditVerify(): array
    {
        /** @var array<int, mixed> $res */
        $res = $this->command(['QOR.AUDIT.VERIFY']);
        return [
            'valid' => ($res[0] ?? '') === 'VALID',
            'entries' => (int) ($res[1] ?? 0),
        ];
    }

    public function sweep(): int
    {
        return (int) $this->command(['QOR.SWEEP']);
    }

    /** @param array<string, mixed> $doc */
    public function docPut(string $collection, string $id, array $doc): bool
    {
        $json = json_encode($doc, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        return ((int) $this->command(['QOR.DOC.PUT', $collection, $id, $json])) === 1;
    }

    public function docDel(string $collection, string $id): bool
    {
        return ((int) $this->command(['QOR.DOC.DEL', $collection, $id])) === 1;
    }

    public function indexCreate(string $collection, string $field): int
    {
        return (int) $this->command(['QOR.INDEX.CREATE', $collection, $field]);
    }

    /** Executes a safe read-only SQL SELECT query against a cached JSON collection. */
    public function query(string $sql): mixed
    {
        $raw = (string) $this->command(['QOR.QUERY', $sql]);
        return json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array{allowed: bool, remaining: int, reset_ms: int} */
    public function rateLimit(string $key, int $limit, int $windowMs): array
    {
        /** @var array<int, mixed> $res */
        $res = $this->command(['QOR.RATELIMIT', $key, (string) $limit, (string) $windowMs]);
        return [
            'allowed' => ((int) ($res[0] ?? 0)) === 1,
            'remaining' => (int) ($res[1] ?? 0),
            'reset_ms' => (int) ($res[2] ?? 0),
        ];
    }

    /**
     * Stores an L2-normalized embedding vector with optional JSON metadata.
     * @param list<float|int> $vector
     * @param array<string, mixed>|null $meta
     */
    public function vecSet(string $index, string $id, array $vector, ?array $meta = null): bool
    {
        $args = ['VEC.SET', $index, $id, json_encode(array_values($vector), JSON_THROW_ON_ERROR)];
        if ($meta !== null) {
            $args[] = json_encode($meta, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        }
        return ((int) $this->command($args)) === 1;
    }

    public function vecDel(string $index, string $id): bool
    {
        return ((int) $this->command(['VEC.DEL', $index, $id])) === 1;
    }

    /**
     * Top-K cosine similarity search.
     * @param list<float|int> $queryVector
     * @return list<array{id: string, score: float, meta?: array<string, mixed>}>
     */
    public function vecSearch(string $index, array $queryVector, int $topK = 10): array
    {
        $raw = (string) $this->command([
            'VEC.SEARCH',
            $index,
            json_encode(array_values($queryVector), JSON_THROW_ON_ERROR),
            (string) $topK,
        ]);
        return json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array{count: int, dim: int} */
    public function vecInfo(string $index): array
    {
        /** @var array<int, mixed> $res */
        $res = $this->command(['VEC.INFO', $index]);
        return ['count' => (int) ($res[0] ?? 0), 'dim' => (int) ($res[1] ?? 0)];
    }

    public function flushDb(): bool
    {
        return $this->command(['FLUSHDB']) === 'OK';
    }

    /**
     * Pushes a job into a tenant-isolated delayed job queue and returns its job ID.
     */
    public function queuePush(string $queue, string $payload, int $delaySeconds = 0, int $maxRetries = 3): int
    {
        $args = ['QOR.QUEUE.PUSH', $queue, $payload];
        if ($delaySeconds > 0) {
            $args[] = 'DELAY';
            $args[] = (string) $delaySeconds;
        }
        if ($maxRetries >= 0) {
            $args[] = 'RETRIES';
            $args[] = (string) $maxRetries;
        }
        return (int) $this->command($args);
    }

    /**
     * Leases the next ready job from a queue (or returns null when empty).
     * @return array{id: int, payload: string, attempts: int}|null
     */
    public function queuePop(string $queue, int $visibilitySeconds = 30): ?array
    {
        $res = $this->command(['QOR.QUEUE.POP', $queue, (string) $visibilitySeconds]);
        if (!is_array($res) || count($res) < 3) {
            return null;
        }
        return ['id' => (int) $res[0], 'payload' => (string) $res[1], 'attempts' => (int) $res[2]];
    }

    public function queueAck(string $queue, int $jobId): bool
    {
        return (int) $this->command(['QOR.QUEUE.ACK', $queue, (string) $jobId]) === 1;
    }

    public function queueNack(string $queue, int $jobId): string
    {
        return (string) $this->command(['QOR.QUEUE.NACK', $queue, (string) $jobId]);
    }

    /** @return array{ready: int, delayed: int, in_flight: int, dlq: int} */
    public function queueInfo(string $queue): array
    {
        /** @var array<int, mixed> $res */
        $res = $this->command(['QOR.QUEUE.INFO', $queue]);
        return [
            'ready' => (int) ($res[0] ?? 0),
            'delayed' => (int) ($res[1] ?? 0),
            'in_flight' => (int) ($res[2] ?? 0),
            'dlq' => (int) ($res[3] ?? 0),
        ];
    }

    /**
     * Sends multiple commands in a single batched TCP/TLS write and returns all replies.
     *
     * @param list<list<string>> $commands
     * @return list<mixed>
     */
    public function pipeline(array $commands): array
    {
        if ($commands === []) {
            return [];
        }
        $this->connect();
        $payload = '';
        foreach ($commands as $cmd) {
            $payload .= $this->encodeResp($cmd);
        }
        $this->writeAll($payload);

        $results = [];
        $count = count($commands);
        try {
            for ($i = 0; $i < $count; $i++) {
                $results[] = $this->readReply();
            }
        } catch (\Throwable $e) {
            // Close socket so unread pipeline replies never desynchronize subsequent requests
            $this->close();
            throw $e;
        }
        return $results;
    }

    /** @param list<string> $args */
    public function command(array $args): mixed
    {
        $this->connect();
        $this->writeAll($this->encodeResp($args));
        return $this->readReply();
    }

    public function close(): void
    {
        if (is_resource($this->socket)) {
            @fclose($this->socket);
            $this->socket = null;
        }
    }

    public function __destruct()
    {
        $this->close();
    }

    /** @param list<string> $args */
    private function encodeResp(array $args): string
    {
        $out = '*' . count($args) . "\r\n";
        foreach ($args as $arg) {
            $out .= '$' . strlen($arg) . "\r\n" . $arg . "\r\n";
        }
        return $out;
    }

    private function writeAll(string $data): void
    {
        if (!is_resource($this->socket)) {
            throw new QorkvException('QorKV socket is not connected.');
        }
        $total = strlen($data);
        $written = 0;
        while ($written < $total) {
            $n = @fwrite($this->socket, substr($data, $written));
            if ($n === false || $n === 0) {
                $this->close();
                throw new QorkvException('Failed writing to QorKV socket.');
            }
            $written += $n;
        }
    }

    private function readLine(): string
    {
        if (!is_resource($this->socket)) {
            throw new QorkvException('QorKV socket is not connected.');
        }
        $line = @fgets($this->socket);
        if ($line === false) {
            $this->close();
            throw new QorkvException('QorKV socket closed or timed out.');
        }
        return rtrim($line, "\r\n");
    }

    private function readExact(int $length): string
    {
        if (!is_resource($this->socket)) {
            throw new QorkvException('QorKV socket is not connected.');
        }
        $buf = '';
        while (strlen($buf) < $length) {
            $chunk = @fread($this->socket, $length - strlen($buf));
            if ($chunk === false || $chunk === '') {
                $this->close();
                throw new QorkvException('Unexpected EOF while reading QorKV bulk string.');
            }
            $buf .= $chunk;
        }
        return $buf;
    }

    private function readReply(bool $allowInlineError = false): mixed
    {
        $line = $this->readLine();
        if ($line === '') {
            throw new QorkvException('Empty reply from QorKV server.');
        }
        $prefix = $line[0];
        $body = substr($line, 1);

        return match ($prefix) {
            '+' => $body,
            '-' => $allowInlineError ? new QorkvException($body) : throw new QorkvException($body),
            ':' => (int) $body,
            '$' => (function () use ($body): ?string {
                $len = (int) $body;
                if ($len < 0) {
                    return null;
                }
                $data = $len > 0 ? $this->readExact($len) : '';
                $this->readExact(2); // trailing CRLF
                return $data;
            })(),
            '*' => (function () use ($body): ?array {
                $count = (int) $body;
                if ($count < 0) {
                    return null;
                }
                $items = [];
                for ($i = 0; $i < $count; $i++) {
                    $items[] = $this->readReply(true);
                }
                return $items;
            })(),
            default => throw new QorkvException("Unknown RESP prefix: {$prefix}"),
        };
    }
}
