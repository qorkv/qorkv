# QorKV Official Client SDKs & Framework Adapters

QorKV (*Core Key-Value Engine*) speaks standard **Redis RESP2/3** (`:6381` / Unix Domain Socket) plus QorKV-native extensions (`QOR.SQL`, `VEC.SEARCH`, `QOR.QUEUE.*`, tenant `AUTH`, and `HELLO 3`).

## Supported Languages (8 Official SDKs)

| Language | Directory | Features |
| :--- | :--- | :--- |
| **PHP 8.1+** | `clients/php/` | Persistent socket pooling, `mGet`/`mSet`, Pipelines, SQL, Vector, Queues + 6 Framework Adapters |
| **Node.js / TypeScript** | `clients/node/` | Async/Promise client with full `.d.ts` TypeScript definitions, Pipelines, SQL, Vector, Queues |
| **Python 3.9+** | `clients/python/` | Zero-dependency RESP2/3 client, Pipelines, SQL, Vector, Queues |
| **Go 1.21+** | `clients/go/` | Idiomatic `net.Conn` / TLS client, Pipelines, SQL, Vector, Queues |
| **C# / .NET 8–9** | `clients/dotnet/` | Zero-dependency async `TcpClient` / `SslStream` (`Qorkv.Client`), RESP3 maps, SQL, Vector, Queues |
| **Java 17–21** | `clients/java/` | Zero-dependency `Socket` / `SSLSocket` Maven library (`com.qorkv:qorkv-client`) |
| **Ruby 3.x** | `clients/ruby/` | Zero-dependency `TCPSocket` / `OpenSSL` gem (`qorkv`) |
| **Rust** | `clients/rust/` | `#![forbid(unsafe_code)]` zero-dependency `qorkv-client` crate |

## Supported PHP Frameworks & Standards

| Framework / Standard | Adapter Class / File | Notes |
| :--- | :--- | :--- |
| **Raw PHP (No Framework)** | `QorKV\Client\QorkvClient` + `QorKV\Client\Session\QorkvSessionHandler` | Persistent TCP/Unix socket + native `SessionHandlerInterface` |
| **Laravel 10 / 11 / 12** | `QorKV\Client\Laravel\QorkvStore` | Drop-in `Cache::extend('qorkv')` + `TaggableStore` + Model/Session cache |
| **Symfony 6 / 7 / 8** | `QorKV\Client\Symfony\QorkvCacheAdapter` | Compute-on-miss `get($key, $callback)`, O(1) epoch invalidation |
| **PSR-16 (Yii3, Slim, Mezzio, CakePHP, Spiral)** | `QorKV\Client\Psr16\QorkvSimpleCache` | Standard `SimpleCache` contract (`get`, `set`, `getMultiple`, `setMultiple`) |
| **CodeIgniter 4** | `QorKV\Client\CodeIgniter4\QorkvHandler` | Native CI4 `CacheInterface` handler (`get`, `save`, `increment`, `decrement`, `clean`) |
| **WordPress / WooCommerce** | `clients/php/src/WordPress/object-cache.php` | Copy to `wp-content/object-cache.php` for persistent object caching |
