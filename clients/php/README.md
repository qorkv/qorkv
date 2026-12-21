# QorKV PHP Client & Framework Adapters (`qorkv/qorkv-php`)

Zero-dependency PHP 8.3+ RESP2/3 client for **QorKV** (*Core Key-Value Engine*) with persistent socket pooling, batched `mGet`/`mSet`, TLS 1.3, SQL Document Queries, AI Vector Search, Delayed Job Queues, and 6 built-in framework adapters.

## Installation

```bash
composer require qorkv/qorkv-php
```

## Included Adapters

- **Raw PHP & Native Sessions:** `QorKV\Client\QorkvClient` + `QorKV\Client\Session\QorkvSessionHandler`
- **Laravel 10 / 11 / 12:** `QorKV\Client\Laravel\QorkvStore` (`TaggableStore`)
- **Symfony 6 / 7 / 8:** `QorKV\Client\Symfony\QorkvCacheAdapter`
- **PSR-16 (`SimpleCache` — Yii3, Slim, Mezzio, CakePHP, Spiral):** `QorKV\Client\Psr16\QorkvSimpleCache`
- **CodeIgniter 4:** `QorKV\Client\CodeIgniter4\QorkvHandler`
- **WordPress / WooCommerce:** `src/WordPress/object-cache.php`

## Quick Start

```php
<?php
use QorKV\Client\QorkvClient;
use QorKV\Client\Psr16\QorkvSimpleCache;

$qor = new QorkvClient('127.0.0.1', 6381, 'acme:app', getenv('QORKV_TOKEN'), persistent: true);
$qor->set('hello', 'world', 300);

$cache = new QorkvSimpleCache($qor, prefix: 'app:');
$cache->set('stats', ['users' => 1200], 600);
```

Documentation: https://qorkv.com/docs#sdk-php
