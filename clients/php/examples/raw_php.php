<?php

declare(strict_types=1);

/**
 * Raw PHP + Native Session Handler example for QorKV (no framework required).
 */

require_once __DIR__ . '/../src/QorkvClient.php';
require_once __DIR__ . '/../src/Session/QorkvSessionHandler.php';

use QorKV\Client\QorkvClient;
use QorKV\Client\Session\QorkvSessionHandler;

$qorkv = new QorkvClient(
    host: '127.0.0.1',
    port: 6381,
    username: getenv('QORKV_USER') ?: null,
    password: getenv('QORKV_PASS') ?: null,
    persistent: true,
);

// 1. High-speed Key-Value & Multi-Get
$qorkv->set('page:home', '<h1>Hello QorKV</h1>', 300);
$cached = $qorkv->get('page:home');
$batch  = $qorkv->mGet(['page:home', 'page:about']);

// 2. Native PHP Sessions backed by QorKV
$handler = new QorkvSessionHandler($qorkv, prefix: 'sess:', ttlSeconds: 7200);
session_set_save_handler($handler, true);
session_start();
$_SESSION['user_id'] = 42;

echo "Cached HTML length: " . strlen((string) $cached) . PHP_EOL;
