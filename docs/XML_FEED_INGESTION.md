# Universal Open-Source E-Commerce XML Feed Ingestion (`qorkv-ingest`)

`qorkv-ingest` is a pure-Rust (`#![forbid(unsafe_code)]`), **O(1)-RAM streaming XML catalog ingester** built for **any e-commerce platform** (Shopify, WooCommerce, Magento, PrestaShop, OpenCart, Laravel, Go, Node.js, Python, or custom ERPs).

## Why Traditional XML Importers Fail at 100K–500K+ Products
1. **DOM OOM Crashes:** Loading 500 MB+ supplier XML files into `SimpleXML` / `DOMDocument` exhausts PHP/Node RAM.
2. **99% Wasted Database Writes:** Re-updating 500,000 rows in MySQL/PostgreSQL when only 1,000 SKUs actually changed price or stock.
3. **Unbalanced Static Workers:** A 250K-product supplier blocks one worker for hours while other workers sit idle.

## How QorKV Solves All Three
1. **O(1)-RAM Streaming Parser:** Streams `<product>` / `<item>` blocks in fixed 256 KiB buffers (handles 2 GB+ XML feeds under 15 MiB RAM).
2. **Declarative YAML/JSON/TOML Mapping Profiles:** Adapt to any supplier or Google Merchant XML format without writing code (`config/xml_profiles/`).
3. **SHA-256 Delta-Hash Deduplication in QorKV:** Compares each SKU's fingerprint in QorKV Hot RAM (`feed:<id>:h:<sku>`); unchanged products are skipped in `< 0.1 ms` (eliminating up to 99% of DB writes).
4. **Work-Stealing Queue (`QOR.QUEUE.WPUSH` / `QOR.QUEUE.STEAL`):** Changed batches are pushed to each supplier's lane; any idle PHP/Go/Node/Python worker automatically **steals FIFO** from heavy supplier lanes while processing its own lane **LIFO**!

---

## Quick Start

```bash
# 1. Dry-run parse & benchmark a 50,000-product XML catalog
cargo run --release --bin qorkv-ingest -- \
  --bench-generate 50000 \
  --input /tmp/catalog_50k.xml \
  --profile config/xml_profiles/generic_supplier.yml \
  --dry-run

# 2. Live Delta-Hash + Work-Stealing ingestion into QorKV
qorkv-ingest \
  --input /tmp/catalog_50k.xml \
  --profile config/xml_profiles/google_merchant.yml \
  --addr 127.0.0.1:6381 \
  --tenant tenant_a \
  --token "$QORKV_TOKEN"
```

---

## Consuming Batches in Any Language (`QOR.QUEUE.STEAL`)

### PHP / Laravel / WooCommerce (Predis / phpredis)
```php
$redis->rawCommand('AUTH', 'tenant_a', env('QORKV_TOKEN'));
while (true) {
    // Pops local lane LIFO; if empty, steals FIFO from busiest supplier lane!
    $job = $redis->rawCommand('QOR.QUEUE.STEAL', 'xml_catalog_import', 'worker_1', '30000');
    if (!$job) { usleep(100_000); continue; }
    [$jobId, $batchJson, $mode, $sourceLane] = $job; // $mode = LOCAL | STOLEN
    $products = json_decode($batchJson, true);
    upsertProductsBatch($products); // bulk UPSERT in MySQL/PostgreSQL
    $redis->rawCommand('QOR.QUEUE.WACK', 'xml_catalog_import', (string) $jobId);
}
```

### Python (`redis-py`)
```python
r.execute_command("AUTH", "tenant_a", TOKEN)
while True:
    job = r.execute_command("QOR.QUEUE.STEAL", "xml_catalog_import", "py_worker_1", 30000)
    if not job:
        time.sleep(0.1)
        continue
    job_id, batch_json, mode, source_lane = job
    bulk_upsert(json.loads(batch_json))
    r.execute_command("QOR.QUEUE.WACK", "xml_catalog_import", job_id)
```

### Go (`go-redis`)
```go
res, err := rdb.Do(ctx, "QOR.QUEUE.STEAL", "xml_catalog_import", "go_worker_1", 30000).Slice()
if err == nil && len(res) == 4 {
    jobID := res[0].(int64)
    batchJSON := res[1].(string)
    upsertProducts(batchJSON)
    rdb.Do(ctx, "QOR.QUEUE.WACK", "xml_catalog_import", jobID)
}
```

### Inspect Live Work-Stealing Pool Telemetry
```bash
redis-cli -p 6381 AUTH tenant_a "$QORKV_TOKEN"
redis-cli -p 6381 QOR.QUEUE.WSTATS xml_catalog_import
```
