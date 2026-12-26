#![forbid(unsafe_code)]

//! `qorkv-ingest` — Universal Open-Source E-Commerce Catalog Ingester (XML / CSV / JSONL).
//!
//! - O(1)-RAM streaming parser for XML, CSV (Shopify/ERP), and JSONL feeds
//! - Declarative YAML/JSON/TOML profiles with tiered pricing, VAT & `.90`/`.99` rounding
//! - 1-RTT pipelined SHA-256 delta-hash deduplication in QorKV (skips up to 99% unchanged SKUs)
//! - Price-drop anomaly quarantine (`<pool>:quarantine`)
//! - Missing-SKU / out-of-stock tombstone detection (`detect_missing_skus`)
//! - Distributed Work-Stealing queue (`QOR.QUEUE.WPUSH` / `QOR.QUEUE.STEAL`) + optional `QOR.FT.ADD`

mod parser;
mod profile;
mod resp_client;

use clap::Parser;
use parser::{stream_products, CanonicalProduct};
use profile::XmlFeedProfile;
use resp_client::RespClient;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "qorkv-ingest",
    version,
    about = "Universal O(1)-RAM E-Commerce Catalog Ingester (XML/CSV/JSONL) -> QorKV Delta-Hash + Work-Stealing"
)]
struct Cli {
    /// Path to input XML, CSV, or JSONL catalog file
    #[arg(long)]
    input: Option<PathBuf>,
    /// Path to declarative YAML/JSON/TOML mapping profile
    #[arg(long)]
    profile: Option<PathBuf>,
    /// QorKV RESP server address
    #[arg(long, default_value = "127.0.0.1:6381")]
    addr: String,
    /// QorKV tenant name
    #[arg(long, default_value = "tenant_a")]
    tenant: String,
    /// QorKV Zero-Trust bearer token
    #[arg(long, default_value = "")]
    token: String,
    /// Parse & normalize without connecting to QorKV
    #[arg(long, default_value_t = false)]
    dry_run: bool,
    /// Generate a synthetic N-product XML catalog at --input for local streaming benchmarks
    #[arg(long)]
    bench_generate: Option<usize>,
}

fn generate_synthetic_xml(path: &PathBuf, count: usize) -> Result<(), String> {
    let f = File::create(path).map_err(|e| format!("create {} failed: {e}", path.display()))?;
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    writeln!(w, r#"<?xml version="1.0" encoding="UTF-8"?><catalog>"#).map_err(|e| e.to_string())?;
    for i in 0..count {
        writeln!(
            w,
            "<product><sku>SKU-{i:06}</sku><title>Universal Component #{i}</title><price>{:.2}</price><currency>USD</currency><stock>{}</stock><brand>Brand-{}</brand><category>Category-{}</category></product>",
            9.90 + ((i % 500) as f64) * 1.25,
            (i % 75) + 1,
            i % 40,
            i % 25
        )
        .map_err(|e| e.to_string())?;
    }
    writeln!(w, "</catalog>").map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())
}

#[derive(Default)]
struct IngestCounters {
    parsed: usize,
    changed_enqueued: usize,
    skipped_unchanged: usize,
    quarantined: usize,
    missing_tombstones: usize,
    batches_pushed: usize,
}

fn parse_stored_delta(raw: &str) -> (&str, Option<f64>) {
    if let Some((h, p_str)) = raw.split_once('|') {
        (h, p_str.parse::<f64>().ok())
    } else {
        (raw, None)
    }
}

fn check_anomaly(
    prod: &CanonicalProduct,
    prev_price: Option<f64>,
    prof: &XmlFeedProfile,
) -> Option<String> {
    let g = &prof.anomaly_guard;
    if g.min_allowed_price > 0.0 && prod.price < g.min_allowed_price {
        return Some(format!(
            "price {:.2} below min_allowed_price {:.2}",
            prod.price, g.min_allowed_price
        ));
    }
    if g.max_price_drop_pct > 0.0 {
        if let Some(prev) = prev_price {
            if prev > 0.0 && prod.price < prev {
                let drop_pct = ((prev - prod.price) / prev) * 100.0;
                if drop_pct >= g.max_price_drop_pct {
                    return Some(format!(
                        "price dropped {:.1}% ({:.2} -> {:.2}, max allowed {:.1}%)",
                        drop_pct, prev, prod.price, g.max_price_drop_pct
                    ));
                }
            }
        }
    }
    None
}

fn flush_pipelined_window(
    window: &mut Vec<CanonicalProduct>,
    client: &mut RespClient,
    prof: &XmlFeedProfile,
    counters: &mut IngestCounters,
) -> Result<(), String> {
    if window.is_empty() {
        return Ok(());
    }
    let keys: Vec<String> = window
        .iter()
        .map(|p| format!("feed:{}:h:{}", prof.feed_id, p.sku))
        .collect();
    let existing = client.pipeline_get(&keys)?;

    let mut changed: Vec<CanonicalProduct> = Vec::new();
    let mut quarantined: Vec<serde_json::Value> = Vec::new();
    let mut updates: Vec<(String, String)> = Vec::new();
    let mut ft_docs: Vec<(String, String)> = Vec::new();

    for ((prod, key), prev_opt) in window.drain(..).zip(keys).zip(existing) {
        let (prev_hash, prev_price) = match prev_opt.as_deref() {
            Some(raw) => {
                let (h, p) = parse_stored_delta(raw);
                (Some(h), p)
            }
            None => (None, None),
        };

        if prev_hash == Some(prod.delta_hash.as_str()) {
            counters.skipped_unchanged += 1;
            continue;
        }

        if let Some(reason) = check_anomaly(&prod, prev_price, prof) {
            counters.quarantined += 1;
            quarantined.push(serde_json::json!({
                "reason": reason,
                "previous_price": prev_price,
                "product": prod,
            }));
            continue;
        }

        updates.push((key, format!("{}|{:.2}", prod.delta_hash, prod.price)));
        if prof.sync_search_index.is_some() {
            if let Ok(doc_json) = serde_json::to_string(&prod) {
                ft_docs.push((prod.sku.clone(), doc_json));
            }
        }
        changed.push(prod);
    }

    if !updates.is_empty() {
        client.pipeline_set_ex(&updates, prof.delta_hash_ttl_secs)?;
    }
    if let Some(idx) = &prof.sync_search_index {
        client.pipeline_ft_add(idx, &ft_docs)?;
    }
    if !changed.is_empty() {
        counters.changed_enqueued += changed.len();
        let payload =
            serde_json::to_vec(&changed).map_err(|e| format!("JSON encode error: {e}"))?;
        client.wpush_batch(&prof.pool, &prof.worker_lane, &payload)?;
        counters.batches_pushed += 1;
    }
    if !quarantined.is_empty() {
        let q_pool = format!("{}:quarantine", prof.pool);
        let q_payload =
            serde_json::to_vec(&quarantined).map_err(|e| format!("JSON encode error: {e}"))?;
        client.wpush_batch(&q_pool, &prof.worker_lane, &q_payload)?;
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();

    if let Some(n) = cli.bench_generate {
        let out_path = cli
            .input
            .clone()
            .unwrap_or_else(|| PathBuf::from("synthetic_catalog.xml"));
        let t0 = Instant::now();
        if let Err(e) = generate_synthetic_xml(&out_path, n) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        println!(
            "Generated {n} products in {} ({:.2}s)",
            out_path.display(),
            t0.elapsed().as_secs_f64()
        );
        if cli.dry_run && cli.profile.is_none() {
            return;
        }
    }

    let Some(input_path) = cli.input else {
        eprintln!("error: --input <path> is required");
        std::process::exit(1);
    };

    let prof = match &cli.profile {
        Some(p) => match XmlFeedProfile::load(p) {
            Ok(loaded) => loaded,
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        },
        None => XmlFeedProfile::builtin_generic(),
    };

    let mut client = if cli.dry_run {
        None
    } else {
        match RespClient::connect(&cli.addr, &cli.tenant, &cli.token) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    };

    let file = match File::open(&input_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: cannot open {}: {e}", input_path.display());
            std::process::exit(1);
        }
    };
    let reader = BufReader::with_capacity(256 * 1024, file);

    let started = Instant::now();
    let mut counters = IngestCounters::default();
    let batch_cap = prof.batch_size.max(1);
    let mut window: Vec<CanonicalProduct> = Vec::with_capacity(batch_cap);
    let mut seen_skus: HashSet<String> = HashSet::new();

    let res = stream_products(reader, &prof, |prod| {
        counters.parsed += 1;
        if prof.detect_missing_skus {
            seen_skus.insert(prod.sku.clone());
        }
        if let Some(c) = client.as_mut() {
            window.push(prod);
            if window.len() >= batch_cap {
                flush_pipelined_window(&mut window, c, &prof, &mut counters)?;
            }
        } else {
            counters.changed_enqueued += 1;
        }
        Ok(())
    });

    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }

    if let Some(c) = client.as_mut() {
        if let Err(e) = flush_pipelined_window(&mut window, c, &prof, &mut counters) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }

        // Missing-SKU / Out-of-Stock Tombstone Sync
        if prof.detect_missing_skus {
            let skus_key = format!("feed:{}:active_skus", prof.feed_id);
            if let Ok(Some(prev_raw)) = c.get_string(&skus_key) {
                let missing: Vec<&str> = prev_raw
                    .lines()
                    .filter(|s| !s.is_empty() && !seen_skus.contains(*s))
                    .collect();
                if !missing.is_empty() {
                    counters.missing_tombstones = missing.len();
                    for chunk in missing.chunks(batch_cap) {
                        let tomb = serde_json::json!({
                            "op": "out_of_stock",
                            "feed_id": prof.feed_id,
                            "skus": chunk,
                        });
                        if let Ok(bytes) = serde_json::to_vec(&tomb) {
                            let _ = c.wpush_batch(&prof.pool, &prof.worker_lane, &bytes);
                            counters.batches_pushed += 1;
                        }
                    }
                }
            }
            let joined: String = seen_skus
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let _ = c.set_string(&skus_key, &joined, prof.delta_hash_ttl_secs);
        }
    }

    let elapsed_s = started.elapsed().as_secs_f64();
    let rate = if elapsed_s > 0.0 {
        counters.parsed as f64 / elapsed_s
    } else {
        0.0
    };
    let summary = serde_json::json!({
        "feed_id": prof.feed_id,
        "format": prof.format,
        "pool": prof.pool,
        "worker_lane": prof.worker_lane,
        "dry_run": cli.dry_run,
        "parsed": counters.parsed,
        "changed_enqueued": counters.changed_enqueued,
        "skipped_unchanged": counters.skipped_unchanged,
        "quarantined": counters.quarantined,
        "missing_tombstones": counters.missing_tombstones,
        "batches_pushed": counters.batches_pushed,
        "elapsed_ms": started.elapsed().as_millis(),
        "items_per_sec": (rate as u64),
    });

    if let Some(c) = client.as_mut() {
        let status_key = format!("feed:{}:status", prof.feed_id);
        let _ = c.set_string(&status_key, &summary.to_string(), 86_400);
    }
    println!("{summary}");
}
