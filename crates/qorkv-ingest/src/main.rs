#![forbid(unsafe_code)]

//! `qorkv-ingest` — Universal Open-Source E-Commerce XML Feed Ingester.
//!
//! Streams arbitrarily large supplier / Google Merchant / B2B XML catalogs in O(1) RAM,
//! normalizes items via declarative YAML/JSON/TOML profiles, skips unchanged SKUs via
//! QorKV SHA-256 delta-hashes, and pushes changed batches into QorKV's Work-Stealing Queue
//! (`QOR.QUEUE.WPUSH` / `QOR.QUEUE.STEAL`).

mod parser;
mod profile;
mod resp_client;

use clap::Parser;
use parser::{stream_xml_products, CanonicalProduct};
use profile::XmlFeedProfile;
use resp_client::RespClient;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "qorkv-ingest",
    version,
    about = "Universal O(1)-RAM E-Commerce XML Feed Ingester -> QorKV Delta-Hash + Work-Stealing Queue"
)]
struct Cli {
    /// Path to input XML catalog file
    #[arg(long)]
    input: Option<PathBuf>,
    /// Path to declarative YAML/JSON/TOML XML mapping profile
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
        eprintln!("error: --input <path.xml> is required");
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
    let mut changed_total = 0usize;
    let mut skipped_total = 0usize;
    let mut batches_pushed = 0usize;
    let mut batch: Vec<CanonicalProduct> = Vec::with_capacity(prof.batch_size.max(1));

    let res = stream_xml_products(reader, &prof, |prod| {
        if let Some(c) = client.as_mut() {
            let hash_key = format!("feed:{}:h:{}", prof.feed_id, prod.sku);
            if !c.check_and_update_delta(&hash_key, &prod.delta_hash, prof.delta_hash_ttl_secs)? {
                skipped_total += 1;
                return Ok(());
            }
            changed_total += 1;
            batch.push(prod);
            if batch.len() >= prof.batch_size.max(1) {
                let payload =
                    serde_json::to_vec(&batch).map_err(|e| format!("JSON encode error: {e}"))?;
                c.wpush_batch(&prof.pool, &prof.worker_lane, &payload)?;
                batches_pushed += 1;
                batch.clear();
            }
        } else {
            changed_total += 1;
        }
        Ok(())
    });

    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }

    if !batch.is_empty() {
        if let Some(c) = client.as_mut() {
            let payload = match serde_json::to_vec(&batch) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: JSON encode error: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = c.wpush_batch(&prof.pool, &prof.worker_lane, &payload) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
            batches_pushed += 1;
        }
    }

    let parsed = changed_total + skipped_total;
    let elapsed_s = started.elapsed().as_secs_f64();
    let rate = if elapsed_s > 0.0 {
        parsed as f64 / elapsed_s
    } else {
        0.0
    };
    println!(
        "{}",
        serde_json::json!({
            "feed_id": prof.feed_id,
            "pool": prof.pool,
            "worker_lane": prof.worker_lane,
            "dry_run": cli.dry_run,
            "parsed": parsed,
            "changed_enqueued": changed_total,
            "skipped_unchanged": skipped_total,
            "batches_pushed": batches_pushed,
            "elapsed_ms": started.elapsed().as_millis(),
            "items_per_sec": (rate as u64),
        })
    );
}
