#![forbid(unsafe_code)]

use clap::Parser;
use qorkv_core::engine::{EngineConfig, QorkvEngine, DEFAULT_SHARDS};
use qorkv_core::security::{TenantConfig, TenantId};
use std::sync::Arc;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(
    name = "qorkv-bench",
    about = "QorKV Stress, RAM Savings & Hybrid Spill Benchmark"
)]
struct Args {
    #[arg(long, default_value_t = 100_000)]
    keys: usize,
    #[arg(long, default_value_t = 8)]
    threads: usize,
    #[arg(long, default_value_t = 16)]
    ram_limit_mib: usize,
    #[arg(long, default_value_t = true)]
    encrypt_disk: bool,
    /// Benchmark mode: "engine" (in-process) or "network" (real TCP RESP pipelined)
    #[arg(long, default_value = "engine")]
    mode: String,
    /// Commands per TCP pipeline batch in "network" mode
    #[arg(long, default_value_t = 32)]
    pipeline: usize,
    /// Emit machine-readable JSON benchmark report for CI regression tracking
    #[arg(long, default_value_t = false)]
    json: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.mode == "network" {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return rt.block_on(run_network_benchmark(args));
    }
    let dir = std::env::temp_dir().join(format!("qorkv_bench_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(QorkvEngine::new(EngineConfig {
        shards: DEFAULT_SHARDS,
        disk_dir: dir.clone(),
        enable_wal: false,
        tenants: vec![
            TenantConfig {
                id: 1,
                name: "tenant_a".to_string(),
                token: "bench-tok-1".to_string(),
                ram_limit_bytes: args.ram_limit_mib * 1024 * 1024,
                disk_limit_bytes: 512 * 1024 * 1024,
                max_qps: 10_000_000,
                encrypt_at_rest: args.encrypt_disk,
                encryption_key_hex: if args.encrypt_disk {
                    Some("ab".repeat(32))
                } else {
                    None
                },
                users: vec![],
            },
            TenantConfig {
                id: 2,
                name: "tenant_b".to_string(),
                token: "bench-tok-2".to_string(),
                ram_limit_bytes: 64 * 1024 * 1024,
                disk_limit_bytes: 512 * 1024 * 1024,
                max_qps: 10_000_000,
                encrypt_at_rest: false,
                encryption_key_hex: None,
                users: vec![],
            },
        ],
    })?);

    // Realistic ~420B structured JSON payload
    let item_payload = br#"{"id":42001,"code":"OBJ-992-A","title":"Sample Distributed Object Payload","score":499.90,"status":"active","region":"eu-central-1","group_id":17,"tags":["hot","replicated"],"attributes":[{"tier":"A","weight":20},{"tier":"B","weight":34},{"tier":"C","weight":30}],"meta":{"summary":"High-throughput structured JSON payload for compression benchmark"}}"#.to_vec();
    let raw_total_bytes = args.keys * (item_payload.len() + 24);

    // 1. Multi-threaded SET stress test
    let t_set = Instant::now();
    let per_thread = args.keys / args.threads.max(1);
    let mut handles = Vec::new();
    for t in 0..args.threads.max(1) {
        let eng = Arc::clone(&engine);
        let payload = item_payload.clone();
        handles.push(std::thread::spawn(move || {
            let start = t * per_thread;
            let end = start + per_thread;
            for i in start..end {
                let k = format!("record:{i}");
                eng.set(TenantId(1), &k, &payload, Some(300_000), false)
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let set_elapsed = t_set.elapsed();
    let set_ops = (args.keys as f64) / set_elapsed.as_secs_f64();

    // 2. Multi-threaded GET stress test + latency sampling
    let t_get = Instant::now();
    let mut g_handles = Vec::new();
    for t in 0..args.threads.max(1) {
        let eng = Arc::clone(&engine);
        g_handles.push(std::thread::spawn(move || -> Vec<u64> {
            let start = t * per_thread;
            let end = start + per_thread;
            let mut lat_us = Vec::with_capacity(per_thread / 10 + 1);
            for i in start..end {
                let k = format!("record:{i}");
                if i % 10 == 0 {
                    let s = Instant::now();
                    let val = eng.get(TenantId(1), &k).unwrap();
                    assert!(val.is_some());
                    lat_us.push(s.elapsed().as_micros() as u64);
                } else {
                    let val = eng.get(TenantId(1), &k).unwrap();
                    assert!(val.is_some());
                }
            }
            lat_us
        }));
    }
    let mut all_lat = Vec::new();
    for h in g_handles {
        all_lat.extend(h.join().unwrap());
    }
    let get_elapsed = t_get.elapsed();
    let get_ops = (args.keys as f64) / get_elapsed.as_secs_f64();
    all_lat.sort_unstable();

    let p50 = percentile(&all_lat, 50.0);
    let p95 = percentile(&all_lat, 95.0);
    let p99 = percentile(&all_lat, 99.0);

    // 3. Tenant isolation check
    engine.set(TenantId(2), "record:0", b"tenant2-isolated", None, false)?;
    engine.flush_tenant(TenantId(1))?;
    let t2_val = engine.get(TenantId(2), "record:0")?;
    assert_eq!(t2_val.as_deref(), Some(&b"tenant2-isolated"[..]));

    // Re-run a quick stats snapshot on a small sample to show compression & hybrid ratio cleanly
    let stats_engine = QorkvEngine::new(EngineConfig {
        shards: DEFAULT_SHARDS,
        disk_dir: dir.join("stats"),
        enable_wal: false,
        tenants: vec![TenantConfig {
            id: 1,
            name: "tenant_a".to_string(),
            token: "tok".to_string(),
            ram_limit_bytes: args.ram_limit_mib * 1024 * 1024,
            disk_limit_bytes: 512 * 1024 * 1024,
            max_qps: 10_000_000,
            encrypt_at_rest: args.encrypt_disk,
            encryption_key_hex: if args.encrypt_disk {
                Some("ab".repeat(32))
            } else {
                None
            },
            users: vec![],
        }],
    })?;
    for i in 0..args.keys {
        stats_engine.set(
            TenantId(1),
            &format!("record:{i}"),
            &item_payload,
            None,
            false,
        )?;
    }
    let stats = stats_engine.memory_stats(TenantId(1))?;
    let ram_saving_pct = if raw_total_bytes > 0 {
        (1.0 - (stats.ram_bytes as f64 / raw_total_bytes as f64)) * 100.0
    } else {
        0.0
    };

    println!("================================================================");
    println!(" QorKV Rust Engine — Stress & Hybrid Benchmark Report");
    println!("================================================================");
    println!(" Keys Tested          : {}", args.keys);
    println!(" Worker Threads       : {}", args.threads);
    println!(" Disk AES-256-GCM     : {}", args.encrypt_disk);
    println!("----------------------------------------------------------------");
    println!(
        " SET Throughput       : {:.0} ops/sec ({:.2?})",
        set_ops, set_elapsed
    );
    println!(
        " GET Throughput       : {:.0} ops/sec ({:.2?})",
        get_ops, get_elapsed
    );
    println!(
        " GET Latency p50/p95/p99: {} us / {} us / {} us",
        p50, p95, p99
    );
    println!("----------------------------------------------------------------");
    println!(
        " Raw Uncompressed     : {:.2} MiB",
        raw_total_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        " QorKV Hot RAM Used    : {:.2} MiB (Limit: {} MiB)",
        stats.ram_bytes as f64 / (1024.0 * 1024.0),
        args.ram_limit_mib
    );
    println!(
        " QorKV Warm Disk Used  : {:.2} MiB ({} keys spilled)",
        stats.disk_bytes as f64 / (1024.0 * 1024.0),
        stats.spilled_keys
    );
    println!(
        " Effective RAM Saving : {:.1}% vs raw payload",
        ram_saving_pct
    );
    println!(" Multi-Tenant Isolation: PASS (Tenant 1 FLUSHDB left Tenant 2 intact)");
    println!("================================================================");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((pct / 100.0) * (sorted.len() as f64)) as usize).min(sorted.len() - 1);
    sorted[idx]
}

async fn run_network_benchmark(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let dir = std::env::temp_dir().join(format!("qorkv_netbench_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let engine = Arc::new(QorkvEngine::new(EngineConfig {
        shards: DEFAULT_SHARDS,
        disk_dir: dir.clone(),
        enable_wal: false,
        tenants: vec![TenantConfig {
            id: 1,
            name: "tenant_a".to_string(),
            token: "bench-tok-1".to_string(),
            ram_limit_bytes: args.ram_limit_mib * 1024 * 1024,
            disk_limit_bytes: 512 * 1024 * 1024,
            max_qps: 10_000_000,
            encrypt_at_rest: false,
            encryption_key_hex: None,
            users: vec![],
        }],
    })?);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(qorkv_server::serve_resp_listener(
        Arc::clone(&engine),
        listener,
    ));

    let conns = args.threads.max(1);
    let pipeline = args.pipeline.max(1);
    let per_conn = args.keys / conns;

    // 1. Pipelined TCP SET benchmark
    let t_set = Instant::now();
    let mut set_tasks = Vec::with_capacity(conns);
    for c in 0..conns {
        set_tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _ = stream.set_nodelay(true);
            let mut rbuf = vec![0u8; 64 * 1024];
            stream
                .write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$11\r\nbench-tok-1\r\n")
                .await
                .unwrap();
            let _ = stream.read(&mut rbuf).await.unwrap();

            let mut wbuf = Vec::with_capacity(pipeline * 64);
            let start = c * per_conn;
            let end = start + per_conn;
            let mut i = start;
            while i < end {
                let batch_end = (i + pipeline).min(end);
                let batch_len = batch_end - i;
                wbuf.clear();
                for k_idx in i..batch_end {
                    let k = format!("net:{k_idx}");
                    wbuf.extend_from_slice(
                        format!(
                            "*3\r\n$3\r\nSET\r\n${}\r\n{}\r\n$12\r\npayload_val!\r\n",
                            k.len(),
                            k
                        )
                        .as_bytes(),
                    );
                }
                stream.write_all(&wbuf).await.unwrap();
                let expected = batch_len * 5; // "+OK\r\n" is 5 bytes
                let mut got = 0usize;
                while got < expected {
                    let n = stream.read(&mut rbuf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                i = batch_end;
            }
        }));
    }
    for t in set_tasks {
        t.await?;
    }
    let set_elapsed = t_set.elapsed();
    let set_rps = (conns * per_conn) as f64 / set_elapsed.as_secs_f64();

    // 2. Pipelined TCP GET benchmark + batch RTT latency
    let t_get = Instant::now();
    let mut get_tasks = Vec::with_capacity(conns);
    for c in 0..conns {
        get_tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _ = stream.set_nodelay(true);
            let mut rbuf = vec![0u8; 64 * 1024];
            stream
                .write_all(b"*3\r\n$4\r\nAUTH\r\n$8\r\ntenant_a\r\n$11\r\nbench-tok-1\r\n")
                .await
                .unwrap();
            let _ = stream.read(&mut rbuf).await.unwrap();

            let mut wbuf = Vec::with_capacity(pipeline * 48);
            let mut rtts = Vec::with_capacity(per_conn / pipeline + 1);
            let start = c * per_conn;
            let end = start + per_conn;
            let mut i = start;
            while i < end {
                let batch_end = (i + pipeline).min(end);
                let batch_len = batch_end - i;
                wbuf.clear();
                for k_idx in i..batch_end {
                    let k = format!("net:{k_idx}");
                    wbuf.extend_from_slice(
                        format!("*2\r\n$3\r\nGET\r\n${}\r\n{}\r\n", k.len(), k).as_bytes(),
                    );
                }
                let t0 = Instant::now();
                stream.write_all(&wbuf).await.unwrap();
                let expected = batch_len * 19; // "$12\r\npayload_val!\r\n" is 19 bytes
                let mut got = 0usize;
                while got < expected {
                    let n = stream.read(&mut rbuf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                rtts.push(t0.elapsed().as_micros() as u64);
                i = batch_end;
            }
            rtts
        }));
    }
    let mut all_rtts = Vec::new();
    for t in get_tasks {
        all_rtts.extend(t.await?);
    }
    let get_elapsed = t_get.elapsed();
    let get_rps = (conns * per_conn) as f64 / get_elapsed.as_secs_f64();
    all_rtts.sort_unstable();

    if args.json {
        println!(
            "{{\"version\":\"{}\",\"mode\":\"network\",\"operations\":{},\"clients\":{},\"pipeline\":{},\"set_rps\":{:.0},\"get_rps\":{:.0},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{}}}",
            env!("CARGO_PKG_VERSION"),
            conns * per_conn,
            conns,
            pipeline,
            set_rps,
            get_rps,
            percentile(&all_rtts, 50.0),
            percentile(&all_rtts, 95.0),
            percentile(&all_rtts, 99.0)
        );
    } else {
        println!("================================================================");
        println!(" QorKV TCP RESP Pipelined Network Benchmark Report");
        println!("================================================================");
        println!(" Operations           : {}", conns * per_conn);
        println!(" Concurrent Clients   : {}", conns);
        println!(" Pipeline Batch Size  : {}", pipeline);
        println!("----------------------------------------------------------------");
        println!(
            " TCP SET Throughput   : {:.0} req/sec ({:.2?})",
            set_rps, set_elapsed
        );
        println!(
            " TCP GET Throughput   : {:.0} req/sec ({:.2?})",
            get_rps, get_elapsed
        );
        println!(
            " Batch RTT p50/p95/p99: {} us / {} us / {} us",
            percentile(&all_rtts, 50.0),
            percentile(&all_rtts, 95.0),
            percentile(&all_rtts, 99.0)
        );
        println!("================================================================");
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
