//! CLI for authorized lab HTTP load testing.
//!
//! This binary is not a DDoS tool. It enforces an explicit env gate and optional host allowlist.

use anyhow::{Context, Result};
use clap::{ArgAction, Args, Parser};
use lab_http_hammer::{
    enforce_allowlist, parse_allowlist_file, parse_targets_file, preflight, run_load_test,
    AggregateStats, LoadTestConfig, DEFAULT_MAX_CONCURRENCY,
};
use reqwest::Method;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Target file: positional `TARGETS_FILE` or hidden `--targets` (same semantics; mutually exclusive).
#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
struct TargetInput {
    /// File with one URL or host per line (# comments allowed). https:// added if scheme omitted.
    #[arg(value_name = "TARGETS_FILE")]
    targets_file: Option<PathBuf>,

    #[arg(long = "targets", hide = true, value_name = "PATH")]
    targets_legacy: Option<PathBuf>,
}

#[derive(Parser, Debug)]
#[command(name = "lab-http-hammer")]
#[command(about = "Authorized lab HTTP load generator (capacity / resilience testing only)")]
struct Cli {
    #[command(flatten)]
    target: TargetInput,

    /// Optional file: only hosts listed here may be tested (recommended in shared lab networks).
    #[arg(long)]
    allowlist: Option<PathBuf>,

    /// HTTP method for load requests.
    #[arg(long, default_value = "GET")]
    method: String,

    /// Concurrent workers (hard-capped for safety). Override with LAB_HTTP_HAMMER_CONCURRENCY.
    #[arg(long, default_value_t = 256, env = "LAB_HTTP_HAMMER_CONCURRENCY")]
    concurrency: usize,

    /// Test duration in seconds. Override with LAB_HTTP_HAMMER_DURATION_SECS.
    #[arg(long, default_value_t = 120, env = "LAB_HTTP_HAMMER_DURATION_SECS")]
    duration_secs: u64,

    /// Global approximate RPS cap across all workers (0 = no cap besides concurrency). Override with LAB_HTTP_HAMMER_RPS.
    #[arg(long, default_value_t = 0, env = "LAB_HTTP_HAMMER_RPS")]
    rps: u32,

    /// Per-request timeout (ms). Override with LAB_HTTP_HAMMER_TIMEOUT_MS.
    #[arg(long, default_value_t = 5_000, env = "LAB_HTTP_HAMMER_TIMEOUT_MS")]
    timeout_ms: u64,

    /// Skip preflight request per unique target before load phase.
    #[arg(long, action = ArgAction::SetTrue)]
    no_preflight: bool,

    /// Skip LAB_HTTP_HAMMER_AUTHORIZED check entirely (normally unset env already allows runs).
    #[arg(long, hide = true, action = ArgAction::SetTrue)]
    i_am_authorized_no_env: bool,
}

fn print_report(stats: &mut AggregateStats) {
    stats.sort_latencies();
    info!("--- results ---");
    info!("total requests: {}", stats.total);
    info!("transport/parse errors: {}", stats.errors);
    if stats.dropped_samples > 0 {
        info!(
            "dropped samples (bounded queue full): {}",
            stats.dropped_samples
        );
    }
    let mut codes: Vec<_> = stats.by_status.iter().collect();
    codes.sort_by_key(|(k, _)| **k);
    for (code, n) in codes {
        info!("HTTP {code}: {n}");
    }
    if let Some(p50) = stats.percentile_ms(0.50) {
        info!("latency p50: {p50:.1} ms");
    }
    if let Some(p95) = stats.percentile_ms(0.95) {
        info!("latency p95: {p95:.1} ms");
    }
    if let Some(p99) = stats.percentile_ms(0.99) {
        info!("latency p99: {p99:.1} ms");
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let cli = Cli::parse();
    let Some(targets_path) = cli.target.targets_file.or(cli.target.targets_legacy) else {
        unreachable!("clap ArgGroup requires TARGETS_FILE or --targets");
    };
    let method =
        Method::from_bytes(cli.method.as_bytes()).with_context(|| "invalid HTTP method")?;

    let targets = parse_targets_file(&targets_path)?;
    let allowlist = cli
        .allowlist
        .as_ref()
        .map(|p| parse_allowlist_file(p))
        .transpose()?;

    enforce_allowlist(&targets, allowlist.as_deref())?;

    let cfg = LoadTestConfig {
        targets: targets.clone(),
        method: method.clone(),
        concurrency: cli.concurrency,
        duration: Duration::from_secs(cli.duration_secs),
        global_rps: cli.rps,
        timeout: Duration::from_millis(cli.timeout_ms),
        allowlist: allowlist.clone(),
        require_lab_token: !cli.i_am_authorized_no_env,
    };

    let client = reqwest::Client::builder()
        .http2_adaptive_window(true)
        .tcp_nodelay(true)
        .timeout(cfg.timeout)
        .build()
        .context("build client for preflight")?;

    if !cli.no_preflight {
        let mut seen = std::collections::HashSet::new();
        for u in &targets {
            let key = u.as_str().to_string();
            if !seen.insert(key) {
                continue;
            }
            match preflight(&client, u, method.clone(), cfg.timeout).await {
                Ok(st) => info!("preflight {} -> {}", u, st),
                Err(e) => warn!("preflight {} failed: {:#}", u, e),
            }
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            stop_clone.store(true, Ordering::SeqCst);
        }
    });

    info!(
        "starting load: workers={} duration={}s rps_cap={} max_workers_allowed={}",
        cfg.concurrency, cli.duration_secs, cli.rps, DEFAULT_MAX_CONCURRENCY
    );
    let mut stats = run_load_test(cfg, stop).await?;
    print_report(&mut stats);

    Ok(())
}
