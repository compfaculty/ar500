//! Core load-test engine: bounded concurrency, metrics aggregation, optional allowlist.
//! Response samples flow through a **bounded** async channel; workers use `try_send` so a slow
//! aggregator cannot grow unbounded memory — full queue drops samples and increments
//! [`AggregateStats::dropped_samples`] (same backpressure story as `mhdos-rs` `FloodStats`).
//! Intended only for systems you own or have explicit written authorization to test.

#[cfg(not(target_os = "linux"))]
compile_error!(
    "lab-http-hammer is supported only on Linux (Kali/Ubuntu-class); use a Linux host or ubuntu-latest CI."
);

use anyhow::{bail, Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use reqwest::{Client, Method, StatusCode, Url};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::time::{interval, MissedTickBehavior};

/// Capacity for pending [`RequestSample`] values (aligned with `mhdos-rs` `RESPONSE_QUEUE_CAP`).
const SAMPLE_QUEUE_CAP: usize = 65_536;

/// Hard ceiling to reduce accidental self-DDoS of lab infra; raise only with intent.
pub const DEFAULT_MAX_CONCURRENCY: usize = 256;
pub const DEFAULT_MAX_DURATION_SECS: u64 = 300;

#[derive(Clone, Debug)]
pub struct LoadTestConfig {
    pub targets: Vec<Url>,
    pub method: Method,
    pub concurrency: usize,
    pub duration: Duration,
    /// Approximate global request rate (0 = unlimited, bounded only by concurrency).
    pub global_rps: u32,
    pub timeout: Duration,
    pub allowlist: Option<Vec<String>>,
    pub require_lab_token: bool,
}

#[derive(Default, Debug)]
pub struct RequestSample {
    pub status: Option<StatusCode>,
    pub latency: Duration,
    pub error: Option<String>,
}

#[derive(Default, Debug)]
pub struct AggregateStats {
    pub total: u64,
    pub by_status: HashMap<u16, u64>,
    pub errors: u64,
    pub latencies_ms: Vec<u32>,
    /// Samples dropped because the bounded sample queue was full (`try_send` backpressure).
    pub dropped_samples: u64,
}

impl AggregateStats {
    pub fn merge_sample(&mut self, s: RequestSample) {
        self.total += 1;
        let ms = s.latency.as_millis().min(u128::from(u32::MAX)) as u32;
        self.latencies_ms.push(ms);
        if let Some(st) = s.status {
            *self.by_status.entry(st.as_u16()).or_insert(0) += 1;
        } else {
            self.errors += 1;
        }
    }

    /// Sort latency samples once, then read quantiles (O(n log n) total for three percentiles).
    pub fn sort_latencies(&mut self) {
        self.latencies_ms.sort_unstable();
    }

    /// Percentile in milliseconds after [`Self::sort_latencies`] (buffer must stay sorted).
    pub fn percentile_ms(&self, p: f64) -> Option<f64> {
        if self.latencies_ms.is_empty() {
            return None;
        }
        let idx = ((self.latencies_ms.len() as f64 - 1.0) * p).round() as usize;
        self.latencies_ms.get(idx).map(|&v| f64::from(v))
    }
}

fn validate_lab_authorization(cfg: &LoadTestConfig) -> Result<()> {
    if !cfg.require_lab_token {
        return Ok(());
    }
    if lab_auth_env_allows_run() {
        return Ok(());
    }
    bail!(
        "Refusing to run: LAB_HTTP_HAMMER_AUTHORIZED denies this run (use 0/false/no/off only when you intend to block); unset it to allow, or pass hidden --i-am-authorized-no-env to skip the check"
    );
}

/// Unset / empty / non-denying values → allow; explicit `0` / `false` / `no` / `off` → deny.
fn lab_auth_env_allows_run() -> bool {
    match std::env::var("LAB_HTTP_HAMMER_AUTHORIZED") {
        Err(_) => true,
        Ok(v) if v.is_empty() => true,
        Ok(v) if lab_auth_env_explicitly_denies(&v) => false,
        Ok(_) => true,
    }
}

fn lab_auth_env_explicitly_denies(v: &str) -> bool {
    v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
}

fn host_allowed(host: &str, allowlist: &[String]) -> bool {
    allowlist
        .iter()
        .any(|entry| entry == host || host.ends_with(&format!(".{entry}")))
}

pub fn enforce_allowlist(targets: &[Url], allowlist: Option<&[String]>) -> Result<()> {
    let Some(list) = allowlist else {
        return Ok(());
    };
    if list.is_empty() {
        bail!("allowlist file is empty");
    }
    for u in targets {
        let host = u
            .host_str()
            .with_context(|| format!("target has no host: {u}"))?;
        if !host_allowed(host, list) {
            bail!("host not in allowlist: {host}");
        }
    }
    Ok(())
}

/// Preflight: TCP/TLS/HTTP stack check — not “attack surface discovery.”
pub async fn preflight(
    client: &Client,
    url: &Url,
    method: Method,
    timeout: Duration,
) -> Result<StatusCode> {
    let req = client
        .request(method.clone(), url.clone())
        .timeout(timeout)
        .build()
        .with_context(|| format!("build request for {url}"))?;
    let resp = client
        .execute(req)
        .await
        .with_context(|| format!("execute preflight {url}"))?;
    Ok(resp.status())
}

pub async fn run_load_test(cfg: LoadTestConfig, stop: Arc<AtomicBool>) -> Result<AggregateStats> {
    validate_lab_authorization(&cfg)?;
    enforce_allowlist(&cfg.targets, cfg.allowlist.as_deref())?;

    if cfg.targets.is_empty() {
        bail!("no targets");
    }
    if cfg.concurrency == 0 || cfg.concurrency > DEFAULT_MAX_CONCURRENCY {
        bail!(
            "concurrency must be 1..={DEFAULT_MAX_CONCURRENCY} (got {})",
            cfg.concurrency
        );
    }
    if cfg.duration.is_zero() || cfg.duration > Duration::from_secs(DEFAULT_MAX_DURATION_SECS) {
        bail!("duration must be 1..={DEFAULT_MAX_DURATION_SECS}s");
    }

    let client = Client::builder()
        .pool_max_idle_per_host(cfg.concurrency)
        .http2_adaptive_window(true)
        .tcp_nodelay(true)
        .http1_title_case_headers()
        .timeout(cfg.timeout)
        .build()
        .context("build reqwest client")?;

    let targets = Arc::new(cfg.targets.clone());
    let method = cfg.method.clone();
    let rr = Arc::new(AtomicU64::new(0));
    let concurrency = cfg.concurrency;

    let (tx, mut rx) = mpsc::channel::<RequestSample>(SAMPLE_QUEUE_CAP);
    let dropped_samples = Arc::new(AtomicU64::new(0));

    let start = Instant::now();
    let mut handles = FuturesUnordered::new();

    for _ in 0..concurrency {
        let client = client.clone();
        let targets = Arc::clone(&targets);
        let method = method.clone();
        let tx = tx.clone();
        let dropped = Arc::clone(&dropped_samples);
        let stop = Arc::clone(&stop);
        let rr = Arc::clone(&rr);
        let global_rps = cfg.global_rps;
        let duration = cfg.duration;

        handles.push(tokio::spawn(async move {
            let per_worker_rps = if global_rps == 0 {
                0u32
            } else {
                global_rps.div_ceil(concurrency as u32)
            };
            let mut micro_interval = if per_worker_rps > 0 {
                Some(interval(Duration::from_micros(
                    1_000_000u64 / u64::from(per_worker_rps.max(1)),
                )))
            } else {
                None
            };
            if let Some(i) = micro_interval.as_mut() {
                i.set_missed_tick_behavior(MissedTickBehavior::Burst);
            }

            while start.elapsed() < duration && !stop.load(Ordering::Relaxed) {
                if let Some(i) = micro_interval.as_mut() {
                    i.tick().await;
                }
                let idx = (rr.fetch_add(1, Ordering::Relaxed) as usize) % targets.len();
                let url = targets[idx].clone();
                let t0 = Instant::now();
                let send_sample = |s: RequestSample| match tx.try_send(s) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Closed(_)) => {}
                };

                let req = match client.request(method.clone(), url.clone()).build() {
                    Ok(r) => r,
                    Err(e) => {
                        send_sample(RequestSample {
                            status: None,
                            latency: t0.elapsed(),
                            error: Some(e.to_string()),
                        });
                        continue;
                    }
                };
                match client.execute(req).await {
                    Ok(resp) => {
                        let status = resp.status();
                        let _ = resp.bytes().await;
                        send_sample(RequestSample {
                            status: Some(status),
                            latency: t0.elapsed(),
                            error: None,
                        });
                    }
                    Err(e) => {
                        send_sample(RequestSample {
                            status: None,
                            latency: t0.elapsed(),
                            error: Some(e.to_string()),
                        });
                    }
                }
            }
            // keep tx alive until all workers done — drop at end
            drop(tx);
        }));
    }
    drop(tx);

    let agg_task = tokio::spawn(async move {
        let mut agg = AggregateStats::default();
        while let Some(s) = rx.recv().await {
            agg.merge_sample(s);
        }
        agg
    });

    while handles.next().await.is_some() {}

    let mut agg = agg_task.await.context("aggregate task join")?;
    agg.dropped_samples = dropped_samples.load(Ordering::Relaxed);
    Ok(agg)
}

pub fn parse_targets_file(path: &Path) -> Result<Vec<Url>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let u: Url = if line.starts_with("http://") || line.starts_with("https://") {
            line.parse().with_context(|| format!("parse URL {line}"))?
        } else {
            format!("https://{line}")
                .parse()
                .with_context(|| format!("parse URL https://{line}"))?
        };
        out.push(u);
    }
    if out.is_empty() {
        bail!("no targets in file");
    }
    Ok(out)
}

pub fn parse_allowlist_file(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect())
}
