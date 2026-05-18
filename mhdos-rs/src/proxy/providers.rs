//! Phase 2: fetch proxy lists from URLs (TOML config), optional on-disk cache, optional live probe.

use crate::error::{MhdosError, Result};
use crate::proxy::pool::parse_proxy_line;
use crate::proxy::ProxyPool;
use futures_util::stream::{self, StreamExt};
use reqwest::Method;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::fs;
use tracing::{debug, info, warn};

/// Load proxies: `--proxy-file` only uses strict parsing; any `--proxy-config` path uses merged
/// best-effort parsing (skips bad lines).
pub async fn load_merged_proxy_pool(
    proxy_file: Option<&Path>,
    proxy_config: Option<&Path>,
    insecure_tls_for_check: bool,
) -> Result<Option<ProxyPool>> {
    match (proxy_file, proxy_config) {
        (None, None) => Ok(None),
        (Some(p), None) => Ok(Some(ProxyPool::from_file(p)?)),
        (file, Some(cfg)) => {
            let cfg = load_proxy_config_file(cfg).await?;
            let mut lines = collect_provider_lines(&cfg, insecure_tls_for_check).await?;
            if let Some(p) = file {
                lines.extend(read_proxy_line_strings(p)?);
            }
            Ok(Some(ProxyPool::from_strings_best_effort(&lines)?))
        }
    }
}

fn read_proxy_line_strings(path: &Path) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path).map_err(MhdosError::from)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect())
}

async fn load_proxy_config_file(path: &Path) -> Result<ProxyConfigFile> {
    let raw = fs::read_to_string(path)
        .await
        .map_err(|e| MhdosError::ProxyConfig(format!("{}: {e}", path.display())))?;
    toml::from_str(&raw).map_err(|e| MhdosError::ProxyConfig(e.to_string()))
}

async fn collect_provider_lines(
    cfg: &ProxyConfigFile,
    insecure_tls_for_check: bool,
) -> Result<Vec<String>> {
    if cfg.proxy_provider.is_empty() {
        return Err(MhdosError::ProxyConfig(
            "no [[proxy_provider]] entries in config".into(),
        ));
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(
            cfg.proxy_fetch.fetch_timeout_secs.max(
                cfg.proxy_provider
                    .iter()
                    .map(|p| p.timeout_secs)
                    .max()
                    .unwrap_or(30),
            ),
        ))
        .danger_accept_invalid_certs(insecure_tls_for_check)
        .build()
        .map_err(|e| MhdosError::ProxyFetch(e.to_string()))?;

    let mut all = Vec::new();
    for prov in &cfg.proxy_provider {
        let text = fetch_one_provider(&client, prov, &cfg.proxy_fetch).await?;
        for line in text.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                all.push(t.to_string());
            }
        }
    }

    if all.is_empty() {
        return Err(MhdosError::EmptyProxyList);
    }

    if cfg.proxy_check.enabled {
        let n_before = all.len();
        all = filter_proxies_by_probe(&all, &cfg.proxy_check, insecure_tls_for_check).await?;
        info!(
            kept = all.len(),
            dropped = n_before.saturating_sub(all.len()),
            "proxy check finished"
        );
        if all.is_empty() {
            return Err(MhdosError::EmptyProxyList);
        }
    }

    Ok(all)
}

async fn fetch_one_provider(
    client: &reqwest::Client,
    prov: &ProxyProviderEntry,
    fetch: &ProxyFetchSettings,
) -> Result<String> {
    let timeout = Duration::from_secs(prov.timeout_secs.max(1));
    let cache_path = cache_file_path(fetch, &prov.url);

    if fetch.max_cache_age_secs > 0 {
        if let Some(text) = try_read_fresh_cache(&cache_path, fetch.max_cache_age_secs).await {
            debug!(url = %prov.url, "using cached proxy list");
            return Ok(text);
        }
    }

    let mut req = client.get(&prov.url);
    if let Some(ua) = &fetch.user_agent {
        req = req.header(reqwest::header::USER_AGENT, ua);
    }
    let resp = tokio::time::timeout(timeout, req.send())
        .await
        .map_err(|_| MhdosError::ProxyFetch(format!("timeout fetching provider {}", prov.url)))?
        .map_err(|e| MhdosError::ProxyFetch(format!("{}: {e}", prov.url)))?;

    let resp = resp
        .error_for_status()
        .map_err(|e| MhdosError::ProxyFetch(format!("{}: HTTP error {e}", prov.url)))?;

    let text = resp
        .text()
        .await
        .map_err(|e| MhdosError::ProxyFetch(format!("{}: body {e}", prov.url)))?;

    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent).await;
    }
    if let Err(e) = fs::write(&cache_path, text.as_bytes()).await {
        warn!(path = %cache_path.display(), error = %e, "failed to write proxy cache");
    }

    Ok(text)
}

fn cache_file_path(fetch: &ProxyFetchSettings, url: &str) -> PathBuf {
    fetch.cache_dir.join(format!("{}.txt", fnv1a64_hex(url)))
}

/// FNV-1a 64-bit — deterministic cache filename without extra crates.
fn fnv1a64_hex(s: &str) -> String {
    let mut h: u64 = 1469598103934665603;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(1099511628211);
    }
    format!("{h:016x}")
}

async fn try_read_fresh_cache(path: &Path, max_age_secs: u64) -> Option<String> {
    let meta = fs::metadata(path).await.ok()?;
    let modified = meta.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?;
    if age > Duration::from_secs(max_age_secs) {
        return None;
    }
    fs::read_to_string(path).await.ok()
}

async fn filter_proxies_by_probe(
    lines: &[String],
    check: &ProxyCheckSettings,
    insecure_tls: bool,
) -> Result<Vec<String>> {
    let target: reqwest::Url = check
        .target_url
        .parse()
        .map_err(|e| MhdosError::ProxyConfig(format!("proxy_check.target_url: {e}")))?;

    let method = match check.method.to_ascii_uppercase().as_str() {
        "GET" => Method::GET,
        "HEAD" | "" => Method::HEAD,
        other => {
            return Err(MhdosError::ProxyConfig(format!(
                "proxy_check.method: unknown {other:?} (use HEAD or GET)"
            )));
        }
    };

    let timeout = Duration::from_secs(check.timeout_secs.max(1));
    let concurrency = check.concurrency.max(1);

    let mut unique: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for line in lines {
        let t = line.trim();
        if t.is_empty() || !seen.insert(t.to_string()) {
            continue;
        }
        if parse_proxy_line(t).is_err() {
            continue;
        }
        unique.push(t.to_string());
    }

    let results: Vec<Option<String>> = stream::iter(unique.into_iter())
        .map(|line| {
            let target = target.clone();
            let method = method.clone();
            async move {
                let proxy = parse_proxy_line(&line).ok()?;
                let client = reqwest::Client::builder()
                    .timeout(timeout)
                    .danger_accept_invalid_certs(insecure_tls)
                    .proxy(proxy)
                    .build()
                    .ok()?;
                let req = client.request(method, target).build().ok()?;
                match tokio::time::timeout(timeout, client.execute(req)).await {
                    Ok(Ok(res)) if res.status().as_u16() != 407 => Some(line),
                    _ => None,
                }
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    Ok(results.into_iter().flatten().collect())
}

// --- TOML config ---

#[derive(Debug, Deserialize)]
pub struct ProxyConfigFile {
    #[serde(default)]
    pub proxy_fetch: ProxyFetchSettings,
    #[serde(default)]
    pub proxy_check: ProxyCheckSettings,
    #[serde(default)]
    pub proxy_provider: Vec<ProxyProviderEntry>,
}

#[derive(Debug, Deserialize)]
pub struct ProxyProviderEntry {
    pub url: String,
    #[serde(default = "default_provider_timeout")]
    pub timeout_secs: u64,
}

fn default_provider_timeout() -> u64 {
    30
}

#[derive(Debug, Deserialize)]
pub struct ProxyFetchSettings {
    #[serde(default = "default_cache_dir")]
    pub cache_dir: PathBuf,
    /// 0 = always re-fetch (still writes cache for debugging).
    #[serde(default = "default_max_cache_age")]
    pub max_cache_age_secs: u64,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Upper bound for reqwest client used to fetch provider pages.
    #[serde(default = "default_fetch_timeout")]
    pub fetch_timeout_secs: u64,
}

fn default_cache_dir() -> PathBuf {
    PathBuf::from(".mhdos-proxy-cache")
}

fn default_max_cache_age() -> u64 {
    3600
}

fn default_fetch_timeout() -> u64 {
    120
}

impl Default for ProxyFetchSettings {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_dir(),
            max_cache_age_secs: default_max_cache_age(),
            user_agent: None,
            fetch_timeout_secs: default_fetch_timeout(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ProxyCheckSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_check_method")]
    pub method: String,
    #[serde(default = "default_check_target")]
    pub target_url: String,
    #[serde(default = "default_check_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_check_concurrency")]
    pub concurrency: usize,
}

fn default_check_method() -> String {
    "HEAD".into()
}

fn default_check_target() -> String {
    "https://example.com/".into()
}

fn default_check_timeout() -> u64 {
    8
}

fn default_check_concurrency() -> usize {
    32
}

impl Default for ProxyCheckSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            method: default_check_method(),
            target_url: default_check_target(),
            timeout_secs: default_check_timeout(),
            concurrency: default_check_concurrency(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn fnv_stable() {
        assert_eq!(fnv1a64_hex("a"), fnv1a64_hex("a"));
        assert_ne!(fnv1a64_hex("a"), fnv1a64_hex("b"));
    }

    #[test]
    fn parse_proxy_config_minimal() {
        let t = r#"
[[proxy_provider]]
url = "https://example.com/p.txt"
timeout_secs = 10
"#;
        let c: ProxyConfigFile = toml::from_str(t).unwrap();
        assert_eq!(c.proxy_provider.len(), 1);
        assert_eq!(c.proxy_provider[0].url, "https://example.com/p.txt");
        assert_eq!(c.proxy_provider[0].timeout_secs, 10);
        assert!(!c.proxy_check.enabled);
    }

    #[test]
    fn proxy_pool_from_strings_skips_bad() {
        let lines = vec![
            "127.0.0.1:8080".to_string(),
            "not a proxy !!!".to_string(),
            "socks5://127.0.0.1:1080".to_string(),
        ];
        let pool = ProxyPool::from_strings_best_effort(&lines).unwrap();
        assert_eq!(pool.len(), 2);
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("mhdos-rs-{label}-{nanos}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn toml_escape_path(p: &Path) -> String {
        p.display().to_string().replace('\\', "\\\\")
    }

    async fn spawn_provider_server(
        body: Arc<Mutex<String>>,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_task = reqs.clone();
        let body_task = body.clone();

        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                reqs_task.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let payload = body_task.lock().unwrap().clone();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        (format!("http://{addr}/proxies.txt"), reqs, handle)
    }

    #[tokio::test]
    async fn fetch_one_provider_uses_fresh_cache() {
        let body = Arc::new(Mutex::new("127.0.0.1:8080\n".to_string()));
        let (url, reqs, server) = spawn_provider_server(body.clone()).await;
        let cache_dir = unique_temp_dir("cache-fresh");

        let fetch = ProxyFetchSettings {
            cache_dir: cache_dir.clone(),
            max_cache_age_secs: 3600,
            user_agent: None,
            fetch_timeout_secs: 2,
        };
        let prov = ProxyProviderEntry {
            url,
            timeout_secs: 2,
        };
        let client = reqwest::Client::builder().build().unwrap();

        let first = fetch_one_provider(&client, &prov, &fetch).await.unwrap();
        assert!(first.contains("127.0.0.1:8080"));
        assert_eq!(reqs.load(Ordering::Relaxed), 1);

        *body.lock().unwrap() = "127.0.0.1:9090\n".to_string();
        let second = fetch_one_provider(&client, &prov, &fetch).await.unwrap();

        // Fresh cache must be used, so server body mutation is not observed.
        assert!(second.contains("127.0.0.1:8080"));
        assert!(!second.contains("127.0.0.1:9090"));
        assert_eq!(reqs.load(Ordering::Relaxed), 1);

        server.abort();
        let _ = tokio::fs::remove_dir_all(cache_dir).await;
    }

    #[tokio::test]
    async fn load_merged_proxy_pool_tolerates_bad_provider_lines() {
        let body = Arc::new(Mutex::new(
            "127.0.0.1:8080\nbad proxy !!!\nsocks5://127.0.0.1:1080\n".to_string(),
        ));
        let (url, _reqs, server) = spawn_provider_server(body).await;
        let temp = unique_temp_dir("bad-lines");
        let cfg_path = temp.join("providers.toml");
        let cfg = format!(
            r#"
[proxy_fetch]
cache_dir = "{}"
max_cache_age_secs = 0
fetch_timeout_secs = 2

[proxy_check]
enabled = false

[[proxy_provider]]
url = "{}"
timeout_secs = 2
"#,
            toml_escape_path(&temp.join("cache")),
            url
        );
        tokio::fs::write(&cfg_path, cfg).await.unwrap();

        let pool = load_merged_proxy_pool(None, Some(&cfg_path), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pool.len(), 2);

        server.abort();
        let _ = tokio::fs::remove_dir_all(temp).await;
    }

    #[tokio::test]
    async fn load_merged_proxy_pool_probe_toggle_changes_outcome() {
        let body = Arc::new(Mutex::new("127.0.0.1:9\n".to_string()));
        let (url, _reqs, server) = spawn_provider_server(body).await;
        let temp = unique_temp_dir("probe-toggle");

        let cfg_off = temp.join("probe-off.toml");
        let cfg_on = temp.join("probe-on.toml");
        let cache_dir = temp.join("cache");
        let common_fetch = format!(
            r#"
[proxy_fetch]
cache_dir = "{}"
max_cache_age_secs = 0
fetch_timeout_secs = 2

[[proxy_provider]]
url = "{}"
timeout_secs = 2
"#,
            toml_escape_path(&cache_dir),
            url
        );

        let off_text = format!(
            r#"{common_fetch}
[proxy_check]
enabled = false
"#
        );
        let on_text = format!(
            r#"{common_fetch}
[proxy_check]
enabled = true
method = "HEAD"
target_url = "http://example.com/"
timeout_secs = 1
concurrency = 1
"#
        );

        tokio::fs::write(&cfg_off, off_text).await.unwrap();
        tokio::fs::write(&cfg_on, on_text).await.unwrap();

        let off_pool = load_merged_proxy_pool(None, Some(&cfg_off), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(off_pool.len(), 1);

        let on_res = load_merged_proxy_pool(None, Some(&cfg_on), false).await;
        assert!(matches!(on_res, Err(MhdosError::EmptyProxyList)));

        server.abort();
        let _ = tokio::fs::remove_dir_all(temp).await;
    }
}
