//! Optional tools: Cloudflare published ranges (CFIP) and TeamSpeak SRV (TSSRV).
//! Complexity: O(1) HTTP + O(1) DNS per query; network-bound.

use anyhow::{Context, Result};
use hickory_resolver::TokioAsyncResolver;
use std::time::Duration;

/// Print Cloudflare's published IPv4 and IPv6 prefixes (legacy CFIP placeholder was unimplemented).
pub async fn print_cloudflare_ip_ranges() -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()
        .context("http client")?;
    for (label, url) in [
        ("v4", "https://www.cloudflare.com/ips-v4"),
        ("v6", "https://www.cloudflare.com/ips-v6"),
    ] {
        let res = client
            .get(url)
            .send()
            .await
            .with_context(|| format!("fetch {url}"))?;
        let txt = res.text().await.with_context(|| format!("body {url}"))?;
        println!("# cloudflare {label}");
        for line in txt.lines() {
            let s = line.trim();
            if !s.is_empty() && !s.starts_with('#') {
                println!("{s}");
            }
        }
    }
    Ok(())
}

fn normalize_domain(domain: &str) -> String {
    let mut d = domain
        .trim()
        .strip_prefix("https://")
        .or_else(|| domain.trim().strip_prefix("http://"))
        .unwrap_or(domain.trim())
        .to_string();
    if let Some((h, _)) = d.split_once('/') {
        d = h.to_string();
    }
    d.trim_end_matches('.').to_string()
}

/// Resolve `_ts3._udp` and `_tsdns._tcp` SRV for `domain` (legacy `ToolsConsole.ts_srv`).
pub async fn print_teamspeak_srv(domain: &str) -> Result<()> {
    let base = normalize_domain(domain);
    let resolver = TokioAsyncResolver::tokio_from_system_conf().context("dns resolver")?;
    for (label, suffix) in [("UDP", "_ts3._udp"), ("TCP", "_tsdns._tcp")] {
        let name = format!("{suffix}.{base}.");
        match resolver.srv_lookup(name.clone()).await {
            Ok(resp) => {
                let mut first = true;
                for r in resp.iter() {
                    if first {
                        println!("{label}: {}:{}", r.target(), r.port());
                        first = false;
                    } else {
                        println!("     {}:{}", r.target(), r.port());
                    }
                }
                if first {
                    println!("{label}: (empty SRV set) {name}");
                }
            }
            Err(e) => println!("{label}: Not found ({name}) — {e}"),
        }
    }
    Ok(())
}
