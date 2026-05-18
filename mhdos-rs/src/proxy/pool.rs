//! Line-oriented proxy list → `reqwest::Proxy`.

use crate::error::{MhdosError, Result};
use reqwest::Proxy;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct ProxyPool {
    entries: Arc<Vec<Proxy>>,
    /// Parallel to `entries`: original line text (for scheme checks, e.g. BOMB / SOCKS4 skip).
    source_lines: Arc<Vec<String>>,
}

impl ProxyPool {
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(MhdosError::from)?;
        Self::from_lines(&text)
    }

    pub fn from_lines(text: &str) -> Result<Self> {
        let mut proxies = Vec::new();
        let mut lines = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            proxies.push(parse_proxy_line(line)?);
            lines.push(line.to_string());
        }
        if proxies.is_empty() {
            return Err(MhdosError::EmptyProxyList);
        }
        Ok(Self {
            entries: Arc::new(proxies),
            source_lines: Arc::new(lines),
        })
    }

    /// Build a pool from raw lines; skips empty, `#` comments, duplicates, and lines that fail to parse.
    /// Used for merged file + provider sources (messy lists).
    pub fn from_strings_best_effort(lines: &[String]) -> Result<Self> {
        let mut proxies = Vec::new();
        let mut kept = Vec::new();
        let mut seen = HashSet::new();
        for line in lines {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if !seen.insert(t.to_string()) {
                continue;
            }
            if let Ok(p) = parse_proxy_line(t) {
                proxies.push(p);
                kept.push(t.to_string());
            }
        }
        if proxies.is_empty() {
            return Err(MhdosError::EmptyProxyList);
        }
        Ok(Self {
            entries: Arc::new(proxies),
            source_lines: Arc::new(kept),
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, index: usize) -> &Proxy {
        &self.entries[index % self.entries.len()]
    }

    /// Original proxy line for `get(index)` (same modulo as [`Self::get`]).
    pub fn source_line(&self, index: usize) -> &str {
        let i = index % self.source_lines.len();
        &self.source_lines[i]
    }

    /// Picks a proxy URL string suitable for `bombardier --proxy`, skipping `socks4:` schemes.
    pub fn pick_bombardier_proxy(&self, salt: usize) -> Option<&str> {
        let n = self.entries.len();
        if n == 0 {
            return None;
        }
        for k in 0..n {
            let i = (salt + k) % n;
            let s = self.source_line(i);
            let low = s.to_ascii_lowercase();
            if low.starts_with("socks4://") || low.starts_with("socks4a://") {
                continue;
            }
            return Some(s);
        }
        None
    }
}

pub(crate) fn parse_proxy_line(line: &str) -> Result<Proxy> {
    let s = line.trim();
    if s.contains("://") {
        Proxy::all(s).map_err(|e| MhdosError::BadProxyLine(format!("{line}: {e}")))
    } else {
        // host:port → HTTP proxy
        Proxy::http(format!("http://{s}"))
            .map_err(|e| MhdosError::BadProxyLine(format!("{line}: {e}")))
    }
}
