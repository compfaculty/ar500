use crate::error::{MhdosError, Result};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone)]
pub enum AllowRule {
    ExactHost(String),
    Suffix(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    rules: Vec<AllowRule>,
}

impl Allowlist {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Self::parse(&raw)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut rules = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                rules.push(AllowRule::Ip(ip));
                continue;
            }
            if let Some(suffix) = trimmed.strip_prefix("*.") {
                if suffix.is_empty() {
                    return Err(MhdosError::AllowlistParse(trimmed.to_string()));
                }
                rules.push(AllowRule::Suffix(suffix.to_ascii_lowercase()));
                continue;
            }
            rules.push(AllowRule::ExactHost(trimmed.to_ascii_lowercase()));
        }
        Ok(Self { rules })
    }

    pub fn is_allowed(&self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let host_lower = host.to_ascii_lowercase();
        let host_ip = host.parse::<IpAddr>().ok();

        self.rules.iter().any(|r| match r {
            AllowRule::ExactHost(h) => &host_lower == h,
            AllowRule::Suffix(s) => host_lower == *s || host_lower.ends_with(&format!(".{s}")),
            AllowRule::Ip(ip) => host_ip.map(|h| h == *ip).unwrap_or(false),
        })
    }

    pub fn validate_targets(&self, targets: &[Url]) -> Result<()> {
        for t in targets {
            if !self.is_allowed(t) {
                return Err(MhdosError::TargetNotAllowed(t.to_string()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_matches_exact_suffix_and_ip() {
        let list = Allowlist::parse("example.com\n*.lab.local\n10.0.0.5\n").expect("allowlist");
        assert!(list.is_allowed(&Url::parse("https://example.com/a").expect("url")));
        assert!(list.is_allowed(&Url::parse("https://api.lab.local/").expect("url")));
        assert!(list.is_allowed(&Url::parse("http://10.0.0.5/").expect("url")));
        assert!(!list.is_allowed(&Url::parse("https://bad.local/").expect("url")));
    }
}
