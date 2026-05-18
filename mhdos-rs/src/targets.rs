use crate::error::{MhdosError, Result};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use url::Url;

pub const DEFAULT_MAX_TARGET_LINES: usize = 10_000;

pub fn parse_targets_file(path: &Path) -> Result<Vec<Url>> {
    let raw = fs::read_to_string(path)?;
    parse_targets_text_with_limit(&raw, DEFAULT_MAX_TARGET_LINES)
}

pub fn parse_targets_text(text: &str) -> Result<Vec<Url>> {
    parse_targets_text_with_limit(text, DEFAULT_MAX_TARGET_LINES)
}

pub fn parse_targets_text_with_limit(text: &str, max_lines: usize) -> Result<Vec<Url>> {
    let line_count = text.lines().count();
    if line_count > max_lines {
        return Err(MhdosError::TargetLineLimitExceeded(line_count, max_lines));
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let candidate = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("https://{trimmed}")
        };
        out.push(Url::parse(&candidate)?);
    }
    if out.is_empty() {
        return Err(MhdosError::EmptyTargetList);
    }
    Ok(out)
}

pub fn unique_targets(targets: &[Url]) -> Vec<Url> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for t in targets {
        let key = t.as_str().to_string();
        if seen.insert(key) {
            unique.push(t.clone());
        }
    }
    unique
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_targets_defaults_https_and_filters_comments() {
        let raw = "\n# comment\nexample.com\nhttps://a.local/path\n";
        let parsed = parse_targets_text(raw).expect("parse targets");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].as_str(), "https://example.com/");
        assert_eq!(parsed[1].as_str(), "https://a.local/path");
    }

    #[test]
    fn parse_targets_limit_is_enforced() {
        let raw = (0..5).map(|_| "a.local\n").collect::<String>();
        let err = parse_targets_text_with_limit(&raw, 2).expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("line limit"));
    }
}
