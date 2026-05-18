//! E06 — env gates for challenge-adjacent L7 methods (`challenge-bypass` feature).
//!
//! **CFB helper contract:** executable is called as `CMD <target_url>`. First non-empty stdout line
//! is either a raw cookie string or `Cookie: …`; it is sent as the HTTP `Cookie` header on each GET.
//! For full cloudflare-style behavior, use an out-of-tree helper that runs a headless browser or
//! TLS mimic and prints cookies here.

use crate::error::{MhdosError, Result};

pub const ENV_CHALLENGE_BYPASS_ACK: &str = "LAB_MHDOS_CHALLENGE_BYPASS_AUTHORIZED";
pub const ENV_KILLER_ACK: &str = "LAB_MHDOS_KILLER_AUTHORIZED";

pub const BYPASS_FEATURE_BUILD: bool = true;

pub fn require_challenge_bypass_ack() -> Result<()> {
    match std::env::var(ENV_CHALLENGE_BYPASS_ACK) {
        Ok(v) if v == "1" => Ok(()),
        _ => Err(MhdosError::ChallengeBypassUnauthorized),
    }
}

pub fn require_killer_ack() -> Result<()> {
    match std::env::var(ENV_KILLER_ACK) {
        Ok(v) if v == "1" => Ok(()),
        _ => Err(MhdosError::KillerUnauthorized),
    }
}

/// Optional helper for CFB: first stdout line becomes extra `Cookie` header value (or `Cookie: ...` stripped).
pub fn run_cfb_helper(
    cmd: &std::path::Path,
    target_url: &str,
) -> std::result::Result<Option<String>, String> {
    let out = std::process::Command::new(cmd)
        .arg(target_url)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "cfb helper exit {}",
            out.status.code().unwrap_or(-1)
        ));
    }
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    if line.is_empty() {
        return Ok(None);
    }
    let cookie_val = if line.len() >= 7 && line[..7].eq_ignore_ascii_case("cookie:") {
        line[7..].trim().to_string()
    } else {
        line
    };
    Ok(Some(cookie_val))
}
