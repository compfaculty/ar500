//! Authorized lab Layer 7 load generator — library surface for tests and embedding.
//!
//! This crate is **not** a drop-in replacement for the legacy Python tool; see `README.md`
//! and `docs/mhdos-rust/` for scope.

#[cfg(not(target_os = "linux"))]
compile_error!(
    "mhdos-rs is supported only on Linux (Kali/Ubuntu-class); use a Linux host or ubuntu-latest CI."
);

mod allowlist;
#[cfg(all(feature = "amplification-spoof", target_os = "linux"))]
pub mod amp_spoof;
#[cfg(feature = "amplification")]
pub mod amplification;
mod error;
#[cfg(feature = "l4")]
pub mod l4;
#[cfg(all(feature = "raw-l4", target_os = "linux"))]
pub mod l4_raw;
pub mod l7;
#[cfg(feature = "challenge-bypass")]
pub mod l7_bypass;
#[cfg(feature = "challenge-bypass")]
pub use l7_bypass::{
    require_challenge_bypass_ack, require_killer_ack, ENV_CHALLENGE_BYPASS_ACK, ENV_KILLER_ACK,
};
mod proxy;
pub mod stats;
mod targets;
mod util;

pub use allowlist::Allowlist;
pub use error::{MhdosError, Result};
pub use l7::{
    run_l7_flood, run_load_test, run_preflight, L7Config, L7Method, LoadTestConfig, PreflightResult,
};
pub use proxy::{load_merged_proxy_pool, ProxyPool};
pub use stats::{human_bytes, human_count, FloodStats};
pub use targets::{
    parse_targets_file, parse_targets_text, parse_targets_text_with_limit, unique_targets,
    DEFAULT_MAX_TARGET_LINES,
};
