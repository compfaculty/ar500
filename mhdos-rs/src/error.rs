//! Library error types (`thiserror`); CLI maps them with `anyhow::Context`.

use thiserror::Error;
use url::ParseError;

#[derive(Debug, Error)]
pub enum MhdosError {
    #[error("invalid target URL: {0}")]
    Url(#[from] ParseError),

    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unknown or unsupported L7 method: {0}")]
    UnknownMethod(String),

    #[error("invalid proxy line: {0}")]
    BadProxyLine(String),

    #[error("empty proxy list after load")]
    EmptyProxyList,

    #[error("empty user-agent list")]
    EmptyUserAgents,

    #[error("empty referer list")]
    EmptyReferers,

    #[error("proxy provider config: {0}")]
    ProxyConfig(String),

    #[error("proxy provider fetch: {0}")]
    ProxyFetch(String),

    #[error("authorization denied: LAB_HTTP_HAMMER_AUTHORIZED is set to 0/false/no/off (unset it to allow lab runs)")]
    UnauthorizedRun,

    #[error("workers {got} exceed max allowed {max}")]
    WorkersCapExceeded { got: usize, max: usize },

    #[error("duration_secs {got} exceed max allowed {max}")]
    DurationCapExceeded { got: u64, max: u64 },

    #[error("target file had no valid URLs after parsing")]
    EmptyTargetList,

    #[error("target host not in allowlist: {0}")]
    TargetNotAllowed(String),

    #[error("allowlist parse error: {0}")]
    AllowlistParse(String),

    #[error("target file line limit exceeded: {0} > {1}")]
    TargetLineLimitExceeded(usize, usize),

    #[error("target is private/reserved and not allowed: {0}")]
    PrivateTargetBlocked(String),

    #[error("mTLS configuration error: {0}")]
    MtlsConfig(String),

    #[error("upload body configuration: {0}")]
    UploadBodyConfig(String),

    #[error("audit log error: {0}")]
    AuditLog(String),

    #[error("DNS resolution failed for host: {0}")]
    DnsResolutionFailed(String),

    #[error("CIDR allowlist parse error: {0}")]
    CidrParse(String),

    #[error("set LAB_MHDOS_CHALLENGE_BYPASS_AUTHORIZED=1 for BYPASS/DGB/CFB/BOMB")]
    ChallengeBypassUnauthorized,

    #[error("set LAB_MHDOS_KILLER_AUTHORIZED=1 for KILLER")]
    KillerUnauthorized,

    #[error("set LAB_MHDOS_SPOOF_REFLECTION_AUTHORIZED=1 for spoofed amplification")]
    SpoofAmplificationUnauthorized,

    #[error("BOMB requires --proxy-file or proxy_config with a non-SOCKS4 proxy")]
    BombRequiresProxy,
}

pub type Result<T> = std::result::Result<T, MhdosError>;
