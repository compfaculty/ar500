# mhdos-rs

Standalone **Layer 7 (HTTP)** load generator for **authorized lab testing** only. Historical parity vs the legacy Python tool is documented in [docs/mhdos-rust/PARITY-MATRIX.md](../docs/mhdos-rust/PARITY-MATRIX.md); that tree is **not** vendored in this repository.

**Supported platform:** Linux only (e.g. Kali, Ubuntu). The crate fails to compile on other operating systems by design.

## Build

```bash
cd mhdos-rs
cargo build --release
```

## Usage

**Built-in defaults** (no `--config` / no overrides): **256** workers, **120** s duration, **GET**, **rpc 1**, no global RPS cap. For a gentler run, set e.g. `--workers 10 --duration-secs 60`.

Minimal invocation (`LAB_HTTP_HAMMER_AUTHORIZED` unset = allowed; set to `0`/`false`/`no`/`off` to refuse):

```bash
cargo run --release -- l7 --targets-file ../targets.txt
```

Explicit URL with JSON summary:

```bash
cargo run --release -- l7 --url https://your-lab-target/ --summary-json
```

`mhdos-rs l7 --help` lists **L7 options** first, then **Advanced L7 options** (TLS, proxies, mTLS, audit, etc.).

### Runtime config profiles (`--config`)

Use a TOML runtime profile to keep runs reproducible and avoid long CLI strings.

```bash
# File values + defaults:
cargo run --release -- l7 --config runtime.example.toml

# CLI overrides file values:
cargo run --release -- l7 --config runtime.example.toml --workers 200 --duration-secs 120
```

Aggressive defaults mirrored as a shareable file: **`runtime.aggressive.toml`** (256×120 s; combine with `--targets-file` or `url`).

Merge precedence is:

1. CLI flags
2. Runtime config file (`--config`)
3. Built-in defaults

### Preflight vs sustained load

- **Preflight** (default, disable with `--no-preflight`): before any load counters exist, the binary issues a **single GET** per **unique** target URL to check reachability and TLS/proxy basics. It logs `preflight ok` / `preflight err` lines only. It does **not** use your chosen L7 method, worker count, or `FloodStats`; treat it as a wiring check, not a performance sample.
- **Sustained load**: after preflight, workers run the configured **method** (`POST`, `PPS`, …), duration, and concurrency. Interval PPS/BPS and the final summary (including status histogram and latency percentiles) reflect **this phase only** (`metrics_phase` is always `"load"` in `--summary-json`).

### Response body draining (L7)

Load workers **read the full response body** after recording status and latency (`res.bytes()`), so keep-alive pools stay healthy and you do not strand half-read connections. That means large responses inflate wall time and bandwidth versus “headers-only” probes; preflight’s lightweight GET does not model that cost.

Schema (`runtime.example.toml`):

```toml
[l7]
url = "https://example.com/path"  # required unless passed via --url
method = "GET"
workers = 10   # example; built-in default when unset is 256
duration_secs = 60   # example; built-in default when unset is 120
rpc = 1
insecure_tls = false
allow_slow_https = false
# proxy_file = "proxies.txt"
# proxy_config = "config.example.toml"
# useragents_file = "assets/useragents.txt"
# referers_file = "assets/referers.txt"
```

Common profile patterns:

- Baseline profile (`runtime.baseline.toml`):

```toml
[l7]
url = "https://lab-target.local/"
method = "GET"
workers = 10
duration_secs = 60
rpc = 1
insecure_tls = false
allow_slow_https = false
```

- Proxy-only profile (`runtime.proxy.toml`):

```toml
[l7]
url = "https://lab-target.local/"
method = "GET"
workers = 40
duration_secs = 90
rpc = 1
proxy_file = "proxies.txt"
proxy_config = "config.example.toml"
insecure_tls = true
```

- High-worker burst profile (`runtime.burst.toml`):

```toml
[l7]
url = "https://lab-target.local/api/ping"
method = "PPS"
workers = 400
duration_secs = 30
rpc = 2
insecure_tls = true
allow_slow_https = false
```

- **`--insecure-tls`**: disable certificate verification (lab only).
- **`--allow-slow-https`**: for `SLOW` over HTTPS, run **TLS slowloris** (TLS handshake, then partial HTTP/1.1 over application data). HTTP remains raw TCP slowloris without TLS.
- **`--proxy-file`**: one proxy per line (`http://h:p`, `socks5://h:p`, or `host:port` as HTTP proxy). Strict parsing if used alone.
- **`--proxy-config`**: TOML with `[[proxy_provider]]` fetch URLs; see `config.example.toml` (disk cache, optional `[proxy_check]`). With `--proxy-file`, lists are merged and parsed best-effort.
- **`--useragents-file` / `--referers-file`**: override embedded lists in `assets/`.
- **`--summary-json`**: emit machine-readable final run summary. `schema_version` is `2` for the current shape (includes `dropped_response_samples` for stats-queue overflow under very high load; non-zero means status counts and percentiles are **low** relative to `total_requests`).
- **`--interval-json`**: emit machine-readable per-second interval samples.
- **`--allow-private-targets`**: allow private/reserved targets when `LAB_ALLOW_PRIVATE=0` would block them (unset `LAB_ALLOW_PRIVATE` already allows).
- **`--strict-dns-scope`**: fail closed when hostname resolution fails during scope checks.
- **`--resolved-ip-allow-cidrs`**: CIDR allowlist file for resolved target IPs (e.g. lab internal ranges).
- **`--max-target-lines`**: cap target-file line count (default `10000`).
- **`--audit-log`**: append JSON line with argv + effective config.
- **`--audit-max-bytes`**: rotate audit log to `<file>.1` when max size is exceeded.
- **`--mtls-cert` + `--mtls-key`**: client cert/key PEM for mTLS.

### Scenario job files

Run warmup/steady/spike style batches from TOML:

```bash
export LAB_HTTP_HAMMER_AUTHORIZED=1
cargo run --release -- job --file runtime.job.example.toml
```

Job file format:

```toml
[[scenario]]
name = "warmup"
targets_file = "../targets.txt"
method = "GET"
workers = 20
duration_secs = 20
rpc = 1
rps_cap = 200
summary_json = true
allow_private_targets = true
interval_json = false
# max_target_lines = 10000
# strict_dns_scope = true
# resolved_ip_allow_cidrs = "allowed-cidrs.txt"
# audit_log = "run-audit.jsonl"
# audit_max_bytes = 10485760
# mtls_cert = "client-cert.pem"
# mtls_key = "client-key.pem"
```

## Phase 1 methods

| Method | Notes |
|--------|--------|
| `GET` | Rich browser-like headers + spoofed client IP headers |
| `POST` | JSON body with random field |
| `HEAD` | Same header style as GET |
| `PPS` | Minimal GET (Host + defaults from `reqwest`) |
| `NULL` | Non-standard `REQUESTS` verb, `User-Agent: null` |
| `SLOW` | HTTP: raw slowloris; HTTPS: TLS slowloris with `--allow-slow-https` |
| `CFBUAM` | Initial full GET, sleep ~5.01s, then burst up to 120s (HTTP or HTTPS) |
| `COOKIE` | GET with random `Cookie: PHPSESSID=…` |
| `EVEN` | GET with extra browser-style headers (`Sec-Fetch-*`, `DNT`, …) |
| `RHEX` | GET with random hex path segment |
| `DYN` | Random subdomain label on host (literal IP targets use `?dyn=` query instead) |
| `OVH` | Burst GETs capped at 5 per worker iteration (legacy-shaped) |
| `STRESS` | Large JSON POST |
| `XMLRPC` | XML-RPC `pingback.ping` POST |
| `BOT` | `robots.txt` + `sitemap.xml` style probes then GETs |
| `APACHE` | GET with many-range `Range` header |
| `GSB` | HEAD with random `qs=` query + browser-like headers |
| `DOWNLOADER` | GET with slow per-byte read delay |
| `AVB` | Paced GET (sleep between requests) |
| `STOMP` | **HTTP only** — raw TCP double request (legacy path segment from `assets/stomp_hex_path.txt`) |
| `TOR` | Rewrites `.onion` host to a tor2web-style suffix (clearnet gateways; lab discretion) |

### Challenge-adjacent L7 (Cargo feature `challenge-bypass`)

Build: `cargo build -p mhdos-rs --features l4,challenge-bypass` (add other features as needed). Requires `LAB_MHDOS_CHALLENGE_BYPASS_AUTHORIZED=1`. `KILLER` also requires `LAB_MHDOS_KILLER_AUTHORIZED=1`.

| Method | Notes |
|--------|--------|
| `BYPASS` | Session with cookie jar; repeated GETs |
| `DGB` | DDoS-Guard-style priming (`check.js` + `.well-known/...`) then short GET burst |
| `CFB` | Cookie-jar GETs; optional `--cfb-helper CMD` (stdout first line = cookie value or `Cookie: …`) |
| `BOMB` | Spawns `bombardier` per worker loop; **requires** proxy list (skips `socks4://`) |
| `KILLER` | Bounded parallel GET fan-out per round (`--killer-fanout` 1–256); not unbounded Python threads |

### Layer 4 (non-raw, default Cargo feature `l4`)

Requires `LAB_HTTP_HAMMER_AUTHORIZED=1`. Subject to the same worker/duration caps as L7. Private/reserved targets need `--allow-private-targets` or `LAB_ALLOW_PRIVATE=1`.

**Workspace:** In the monorepo (workspace members include `mhdos-rs`), run from the **repository root** and pass **`-p mhdos-rs`**. Plain `cargo run --release -- l4 …` without `-p` targets the default crate (`lab-http-hammer`), which has no `l4` subcommand.

**Flag names (clap kebab-case):** struct fields like `duration_secs` become `--duration-secs`; `resolved_ip_allow_cidrs` → `--resolved-ip-allow-cidrs`; `allow_private_targets` → `--allow-private-targets`; `strict_dns_scope` → `--strict-dns-scope`; `minecraft_protocol` → `--minecraft-protocol`; `payload_bytes` → `--payload-bytes`.

**Build (L4 only, default features):**

```bash
cargo build --release -p mhdos-rs
```

**Minimal one-liners:**

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- l4 tcp --host your-lab-target --port 443 --workers 4 --duration-secs 5
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- l4 udp --host your-lab-target --port 53 --workers 2 --duration-secs 5
```

**TCP — full example** (hostname, strict DNS scope, resolved-IP CIDR allowlist file):

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 tcp \
  --host YOUR_HOST \
  --port 443 \
  --workers 10 \
  --duration-secs 60 \
  --rpc 1 \
  --payload-bytes 512 \
  --preset raw \
  --strict-dns-scope \
  --resolved-ip-allow-cidrs /path/to/cidrs.txt
```

**TCP — Minecraft Java-style handshake** (handshake + status ping; tune `--minecraft-protocol` for your server):

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 tcp \
  --host YOUR_HOST \
  --port 25565 \
  --workers 10 \
  --duration-secs 60 \
  --rpc 1 \
  --payload-bytes 512 \
  --preset minecraft \
  --minecraft-protocol 763
```

**UDP — full example** (Valve Source Engine–shaped query on a typical game port):

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp \
  --host YOUR_HOST \
  --port 27015 \
  --workers 10 \
  --duration-secs 60 \
  --payload-bytes 512 \
  --preset vse
```

**UDP — more presets** (same flags as above; change `--port` to match your lab service):

```bash
# Pseudorandom fill of length payload_bytes
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp --host YOUR_HOST --port 27015 --workers 8 --duration-secs 30 --payload-bytes 512 --preset raw

# TeamSpeak 3–style probe
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp --host YOUR_HOST --port 9987 --workers 8 --duration-secs 30 --payload-bytes 512 --preset ts3

# Legacy MCPE-shaped string
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp --host YOUR_HOST --port 19132 --workers 8 --duration-secs 30 --payload-bytes 512 --preset mcpe

# FiveM / Quake-style getinfo
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp --host YOUR_HOST --port 30120 --workers 8 --duration-secs 30 --payload-bytes 512 --preset fivem

# Random token/guid body (`--payload-bytes` default applies; preset body is fixed-length)
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp --host YOUR_HOST --port 30120 --workers 8 --duration-secs 30 --payload-bytes 256 --preset fivem-token
```

Presets summary (Tokio-only, no raw sockets):

- **UDP:** `raw`, `vse`, `ts3`, `mcpe`, `fivem`, `fivem-token` (alias `fivemtoken` accepted)
- **TCP:** `raw`, `minecraft` (use `--minecraft-protocol`)

**Run the release binary without `cargo run`:**

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 ./target/release/mhdos-rs l4 tcp --host YOUR_HOST --port 443 --workers 4 --duration-secs 5
```

(Build output lives under the workspace `target/` when using `-p mhdos-rs` from repo root.)

**Omit the L4 subcommand** (smaller binary / no `l4` in help):

```bash
cargo build --release -p mhdos-rs --no-default-features
```

#### Layer 4 examples — lab host `192.168.1.129`

`192.168.1.129` is a **private** address; add **`--allow-private-targets`** (or `LAB_ALLOW_PRIVATE=1`). Replace ports with whatever your VM actually listens on. From **workspace root**:

**TCP — raw on 443:**

```bash
cd /path/to/repo
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 tcp \
  --host 192.168.1.129 \
  --port 443 \
  --workers 10 \
  --duration-secs 30 \
  --rpc 1 \
  --payload-bytes 512 \
  --preset raw \
  --allow-private-targets
```

**TCP — Minecraft on 25565:**

```bash
cd /path/to/repo
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 tcp \
  --host 192.168.1.129 \
  --port 25565 \
  --workers 4 \
  --duration-secs 20 \
  --rpc 1 \
  --payload-bytes 512 \
  --preset minecraft \
  --minecraft-protocol 763 \
  --allow-private-targets
```

**UDP — VSE on 27015:**

```bash
cd /path/to/repo
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp \
  --host 192.168.1.129 \
  --port 27015 \
  --workers 8 \
  --duration-secs 20 \
  --payload-bytes 512 \
  --preset vse \
  --allow-private-targets
```

**UDP — raw fill on 53:**

```bash
cd /path/to/repo
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs -- \
  l4 udp \
  --host 192.168.1.129 \
  --port 53 \
  --workers 4 \
  --duration-secs 10 \
  --payload-bytes 256 \
  --preset raw \
  --allow-private-targets
```

For a **literal IP** target, optional `--strict-dns-scope` / `--resolved-ip-allow-cidrs` only matter if you are testing those policy paths; they do not change resolution for a numeric `--host`.

### Layer 4 raw SYN (Linux, Cargo feature `raw-l4`)

Requires **`CAP_NET_RAW`** (e.g. `sudo` or `setcap cap_net_raw+eip` on the binary), `LAB_HTTP_HAMMER_AUTHORIZED=1`, and the same scope rules as other floods. **`l4 syn`** resolves the target to the **first IPv4** address from DNS (raw IPv4 only).

**Build:**

```bash
cargo build --release -p mhdos-rs --features l4,raw-l4
```

**Run via `cargo`:**

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 cargo run --release -p mhdos-rs --features l4,raw-l4 -- \
  l4 syn \
  --host TARGET \
  --port 80 \
  --src-ip YOUR_OUTER_IPV4 \
  --workers 2 \
  --duration-secs 5 \
  --allow-private-targets
```

`--src-ip` is the **IPv4 put in the outer IP header** (use the sending lab host’s address on that segment).

**Run the release binary** (after build):

```bash
LAB_HTTP_HAMMER_AUTHORIZED=1 ./target/release/mhdos-rs \
  l4 syn --host TARGET --port 80 --src-ip YOUR_OUTER_IPV4 --workers 2 --duration-secs 3 --allow-private-targets
```

**Lab host `192.168.1.129` + raw SYN** (often needs `sudo` for `CAP_NET_RAW`). Replace `192.168.1.50` with **your runner’s** IPv4 on the lab LAN:

```bash
cd /path/to/repo
cargo build --release -p mhdos-rs --features l4,raw-l4
sudo env LAB_HTTP_HAMMER_AUTHORIZED=1 ./target/release/mhdos-rs \
  l4 syn \
  --host 192.168.1.129 \
  --port 80 \
  --src-ip 192.168.1.50 \
  --workers 2 \
  --duration-secs 5 \
  --allow-private-targets
```

### Amplification-shaped UDP (Cargo feature `amplification`)

Sends DNS-shaped UDP queries from **this host** to addresses listed in a file (`ip` or `ip:port`, default port 53). Requires both `LAB_HTTP_HAMMER_AUTHORIZED=1` and `LAB_MHDOS_AMPLIFICATION_AUTHORIZED=1`.

```bash
cargo build --release -p mhdos-rs --features amplification
LAB_HTTP_HAMMER_AUTHORIZED=1 LAB_MHDOS_AMPLIFICATION_AUTHORIZED=1 cargo run --release -p mhdos-rs --features amplification -- \
  amp dns --reflectors reflectors.txt --qname example.com --workers 2 --duration-secs 5 --allow-private-targets
```

### Spoofed-source DNS-shaped UDP (`amplification-spoof`, Linux)

Sends the same DNS query payload as `amp dns`, but with an arbitrary **IPv4 source** in the outer header (`--spoof-src`). Requires `LAB_MHDOS_SPOOF_REFLECTION_AUTHORIZED=1` in addition to the lab + amplification env vars. Only meaningful on networks where forged sources are authorized (lab sink).

```bash
cargo build --release -p mhdos-rs --features amplification,amplification-spoof
LAB_HTTP_HAMMER_AUTHORIZED=1 LAB_MHDOS_AMPLIFICATION_AUTHORIZED=1 LAB_MHDOS_SPOOF_REFLECTION_AUTHORIZED=1 \
  cargo run --release -p mhdos-rs --features amplification,amplification-spoof -- \
  amp dns-spoof --reflectors reflectors.txt --spoof-src YOUR_AUTHORIZED_IPV4 --qname example.com \
  --workers 2 --duration-secs 5 --allow-private-targets
```

### Tools (`LAB_HTTP_HAMMER_AUTHORIZED=1` for network tools)

- `tools info` — version, OS/arch, lab gate status (JSON with `--json`; includes feature flags)
- `tools ping` — HTTP(S) HEAD or TCP connect
- `tools dns` — resolve host to IP list
- `tools check` — HTTP GET + status line
- `tools cfip` — print Cloudflare-published IPv4/IPv6 prefix lists (HTTP fetch)
- `tools tssrv --domain example.com` — TeamSpeak SRV (`_ts3._udp`, `_tsdns._tcp`)
- `tools dstat` — interface counters from `/proc/net/dev` (Linux)
- `tools validate-scope` — target file scope check (unchanged)

## Not full parity with legacy Python

`CFB` is not a `cloudscraper` port (no JS execution / TLS fingerprint mimic in-tree). Other protocols (MEM/NTP/CHAR/…) are not implemented. See [PARITY-MATRIX.md](../docs/mhdos-rust/PARITY-MATRIX.md) and [HIGH-RISK-FEATURES.md](../docs/mhdos-rust/HIGH-RISK-FEATURES.md).

## Docs

- [INFO.md](../INFO.md) — full CLI reference (all flags, L7 methods, tools, L4/amp)
- [PDR](../docs/mhdos-rust/PDR.md) — scope and deletion gate for the old Python tree
- [EPICS](../docs/mhdos-rust/EPICS.md) — epic index
- [PHASES](../docs/mhdos-rust/PHASES.md) — roadmap
- [PARITY-MATRIX](../docs/mhdos-rust/PARITY-MATRIX.md) — legacy vs Rust coverage

## Historical CLI (Python)

Legacy positional invocation is documented in [docs/mhdos-rust/epics/E03-cli-config-parity.md](../docs/mhdos-rust/epics/E03-cli-config-parity.md); this binary uses explicit `clap` flags instead.
