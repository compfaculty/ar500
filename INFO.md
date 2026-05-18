# INFO — CLI reference (lab HTTP load harness)

**Scope:** This repository is for **authorized lab testing only** (systems you own or have explicit permission to stress-test). See [docs/MDP.md](docs/MDP.md) and [docs/mhdos-rust/HIGH-RISK-FEATURES.md](docs/mhdos-rust/HIGH-RISK-FEATURES.md). FastNetMon-oriented load shaping notes: [docs/mhdos-rust/FASTNETMON-LAB.md](docs/mhdos-rust/FASTNETMON-LAB.md).

**Platform:** **Linux only** (Kali/Ubuntu-class). Binaries use `compile_error!` off Linux.

**Global auth:** `LAB_HTTP_HAMMER_AUTHORIZED` is **allowed by default** when unset. Set it to `0`, `false`, `no`, or `off` (case-insensitive) to **refuse** flood/network commands. `lab-http-hammer` hidden `--i-am-authorized-no-env` skips even that check.

**Private / RFC1918 targets:** **Allowed by default** when `LAB_ALLOW_PRIVATE` is unset. Set `LAB_ALLOW_PRIVATE` to `0` / `false` / `no` / `off` to block private/reserved literals and resolved addresses unless you pass `--allow-private-targets` for that run.

---

## Minimal invocations

```bash
# Full-featured L7 (built-in defaults: 256 workers × 120 s, no RPS cap unless set)
./target/release/mhdos-rs l7 --targets-file targets.txt

# Or explicit aggressive profile file (same numbers as defaults; useful for sharing)
./target/release/mhdos-rs l7 --config mhdos-rs/runtime.aggressive.toml --targets-file targets.txt

# Minimal root binary (positional targets; defaults 256 workers, 120 s, 5 s timeout, preflight on)
./target/release/lab-http-hammer targets.txt
```

Dial back gentle loads explicitly, e.g. `mhdos-rs l7 --targets-file t.txt --workers 10 --duration-secs 60` or `lab-http-hammer t.txt --concurrency 64 --duration-secs 30`.

---

## Binaries overview

| Binary | Crate / path | Role |
|--------|----------------|------|
| `mhdos-rs` | [mhdos-rs/](mhdos-rs/) | Full L7/L4/tools CLI, job TOML, proxies, metrics export |
| `lab-http-hammer` | Root [src/](src/) | Minimal MDP slice: targets file, allowlist, `GET`-style load |

Build from repo root:

```bash
cargo build --release
# mhdos-rs: target/release/mhdos-rs
# lab-http-hammer: target/release/lab-http-hammer
```

**Hard caps (different by design):**

| Binary | Max workers / concurrency | Max duration |
|--------|---------------------------|--------------|
| `mhdos-rs` | 4096 | 3600 s |
| `lab-http-hammer` | 256 | 300 s |

---

## `mhdos-rs` — top-level commands

```text
mhdos-rs <subcommand> [options]
```

| Subcommand | When available | Purpose |
|------------|----------------|---------|
| `l7` | always | Layer 7 HTTP(S) load (see below) |
| `job` | always | Run `[[scenario]]` entries from a TOML job file |
| `tools` | always | Ping, DNS, check, dstat, scope validation, etc. |
| `l4` | Cargo feature **`l4`** (default) | Non-raw TCP/UDP load |
| `amp` | Cargo feature **`amplification`** (non-default) | Gated DNS-shaped UDP probes |

Run `mhdos-rs --help` and `mhdos-rs l7 --help` for the live flag list (source of truth if this file drifts). `mhdos-rs l7 --help` groups flags under **L7 options** vs **Advanced L7 options**.

---

## `mhdos-rs l7` — options

**Targets (one required, unless supplied only via `--config` TOML):**

| Option | TOML key (`[l7]` / scenario) | Description |
|--------|------------------------------|-------------|
| `--url <URL>` | `url` | Single target URL |
| `--targets-file <path>` | `targets_file` | One URL or host per line (`#` comments, blank lines skipped); default scheme `https://` if omitted |

**Core run parameters:**

| Option | TOML key | Default (if unset) | Description |
|--------|----------|--------------------|-------------|
| `--method <NAME>` | `method` | `GET` | L7 method name (see [L7 methods](#l7-methods-load-patterns) table) |
| `--workers <N>` | `workers` | `256` | Concurrent Tokio worker tasks |
| `--duration-secs <N>` | `duration_secs` | `120` | Run length (seconds) |
| `--rpc <N>` | `rpc` | `1` | Requests per inner batch before next target (semantics vary by method) |
| `--rps-cap <N>` | `rps_cap` | none | Approximate **global** RPS ceiling (distributed across workers) |

**TLS / HTTP behavior:**

| Option | TOML key | Description |
|--------|----------|-------------|
| `--insecure-tls true\|false` | `insecure_tls` | Accept invalid TLS certificates (lab only) |
| `--allow-slow-https true\|false` | `allow_slow_https` | Allow SLOW-style behavior over HTTPS (TLS app data) |

**Proxies and fingerprints:**

| Option | TOML key | Description |
|--------|----------|-------------|
| `--proxy-file <path>` | `proxy_file` | One proxy per line (`http://`, `socks5://`, or `host:port`) |
| `--proxy-config <path>` | `proxy_config` | TOML with `[[proxy_provider]]` (see [mhdos-rs/config.example.toml](mhdos-rs/config.example.toml)) |
| `--useragents-file <path>` | `useragents_file` | Override embedded `assets/useragents.txt` |
| `--referers-file <path>` | `referers_file` | Override embedded `assets/referers.txt` |

**Safety / scope:**

| Option | TOML key | Description |
|--------|----------|-------------|
| `--allowlist <path>` | `allowlist` | Host allowlist: exact host, `*.suffix`, or literal IP ([mhdos-rs/src/allowlist.rs](mhdos-rs/src/allowlist.rs)) |
| `--allow-private-targets` | `allow_private_targets` | Override `LAB_ALLOW_PRIVATE=0`: allow private/reserved literal/resolved IPs for this run |
| `--strict-dns-scope` | `strict_dns_scope` | Fail closed if DNS fails during scope checks |
| `--resolved-ip-allow-cidrs <path>` | `resolved_ip_allow_cidrs` | CIDR file: resolved IPs must fall in one net |
| `--max-target-lines <N>` | `max_target_lines` | Cap lines read from target file |

**mTLS (client cert):**

| Option | TOML key | Description |
|--------|----------|-------------|
| `--mtls-cert <path>` | `mtls_cert` | Client PEM (requires key) |
| `--mtls-key <path>` | `mtls_key` | Client key PEM |

**Run metadata / output:**

| Option | TOML key | Description |
|--------|----------|-------------|
| `--audit-log <path>` | `audit_log` | Append JSON audit line per run |
| `--audit-max-bytes <N>` | `audit_max_bytes` | Rotate audit log when size exceeded |
| `--no-preflight` | `no_preflight` | Skip one GET per unique URL before load |
| `--summary-json` | `summary_json` | Print final `RunSummary` as one JSON line (`schema_version` in payload) |
| `--summary-prometheus` | `summary_prometheus` | Print final load metrics as Prometheus text (`mhdos_l7_*` series; see `RUN_PROMETHEUS_EXPORT_VERSION` in [mhdos-rs/src/main.rs](mhdos-rs/src/main.rs)) |
| `--interval-json` | `interval_json` | Emit periodic JSON lines (PPS/BPS/progress) during load |

**Upload-bound testing:**

| Option | TOML key | Description |
|--------|----------|-------------|
| `--upload-body-bytes <N>` | `upload_body_bytes` | Fixed **all-zero** body (max 64 MiB); used for **POST**, **STRESS**, **XMLRPC** (`Content-Type: application/octet-stream`). Preflight remains GET-only. |

**Challenge-bypass feature** (build with `--features challenge-bypass`; extra env acks required — see [HIGH-RISK-FEATURES](docs/mhdos-rust/HIGH-RISK-FEATURES.md)):

| Option | TOML key | Description |
|--------|----------|-------------|
| `--killer-fanout <N>` | `killer_fanout` | KILLER inner GET fan-out (1–256) |
| `--bombardier-path <path>` | `bombardier_path` | `bombardier` binary for BOMB |
| `--cfb-helper <path>` | `cfb_helper` | CFB: command whose first stdout line becomes `Cookie` |

**Runtime config merge:** `--config <file.toml>` loads `[l7]` defaults. **Precedence:** CLI flags **override** TOML **override** built-in defaults.

**Example:**

```bash
./target/release/mhdos-rs l7 \
  --url https://bench.lab/ \
  --method GET \
  --workers 40 \
  --duration-secs 30 \
  --rps-cap 2000 \
  --summary-json
```

---

## `mhdos-rs job`

Runs each `[[scenario]]` from a TOML file in sequence. Each scenario uses the same keys as `L7RuntimeConfig` (same as `[l7]` / CLI, per scenario).

```bash
./target/release/mhdos-rs job --file mhdos-rs/runtime.job.example.toml
```

- Each scenario gets a fresh `run_id`.
- If `summary_json` / `summary_prometheus` is true for that scenario, output is printed after it finishes.
- A top-level `[l7]` table in the same file is **not** merged into `[[scenario]]` entries (job mode only reads `[[scenario]]`); duplicate shared defaults per scenario or use `mhdos-rs l7 --config` for single runs.

See [mhdos-rs/runtime.example.toml](mhdos-rs/runtime.example.toml) and [mhdos-rs/runtime.job.example.toml](mhdos-rs/runtime.job.example.toml).

---

## L7 methods (“load patterns”)

Names are **case-insensitive** (`GET` = `get`). Legacy MHDDoS names are shown where applicable.

| Method | Typical behavior (short) |
|--------|---------------------------|
| **GET** | GET with standard browser-like headers |
| **POST** | JSON body (or `--upload-body-bytes` octet-stream body) |
| **HEAD** | HEAD with headers |
| **PPS** | Minimal bare GET (no extra header block) |
| **NULL** | GET with null UA / referer |
| **SLOW** | Slowloris-style: HTTP raw, or HTTPS if `--allow-slow-https` |
| **COOKIE** | GET with random `Cookie` |
| **EVEN** | GET with extra “browser-like” headers |
| **RHEX** | GET with random hex path segment |
| **DYN** | Random subdomain label on host (DNS names); query param variant for IP targets |
| **OVH** | Burst GET (capped sends per worker iteration; uses `rpc` as burst hint) |
| **STRESS** | Large JSON POST (or upload body if set) + `X-Requested-With` |
| **XMLRPC** | XML-RPC-style POST (or upload body if set) |
| **BOT** | Search-bot style sequence + GETs |
| **APACHE** | GET with aggressive multi-range `Range` header |
| **GSB** | HEAD with random query string |
| **DOWNLOADER** | GET; reads response body slowly (stress on slow consumer paths) |
| **AVB** | Paced GET bursts (`rpc` controls pacing) |
| **STOMP** | Raw TCP on **http://** only (double request pattern) |
| **TOR** | Rewrites `.onion`-style host to a tor2web-like suffix |
| **CFBUAM** | Delay then long burst (HTTP/TLS path in implementation) |
| **BYPASS**, **DGB**, **CFB**, **BOMB**, **KILLER** | Require `challenge-bypass` build + env gates; see [HIGH-RISK-FEATURES](docs/mhdos-rust/HIGH-RISK-FEATURES.md) and [PARITY-MATRIX](docs/mhdos-rust/PARITY-MATRIX.md) |

Detailed parity vs legacy Python: [docs/mhdos-rust/PARITY-MATRIX.md](docs/mhdos-rust/PARITY-MATRIX.md).

---

## `mhdos-rs tools`

**Auth:** `tools info`, `tools dstat`, and `tools validate-scope` do **not** call the lab env gate. Subcommands that perform remote I/O (`ping`, `dns`, `check`, `cfip`, `tssrv`) call `require_lab_auth()` — **denied** only if `LAB_HTTP_HAMMER_AUTHORIZED` is explicitly set to `0` / `false` / `no` / `off`.

| Subcommand | Options (summary) | Purpose |
|------------|-------------------|---------|
| `info` | `--json`, `--verbose` | Build metadata, feature flags, effective auth / private-target policy (`schema_version` 2 JSON) |
| `ping` | `--target`, `--port`, `--count`, `--timeout_ms` | HTTP(S) HEAD or TCP connect probe |
| `dns` | `--host`, `--port` | Resolve A/AAAA via `lookup_host` |
| `check` | `--url`, `--timeout_ms`, `--insecure-tls` | HTTP GET; print status |
| `cfip` | (none) | Print Cloudflare-published IPv4/IPv6 prefix lists |
| `tssrv` | `--domain` | TeamSpeak SRV (`_ts3._udp`, `_tsdns._tcp`) |
| `dstat` | `--interval_ms`, `--duration_secs`, `--json` | Linux `/proc/net/dev` deltas per interface |
| `validate-scope` | `--targets_file`, `--strict_dns_scope`, `--resolved_ip_allow_cidrs` | Parse targets + DNS scope check (**always** `allow_private=false` in code — private literals/resolves fail unless you use CIDR allowlist appropriately) |

**Examples:**

```bash
./target/release/mhdos-rs tools info --json
./target/release/mhdos-rs tools ping --target https://example.com/ --count 2
./target/release/mhdos-rs tools validate-scope --targets-file targets.txt --strict_dns_scope
```

---

## `mhdos-rs l4` (feature `l4`, default in crate)

Uses the same **auth** and **private-target** rules as L7 (`LAB_HTTP_HAMMER_AUTHORIZED` / `LAB_ALLOW_PRIVATE` default allow when unset; `--allow-private-targets`, `--strict-dns-scope`, `--resolved-ip-allow-cidrs` as documented above).

### `l4 tcp`

| Option | Default | Description |
|--------|---------|-------------|
| `--host` | (required) | Target host |
| `--port` | (required) | TCP port |
| `--workers` | 10 | Workers |
| `--duration_secs` | 60 | Duration |
| `--rpc` | 1 | Writes per loop iteration |
| `--payload_bytes` | 512 | Payload size |
| `--preset` | `raw` | `raw` or `minecraft` (Java handshake + status) |
| `--minecraft_protocol` | 763 | For `minecraft` preset |
| `--allow-private-targets` | off | CLI flag; private targets still allowed when `LAB_ALLOW_PRIVATE` unset |
| `--strict-dns-scope` | off | |
| `--resolved-ip-allow-cidrs` | none | CIDR file |

### `l4 udp`

| Option | Default | Description |
|--------|---------|-------------|
| `--host`, `--port` | required | |
| `--workers` | 10 | |
| `--duration_secs` | 60 | |
| `--payload_bytes` | 512 | |
| `--preset` | `raw` | `raw`, `vse`, `ts3`, `mcpe`, `fivem`, `fivem-token` |
| Scope flags | same as tcp | |

### `l4 syn` (feature **`raw-l4`**, Linux only)

Raw IPv4 TCP SYN. Requires `CAP_NET_RAW` and build with `--features raw-l4`. See [HIGH-RISK-FEATURES](docs/mhdos-rust/HIGH-RISK-FEATURES.md).

| Option | Description |
|--------|-------------|
| `--host`, `--port` | Target |
| `--src_ip` | Source IPv4 in outer header (lab: use your interface address) |
| `--workers`, `--duration_secs` | Load shape |
| Scope flags | Same pattern as tcp/udp |

---

## `mhdos-rs amp` (feature **`amplification`**, non-default)

**Additional env:** `LAB_MHDOS_AMPLIFICATION_AUTHORIZED=1` (see HIGH-RISK-FEATURES).

### `amp dns`

| Option | Default | Description |
|--------|---------|-------------|
| `--reflectors` | required | File: one `ip` or `ip:port` per line |
| `--qname` | `example.com` | Query name |
| `--workers` | 4 | |
| `--duration_secs` | 10 | |
| Scope flags | | Same as L4 |

### `amp dns-spoof` (feature **`amplification-spoof`**, Linux)

Forged IPv4 source on raw UDP. Requires `LAB_MHDOS_SPOOF_REFLECTION_AUTHORIZED=1` and `--spoof-src`. See HIGH-RISK-FEATURES.

---

## `lab-http-hammer` (minimal CLI)

```bash
./target/release/lab-http-hammer targets.txt
# same: ./target/release/lab-http-hammer --targets targets.txt

# Optional: allowlist, method, tuning (defaults: concurrency 256, duration 120 s, rps 0, timeout 5000 ms, preflight on)
./target/release/lab-http-hammer targets.txt --allowlist allowlist.txt --method GET

# Skip preflight
./target/release/lab-http-hammer targets.txt --no-preflight
```

Environment variables act as defaults (clap `env=`); **explicit CLI flags override** them: `LAB_HTTP_HAMMER_CONCURRENCY`, `LAB_HTTP_HAMMER_DURATION_SECS`, `LAB_HTTP_HAMMER_RPS`, `LAB_HTTP_HAMMER_TIMEOUT_MS`.

- **Methods:** Any `reqwest::Method` string the library accepts (e.g. `GET`, `POST`, `HEAD`).
- **Allowlist:** Exact host, or suffix match `.{entry}` per line (see [src/lib.rs](src/lib.rs)); not identical to `mhdos-rs` `*.suffix` rules.
- **Logging:** `RUST_LOG` (tracing).

---

## Related docs

| Document | Content |
|----------|---------|
| [README.md](README.md) | Root overview, `lab-http-hammer` quick start |
| [docs/README.md](docs/README.md) | Documentation index |
| [mhdos-rs/README.md](mhdos-rs/README.md) | mhdos-rs behavior, preflight vs load, JSON summary |
| [docs/EPICS.md](docs/EPICS.md) | Epics and safety model |
| [docs/mhdos-rust/PDR.md](docs/mhdos-rust/PDR.md) | Product/design record |
| [docs/PERF.md](docs/PERF.md) | Profiling and throughput notes |

If this file disagrees with the binary, trust **`mhdos-rs --help`** / **`cargo doc`** and open a doc fix.
