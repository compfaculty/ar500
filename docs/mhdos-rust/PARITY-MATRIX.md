# Legacy MHDDoS vs mhdos-rs parity

Status values: **done** (implemented in Rust), **partial** (subset or lab-only variant), **planned** (on roadmap), **deferred** (gated / not started), **n/a** (intentionally out of scope).

## Layer 7 (HTTP)

| Legacy (Python) | mhdos-rs | Test / fixture |
|-----------------|----------|----------------|
| GET | done | L7 integration via local server (optional) |
| POST | done | |
| HEAD | done | |
| PPS | done | |
| NULL | done | |
| SLOW | done | HTTP raw TCP slowloris; HTTPS true TLS slowloris when `--allow-slow-https` |
| COOKIE | done | Random `Cookie` header on GET |
| EVEN | done | GET + extra browser-like headers |
| RHEX | done | GET with random hex path segment |
| DYN | done | Random subdomain label on `Host` / URL host (TLS SNI caveat) |
| OVH, STOMP, STRESS, DOWNLOADER, GSB, AVB, BOT, APACHE, XMLRPC, TOR | done | `STOMP` / `TOR` are lab-shaped (HTTP raw / tor2web-style host); see README |
| CFBUAM | done | Initial send, 5.01s delay, 120s burst (HTTP/TLS) |
| DGB | partial | `challenge-bypass`: cookie priming + short GET burst (legacy `dgb_solver` sequence) |
| CFB | partial | Best-effort GET + optional `--cfb-helper` stdout cookie line (not cloudscraper) |
| BYPASS | partial | `challenge-bypass`: `reqwest` cookie jar GETs |
| BOMB | partial | `challenge-bypass`: external `bombardier` (non-SOCKS4 proxy) |
| KILLER | partial | Bounded inner GET fan-out (not unbounded threads); `challenge-bypass` + env gates |

## Layer 4 (non-raw)

| Legacy | mhdos-rs | Notes |
|--------|----------|-------|
| TCP | done | `l4 tcp` — connect + write payload |
| UDP | done | `l4 udp` — datagram flood |
| VSE, TS3, MCPE, FiveM, FiveM-token, Minecraft (TCP) | done | `l4 tcp|udp --preset …` (non-raw Tokio) |
| CPS, CONNECTION | deferred | Connect-only / keep-alive semantics |
| SYN (IPv4) | partial | `--features raw-l4` + `l4 syn` (Linux `CAP_NET_RAW`) |
| OVH-UDP, ICMP, MEM, … | deferred | Raw / spoofed; see E04 |

## Amplification / raw

| Legacy | mhdos-rs |
|--------|----------|
| MEM, NTP, CHAR, CLDAP, ARD, RDP, … | deferred | Other protocols not implemented |
| DNS-shaped UDP fan-out | partial | `--features amplification` + `amp dns` + env acks + reflector file (lab resolvers only) |
| DNS-shaped UDP + forged IPv4 source | partial | `--features amplification-spoof` + `amp dns-spoof` + extra spoof env ack + `--spoof-src` (Linux `CAP_NET_RAW`) |

See [HIGH-RISK-FEATURES.md](HIGH-RISK-FEATURES.md) and [epics/E04-l4-raw-linux.md](epics/E04-l4-raw-linux.md).

## Tools

| Legacy | mhdos-rs |
|--------|----------|
| DSTAT | done (Linux `/proc/net/dev`) |
| PING | done | TCP connect or HTTP(S) HEAD |
| INFO | done | JSON / text build metadata |
| DNS | done | `lookup_host` style records |
| CHECK | done | HTTP GET status |
| CFIP | done | `tools cfip` — fetches Cloudflare-published prefix lists |
| TSSRV | done | `tools tssrv --domain …` — SRV `_ts3._udp` / `_tsdns._tcp` |

## Cloud / challenge bypass

| Legacy | mhdos-rs |
|--------|----------|
| cloudscraper-backed CFB | partial | Rust uses cookie jar / optional helper binary; not JS/TLS fingerprint parity with Python |

## Harness / metrics

| Capability | mhdos-rs |
|------------|----------|
| Status histogram + p50/p95/p99 | done | Load phase only; see `RunSummary`; `dropped_response_samples` in JSON when the stats queue overflows |
| Preflight vs load separation | done | Preflight before `FloodStats` allocation; JSON summary sets `metrics_phase: "load"` |
| Client CPU / TLS profiling gate (reqwest vs hyper) | partial | [`../PERF.md`](../PERF.md) + [PERF-RUNBOOK.md](PERF-RUNBOOK.md) |

Update this file when adding methods or changing gates.

FastNetMon defensive lab mapping (sensor EMA, thresholds, job phases): [FASTNETMON-LAB.md](FASTNETMON-LAB.md).
