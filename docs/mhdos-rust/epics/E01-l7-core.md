# E01 — L7 core

## Goal

Tokio-based Layer 7 execution with a small, explicit method enum and outgoing request/byte accounting.

## Scope

- `L7Method`: GET, POST, HEAD, PPS, NULL, SLOW.
- Header patterns aligned with legacy `HttpFlood` where practical (UA/referer rotation, spoof client IP headers). Wire header is **`Referer`** (nginx `$http_referer`); legacy MHDDoS raw used `Referrer`. See [`../NGINX-BAD-BOT-LAB.md`](../NGINX-BAD-BOT-LAB.md).
- `SLOW`: raw HTTP `TcpStream` path; HTTPS uses degraded paced GET behind `--allow-slow-https`.

## Out of scope (this epic)

- `cloudscraper`-class behavior (E06).
- Raw socket L4 (E04).

## Key files

- `mhdos-rs/src/l7/run.rs`
- `mhdos-rs/src/l7/method.rs`
- `mhdos-rs/src/stats.rs`
- `mhdos-rs/src/util.rs`

## Performance note

Outgoing HTTP(S) uses **reqwest** (rustls, HTTP/2). Whether to replace or complement it with **hyper** directly is a **workspace Epic E** decision gated on **CPU stack profiles** of the load client, not on latency tails from a slow single-threaded lab SUT. See [`../../PERF.md`](../../PERF.md) (*Profiling → Epic E*) and [`../../EPICS.md`](../../EPICS.md).
