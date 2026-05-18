# Master Development Plan (MDP) — Lab HTTP Load Harness

## Purpose

Deliver a **high-throughput, low-overhead HTTP client load generator** in Rust for **authorized** capacity testing, SLO validation, and resilience drills. The program must remain unsuitable as a general-purpose denial-of-service weapon: bounded concurrency, duration caps, explicit authorization gate, and optional host allowlist.

## Supported platform

- **Linux only** (Kali, Ubuntu-class, CI: `ubuntu-latest`). Windows and macOS are not supported build targets; crates use `compile_error!` outside Linux so misuse of cross-compilation fails fast.

## Non-goals (explicit)

| Non-goal | Rationale |
|----------|-----------|
| Maximizing 5xx / “error” rates as an objective | Indistinguishable from attack optimization; out of scope |
| Automated “recon” to find weakest failure mode | Belongs in formal pen-test methodology with human scope control, not in this tool |
| Raw L3/L4 flood, amplification, or spoofed-source traffic | Different threat model; not HTTP client semantics |
| Coordination across botnets / anonymization | Operational abuse pattern |

## Success criteria

- Sustained load with **HTTP/2**, connection reuse, and configurable **worker concurrency**
- **Metrics**: status histogram, error count, p50/p95/p99 latency (ms)
- **Safety rails**: `LAB_HTTP_HAMMER_AUTHORIZED` defaults to **allow** when unset (set to `0`/`false`/`no`/`off` to refuse); optional allowlist file; private targets allowed by default unless `LAB_ALLOW_PRIVATE` denies
- **Release profile**: LTO + single codegen unit for maximum single-binary performance
- **Documentation**: MDP, epics, phased delivery, runbook-style README

## Technical approach

| Layer | Choice | Notes |
|-------|--------|-------|
| Runtime | `tokio` multi-thread | Matches bursty I/O-bound HTTP clients |
| HTTP | `reqwest` + `rustls` | TLS without OpenSSL; HTTP/2 capable |
| Concurrency | N workers + round-robin targets | Simple, predictable; shard RPS ≈ `ceil(global_rps / N)` |
| Backpressure | Optional global RPS via per-worker micro-interval | Coarse but cheap; v2 can use token bucket (`governor`) |

## Risk register

| Risk | Mitigation |
|------|------------|
| Accidental test of production URL | Mandatory allowlist in shared labs; code review of target files |
| Resource exhaustion on client host | Hard cap on workers and duration |
| Misread metrics (coalescing errors as “success”) | Separate transport errors from HTTP status |

## Compliance / ethics (lab framing)

Use only against assets covered by **written authorization** or **sole ownership**. Log target sets and parameters for reproducibility.
