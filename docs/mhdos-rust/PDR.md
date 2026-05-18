# Product / project requirements — mhdos-rs

## Purpose

Deliver a **self-contained Rust** HTTP (Layer 7) load-testing tool for **isolated lab** use. The legacy Python reference implementation has been **removed** from this repository; behavior parity notes live in [PARITY-MATRIX.md](PARITY-MATRIX.md).

## Non-goals

- Operating against systems without explicit authorization.
- Runtime dependency on a vendored Python tree or sibling folder (no default paths, symlinks, or required copies).
- Parity with abusive amplification / raw spoofing in early phases (see [../PHASES.md](../PHASES.md)).

## Source lifecycle (complete)

The former Python reference tree is **no longer** in the repo. The following deletion gate items are **satisfied**:

- Phase 1 L7 methods for this lab are implemented and documented in [mhdos-rs README](../../mhdos-rs/README.md).
- No `mhdos-rs` code or default config references a `MHDDoS/` path.
- Embedded `assets/` (or equivalent) cover user-agent and referer defaults.
- Linux CI: `cargo clippy -D warnings` and `cargo test` on the workspace.

## Platform (Phase 1)

- **Primary:** Linux (Kali, Ubuntu-class). **Windows and macOS are not supported** (`mhdos-rs` / `lab-http-hammer` fail to compile off Linux).
- **SLOW:** Full slowloris-style path uses **plain HTTP** and raw `TcpStream`. HTTPS `SLOW` is **degraded** unless explicitly allowed via CLI.

## Security / TLS

- Default: **verify TLS** (rustls).
- `--insecure-tls` is **opt-in** and must not be default in automation without review.

## Observability

- Structured logging via `tracing`; interval PPS/BPS lines on stdout at INFO.
- L7 `--summary-json` includes load-phase metrics and `dropped_response_samples` when the response-stats queue overflows (see [mhdos-rs README](../../mhdos-rs/README.md)).

## Performance / client stack (cross-repo)

- Throughput and profiling notes for the primary binary live at [`../PERF.md`](../PERF.md) (workspace root). **reqwest vs hyper** (or aggressive pool tuning) is gated on **CPU stack evidence** that the client spends significant time in TLS/HTTP layers; see that document’s *Profiling → Epic E* section and workspace [`../EPICS.md`](../EPICS.md) Epic E.
