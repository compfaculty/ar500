# Delivery Phases — Lab HTTP Load Harness

**Repo:** `lab-http-hammer` (crate root) and `mhdos-rs/` (primary tool). CI can run both via the root workspace (see `.github/workflows/ci.yml`).

## Phase 0 — Charter and guardrails (complete)

- MDP and epic breakdown
- Explicit non-goals (no DDoS optimization, no “find best 5xx” automation)
- Repo skeleton: `lab-http-hammer` crate, release profile tuned for speed; `mhdos-rs` added as full-featured binary
- Legacy Python reference tree **removed** from the repo (parity notes in `docs/mhdos-rust/PARITY-MATRIX.md`)

**Exit criteria:** Stakeholder alignment on authorized-use-only scope

---

## Phase 1 — MVP engine + CLI (complete for mhdos-rs)

- Tokio worker pool and Ctrl+C stop flag
- Single-target (`--url`) and multi-target (`--targets-file`) with method/workers/duration/rpc
- Proxy source merge path and interval PPS/BPS telemetry
- Env authorization gate, allowlist, preflight toggle, status/latency aggregates, global RPS shaping

**Exit criteria:** Met for `mhdos-rs`; root crate remains the minimal MDP slice.

---

## Phase 2 — Test matrix and CI (largely complete)

- Unit tests: URL parsing ([`mhdos-rs/src/targets.rs`](mhdos-rs/src/targets.rs)), allowlist matching ([`mhdos-rs/src/allowlist.rs`](mhdos-rs/src/allowlist.rs))
- Integration test: local `hyper` echo / wiremock (optional, not required for exit)
- CI workflow: `cargo fmt`, `clippy -D warnings`, `cargo test` for workspace members

**Current status**

- [x] URL / targets parser tests
- [x] Allowlist matcher tests
- [x] Stats and proxy provider unit tests
- [x] CI workflow at repo root (workspace builds `lab-http-hammer` + `mhdos-rs`)

**Exit criteria:** Green CI on default branch with parser/allowlist tests in coverage set.

---

## Phase 3 — Profiling and throughput (complete for documented evidence)

- `cargo flamegraph` / `perf record` (and related Linux profilers) on the client during load
- Tune pool sizes, consider `hyper` if CPU bound in TLS/session layer
- Document achieved RPS vs concurrency on a fixed lab SUT

**Current status**

- [x] Profiling workflow documented in [`docs/PERF.md`](PERF.md); Linux lab matrix filled (`runtime.job.example.toml` vs reachable local HTTP SUT)
- [x] Epic E gate: [`docs/PERF.md`](PERF.md) records 2026-04-08 profiling attempt (`cargo flamegraph` needs `perf`; host lacked `perf` and had `perf_event_paranoid=3`), plus `strace -c` syscall proxy → **reqwest/hyper migration deferred** until stack profiles show client TLS/HTTP hot paths against a fast SUT
- [x] Throughput tuning notes after measured baseline — baseline table + queueing interpretation in [`docs/PERF.md`](PERF.md); connection idle pool heuristic in `mhdos-rs` only; **no extra pool tuning** without stack-implicated hotspots (2026-04-12 re-check in PERF.md)
- [x] Before/after comparison report — **N/A** while hyper migration remains deferred per Epic E; repeat only if `perf` stacks justify a client rewrite

**Exit criteria:** Short report in repo (`docs/PERF.md` or appendix here).

**Operator follow-up:** Capture a real `perf`/`cargo flamegraph` on a lab client with `linux-perf` + suitable `perf_event_paranoid` against a **multi-worker** SUT when you want stack-level proof beyond the syscall proxy.

---

## Phase 4 — Operator ergonomics (largely complete for mhdos-rs)

- TOML job file for multi-scenario runs (`mhdos-rs job --file …`, see `runtime.job.example.toml`)
- Structured JSON summaries (`--summary-json`, `--interval-json`)
- Optional mTLS client certificates for lab APIs

**Current status**

- [x] Scenario job file pattern
- [x] JSON summary / interval output modes
- [x] mTLS path (cert/key flags)

**Exit criteria:** Repeatable scenario without shell one-liners.

---

## Phase 5 — Hardening against misuse (partial)

- Refuse private/reserved ranges unless `LAB_ALLOW_PRIVATE=1` (optional)
- Rate-limit target file size / line count
- Audit log file (append-only) of argv and effective config

**Current status**

- [x] Private/reserved-range refusal toggle (`LAB_ALLOW_PRIVATE`, CLI plumbing)
- [x] Target-file line limit (`DEFAULT_MAX_TARGET_LINES`, config)
- [x] Audit log options in CLI / runtime config

**Exit criteria:** Review checklist for lab handoff.
