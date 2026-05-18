# Task Backlog — Doc / Implementation Alignment

## Execution order (updated)

1. ~~Safety baseline guards~~ (done in `mhdos-rs`)
2. ~~Core target model and parser~~
3. ~~Allowlist enforcement and preflight~~
4. ~~Metrics/reporting + Rust-style aggregation~~ (`FloodStats` channel path)
5. ~~Tests and CI wiring~~ (extend with concurrent stats tests as needed)
6. Profiling + PERF.md matrix on Linux lab SUT

## T1 — Safety baseline guards

- [x] Required env gate: `LAB_HTTP_HAMMER_AUTHORIZED=1`
- [x] Hard caps for workers and duration
- [x] Typed errors for unauthorized or out-of-bounds runs

**Acceptance**

- Running without env gate fails before network activity.
- Worker/duration overflow fails with explicit error text.

## T2 — Core target model and parser

- [x] `targets.rs` parser for file input
- [x] Blank lines and `#` comments
- [x] Default missing scheme to `https://`
- [x] `LoadTestConfig` and `run_load_test(...)` (`mhdos-rs`)
- [x] Round-robin target selection in worker loops

**Acceptance**

- Given multi-line target file, parser returns normalized URLs.
- Load run distributes requests across targets.

## T3 — Allowlist enforcement and preflight

- [x] `allowlist.rs` with exact host/suffix/IP matching
- [x] `--allowlist` CLI/config plumbing
- [x] Preflight phase (one request per unique URL)
- [x] Preflight separate from load metrics

**Acceptance**

- Out-of-allowlist targets are rejected before load.
- Preflight output shows status/error and does not change load summary totals.

## T4 — Metrics and final reporting

- [x] Per-status response counts (histogram)
- [x] Latency samples and p50/p95/p99
- [x] Final / JSON summary at run end

**Acceptance**

- Run completion prints totals + status histogram + latency quantiles.

## T5 — Tests and CI

- [x] Unit tests for target parser and allowlist matcher
- [x] Unit tests for metrics quantiles/histogram; concurrent aggregation tests (`mhdos-rs/src/stats.rs`)
- [x] CI: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` (root workspace)

**Acceptance**

- CI is green on default branch.
- Parser/allowlist/stats tests pass locally.

## T6 — Later phases

- [x] Profiling report with throughput notes on Linux SUT (`docs/PERF.md` measured matrix + `docs/perf-runs/linux-lab-2026-04-08-summaries.jsonl`)
- [x] Scenario job files and JSON output mode (`mhdos-rs`)
- [x] Optional mTLS support
- [x] Audit logging and target line limits (see runtime TOML / CLI)

**Acceptance**

- `PHASES.md` exit criteria satisfied where marked complete; remaining items tracked in Epic E / Phase 3.
