# Epics — Lab HTTP Load Harness

**Repo layout:** Two crates live at the workspace root:

- **`mhdos-rs/`** — Primary binary (`mhdos-rs`): L7/L4, job TOML, proxies, rich CLI. This is what most epics refer to.
- **Root `lab-http-hammer`** — Minimal library + CLI aligned with the MDP “happy path” (targets file, allowlist, `run_load_test` with channel aggregation).

**Hard caps differ by binary** (both enforce env gate + optional allowlist; values are compile-time defaults in each crate):

| Binary / crate | Max workers / concurrency | Max duration |
|----------------|---------------------------|--------------|
| `mhdos-rs` ([`mhdos-rs/src/main.rs`](mhdos-rs/src/main.rs)) | 4096 | 3600 s |
| `lab-http-hammer` ([`src/lib.rs`](src/lib.rs)) | 256 | 300 s |

The root crate stays intentionally tight for the minimal MDP slice; `mhdos-rs` allows larger lab scenarios while still bounded.

---

## Epic A — Core load engine

**Outcome:** Library API `run_load_test(LoadTestConfig)` producing aggregated stats.

**Stories**

- Parse target file (scheme default `https://`, comments, blank lines)
- Build `reqwest::Client` with HTTP/2 adaptive window, `tcp_nodelay`, idle pool sized to concurrency
- Worker pool with round-robin target selection and graceful Ctrl+C
- Merge samples via channel (or equivalent low-contention path); compute status histogram and latency percentiles

**Task status (mhdos-rs + root)**

- [x] `run_load_test(LoadTestConfig)` public API ([`mhdos-rs/src/l7/run.rs`](mhdos-rs/src/l7/run.rs)); root crate has its own `run_load_test` ([`src/lib.rs`](src/lib.rs))
- [x] Target file parser with comment/blank filtering and default `https://` ([`mhdos-rs/src/targets.rs`](mhdos-rs/src/targets.rs))
- [x] Multi-target round-robin dispatch in worker loop ([`mhdos-rs/src/l7/run.rs`](mhdos-rs/src/l7/run.rs))
- [x] Graceful Ctrl+C stop flag for L7 flow
- [x] Aggregated status histogram and p50/p95/p99 latency metrics ([`mhdos-rs/src/stats.rs`](mhdos-rs/src/stats.rs)); load path uses bounded channel + aggregator thread to avoid worker-side mutex contention

**Definition of done:** `cargo test` + `cargo build --release` clean; documented limits

---

## Epic B — Safety and governance

**Outcome:** Hard to run “by accident” against arbitrary hosts.

**Stories**

- Environment gate `LAB_HTTP_HAMMER_AUTHORIZED=1`
- Optional `--allowlist` file: reject targets whose host does not match entry (exact host or suffix for DNS names; literal IP match)
- Documented ceilings: max concurrency, max duration

**Task status (mhdos-rs)**

- [x] Env gate check before load / tools network use ([`mhdos-rs/src/main.rs`](mhdos-rs/src/main.rs))
- [x] `--allowlist` parser + host/suffix/IP match enforcement ([`mhdos-rs/src/allowlist.rs`](mhdos-rs/src/allowlist.rs))
- [x] Hard caps for worker count and duration with validation errors (`mhdos-rs`: `DEFAULT_MAX_CONCURRENCY` / `DEFAULT_MAX_DURATION_SECS` in [`mhdos-rs/src/main.rs`](mhdos-rs/src/main.rs); `lab-http-hammer`: `DEFAULT_MAX_CONCURRENCY` / `DEFAULT_MAX_DURATION_SECS` in [`src/lib.rs`](src/lib.rs) — see table above)

**Definition of done:** Attempt without env fails fast with clear message

---

## Epic C — CLI and observability

**Outcome:** Operator-friendly binary with structured logs.

**Stories**

- `clap` CLI: targets file, method, concurrency, duration, RPS cap, timeout; `mhdos-rs l7` groups **L7** vs **Advanced L7** help; `lab-http-hammer` uses positional targets + `--no-preflight`
- `tracing` + `RUST_LOG` filter
- Human-readable summary report (totals, per-status counts, percentiles)

**Task status (mhdos-rs)**

- [x] `clap` CLI: `--url`, `--targets-file`, runtime TOML, job subcommand, etc.
- [x] `tracing` and `RUST_LOG` filter
- [x] Summary with status histogram and percentiles; `--summary-json` / `--interval-json` where implemented
- [x] Global RPS cap (`--rps-cap`) and timeout controls

**Definition of done:** Example invocations in README

---

## Epic D — Preflight and correctness

**Outcome:** Cheap sanity check before sustained load.

**Stories**

- Optional preflight: one request per unique URL, log status or error
- Document difference between preflight and load phase (body consumption during load for connection reuse realism)

**Task status (mhdos-rs)**

- [x] Preflight over unique URLs ([`run_preflight`](mhdos-rs/src/l7/run.rs)); `--no-preflight` to skip
- [x] Preflight does not increment load `FloodStats` (separate path)
- [~] Operator docs: README / HIGH-RISK-FEATURES as applicable

**Definition of done:** Preflight does not mutate load-test metrics

---

## Epic E — Performance hardening (future)

**Outcome:** Push client-side throughput without changing abuse potential (still bounded).

**Stories**

- Replace or complement `reqwest` with `hyper` direct client where profiling shows bottleneck
- Optional request body generator (fixed size) for upload-bound tests
- JSON or Prometheus text export for metrics

**Task status**

- [x] Profiling-driven reqwest vs hyper **gate** recorded (`docs/PERF.md` § *Profiling → Epic E*): full **stack** proof still requires `perf`/`cargo flamegraph` on a host with `perf` + suitable `perf_event_paranoid`; **current syscall proxy + latency matrix do not show client TLS/HTTP as the bottleneck** — **defer** hyper migration and heavy pool work until stacks say otherwise.
- [x] **`release-perf`** Cargo profile (debug symbols on release) + [`scripts/perf-flamegraph-l7.sh`](../scripts/perf-flamegraph-l7.sh) for repeatable L7 flamegraphs; `mhdos-rs` L7 client **`pool_max_idle_per_host`** now scales with worker count (capped), matching the `lab-http-hammer` tuning model.
- [x] Optional upload body generator (`--upload-body-bytes` / `upload_body_bytes` in TOML; POST, STRESS, XMLRPC; zeros; cap 64 MiB)
- [x] Prometheus text export path (`--summary-prometheus` / `summary_prometheus`; `mhdos_l7_*` metrics; export version in `mhdos_l7_export_info`)

**Definition of done:** Before/after RPS on reference lab service documented in `docs/PHASES.md` / `docs/PERF.md`
