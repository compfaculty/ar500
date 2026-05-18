# Performance Notes — mhdos-rs

## Goal

Track client-side throughput and latency under fixed lab conditions to guide tuning decisions.

**Platform:** Linux only (Kali, Ubuntu-class). Profiling commands below assume a local shell on the load client.

**Repo:** Build from the repository root as a Cargo workspace (`cargo build -p mhdos-rs --release`) or `cd mhdos-rs && cargo build --release`. CI exercises both `lab-http-hammer` and `mhdos-rs`.

**Valid latency percentiles:** Scenarios must hit a **known-good in-lab HTTP endpoint** (or local stub). External or unroutable URLs produce `total_requests=0` and unusable p50/p95/p99 — see the Windows-origin sweep below.

## Test matrix (measured Linux lab, 2026-04-08)

Scenarios match [`mhdos-rs/runtime.job.example.toml`](../mhdos-rs/runtime.job.example.toml). **SUT:** Python 3 `http.server` bound to `127.0.0.1:8080` (serving `/tmp`); target URL from repo-root [`targets.txt`](../targets.txt) (`http://127.0.0.1:8080/`). **Client:** Kali-class host, `mhdos-rs` release build, `LAB_HTTP_HAMMER_AUTHORIZED=1`, job run from `mhdos-rs/` so `../targets.txt` resolves. Raw JSON lines: [`docs/perf-runs/linux-lab-2026-04-08-summaries.jsonl`](perf-runs/linux-lab-2026-04-08-summaries.jsonl).

Percentiles are trustworthy (non-zero completed requests, all-success or noted errors). Throughput is **SUT-limited** here: `http.server` is single-threaded, so steady/spike do not hit the RPS caps—use them as a **client+SUT baseline** for regression and swap the SUT for a lab API or `hyper`/nginx when tuning for higher RPS.

| Scenario | Workers | RPC | RPS cap | Duration(s) | Req total | Errors | p50(ms) | p95(ms) | p99(ms) |
|----------|---------|-----|---------|-------------|-----------|--------|---------|---------|---------|
| warmup   | 20      | 1   | 200     | 20          | 3,732     | 0      | 1       | 7       | 13      |
| steady   | 80      | 1   | 1000    | 60          | 16,157    | 0      | 58      | 1,089   | 2,124   |
| spike    | 240     | 2   | 4000    | 30          | 8,138     | 141    | 59      | 1,286   | 3,318   |

## Repro steps (Linux host)

1. Start a reachable lab HTTP listener on the URL in `targets.txt` (example: `python3 -m http.server 8080 --bind 127.0.0.1` with cwd arbitrary).
2. Build release binary from repo root: `cargo build -p mhdos-rs --release`
3. Set auth gate: `export LAB_HTTP_HAMMER_AUTHORIZED=1`
4. Run scenario job (paths in TOML assume CWD is `mhdos-rs/`):
   - `cd mhdos-rs && cargo run --release -- job --file runtime.job.example.toml`
   - Or from root: `cd mhdos-rs && cargo run -p mhdos-rs --release -- job --file runtime.job.example.toml`
5. Filter JSON summaries: `… 2>/dev/null | rg '^\{.*"total_requests"'` or tee to a log under `docs/perf-runs/`.

**Note:** Keep large raw `*.log` captures **out of git** (local only). The repo retains small structured artifacts (e.g. `*.jsonl`) referenced in the matrix above.

## Profiling workflow

- **Primary:** Linux `perf` (`perf record -g`, `perf report`) or `cargo flamegraph` on the client process during load; optionally `sar -u ALL 1` for CPU.
- **Workspace helpers:** Cargo profile **`release-perf`** (inherits `release`, enables debug symbols, no strip) in the repo-root `Cargo.toml`. Example: `cargo build --profile release-perf -p mhdos-rs`. For L7 flamegraphs with that profile and the lab auth gate:  
  `export LAB_HTTP_HAMMER_AUTHORIZED=1` then  
  [`scripts/perf-flamegraph-l7.sh`](../scripts/perf-flamegraph-l7.sh) *`--url … --workers … --duration-secs …`* (passes through extra `l7` args). Requires `perf` + `cargo install flamegraph`.
- **Secondary:** Compare runs by changing one variable at a time (`workers`, `rpc`, `rps_cap`).
- **Socket pressure (comparable to established connection counts):** e.g. `ss -tan state established | wc -l` once per second, or parse `/proc/net/sockstat`.
- **Acceptance signal:** increased request volume without disproportionate growth in p95/p99 or error count.

---

## Profiling → Epic E (workspace), 2026-04-08 (LABMODE)

**Goal:** Decide whether **reqwest vs hyper** (and connection-pool tuning) deserves engineering time. Per [Epic E](EPICS.md), that work is justified only if stack samples show the **load client** spending a large share of CPU in **TLS / HTTP client** code (rustls, h2, reqwest), not when the lab SUT or the network path dominates.

### Tooling on this host

| Step | Result |
|------|--------|
| `perf` | Not installed (`linux-perf` package absent). |
| `kernel.perf_event_paranoid` | `3` — user-space `perf record` is blocked even if `perf` were installed; operators need `sudo sysctl kernel.perf_event_paranoid=-1` (or `1`/`2` per site policy) for the profiling session, or run as root in the lab VM. |
| `cargo flamegraph` | Installed (`flamegraph` crate → `cargo-flamegraph`). Invoked from repo root: `cargo flamegraph -p mhdos-rs --release -- l7 …`. **Fails here** with `could not spawn perf` (binary missing). With `perf` available, prefer `CARGO_PROFILE_RELEASE_DEBUG=true` or `[profile.release] debug = true` for readable stacks in release builds. |
| GNU `time -v` | Not present on this image (`/usr/bin/time` missing); use `ps`/`pidstat`/`getrusage`-style tooling elsewhere for user/system CPU split. |

### Automation host re-check (2026-04-12)

| Check | Result |
|-------|--------|
| `perf` in `PATH` | No (`perf not found`; install distro `linux-perf` / kernel-matched package). |
| `kernel.perf_event_paranoid` | `3` — user-space `perf record` remains blocked until relaxed for the session (see table above). |

**Phase 3 closure (workspace automation):** A real **CPU stack** flamegraph is still an **operator follow-up** on a host where `perf` works and policy allows sampling. The **2026-04-08** RPS/latency matrix plus **strace** syscall proxy above already satisfy the **Epic E** decision to defer `reqwest`→`hyper` until stacks show client TLS/HTTP dominance. **Throughput tuning:** no further pool changes beyond the existing `pool_max_idle_per_host_for_workers` heuristic without stack evidence. **Before/after hyper comparison:** **N/A** until profiling warrants a client rewrite.

### Coarse proxy: `strace -c` during load (syscall time only)

**SUT:** `python3 -m http.server` on `127.0.0.1:8080` (HTTP) and `openssl s_server -accept 8443` (HTTPS, self-signed). **Client:** `./target/release/mhdos-rs l7`, `--workers 80`, `--duration-secs 8`, high `--rps-cap`, `--no-preflight`, `--allow-private-targets`; HTTPS run adds `--insecure-tls true`. **Caveat:** `strace` slows the process and attributes **wall time inside syscalls**; it does **not** attribute **userspace** rustls/h2 CPU (the decisive signal for Epic E still needs `perf`/DWARF or similar).

| Run | Top syscall time shares (from `strace -c` totals) | Interpretation |
|-----|---------------------------------------------------|----------------|
| HTTP → :8080 | `futex` ~77%, `epoll_wait` ~6%, socket setup + `recvfrom`/`writev` each ~1% | Typical Tokio pattern: most **attributed** time is thread parking and reactor waits (`futex`, `epoll_wait`), not a kernel-side “crypto or copy” hotspot. |
| HTTPS → :8443 | `futex` ~80%, `epoll_wait` ~7%, `getrandom` ~1.3% (vs ~0% on HTTP) | TLS adds visible **entropy** syscalls; share remains small vs scheduler/reactor. Still no userspace stack proof of rustls-bound CPU. |

**Epic E decision (with current evidence):** Do **not** prioritize migrating off reqwest or deep pool tuning for throughput until **`perf`/`cargo flamegraph` on Linux** shows **top frames** in rustls / h2 / reqwest request path while the client CPU is **saturated** against a **fast, multi-worker SUT** (so tails are not dominated by a single-threaded `http.server`-style queue). Until then, observed **p95/p99 inflation** on the documented matrix continues to match **SUT queuing**, consistent with earlier matrix notes.

### Operator recipe (when `perf` is allowed)

1. Install `linux-perf` (match kernel if your distro splits packages).
2. Relax `perf_event_paranoid` for the session if needed.
3. From repo root:  
   `CARGO_PROFILE_RELEASE_DEBUG=true cargo flamegraph -p mhdos-rs --release -- l7 --url https://… --workers … --duration-secs … --allow-private-targets`  
   (or `perf record -F 99 -g -- ./target/release/mhdos-rs …` on a prebuilt binary with debug symbols).
4. Look for **self** time in `rustls`, `ring`, `h2`, `reqwest`, `hyper` — if absent or dwarfed by `epoll_wait`/`futex` idle and the SUT is fast, **Epic E client rewrite stays deferred**.

## Current observations

- **Linux lab (2026-04-08):** Warmup stays sub-millisecond at p50 with modest tails. Steady and spike show **large p95/p99** versus p50 on this SUT—consistent with a single-threaded `http.server` queue behind high concurrency, not TLS or DNS failure. Spike recorded **141 errors** (timeouts/connection failures under overload); warmup and steady reported **0** errors, all `200`.
- **Historical placeholder / other SUTs:** Earlier template rows assumed a faster backend; treat them as non-authoritative compared to the measured table above.

## Controlled sweep (2026-04-08, historical Windows host)

The table below was recorded on a **former Windows lab host** (PowerShell metrics, `mhdos-rs.exe`). Linux-normalized command lines are documented above; `docs/perf-runs/*-stderr.log` headers note the original platform.

Command pattern used (per scenario), Linux equivalent:

- `export LAB_HTTP_HAMMER_AUTHORIZED=1`
- `cargo run --release -- l7 --url https://example.com --workers <N> --duration-secs <S> --rps-cap <R> --summary-json --interval-json --no-preflight`

Host metrics template on Linux (sample once per second during each run):

- CPU: `mpstat 1 1` (all-CPU busy %) or `top`/`pidstat` scoped to the load process
- Socket pressure proxy: `ss -tan state established | wc -l`

### Measured matrix (Windows-origin data)

| Scenario | Workers | RPS cap | Duration(s) | total_requests | total_errors | p50/p95/p99 | avg CPU % | max CPU % | avg established TCP | max established TCP |
|----------|---------|---------|-------------|----------------|--------------|-------------|-----------|-----------|---------------------|---------------------|
| warmup   | 20      | 200     | 12          | 0              | 2,072        | n/a         | 19.11     | 30.19     | 34.35               | 44                  |
| steady   | 80      | 1000    | 15          | 0              | 12,382       | n/a         | 25.68     | 30.54     | 35.33               | 43                  |
| spike    | 200     | 3000    | 15          | 0              | 15,564       | n/a         | 29.32     | 29.88     | 76.00               | 81                  |

Artifacts:

- `docs/perf-runs/warmup-stdout.log`
- `docs/perf-runs/steady-stdout.log`
- `docs/perf-runs/spike-stdout.log`
- `docs/perf-runs/sweep-metrics.jsonl`

### Bottleneck analysis

- Tail-latency inflection could not be computed in this sweep because there were no successful requests (`total_requests=0`) in all scenarios.
- Error rate scales sharply with worker/RPS increases, while CPU remains below saturation (~30% max), which indicates the dominant bottleneck is upstream connectivity/handshake failure rather than local compute saturation.
- Established TCP socket counts rise materially in `spike`, showing higher connection churn/pressure even without successful request completions.
- Next pass should use a known-good in-lab endpoint (or local reference service) on Linux and repeat the same matrix to recover valid p50/p95/p99 inflection points; keep CPU/socket sampling unchanged for comparability.

## Linux lab matrix (row-level audit)

Same run as the measured table above; one row per `[[scenario]]` JSON summary (`latency_*_ms` columns, milliseconds).

| Date       | Scenario | Workers | RPS cap | Duration(s) | total_requests | total_errors | p50 | p95  | p99  | Notes |
|------------|----------|---------|---------|-------------|----------------|--------------|-----|------|------|-------|
| 2026-04-08 | warmup   | 20      | 200     | 20          | 3,732          | 0            | 1   | 7    | 13   | `allow_private_targets`; preflight on |
| 2026-04-08 | steady   | 80      | 1000    | 60          | 16,157         | 0            | 58  | 1089 | 2124 | `no_preflight`; SUT throughput bound |
| 2026-04-08 | spike    | 240     | 4000    | 30          | 8,138          | 141          | 59  | 1286 | 3318 | overload errors; see `statuses` in jsonl |

Single-scenario equivalent (e.g. steady only) without a job file:

```bash
export LAB_HTTP_HAMMER_AUTHORIZED=1
cd mhdos-rs && cargo run -p mhdos-rs --release -- l7 \
  --url http://127.0.0.1:8080/ \
  --workers 80 --duration-secs 60 --rps-cap 1000 \
  --summary-json --no-preflight --allow-private-targets
```
