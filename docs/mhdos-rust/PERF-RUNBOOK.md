# mhdos-rs performance runbook (lab)

Use this to close the **partial** “client CPU / profiling” row in [PARITY-MATRIX.md](PARITY-MATRIX.md): profiling is **operator-run** on an authorized host, not a CI assertion.

## Preconditions

- Linux client (same as crate target).
- `LAB_HTTP_HAMMER_AUTHORIZED=1` for `l7` / `job` runs.
- A stable in-lab HTTP(S) endpoint (local stub or lab API); see [../PERF.md](../PERF.md) for why external or dead URLs produce useless percentiles.

## Steps

1. Build with debug symbols: `cargo build --profile release-perf -p mhdos-rs` from the workspace root ([`Cargo.toml`](../../Cargo.toml) defines `release-perf`).
2. Run a fixed scenario (e.g. `mhdos-rs/runtime.job.example.toml`) and capture JSON summaries under `docs/perf-runs/` if you keep regression notes there.
3. Record stacks: `perf record -g --pid $(pidof mhdos-rs)` during load, then `perf report`; or use [`scripts/perf-flamegraph-l7.sh`](../../scripts/perf-flamegraph-l7.sh) with your `l7` arguments.
4. Only if **reqwest/TLS/HTTP** dominates CPU, open a workspace Epic E change (hyper migration, pool tuning) with the flamegraph attached.

## CI

Workspace [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs `cargo test --workspace`; L7 smoke coverage includes [`mhdos-rs/tests/l7_integration.rs`](../../mhdos-rs/tests/l7_integration.rs).
