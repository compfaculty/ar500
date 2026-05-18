# E02 — Proxy pipeline

## Phase 1 (done)

- Line-oriented proxy file (`#` comments, blank lines skipped).
- Schemes: `http://`, `socks5://`, or bare `host:port` (interpreted as HTTP proxy).
- One `reqwest::Client` per unique proxy entry; workers round-robin across clients.

## Phase 2 (done)

- Download providers from config URLs (`config.example.toml`, CLI `--proxy-config`).
- On-disk cache under `[proxy_fetch].cache_dir` with `max_cache_age_secs`.
- Optional live check (`[proxy_check]`: HEAD/GET through each proxy, timeout + `concurrency` via `buffer_unordered`).
- Merge with `--proxy-file`: combined list, best-effort line parse; file-only remains strict.

## Key files

- `mhdos-rs/src/proxy/pool.rs`, `mhdos-rs/src/proxy/providers.rs`
- `mhdos-rs/src/main.rs` (`--proxy-file`, `--proxy-config`)
