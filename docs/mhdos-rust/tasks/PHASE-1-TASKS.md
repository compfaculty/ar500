# Phase 1 — task checklist

- [x] Crate scaffold (`Cargo.toml`, `src/` layout, `assets/`)
- [x] L7 methods: GET, POST, HEAD, PPS, NULL, SLOW (HTTP + HTTPS degraded)
- [x] Tokio worker pool + `rpc` burst size
- [x] `FloodStats` + interval logging
- [x] Proxy file → per-proxy `reqwest::Client` pool
- [x] Ctrl+C stops workers
- [x] Embedded default UA / referer lists
- [x] `cargo clippy -- -D warnings`
- [x] Unit tests for `human_bytes` / `human_count`
- [x] Optional: integration test with local `hyper` stub server
- [ ] Optional: GitHub Actions / CI job
