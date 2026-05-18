# E03 — CLI and config parity

## Current (`mhdos-rs`)

Subcommand: `l7` with long flags (`--url`, `--method`, `--workers`, `--duration-secs`, `--rpc`, …).

## Historical Python (reference only)

Layer 7:

```text
python3 start.py <METHOD> <url> <socks_type> <threads> <proxylist> <rpc> <duration> [debug]
```

Rough mapping:

| Python | Rust |
|--------|------|
| `threads` | `--workers` |
| `duration` | `--duration-secs` |
| `rpc` | `--rpc` |
| Proxy file under `files/proxies/` | `--proxy-file` (any path) |
| SOCKS type / provider download | Phase 2 (E02) |

Full method parity is **not** claimed in Phase 1.
