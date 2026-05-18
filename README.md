# lab-http-hammer

Authorized **lab-only** HTTP load generator written in Rust. Use it to validate capacity, latency SLOs, and failure behavior on systems **you own or have explicit permission to test**. It is **not** designed or documented for denial-of-service against third parties.

**Supported platform:** Linux only (e.g. Kali, Ubuntu). The crate fails to compile on other operating systems by design.

This README describes the **`lab-http-hammer`** binary only. The workspace also builds **`mhdos-rs`** (see [`mhdos-rs/README.md`](mhdos-rs/README.md)) with a richer CLI and **different safety ceilings** (4096 workers, 3600 s duration vs 256 / 300 s here).

## Safety

| Control | Behavior |
|---------|----------|
| `LAB_HTTP_HAMMER_AUTHORIZED` | **Default allow** when unset; set to `0` / `false` / `no` / `off` to refuse runs. Hidden `--i-am-authorized-no-env` skips the check entirely |
| `--allowlist` | If set, any target host must match a line in the file (hostname, suffix, or literal IP) |
| Built-in limits | Max concurrency 256, max duration 300 s (see `src/lib.rs` constants) |

## Build

```bash
git clone <your-repo-url>
cd lab-http-hammer   # or your checkout directory
cargo build --release
```

Binary: `target/release/lab-http-hammer`.

## Example

`targets.txt`:

```text
# RFC1918 or lab DNS names only
https://bench.internal/
https://10.0.0.5/health
```

Copy [allowlist.example.txt](allowlist.example.txt) to `allowlist.txt` (gitignored):

```text
bench.internal
10.0.0.5
```

```bash
./target/release/lab-http-hammer targets.txt --allowlist allowlist.txt
# Defaults: 256 workers, 120 s, 5 s timeout, no RPS cap, preflight on.
# Optional env: LAB_HTTP_HAMMER_CONCURRENCY, _DURATION_SECS, _RPS, _TIMEOUT_MS
```

For the full CLI (`mhdos-rs`), see [mhdos-rs/README.md](mhdos-rs/README.md) and [INFO.md](INFO.md).

## Documentation

| Document | Content |
|----------|---------|
| [docs/README.md](docs/README.md) | **Index** of all docs |
| [INFO.md](INFO.md) | Full CLI reference: `mhdos-rs` / `lab-http-hammer` options, L7 methods, tools, L4/amp |
| [docs/MDP.md](docs/MDP.md) | Master development plan, non-goals, risks |
| [docs/EPICS.md](docs/EPICS.md) | Epics and stories |
| [docs/PHASES.md](docs/PHASES.md) | Phased delivery roadmap |

## Complexity / performance

Workers are **I/O bound**; throughput scales with concurrency until CPU (TLS/crypto), connection limits, or the server becomes the bottleneck. Release builds use LTO for a faster single binary at the cost of compile time.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. See [SECURITY.md](SECURITY.md) for responsible use and vulnerability reporting.
