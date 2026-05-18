# Epics index — mhdos-rust

| ID | File | Summary |
|----|------|---------|
| E01 | [epics/E01-l7-core.md](epics/E01-l7-core.md) | L7 engine, method registry, tokio workers, stats |
| E02 | [epics/E02-proxy-pipeline.md](epics/E02-proxy-pipeline.md) | Proxy file load, HTTP/SOCKS clients, future checker |
| E03 | [epics/E03-cli-config-parity.md](epics/E03-cli-config-parity.md) | `clap` CLI, historical Python argv mapping |
| E04 | [epics/E04-l4-raw-linux.md](epics/E04-l4-raw-linux.md) | Layer 4 + raw sockets (deferred; Linux) |
| E05 | [epics/E05-tools-console.md](epics/E05-tools-console.md) | Tools / DSTAT-style commands |
| E06 | [epics/E06-cloud-bypass.md](epics/E06-cloud-bypass.md) | Cloud-style challenge bypass (research) |

See [PHASES.md](PHASES.md) for sequencing.

Tracking: [PARITY-MATRIX.md](PARITY-MATRIX.md) (method/tool coverage), [HIGH-RISK-FEATURES.md](HIGH-RISK-FEATURES.md) (raw / amplification / bypass gates).

**Client performance / Epic E (workspace):** [`../PERF.md`](../PERF.md) and [`../EPICS.md`](../EPICS.md) (Epic E). Profiling with `perf` / `cargo flamegraph` on the load client; **hyper** migration only if stacks show TLS/HTTP client CPU as the bottleneck.
