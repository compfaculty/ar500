# High-risk feature gates (raw sockets, amplification, challenge bypass)

High-risk paths stay **off default features** until lab scope (PDR / allowlists) and fixtures exist. Implemented gates:

1. Lab scope and targets are fixed (PDR / allowlists) — operator responsibility.
2. Regression fixtures — unit tests for packet builders; live raw tests need `CAP_NET_RAW`.
3. Optional Cargo features + env where noted document explicit operator intent.

## Gates (implemented)

| Area | Risk | Gate |
|------|------|----------------|
| Raw IPv4 TCP SYN (`SOCK_RAW`, `IP_HDRINCL`) | Kernel capability | Cargo `raw-l4` + Linux only + `l4 syn` subcommand + `LAB_HTTP_HAMMER_AUTHORIZED=1` + target scope |
| DNS-shaped UDP to a reflector list | Misuse against third parties | Cargo `amplification` + `amp dns` + `LAB_HTTP_HAMMER_AUTHORIZED=1` + `LAB_MHDOS_AMPLIFICATION_AUTHORIZED=1` + reflector file |
| Raw IPv4 UDP DNS-shaped with forged source | Reflection / third-party abuse | Cargo `amplification-spoof` + `amp dns-spoof` + `LAB_HTTP_HAMMER_AUTHORIZED=1` + `LAB_MHDOS_AMPLIFICATION_AUTHORIZED=1` + `LAB_MHDOS_SPOOF_REFLECTION_AUTHORIZED=1` + `--spoof-src` |
| BYPASS / DGB / CFB / BOMB | Cookie flows, external tools | Cargo `challenge-bypass` + `LAB_MHDOS_CHALLENGE_BYPASS_AUTHORIZED=1`; CFB optional `--cfb-helper` |
| KILLER (bounded fan-out) | Client resource exhaustion | Same as above + `LAB_MHDOS_KILLER_AUTHORIZED=1` + `--killer-fanout` (1–256) |

## Default crate features

- `l4` (default): **non-raw** Tokio TCP/UDP (`mhdos-rs l4 tcp|udp`) including named presets.
- `raw-l4`, `amplification`, `amplification-spoof`, and `challenge-bypass` are **not** default; build with `cargo build -p mhdos-rs --features raw-l4` (etc.) or `--all-features` for CI matrices.

See [PARITY-MATRIX.md](PARITY-MATRIX.md) and [epics/E04-l4-raw-linux.md](epics/E04-l4-raw-linux.md), [epics/E06-cloud-bypass.md](epics/E06-cloud-bypass.md).

Unrelated to abuse gates: client **performance** / **reqwest vs hyper** is scoped under workspace [Epic E](../EPICS.md) and [PERF.md](../PERF.md) (profiling on authorized lab targets only).

## L7 operator semantics (not abuse gates)

For **preflight vs sustained load** and **response body draining** during real runs, see the [mhdos-rs README](../../mhdos-rs/README.md) (sections *Preflight vs sustained load* and *Response body draining*). Preflight is a GET reachability probe only; JSON summaries and histograms describe the load phase.

## Optional lab polish (Epic E)

**Prometheus text export** and a **fixed-size upload body** generator are **not** implemented in this crate. Add them only if a concrete lab workflow needs them; otherwise track under workspace [Epic E](../EPICS.md) and [PERF.md](../PERF.md).
