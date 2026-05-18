# Documentation index

Authorized **lab-only** load testing. Two binaries: **`mhdos-rs`** (full L7/L4/tools/job) and **`lab-http-hammer`** (minimal HTTP hammer at the repo root).

Ansible/Compose lab stack variables use the `ar500_*` prefix historically; that is an internal lab codename, not a separate product.

## Start here

| Doc | Use |
|-----|-----|
| [../README.md](../README.md) | Build, safety, minimal `lab-http-hammer` example |
| [../INFO.md](../INFO.md) | **CLI reference** — flags, env, TOML keys, L7 methods |
| [../mhdos-rs/README.md](../mhdos-rs/README.md) | `mhdos-rs` behavior, profiles, preflight vs load |

## Planning and safety

| Doc | Use |
|-----|-----|
| [MDP.md](MDP.md) | Charter, non-goals, technical approach |
| [EPICS.md](EPICS.md) | Epics and story status |
| [PHASES.md](PHASES.md) | **Canonical** phased roadmap (workspace) |
| [PERF.md](PERF.md) | Profiling, lab throughput matrix, Epic E notes |
| [TASKS.md](TASKS.md) | Backlog / alignment checklist |

## mhdos-rs–specific

| Doc | Use |
|-----|-----|
| [mhdos-rust/PDR.md](mhdos-rust/PDR.md) | Product requirements, TLS/observability |
| [mhdos-rust/EPICS.md](mhdos-rust/EPICS.md) | Detailed mhdos-rs epics |
| [mhdos-rust/PHASES.md](mhdos-rust/PHASES.md) | Short pointer to workspace PHASES + local gates |
| [mhdos-rust/HIGH-RISK-FEATURES.md](mhdos-rust/HIGH-RISK-FEATURES.md) | Gated / dangerous capabilities |
| [mhdos-rust/PARITY-MATRIX.md](mhdos-rust/PARITY-MATRIX.md) | Historical parity vs legacy Python tool |

## Infra

| Path | Use |
|------|-----|
| [../infra/README.md](../infra/README.md) | Ansible / lab infra (if present) |
| [../Makefile](../Makefile) | `make check`, `make build-release`, IaC targets |
