# E05 — Tools console

## Legacy behavior

Interactive `TOOLS` mode: DSTAT, PING, INFO, DNS, etc.

## Rust direction

Prefer **subcommands** over a REPL (testable, scriptable), e.g. `mhdos-rs tools dstat`.

## Dependencies

- Linux interface stats via `/proc/net/dev` (implemented in `tools dstat`).

## Status

Partially complete: subcommands exist; `dstat` reads `/proc/net/dev`.
