# E06 — Cloud / challenge bypass

## Context

Legacy Python used `cloudscraper` and related flows for some L7 methods. There is **no** drop-in Rust equivalent.

## Options (research)

- TLS/JA3 fingerprint tuning, cookie jars, scripted challenge solvers — all fragile and site-specific.

## Default

Rust implements BYPASS/DGB/CFB/BOMB/KILLER behind Cargo `challenge-bypass` and env acks (`LAB_MHDOS_CHALLENGE_BYPASS_AUTHORIZED`, `LAB_MHDOS_KILLER_AUTHORIZED`). CFB is best-effort + optional helper binary (see `l7_bypass` module); it is **not** a `cloudscraper` equivalent.
