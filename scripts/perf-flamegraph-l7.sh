#!/usr/bin/env bash
# L7 load client profiling: requires linux-perf + cargo-flamegraph (see docs/PERF.md).
# Usage: ./scripts/perf-flamegraph-l7.sh [extra mhdos-rs l7 args...]
# Example:
#   ./scripts/perf-flamegraph-l7.sh --url http://127.0.0.1:8080/ --workers 80 \
#     --duration-secs 30 --rps-cap 1000 --no-preflight --allow-private-targets
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! cargo flamegraph --help >/dev/null 2>&1; then
  echo "Install: cargo install flamegraph (adds the flamegraph cargo subcommand)" >&2
  exit 1
fi

auth="${LAB_HTTP_HAMMER_AUTHORIZED-}"
if [[ -n "$auth" ]]; then
  a="${auth,,}"
  if [[ "$a" == "0" || "$a" == "false" || "$a" == "no" || "$a" == "off" ]]; then
    echo "LAB_HTTP_HAMMER_AUTHORIZED is set to a denying value; unset it or use a truthy value." >&2
    exit 1
  fi
fi

# release-perf: inherits release + debug symbols for symbolized stacks (workspace Cargo.toml).
exec cargo flamegraph --profile release-perf -p mhdos-rs -- l7 "$@"
