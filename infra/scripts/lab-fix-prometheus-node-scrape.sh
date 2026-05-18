#!/usr/bin/env bash
# Run on the lab host (with Docker). Sets Prometheus "node" job scrape to
# node_exporter:9100 (Compose service on the lab bridge) and POSTs /-/reload.
# Usage: ./lab-fix-prometheus-node-scrape.sh [/opt/ar500-lab/compose]
set -euo pipefail

COMPOSE_DIR="${1:-/opt/ar500-lab/compose}"
cd "$COMPOSE_DIR"

CID="$(docker compose --profile observe ps -q prometheus)"
test -n "$CID"

python3 << 'PY'
import pathlib, re

path = pathlib.Path("prometheus/prometheus.yml")
text = path.read_text()
pattern = r"(^  - job_name:\s*node\s*\n    static_configs:\s*\n)\s*-\s*targets:\s*\[[^\]]+\]"
repl = r'\1      - targets: ["node_exporter:9100"]'
new, n = re.subn(pattern, repl, text, count=1, flags=re.MULTILINE)
if n != 1:
    raise SystemExit(f"could not patch node job in {path} (matches={n})")
path.write_text(new)
print(f"node job -> node_exporter:9100 ({path})")
PY

# shellcheck source=/dev/null
set +u
if [[ -f .env ]] && grep -q '^AR500_PROMETHEUS_PORT=' .env; then
  # shellcheck disable=SC1091
  AR500_PROMETHEUS_PORT="$(grep '^AR500_PROMETHEUS_PORT=' .env | cut -d= -f2-)"
fi
set -u
PORT="${AR500_PROMETHEUS_PORT:-19090}"
curl -sS -X POST "http://127.0.0.1:${PORT}/-/reload"
echo "Prometheus reload OK (port ${PORT})."
