# AR500 lab load-test runbook

Correlates **mhdos-rs** / **lab-http-hammer** runs with signals on the **target** deployed via [infra/README.md](README.md).

## Preconditions

- Target stack applied (`lab_web` + `lab_observe`); note `ar500_lab_http_port` (default **18080**).
- Attacker host: workspace built per [docs/mhdos-rust/PERF-RUNBOOK.md](../docs/mhdos-rust/PERF-RUNBOOK.md) where relevant; `LAB_HTTP_HAMMER_AUTHORIZED=1` when required.
- Targets and modes comply with [docs/mhdos-rust/HIGH-RISK-FEATURES.md](../docs/mhdos-rust/HIGH-RISK-FEATURES.md).

## Baseline

1. From a **third** client or the target loopback, confirm the HTTP target responds (e.g. `curl -sS http://<target>:18080/`).
2. Open Grafana → **Dashboards** → open **AR500 Lab — mhdos-rs target impact** (pre-provisioned). In **Explore**, confirm `up` for `node`, `cadvisor`, `prometheus`, and **`nginx`** (requires `lab_web`; if `up==0`, apply `--tags always,lab_web` and wait one scrape interval).

### If host / `node_*` panels are empty but cAdvisor and nginx work

By default Prometheus scrapes **`node_exporter:9100`** on the **Compose bridge** (the `node_exporter` service uses host `/proc`, `/sys`, and `/` bind-mounts so `node_*` still describe the **bare metal**). Traffic does not need to hit **host TCP 9100**, so strict host firewalls are less of a problem than with a host-network exporter.

**Checks on the target:** In a **browser**, open `http://127.0.0.1:19090/targets` (Prometheus 2.50+ serves a React UI — **`curl` on `/targets` only returns HTML**). From the shell: `curl -sS http://127.0.0.1:19090/api/v1/targets | jq '.data.activeTargets[] | {job: .labels.job, health, scrapeUrl}'` — job **`node`** should be **`up`**. Quick path test: `docker compose --profile observe exec prometheus wget -qO- http://node_exporter:9100/metrics | head`. If you override `ar500_prometheus_node_exporter_target` to scrape the host (e.g. `172.18.0.1:9100`), **host INPUT** must allow **TCP 9100** from the Docker bridge. After config changes, `curl -X POST http://127.0.0.1:19090/-/reload` or [infra/scripts/lab-fix-prometheus-node-scrape.sh](scripts/lab-fix-prometheus-node-scrape.sh).

## Mode matrix (examples)

Record one row per run: timestamp, mode, CLI args, approximate rate, and link/path to `--summary-json` output.

| Area | Example command shape | Target endpoint | What to watch |
|------|----------------------|-----------------|---------------|
| L7 GET | `mhdos-rs l7 … --url http://<target>:18080/` | `/` | **Grafana:** nginx `rate(nginx_http_requests_total)`, active connections; cAdvisor CPU/net for compose services; node NIC + softirq + `Tcp_CurrEstab` |
| L7 POST | `mhdos-rs l7 … --method POST …` | `/` or `/api/` | Same + compare client JSON BPS to **node_network_** / container network panels |
| L7 SLOW | slowloris-style flags per README | `/` | **TCP TW / alloc**, `CurrEstab`, sockets used, file descriptors; cAdvisor memory for `lab_nginx`; nginx active connections flat or elevated |
| L4 TCP | `mhdos-rs l4 tcp …` (authorized lab only) | chosen port | SYN backlog, `ss -s`, dropped counters — **only** against a dedicated lab listener, not arbitrary hosts |
| L4 UDP | `mhdos-rs l4 udp …` | chosen port | Packet drops, `node_netstat_Udp_*` |

Adjust flags to your crate version; see [mhdos-rs README](../../mhdos-rs/README.md).

## Ramp procedure

1. **Preflight**: lowest concurrency / rate; confirm target and client both healthy.
2. **Step up**: double rate or threads in fixed steps; hold each step **2–5 minutes** unless testing burst behavior.
3. **Stop**: return to idle; verify target recovers (memory, sockets, error rate).

## Preinstalled Grafana dashboards (target IP = inventory `ansible_host`, e.g. lab VM)

| Dashboard | UID | Use when |
|-----------|-----|----------|
| **AR500 Lab — mhdos-rs target impact** | `ar500-mhdos-lab-target` | Primary: **starts with “Host reaction”** (CPU gauge, load, memory %, root FS %, CPU-by-mode, RAM breakdown, disk I/O), then L7/nginx, victim containers, NIC/TCP detail, scrape health. |
| **Node Exporter Full (lab)** | `ar500-node-exporter-full` | Extra host drill-down (full 1860-style `node_*` coverage: disk, net, in-depth CPU, etc.). |

## How mhdos-rs stress maps to metrics (what moves on the target)

| mhdos-rs / lab effect | Prometheus / Grafana signal |
|------------------------|-----------------------------|
| High request rate (GET/POST/PPS, full body drain) | `nginx_http_requests_total` rate, `nginx_http_connections{state="active"}`; cAdvisor network RX/TX on `lab_nginx` / `lab_app` (`container_label_com_docker_compose_service`). |
| TLS + many handshakes (HTTPS profiles) | Host **softirq** + NIC BPS; CPU non-idle; (TLS not terminated on nginx in default lab stack — add HTTPS in front if you test TLS on-target). |
| SLOW / many concurrent connections | `node_sockstat_TCP_tw`, `Tcp_CurrEstab`, `TCP_alloc`, `node_sockstat_sockets_used`, `node_filefd_allocated`; nginx **active** connections. |
| Large responses / bandwidth | Physical NIC panels (exclude veth/docker in dashboard regex); container network rates; compare to client `--summary-json` BPS. |
| CPU saturation on victim | cAdvisor CPU for `lab_nginx` / `lab_app`; host CPU % non-idle + load1. |
| Memory pressure | `node_memory_MemAvailable_bytes`; cAdvisor working set for victim containers. |
| L4 floods (authorized lab only) | Often shows in **NIC drops/errors**, softirq, socket/TCP stats; add a dedicated listener in Compose if you need container-level L4 attribution. |

**Note:** cAdvisor panels filter on Docker Compose label `container_label_com_docker_compose_service=~"lab_nginx|lab_app"`. If your Compose project renames services, adjust the dashboard JSON or queries in Grafana.

## Client-side artifacts

- Use **`--summary-json`** on `mhdos-rs` where supported; store under a dated directory on the attacker host.
- For client CPU investigations, follow [docs/mhdos-rust/PERF-RUNBOOK.md](../docs/mhdos-rust/PERF-RUNBOOK.md).

## TLS (optional)

Default lab nginx is **HTTP** on `ar500_lab_http_port`. For HTTPS testing against a real cert, extend the stack or use a reverse proxy; document `--insecure-tls` only for lab CAs per PDR.
