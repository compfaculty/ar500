# FastNetMon vs mhdos-rs — defensive lab mapping

**Scope:** Use this note to **calibrate and validate** DDoS sensors (e.g. [FastNetMon Community Edition](https://github.com/pavel-odintsov/fastnetmon)) against **authorized** load from mhdos-rs. Only test systems you own or have explicit permission to stress. See [MDP.md](../MDP.md) and [HIGH-RISK-FEATURES.md](HIGH-RISK-FEATURES.md).

FastNetMon is a **packet/flow sensor** (sFlow, NetFlow, IPFIX, mirror capture). mhdos-rs is an **L7/L4 load generator**. It does not speak flow protocols to the sensor; correlation requires your lab to place traffic where FastNetMon actually sees it (SPAN/tap, host capture, or exporters feeding the collector).

---

## What FastNetMon thresholds compare against

Community Edition logic (upstream `fastnetmon_logic.cpp`, `abstract_subnet_counters.hpp`, `speed_counters.cpp`) reduces to:

1. **Per-key counters** (per internal IP / host, scoped to configured networks) for **in** and **out**: total bytes/packets, TCP/UDP/ICMP, fragments, TCP SYN, optional flow counts.
2. **Instant rate** each tick: accumulated counters over the last `speed_calculation_delay` seconds (config key `speed_calculation_delay`, default **1** s), then counters are zeroed for the next window.
3. **Smoothed rate** used for ban decisions: exponential moving average (EMA) of that instant rate, with time constant `average_calculation_time` (config key `average_calculation_time`, default **15**).

EMA recurrence (same as the comment in `abstract_subnet_counters.hpp`):

\[
\alpha = e^{-\Delta t / \tau}
\]

where \(\Delta t =\) `speed_calculation_delay`, \(\tau =\) `average_calculation_time`. For each metric (e.g. in PPS):

\[
S_k = x_k + \alpha\,(S_{k-1} - x_k) = \alpha S_{k-1} + (1-\alpha)\,x_k
\]

With defaults \(\Delta t = 1\), \(\tau = 15\): \(\alpha = e^{-1/15} \approx 0.9355\); the new window’s instant rate gets weight \(1-\alpha \approx 0.0645\).

**Implication:** A **1–2 s burst** may **not** push the **smoothed** value above `threshold_pps` / `threshold_mbps` as much as the raw last-second spike suggests. **Sustained** load for **several times \(\tau\)** (on the order of **tens of seconds** with default \(\tau=15\)) is what aligns client effort with “what the sensor acts on.” Short bursts are still useful as **negative tests** (tuning sensitivity vs false negatives).

---

## Ban / “attack” semantics (high level)

`we_should_ban_this_entity` combines **independently enabled** checks:

- Total **PPS**, **Mbps**, **flows/s**
- Per-protocol **TCP / UDP / ICMP** PPS and Mbps

For PPS and Mbps helpers, the condition is **either direction**:

- `in_rate > threshold` **or** `out_rate > threshold`

So asymmetric traffic (heavy egress from the victim in mirror terms, or heavy ingress) still trips the same threshold. Host groups map subnets to different threshold sets.

“Attack protocol” labeling picks the **largest packet-rate** contributor among TCP, UDP, and ICMP for the attack direction — not HTTP method or URL.

---

## Mapping to mhdos-rs

| FastNetMon knob / behavior | mhdos-rs lever |
|----------------------------|----------------|
| Sustained PPS / bandwidth | `l7` with `--workers`, `--rpc`, optional `--rps-cap`; or `l4 tcp` / `l4 udp` presets |
| Per-protocol stress (TCP vs UDP) | Prefer `l4 tcp` vs `l4 udp` (and parity matrix raw SYN path) over generic L7 if you need cleaner protocol attribution on the wire |
| Flows/s thresholds | FastNetMon **new flow** rate ≠ HTTP RPS with **keep-alive**; many short TCP connects (`l4 tcp`) raise flow churn more than a pooled `GET` loop |
| Phased ramps | `mhdos-rs job --file …` with multiple `[[scenario]]` blocks; see [runtime.job.fnm-lab.example.toml](../../mhdos-rs/runtime.job.fnm-lab.example.toml) |
| Per-second client view | `--interval-json` (1 s samples: `pps`, `bps`); optional EMA overlay: [fnm_ema_from_interval_json.py](../../scripts/fnm-lab-ema/fnm_ema_from_interval_json.py) |

mhdos-rs **interval PPS** counts **application-level requests sent** in the window, not mirror IP packets. Use it as a **rough** correlate only; ground truth for the sensor is its own exports / logs.

---

## Example phase plan (lab)

1. **Baseline:** Low `rps_cap` and duration ≥ `speed_calculation_delay` so the sensor’s first windows stabilize.
2. **Plateau:** Raise load for **duration ≥ 2–3 × `average_calculation_time`** so EMA approaches the plateau (defaults: ~30–45 s minimum for a meaningful read).
3. **Optional spike:** Short high burst to observe **lag** between instant traffic and smoothed decision metrics.

Tune FastNetMon `threshold_pps`, `threshold_mbps`, `threshold_flows`, and the smoothing keys to match your lab’s expected “time to detect” vs false-positive budget.

---

## Upstream reference

Full source and packaging: [github.com/pavel-odintsov/fastnetmon](https://github.com/pavel-odintsov/fastnetmon). This repository no longer vendors that tree; clone or submodule it if you need to build or grep the sensor locally.
