#!/usr/bin/env python3
"""
Apply FastNetMon Community–style EMA smoothing to mhdos-rs per-second interval JSON.

Each input line must be a JSON object with numeric fields "pps" and "bps" (as emitted
when mhdos-rs runs with --interval-json). Other keys are passed through.

EMA matches abstract_subnet_counters.hpp::recalculate_speed with
  alpha = exp(-dt / tau)
  S_k = x_k + alpha * (S_{k-1} - x_k)

Defaults: dt=1, tau=15 (FastNetMon defaults speed_calculation_delay=1, average_calculation_time=15).

Setup (uv + venv in this directory):
  cd scripts/fnm-lab-ema && uv venv && uv run python fnm_ema_from_interval_json.py < intervals.jsonl

Complexity: O(n) over lines; constant memory.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, TextIO


def ema_step(prev: float, instant: float, alpha: float) -> float:
    return instant + alpha * (prev - instant)


def run(
    inp: TextIO,
    out: TextIO,
    dt: float,
    tau: float,
) -> None:
    if dt <= 0 or tau <= 0:
        raise ValueError("dt and tau must be positive")
    alpha = math.exp(-dt / tau)
    ema_pps = 0.0
    ema_bps = 0.0

    for line_no, line in enumerate(inp, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError as e:
            print(f"fnm_ema: skip line {line_no}: {e}", file=sys.stderr)
            continue

        if "pps" not in row or "bps" not in row:
            print(f"fnm_ema: skip line {line_no}: missing pps or bps", file=sys.stderr)
            continue

        pps = float(row["pps"])
        bps = float(row["bps"])
        ema_pps = ema_step(ema_pps, pps, alpha)
        ema_bps = ema_step(ema_bps, bps, alpha)

        row["pps_ema"] = int(ema_pps)
        row["bps_ema"] = int(ema_bps)
        row["fnm_ema_alpha"] = alpha
        row["fnm_ema_dt"] = dt
        row["fnm_ema_tau"] = tau
        out.write(json.dumps(row, separators=(",", ":")) + "\n")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument(
        "--dt",
        type=float,
        default=1.0,
        help="Seconds per sample window (FastNetMon speed_calculation_delay)",
    )
    p.add_argument(
        "--tau",
        type=float,
        default=15.0,
        help="EMA time constant in seconds (FastNetMon average_calculation_time)",
    )
    p.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Input file (default: stdin)",
    )
    args = p.parse_args()

    if args.input == "-":
        run(sys.stdin, sys.stdout, args.dt, args.tau)
    else:
        with open(args.input, encoding="utf-8") as f:
            run(f, sys.stdout, args.dt, args.tau)


if __name__ == "__main__":
    main()
