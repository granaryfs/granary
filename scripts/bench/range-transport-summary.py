#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Summarise range-transport runs (#157) as a Markdown table.

Reads the JSON lines `range_transport` prints and reports, per condition
and protocol, the MEDIAN over repetitions with the min-max range in
brackets for goodput and p99. Medians, because a single run under loss
can land one RTO-floor stall or none.

    python3 scripts/bench/range-transport-summary.py runs.jsonl
"""

import json
import statistics
import sys
from collections import OrderedDict


def med(xs):
    return statistics.median(xs) if xs else float("nan")


def main(path):
    groups = OrderedDict()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            run = json.loads(line.replace("NaN", "null"))
            groups.setdefault((run["label"], run["proto"]), []).append(run)

    print(
        "| condition | proto | runs | negotiated | conns used | TCP opens | retrans segs "
        "| verified MiB | errors | goodput MiB/s [min-max] | p50 ms | p99 ms [min-max] "
        "| max ms | CPU ms server / client / verify |"
    )
    print("|" + "---|" * 14)
    for (label, proto), runs in groups.items():
        versions = sorted({v for r in runs for v in r["versions"]})
        good = [r["goodput_mib_s"] for r in runs]
        p50 = [r["lat_ms"]["p50"] for r in runs if r["lat_ms"]["p50"] is not None]
        p99 = [r["lat_ms"]["p99"] for r in runs if r["lat_ms"]["p99"] is not None]
        mx = [r["lat_ms"]["max"] for r in runs if r["lat_ms"]["max"] is not None]
        errors = sum(sum(r["errors"].values()) for r in runs)
        failures = sum(r["verify_failures"] for r in runs)
        verified = med([r["verified_packed_bytes"] / 1048576 for r in runs])
        print(
            f"| {label} | {proto} | {len(runs)} | {', '.join(versions) or '-'} "
            f"| {med([r['connections'] for r in runs]):.0f} "
            f"| {med([r['tcp_active_opens'] for r in runs]):.0f} "
            f"| {med([r['tcp_retrans_segs'] for r in runs]):.0f} "
            f"| {verified:.1f} | {errors + failures} "
            f"| {med(good):.0f} [{min(good):.0f}-{max(good):.0f}] "
            f"| {med(p50):.1f} "
            f"| {med(p99):.1f} [{min(p99, default=float('nan')):.1f}-{max(p99, default=float('nan')):.1f}] "
            f"| {med(mx):.1f} "
            f"| {med([r['cpu_ms']['server'] for r in runs]):.0f} / "
            f"{med([r['cpu_ms']['client'] for r in runs]):.0f} / "
            f"{med([r['cpu_ms']['verify'] for r in runs]):.0f} |"
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: range-transport-summary.py runs.jsonl")
    main(sys.argv[1])
