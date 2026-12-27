#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Summarise range-transport runs (#157) as a Markdown table.

Reads the JSON lines `range_transport` prints and reports, per condition
and protocol, the MEDIAN over repetitions with the min-max range in
brackets for goodput and p99. Medians, because a single run under loss
can land one RTO-floor stall or none. Partial metrics show the number
of available samples over the total number of runs in parentheses.

    python3 scripts/bench/range-transport-summary.py runs.jsonl
"""

import json
import statistics
import sys
from collections import OrderedDict


def metric(values, digits=0, spread=False):
    values = list(values)
    samples = [v for v in values if v is not None]
    if not samples:
        return "unavailable"
    result = f"{statistics.median(samples):.{digits}f}"
    if spread:
        result += f" [{min(samples):.{digits}f}-{max(samples):.{digits}f}]"
    if len(samples) < len(values):
        result += f" ({len(samples)}/{len(values)})"
    return result


def main(path):
    groups = OrderedDict()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            run = json.loads(line)
            key = run["label"], run["proto"], run["window"], run["cold"]
            groups.setdefault(key, []).append(run)

    print(
        "| condition | proto | window | pool | runs | negotiated | client ports seen "
        "| TCP opens (netns) | retrans segs (netns) "
        "| verified MiB | errors | goodput MiB/s [min-max] | p50 ms | p99 ms [min-max] "
        "| max ms | CPU ms server / client / verify |"
    )
    print("|" + "---|" * 16)
    for (label, proto, window, cold), runs in groups.items():
        versions = sorted({v for r in runs for v in r["versions"]})
        errors = sum(sum(r["errors"].values()) for r in runs)
        failures = sum(r["verify_failures"] for r in runs)
        label = label.replace("|", r"\|").replace("\n", " ").replace("\r", " ")
        print(
            f"| {label} | {proto} | {window} | {'cold' if cold else 'warm'} "
            f"| {len(runs)} | {', '.join(versions) or '-'} "
            f"| {metric(r['connections'] for r in runs)} "
            f"| {metric(r['tcp_active_opens'] for r in runs)} "
            f"| {metric(r['tcp_retrans_segs'] for r in runs)} "
            f"| {metric([r['verified_packed_bytes'] / 1048576 for r in runs], 1)} "
            f"| {errors + failures} "
            f"| {metric([r['goodput_mib_s'] for r in runs], spread=True)} "
            f"| {metric([r['lat_ms']['p50'] for r in runs], 1)} "
            f"| {metric([r['lat_ms']['p99'] for r in runs], 1, spread=True)} "
            f"| {metric([r['lat_ms']['max'] for r in runs], 1)} "
            f"| {metric(r['cpu_ms']['server'] for r in runs)} / "
            f"{metric(r['cpu_ms']['client'] for r in runs)} / "
            f"{metric(r['cpu_ms']['verify'] for r in runs)} |"
        )


def self_test():
    from contextlib import redirect_stdout
    from io import StringIO
    from tempfile import NamedTemporaryFile

    run = dict(
        label="NaN", proto="h2", versions={}, connections=None,
        tcp_active_opens=0, tcp_retrans_segs=0, goodput_mib_s=0,
        verified_packed_bytes=0, verify_failures=0, errors={"timeout": 1},
        lat_ms=dict(p50=None, p99=None, max=None),
        cpu_ms=dict(server=0, client=0, verify=0),
    )
    with NamedTemporaryFile(mode="w", encoding="utf-8") as fh:
        for window, cold in [(1, False), (1, True), (2, False), (1, False)]:
            print(json.dumps(dict(run, window=window, cold=cold)), file=fh)
        fh.flush()
        table = StringIO()
        with redirect_stdout(table):
            main(fh.name)
        rows = table.getvalue().splitlines()[2:]
        assert len(rows) == 3 and all("| NaN |" in r for r in rows), rows
        assert "| 1 | warm | 2 |" in rows[0] and "| 1 | cold | 1 |" in rows[1]
        assert "| 2 | warm | 1 |" in rows[2] and "nan" not in rows[2]
        assert rows[2].split("|")[7].strip() == "unavailable", rows[2]
        run.update(label="missing", tcp_active_opens=None, tcp_retrans_segs=None,
                   cpu_ms=dict(server=None, client=None, verify=None))
        print(json.dumps(dict(run, window=1, cold=False)), file=fh)

        def last_row():
            fh.flush()
            with redirect_stdout(table):
                main(fh.name)
            return [cell.strip() for cell in table.getvalue().splitlines()[-1].split("|")[1:-1]]

        cells = last_row()
        assert cells[7:9] == ["unavailable"] * 2, cells
        assert cells[15].split(" / ") == ["unavailable"] * 3, cells
        print(json.dumps(dict(run, window=1, cold=False, tcp_active_opens=4,
                              cpu_ms=dict(server=0, client=None, verify=2))), file=fh)
        cells = last_row()
        assert cells[7:9] == ["4 (1/2)", "unavailable"], cells
        assert cells[15].split(" / ") == ["0 (1/2)", "unavailable", "2 (1/2)"], cells
        assert metric([1, None, 3], 1, spread=True) == "2.0 [1.0-3.0] (2/3)"
    print("labels, window, pool state, unavailable and partial metrics passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) != 2:
        sys.exit("usage: range-transport-summary.py runs.jsonl")
    main(sys.argv[1])
