#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Measure the origin shield of granary-server over loopback, and check the result (#199).

`run` publishes one signed fixture to a local MinIO, reads it through a new server
process for every cell, and writes DIR/results.jsonl. `check` refuses a result that
does not show what it claims, and otherwise prints its tables. It never judges how
fast a cell is. docs/origin-shield-benchmark.md explains both.
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import random
import re
import runpy
import subprocess
import sys
import tempfile
import time
from collections import Counter, namedtuple
from contextlib import contextmanager
from pathlib import Path
from urllib.request import urlopen

SCRIPTS = Path(__file__).resolve().parent
LOADGEN = SCRIPTS / "fleet-loadgen.py"
MIB = 1024**2

RUNS = 3
PASSES = ("cold", "warm")
CLIENTS = 32
FILES, FILE_BYTES, FIXTURE_SEED = 60, 209_000, 199
PROXY_DELAY_S = 0.02
MAX_WORK = 100_000
MAX_PASS_S = 300
# The share of one core above which the load generator may be what limits a pass.
SENDER_LIMIT = 0.9
# granary-server reports the shield's counters every 10 seconds.
STATS_TIMEOUT_S = 15
# Rust compiles the text of these checks in only with debug assertions.
DEBUG_MARKER = b"unsafe precondition(s) violated"

BIN_HEADER = b"GRANARY\0\x05\x01"  # granary-core/src/binfmt.rs
INDEX_ENTRY_BYTES, GRAIN_ID_BYTES = 45, 33

Cell = namedtuple("Cell", "delay_s mode ceiling retain pin_cap", defaults=(None, 0, 0, 0))
CELLS = {
    "no shield, no delay": Cell(0),
    "no shield": Cell(PROXY_DELAY_S),
    "collapse": Cell(PROXY_DELAY_S, "collapse", 32 * MIB),
    "retain": Cell(PROXY_DELAY_S, "retain", 32 * MIB, 16 * MIB),
    "retain, pin 1 MiB": Cell(PROXY_DELAY_S, "retain", 32 * MIB, 16 * MIB, MIB),
    "retain, pin 4 MiB": Cell(PROXY_DELAY_S, "retain", 32 * MIB, 16 * MIB, 4 * MIB),
    "retain, pin 8 MiB": Cell(PROXY_DELAY_S, "retain", 32 * MIB, 16 * MIB, 8 * MIB),
    "retain, pin 16 MiB": Cell(PROXY_DELAY_S, "retain", 32 * MIB, 16 * MIB, 16 * MIB),
    "retain, small": Cell(PROXY_DELAY_S, "retain", 4 * MIB, 4 * MIB),
}


def cell_order(run):
    """The cells of RUN, which counts from 1. Every cell is once in each third of the order."""
    names = list(CELLS)
    start = (run - 1) * len(names) // RUNS
    return names[start:] + names[:start]


def shield_variables(cell, release):
    """The environment that enables the shield of CELL for RELEASE."""
    if cell.mode is None:
        return {}
    settings = {"": cell.mode, "_VOLUME": release["volume"], "_SEQ": release["seq"],
                "_PUBLISHER_KEYS": release["publisher"], "_EXPECT_ROOT": release["root"],
                "_CEILING_BYTES": cell.ceiling, "_MAX_WORK": MAX_WORK}
    if cell.retain:
        settings["_RETAIN_BYTES"] = cell.retain
    if cell.pin_cap:
        settings["_DELIVERY_PIN_CAP_BYTES"] = cell.pin_cap
    return {f"GRANARY_SHIELD{name}": str(value) for name, value in settings.items()}


def shield_settings(cell, release):
    """What the server must report at startup for CELL, or None without a shield."""
    if cell.mode is None:
        return None
    return {"mode": cell.mode.capitalize(), "volume": release["volume"], "seq": release["seq"],
            "expected_root": release["root"], "ceiling_bytes": cell.ceiling,
            "retain_bytes": cell.retain, "delivery_pin_cap_bytes": cell.pin_cap,
            "max_work": MAX_WORK}


def read_frames(data):
    """The (offset, length, SHA-256) of every frame in the bin DATA."""
    count = int.from_bytes(data[10:14], "big")
    end = 14 + count * INDEX_ENTRY_BYTES
    if data[:10] != BIN_HEADER or not count or end > len(data):
        raise ValueError("not a version 1 bin")
    frames = []
    for entry in range(14, end, INDEX_ENTRY_BYTES):
        first = entry + GRAIN_ID_BYTES
        offset = int.from_bytes(data[first:first + 8], "big")
        length = int.from_bytes(data[first + 8:first + 12], "big")
        if offset != (frames[-1][0] + frames[-1][1] if frames else end) or not length:
            raise ValueError("the bin index is not contiguous")
        frames.append((offset, length, hashlib.sha256(data[offset:offset + length]).hexdigest()))
    if frames[-1][0] + frames[-1][1] != len(data):
        raise ValueError("the last frame does not end with the bin")
    return frames


def shield_events(log, message):
    """The fields and time of every JSON log event MESSAGE in LOG, oldest first."""
    events = []
    for line in log.read_text(encoding="utf-8").splitlines():
        if message in line:
            event = json.loads(line)
            if event["fields"].get("message") == message:
                sampled = datetime.datetime.fromisoformat(event["timestamp"])
                events.append((sampled, {name: value for name, value in event["fields"].items()
                                         if name != "message"}))
    return events


def next_stats(log):
    """Wait for the first counters that the server sampled after this call."""
    now = datetime.datetime.now(datetime.UTC)
    deadline = time.monotonic() + STATS_TIMEOUT_S
    while time.monotonic() < deadline:
        for sampled, fields in shield_events(log, "origin shield stats"):
            if sampled > now:
                return fields
        time.sleep(0.1)
    raise RuntimeError(f"no shield counters for {STATS_TIMEOUT_S} s in {log}")


def proc_stat_fields(pid):
    """Read Linux /proc/PID/stat fields from the process state onward."""
    return Path(f"/proc/{pid}/stat").read_text(
        encoding="utf-8", errors="surrogateescape").rpartition(")")[2].split()


def cpu_seconds(pid):
    """The user and system CPU time of process PID."""
    fields = proc_stat_fields(pid)
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def reset_peak_memory(pid):
    Path(f"/proc/{pid}/clear_refs").write_text("5", encoding="ascii")


def peak_memory(pid):
    """The largest resident memory of process PID in bytes since the last reset."""
    status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    return int(re.search(r"^VmHWM:\s+(\d+) kB$", status, re.MULTILINE)[1]) * 1024


def get_objects(endpoint):
    """How many GetObject requests MinIO has counted since it started.

    There must have been one, because MinIO has no series for a request that it never got.
    """
    with urlopen(endpoint + "/minio/metrics/v3/api/requests", timeout=10) as response:
        metrics = response.read().decode()
    counts = re.findall(r'^minio_api_requests_total\{[^}]*name="GetObject"[^}]*\} (\S+)$',
                        metrics, re.MULTILINE)
    if not counts:
        raise RuntimeError("MinIO does not report how many GetObject requests it got")
    return round(sum(map(float, counts)))


class Bench:
    """One benchmark run: the published fixture and the programs that serve it."""

    def __init__(self, args, work, store, lab):
        self.results, self.server = args.results, args.granary_server
        self.work, self.store, self.lab = work, store, lab
        self.endpoint = store["GRANARY_STORE_ENDPOINT"]
        self.cert, self.key, self.pin = lab["tls_keys"](work)
        self.private = work / "private"
        self.frames = work / "frames"

    def publish(self, args):
        """Publish the fixture and describe it."""
        stage = self.work / "stage"
        stage.mkdir()
        generator = random.Random(FIXTURE_SEED)
        for number in range(FILES):
            (stage / f"file-{number:02}").write_bytes(generator.randbytes(FILE_BYTES))
        with self.lab["writable_server"](self.server, self.results / "publish.log", self.store,
                                         self.cert, self.key, self.pin) as connection:
            root = self.lab["publish"](args, self.private, stage, 1, connection)
        bins = self.lab["bucket_request"](self.store, "?list-type=2&prefix=bins/")
        keys = re.findall(rb"<Key>(bins/[^<]+)</Key>", bins)
        if len(keys) != 1:
            raise RuntimeError(f"expected one bin in the fixture, found {len(keys)}")
        name = keys[0].decode()
        data = self.lab["bucket_request"](self.store, name)
        frames = read_frames(data)
        self.frames.write_text("".join(f"{first} {length} {sha256}\n"
                                       for first, length, sha256 in frames), encoding="ascii")
        self.release = {"volume": "artifact-releases", "seq": 1, "root": root,
                        "publisher": self.lab["publisher_key"](self.private)}
        lengths = [length for _, length, _ in frames]
        self.bin = {"digest": name.rpartition("/")[2], "bytes": len(data), "frames": len(frames),
                    "frame_bytes": sum(lengths), "smallest_frame": min(lengths),
                    "largest_frame": max(lengths)}

    @contextmanager
    def proxy(self, delay_s, log):
        """Yield the endpoint that a server must use for DELAY_S, and nothing between for 0."""
        if not delay_s:
            log.touch()
            yield self.endpoint
            return
        command = [sys.executable, "-I", LOADGEN, "delay-proxy", "--upstream",
                   self.endpoint.removeprefix("http://"), "--delay-s", str(delay_s)]
        with self.lab["process"](command, log) as child:
            yield "http://127.0.0.1:" + self.lab["listening"](child, log, r'"delay_proxy": (\d+)')

    def load(self, address, delay_s, name):
        """Let every client read every frame once, and return the load generator's summary."""
        summary = self.work / "summary.json"
        done = subprocess.run(
            [sys.executable, "-I", LOADGEN, "fetchers", "--endpoint", f"https://{address}",
             "--cacert", self.cert, "--digest", self.bin["digest"], "--bin-bytes",
             str(self.bin["bytes"]), "--frames", self.frames, "--clients", str(CLIENTS),
             "--venue", "loopback", "--backend-delay-s", str(delay_s),
             "--max-run-s", str(MAX_PASS_S), "--json", summary,
             "--records", self.results / f"{name}.csv"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=MAX_PASS_S + 60)
        if done.returncode:
            raise RuntimeError(f"the load generator failed: {done.stderr}")
        return json.loads(summary.read_text(encoding="utf-8"))[0]

    def measure(self, run, position, name):
        """Measure CELL in a new server process. Returns its records."""
        cell, label = CELLS[name], f"run-{run}-cell-{position}"
        log, proxy_log = self.results / f"{label}.log", self.results / f"{label}-proxy.log"
        place = {"run": run, "cell": name}
        passes = []
        with self.proxy(cell.delay_s, proxy_log) as endpoint:
            environment = (self.store | {"GRANARY_STORE_ENDPOINT": endpoint}
                           | shield_variables(cell, self.release))
            before_start = get_objects(self.endpoint)
            with self.lab["granary_server"](self.server, log, environment,
                                            self.cert, self.key) as (child, address):
                program = self.lab["file_hash"](Path(f"/proc/{child.pid}/exe"))
                at_start = get_objects(self.endpoint)
                counters = next_stats(log) if cell.mode else None
                objects = idle = get_objects(self.endpoint)
                for pass_name in PASSES:
                    reset_peak_memory(child.pid)
                    cpu = cpu_seconds(child.pid)
                    summary = self.load(address, cell.delay_s, f"{label}-{pass_name}")
                    record = {"record": "pass", **place, "pass": pass_name, "load": summary,
                              "server_cpu_s": round(cpu_seconds(child.pid) - cpu, 2),
                              "server_peak_bytes": peak_memory(child.pid),
                              "shield_before": counters}
                    counters = next_stats(log) if cell.mode else None
                    total = get_objects(self.endpoint)
                    record |= {"shield_after": counters, "get_objects": total - objects}
                    objects = total
                    passes.append(record)
        enabled = shield_events(log, "origin shield enabled")
        return [{"record": "cell", **place, "position": position, "delay_s": cell.delay_s,
                 "server_sha256": program, "shield": enabled[-1][1] if enabled else None,
                 "get_objects_at_start": at_start - before_start,
                 "get_objects_while_idle": idle - at_start,
                 "proxy_buffer_full": "buffer full" in proxy_log.read_text(encoding="utf-8")}, *passes]


def build_programs():
    """Build gran and granary-server for release and return their paths."""
    built = subprocess.run(
        ["cargo", "build", "--release", "--locked", "-p", "granary-cli", "-p", "granary-server",
         "--message-format", "json-render-diagnostics"],
        cwd=SCRIPTS.parent, stdout=subprocess.PIPE, text=True, check=True).stdout
    paths = {artifact["target"]["name"]: Path(artifact["executable"])
             for artifact in map(json.loads, built.splitlines()) if artifact.get("executable")}
    return paths["gran"], paths["granary-server"]


def is_debug_build(program):
    return DEBUG_MARKER in program.read_bytes()


def venue():
    """What the machine is, without its name."""
    model = re.search(r"^model name\s*: (.*)$", Path("/proc/cpuinfo").read_text(encoding="utf-8"),
                      re.MULTILINE)
    return {"cpu": model[1] if model else platform.machine(), "threads": os.cpu_count(),
            "memory_bytes": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"),
            "kernel": platform.release(), "python": platform.python_version()}


def run_benchmark(args):
    if sys.platform != "linux":
        raise SystemExit("shield-benchmark: run needs Linux, because it reads /proc")
    for parent in args.results.parents:
        owner = parent.stat()
        if owner.st_mode & 0o022 or owner.st_uid not in (0, os.geteuid()):
            raise SystemExit(f"shield-benchmark: choose a DIR that is not below {parent}. Other users "
                             "can write there, so gran refuses to keep a key below it")
    if missing := runpy.run_path(str(LOADGEN))["missing_key_exchange"]():
        raise SystemExit(f"shield-benchmark: {missing}")
    args.results.mkdir(0o755)
    lab = runpy.run_path(str(SCRIPTS / "artifact-gateway-lab.py"))
    harness = SCRIPTS / "minio-harness.sh"
    subprocess.run([harness, "ensure"], check=True)
    args.minio = SCRIPTS.parent / lab["run"](harness, "path").decode().strip()
    built = not args.gran
    if built:
        args.gran, args.granary_server = build_programs()
    commit = lab["run"]("git", "-C", SCRIPTS, "describe", "--always", "--dirty", "--abbrev=40",
                        "--exclude", "*").decode().strip()
    with (open(args.results / "results.jsonl", "w", encoding="utf-8") as output,
          tempfile.TemporaryDirectory(dir=args.results, prefix="work-") as temporary):
        work = Path(temporary)

        def write(record):
            output.write(json.dumps(record, sort_keys=True) + "\n")
            output.flush()

        (work / "private").mkdir(0o700)
        with lab["object_store"](args, work, work / "private",
                                 {"MINIO_PROMETHEUS_AUTH_TYPE": "public"}) as store:
            bench = Bench(args, work, store, lab)
            bench.publish(args)
            write({"record": "benchmark", "date": time.strftime("%Y-%m-%d", time.gmtime()),
                   "venue": venue(), "commit": commit, "clients": CLIENTS,
                   "programs_from_this_commit": built,
                   "release": bench.release, "bin": bench.bin,
                   "sha256": {"gran": lab["file_hash"](args.gran),
                              "granary-server": lab["file_hash"](args.granary_server),
                              "minio": lab["file_hash"](args.minio)},
                   "debug_build": is_debug_build(args.granary_server)})
            for run in range(1, RUNS + 1):
                for position, name in enumerate(cell_order(run), 1):
                    print(f"run {run} of {RUNS}, cell {position} of {len(CELLS)}: {name}",
                          file=sys.stderr, flush=True)
                    for record in bench.measure(run, position, name):
                        write(record)
    return check_results(args)


def problems(records):
    """Every reason why RECORDS do not show what a benchmark result claims."""
    found = []
    header, *rest = records or [{}]
    if header.get("record") != "benchmark":
        return ["the first line does not describe the benchmark"]
    if header["debug_build"]:
        found.append("granary-server is a debug build")
    cells = [record for record in rest if record["record"] == "cell"]
    passes = [record for record in rest if record["record"] == "pass"]
    expected = {(run, name) for run in range(1, RUNS + 1) for name in CELLS}
    for kind, seen, wanted in (
            ("cell", [(r["run"], r["cell"]) for r in cells], expected),
            ("pass", [(r["run"], r["cell"], r["pass"]) for r in passes],
             {(*place, name) for place in expected for name in PASSES})):
        for place, count in sorted(Counter(seen).items()):
            if place not in wanted:
                found.append(f"unknown {kind} {place}")
            elif count > 1:
                found.append(f"{count} records of {kind} {place}")
        found += [f"missing {kind} {place}" for place in sorted(wanted - set(seen))]
    for record in cells:
        if (record["run"], record["cell"]) in expected:
            found += [f"run {record['run']}, {record['cell']}: {problem}"
                      for problem in cell_problems(record, header)]
    for record in passes:
        if (record["run"], record["cell"]) in expected:
            found += [f"run {record['run']}, {record['cell']}, {record['pass']}: {problem}"
                      for problem in pass_problems(record, header)]
    return found


def cell_problems(record, header):
    cell, reported = CELLS[record["cell"]], record["shield"]
    if record["server_sha256"] != header["sha256"]["granary-server"]:
        yield "another granary-server program"
    position = cell_order(record["run"]).index(record["cell"]) + 1
    if record["position"] != position:
        yield f"position {record['position']} instead of {position}"
    if record["delay_s"] != cell.delay_s:
        yield f"a delay of {record['delay_s']} s instead of {cell.delay_s} s"
    wanted = shield_settings(cell, header["release"])
    if wanted is None or reported is None:
        if wanted != reported:
            yield "the server started " + ("without" if reported is None else "with") + " a shield"
    else:
        for name, value in wanted.items():
            if reported.get(name) != value:
                yield f"the server reports {name} {reported.get(name)} instead of {value}"
    if record["proxy_buffer_full"]:
        yield "the buffer of the delay proxy was full"


def shield_count(record, name):
    """How far the shield's counter NAME moved during a pass."""
    return record["shield_after"][name] - record["shield_before"][name]


def pass_problems(record, header):
    load, cell = record["load"], CELLS[record["cell"]]
    for name in ("clients", "completed_clients", "successful_clients"):
        if load[name] != CLIENTS:
            yield f"{load[name]} {name} instead of {CLIENTS}"
    if load["backend_delay_s"] != cell.delay_s:
        yield (f"the load generator reports a delay of {load['backend_delay_s']} s "
               f"instead of {cell.delay_s} s")
    for name in ("wrong_bodies", "failed_reads", "short_reads", "shed_503", "other_errors",
                 "sender_errors", "timed_out_attempts"):
        if load[name]:
            yield f"{load[name]} {name}"
    reads = CLIENTS * header["bin"]["frames"]
    if load["ok_206"] != reads:
        yield f"{load['ok_206']} correct reads instead of {reads}"
    if load["sender_limited"]:
        yield "the load generator had an error or did not start every client"
    if load["timed_out"]:
        yield "the pass timed out"
    if not cell.mode:
        if record["get_objects"] < load["ok_206"]:
            yield (f"MinIO counted {record['get_objects']} GetObject requests for "
                   f"{load['ok_206']} correct reads")
    else:
        counted = shield_count(record, "origin_reads")
        if counted != record["get_objects"]:
            yield (f"the shield counted {counted} origin reads and MinIO "
                   f"{record['get_objects']} GetObject requests")


def spread(values, digits=0):
    """The lowest and highest of VALUES, or one number when they read the same."""
    low, high = f"{min(values):.{digits}f}", f"{max(values):.{digits}f}"
    return low if low == high else f"{low} to {high}"


def sender_share(record):
    """The share of one core that the load generator used during a pass."""
    return record["load"]["sender_cpu_s"] / record["load"]["sender_wall_s"]


def markdown(columns, rows):
    return "\n".join("| " + " | ".join(map(str, row)) + " |"
                     for row in (columns, ["---"] * len(columns), *rows)) + "\n"


def settings_table(header):
    """The settings of every cell, and how many frames of the fixture each pin cap holds."""
    average = header["bin"]["frame_bytes"] / header["bin"]["frames"]

    def mib(size):
        return f"{size // MIB} MiB" if size else "off"

    return markdown(
        ["Cell", "Added delay", "Ceiling", "Retained", "Pin cap", "Average frames that fit the pin cap"],
        [[name, f"{cell.delay_s * 1000:.0f} ms", *(map(mib, cell[2:]) if cell.mode else "---"),
          int(cell.pin_cap // average) if cell.pin_cap else "-"] for name, cell in CELLS.items()])


def results_table(records):
    """The lowest and highest value of every measurement over the runs."""
    rows = []
    for name in CELLS:
        for pass_name in PASSES:
            passes = [record for record in records if record["record"] == "pass"
                      and (record["cell"], record["pass"]) == (name, pass_name)]
            limited = any(sender_share(record) >= SENDER_LIMIT for record in passes)
            rows.append([
                name, pass_name,
                spread([p["load"]["completion_s"]["p99"] for p in passes], 1),
                spread([p["load"]["service_s"]["p50"] * 1000 for p in passes]),
                spread([p["load"]["service_s"]["p99"] * 1000 for p in passes]),
                spread([p["get_objects"] for p in passes]),
                spread([shield_count(p, "copied_out_bytes") / MIB for p in passes])
                if CELLS[name].mode else "-",
                spread([p["server_cpu_s"] for p in passes], 1),
                spread([p["server_peak_bytes"] / MIB for p in passes]),
                spread([sender_share(p) * 100 for p in passes]) + (" (limit)" if limited else "")])
    return markdown(["Cell", "Pass", "Last client done, s", "Read p50, ms", "Read p99, ms",
                     "Reads from MinIO", "Copied by the shield, MiB", "Server CPU, s",
                     "Server memory, MiB",
                     "Load generator, % of a core"], rows)


def check_results(args):
    path = args.results / "results.jsonl" if args.results.is_dir() else args.results
    with open(path, encoding="utf-8") as lines:
        records = [json.loads(line) for line in lines]
    try:
        found = problems(records)
    except KeyError as missing:
        found = [f"a record has no {missing}"]
    for problem in found:
        print(f"refused: {problem}", file=sys.stderr)
    if found:
        return 1
    print(settings_table(records[0]))
    print(results_table(records), end="")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(required=True)

    def path(value):
        return Path(value).resolve()

    run = commands.add_parser("run", help="measure every cell, then check the result")
    run.add_argument("--results", metavar="DIR", type=path, required=True, help="a new directory")
    run.add_argument("--gran", type=path, help="a release build, with --granary-server")
    run.add_argument("--granary-server", type=path, help="a release build, with --gran")
    run.set_defaults(command=run_benchmark)
    check = commands.add_parser("check", help="check a result and print its tables")
    check.add_argument("results", metavar="DIR_OR_JSONL", type=path)
    check.set_defaults(command=check_results)
    args = parser.parse_args(argv)
    if args.command is run_benchmark and bool(args.gran) != bool(args.granary_server):
        parser.error("give both --gran and --granary-server, or neither")
    return args.command(args)


if __name__ == "__main__":
    sys.exit(main())
