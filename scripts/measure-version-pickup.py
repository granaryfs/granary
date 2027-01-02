#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Measure what read-only mounts ask a server and when they show a new version (#132).

Every repetition starts a normal mount, which looks for the newest version, and one fixed
with --seq. Each has its own new cache. It watches both while nothing changes, publishes a
version, watches both again, and then mounts the normal reader again. A third cache belongs
to `gran cat`, which looks for versions in another way. Afterwards every head request is
timed alone, and once more with a slower object store.

The server's log gives the requests that arrived, the client gives the head calls that it
started, and MinIO gives the listing pages. Run from the repository root on Linux as root:

sudo python3 -I scripts/measure-version-pickup.py run DIR

DIR must not exist, and only root may write to its parents. `table FILE` prints the
summary of a results.jsonl again. docs/moving-mounts-plan.md explains the numbers.
"""

import argparse
import http.client
import json
import os
import re
import runpy
import secrets
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from contextlib import ExitStack, closing, suppress
from pathlib import Path
from types import SimpleNamespace
from urllib.request import urlopen

SCRIPTS = Path(__file__).resolve().parent
SHIELD = runpy.run_path(str(SCRIPTS / "shield-benchmark.py"))
LAB = runpy.run_path(str(SCRIPTS / "artifact-gateway-lab.py"))
MOUNTS = runpy.run_path(str(SCRIPTS / "measure-mount-reads.py"))
TLS_CONTEXT = runpy.run_path(str(SCRIPTS / "fleet-loadgen.py"))["tls_context"]
RUN, REQUIRE = LAB["run"], LAB["require"]
VOLUME = "artifact-releases"
# The number of stored versions before the first repetition. MinIO lists 1,000 keys on a page.
# Only the first history gets the long watches, because what a mount asks after its start does
# not depend on the history.
HISTORIES = (10, 1010, 3010)
REPETITIONS = 5
# Longer than the 60 s that the kernel keeps a name of a read-only mount, and than the 72 s
# that `gran cat` can reuse a hint.
WINDOW_S = 75
IDLE_INTERVAL_S, WATCH_INTERVAL_S = 1, 0.05
START_TIMEOUT_S = 60
# Small files in folders, so that --files shows what the size of a tree adds.
FILES_PER_FOLDER = 100
PROBES = 20
TIMELINE_MAX = 50
STORE_DELAY_S = SHIELD["PROXY_DELAY_S"]
ROUTES = ("hint", "root", "max_seq")
HEAD_OPERATIONS = ("read_hint", "get_root", "max_seq")


def without_links(results):
    """RESULTS as a path without links, below folders that only root can write to.

    Keys are kept below it. Nothing may use the path that the user typed, because others could
    still change where its links lead.
    """
    results = results.resolve()
    for folder in results.parents:
        status = folder.stat()
        REQUIRE(status.st_uid == 0 and not status.st_mode & 0o022,
                f"{folder} belongs to another user or others may write to it")
    return results


def listing_pages(metrics):
    """How many pages of object listings MinIO has answered, from the text of its METRICS."""
    counts = re.findall(r'^minio_api_requests_total\{[^}]*name="ListObjectsV2"[^}]*\} (\S+)$',
                        metrics, re.MULTILINE)
    return round(sum(map(float, counts)))


def head_calls(metrics):
    """The head calls that a mount has started, by route, from the text of its METRICS."""
    calls = {}
    for route in ROUTES:
        value, = re.findall(rf'^granary_client_head_requests_total\{{route="{route}"\}} (\d+)$',
                            metrics, re.MULTILINE)
        calls[route] = int(value)
    return calls


def startup_event(log):
    """The fields of the one startup report in the JSON LOG of a mount."""
    events = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
    event, = (event for event in events if event.get("event") == "client.mount.startup_counters")
    return event


def operation_name(fields):
    """The operation of one `served` event, with its status unless it succeeded."""
    # The server names no operation for a path that it does not know.
    name = fields.get("operation", "unknown path")
    return name if fields["status"] < 400 else f"{name} {fields['status']}"


def requests_by_operation(events):
    """Count the server's `served` EVENTS by operation, with refusals and misses apart."""
    return dict(Counter(operation_name(fields) for _, fields in events))


class Bench:
    """One store with its server, and the steps that are measured against it."""

    def __init__(self, args, work, store, server_log, address, pin, cert, key):
        self.args, self.work, self.store = args, work, store
        self.server_log, self.address, self.cert, self.key = server_log, address, cert, key
        self.connection = ["--endpoint", f"https://{address}", "--pin", pin]
        self.private = work / "private"
        self.environment = {"PATH": os.environ["PATH"], "HOME": str(self.private), "LC_ALL": "C"}
        self.stage = work / "stage"
        self.stage.mkdir()
        for number in range(args.files):
            folder = self.stage / f"folder-{number // FILES_PER_FOLDER:04}"
            folder.mkdir(exist_ok=True)
            (folder / f"file-{number}").write_text(f"{number}\n")
        self.seq = 0
        self.token = work / "token"
        self.token.touch(0o600)
        self.token.write_text(secrets.token_hex(32))

    def publish(self):
        """Publish the next version, whose files name it, and return when that was confirmed."""
        self.seq += 1
        (self.stage / "version").write_text(f"{self.seq}\n")
        # A name that only this version has shows whether listings and lookups move too.
        for old in self.stage.glob("only-in-*"):
            old.unlink()
        (self.stage / f"only-in-{self.seq}").touch()
        # Each publication leaves its report beside the private key, and not among the results.
        LAB["publish"](SimpleNamespace(gran=self.args.gran, results=self.work), self.private,
                       self.stage, self.seq, self.connection, show_failure_stdout=True)
        return time.time()

    def served(self):
        return SHIELD["shield_events"](self.server_log, "served")

    def pages(self):
        with urlopen(self.store["GRANARY_STORE_ENDPOINT"] + "/minio/metrics/v3/api/requests",
                     timeout=10) as response:
            return listing_pages(response.read().decode())

    def observed(self, step):
        """Run STEP, and return its own record with the requests that arrived meanwhile."""
        # Every reader in this program waits for its answer, so no request is still on its way.
        seen, pages, started = len(self.served()), self.pages(), time.time()
        record = step()
        events = self.served()[seen:]
        return record | {
            "listing_pages": self.pages() - pages, "requests": requests_by_operation(events),
            # `gran cat` reads a whole history, whose thousands of times nobody needs.
            "timeline_ms": [[operation_name(fields), round((at.timestamp() - started) * 1000, 1)]
                            for at, fields in events[:TIMELINE_MAX]]}

    def reader(self, kind, scope, view, cache, seq=None):
        """Mount a reader that SCOPE owns, and return it with its startup record."""
        log = self.work / f"{kind}.log"
        port = LAB["local_port"]()
        command = [self.args.gran, "--log-format", "json", "mount", VOLUME, view, "--root-key",
                   LAB["publisher_key"](self.private), "--cache-dir", cache, *self.connection,
                   "--metrics-listen", f"127.0.0.1:{port}", "--metrics-token-file", self.token,
                   "--metrics-tls-cert", self.cert, "--metrics-tls-key", self.key]
        if seq is not None:
            command += ["--seq", str(seq)]
        view.mkdir(exist_ok=True)
        scope.callback(MOUNTS["unmount_fixture"], view)
        started = time.time()
        child = scope.enter_context(LAB["process"](command, log, self.environment))
        version = self.first_bytes(child, view, log)
        ended = time.time()
        startup = startup_event(log.read_text())
        memory = MOUNTS["status_fields"](Path(f"/proc/{child.pid}/status"))
        mount = SimpleNamespace(view=view, child=child, port=port, kind=kind)
        return mount, {
            "first_bytes_ms": round((ended - started) * 1000, 1), "shows": int(version),
            "prepare_ms": startup["preamble_us"] / 1000,
            "resident_kib": int(memory["VmRSS"].split()[0]),
            "head_calls": {route: startup[f"head_{route}_requests"] for route in ROUTES}}

    def first_bytes(self, child, view, log):
        """Read the version from VIEW as soon as its mount answers."""
        deadline = time.monotonic() + START_TIMEOUT_S
        while child.poll() is None and time.monotonic() < deadline:
            # The empty folder under the mount has no such file.
            with suppress(FileNotFoundError):
                return (view / "version").read_text()
            time.sleep(0.001)
        raise RuntimeError(f"the mount did not start:\n{log.read_text()}")

    def calls(self, mount):
        """Scrape the head calls of a live mount."""
        with closing(http.client.HTTPSConnection("127.0.0.1", mount.port, timeout=5,
                                                 context=TLS_CONTEXT(str(self.cert)))) as connection:
            connection.request("GET", "/metrics",
                               headers={"Authorization": f"Bearer {self.token.read_text()}"})
            response = connection.getresponse()
            REQUIRE(response.status == 200, "could not read the metrics of the mount")
            return head_calls(response.read().decode())

    def watch(self, mounts, window, interval):
        """Read and list MOUNTS for WINDOW seconds, and return every version that they showed."""
        before = {mount.kind: self.calls(mount) for mount in mounts}
        shown, reads, start = defaultdict(set), 0, time.monotonic()
        while not reads or time.monotonic() - start < window:
            for mount in mounts:
                shown[mount.kind].add(int((mount.view / "version").read_text()))
                shown[mount.kind].update(int(name.removeprefix("only-in-"))
                                         for name in os.listdir(mount.view) if name.startswith("only-in-"))
            reads += 1
            time.sleep(interval)
        record = {"rounds": reads, "window_s": window}
        for mount in mounts:
            # A new version's own name is a lookup that no cached name can answer.
            shown[mount.kind].update(seq for seq in (self.seq, self.seq - 1)
                                     if (mount.view / f"only-in-{seq}").exists())
            after = self.calls(mount)
            record[mount.kind] = {
                "shows": sorted(shown[mount.kind]),
                "head_calls": {route: after[route] - before[mount.kind][route] for route in ROUTES}}
        return record

    def stop(self, mount):
        RUN(self.args.gran, "umount", mount.view)
        REQUIRE(mount.child.wait(timeout=15) == 0, f"the {mount.kind} mount did not stop cleanly")

    def cat(self, cache):
        started = time.time()
        version = RUN(self.args.gran, "cat", VOLUME, "version", "--root-key",
                      LAB["publisher_key"](self.private), "--cache-dir", cache, *self.connection)
        return {"first_bytes_ms": round((time.time() - started) * 1000, 1), "shows": int(version)}

    def repetition(self, number, window):
        """Yield the records of one repetition with watches of WINDOW seconds. It adds one version."""
        place = {"record": "step", "versions": self.seq, "repetition": number,
                 "files": self.args.files}
        old = self.seq
        root = self.work / f"run-{old}"
        root.mkdir()
        caches = {name: root / f"{name}-cache" for name in ("normal", "fixed", "cat")}
        with ExitStack() as scope:
            held = {}

            def start(kind, seq=None):
                def step():
                    held[kind], record = self.reader(kind, scope, root / kind, caches[kind], seq)
                    return record
                return step

            def publish():
                return {"landed_at": self.publish()}

            def again():
                """Stop the normal reader and mount it again with its own cache."""
                started = time.time()
                self.stop(held["normal"])
                stopped = time.time()
                record = start("normal")()
                return record | {"stop_ms": round((stopped - started) * 1000, 1)}

            def measured(name, step):
                return place | {"step": name} | self.observed(step)

            yield measured("normal, new cache", start("normal"))
            yield measured("fixed, new cache", start("fixed", old))
            yield measured("cat, new cache", lambda: self.cat(caches["cat"]))
            yield measured("cat, hint still fresh", lambda: self.cat(caches["cat"]))
            both = [held["normal"], held["fixed"]]
            yield measured("watch, nothing new", lambda: self.watch(both, window, IDLE_INTERVAL_S))
            if window:
                yield measured("cat, nothing new", lambda: self.cat(caches["cat"]))
            yield measured("normal again, nothing new", again)
            both = [held["normal"], held["fixed"]]
            yield measured("publish", publish)
            yield measured("watch, new version", lambda: self.watch(both, window, WATCH_INTERVAL_S))
            if window:
                yield measured("cat, new version", lambda: self.cat(caches["cat"]))
            yield measured("normal again, new version", again)
            yield measured("fixed, at the end", lambda: {
                "shows": int((held["fixed"].view / "version").read_text())})
            for mount in held.values():
                self.stop(mount)

    def probes(self, address, delay_s):
        """Time each head request alone on one connection, and count its listing pages."""
        with closing(http.client.HTTPSConnection(address, timeout=60,
                                                 context=TLS_CONTEXT(str(self.cert)))) as server:
            def ask(path, expected, headers=None):
                started = time.perf_counter()
                server.request("GET", f"/volume/{VOLUME}{path}", headers=headers or {})
                answer = server.getresponse()
                answer.read()
                REQUIRE(answer.status == expected, f"{path} answered {answer.status}")
                return (time.perf_counter() - started) * 1000, answer

            _, hint = ask("/hint", 200)
            questions = {
                "max-seq": ("/max-seq", 200), "hint": ("/hint", 200),
                "hint, unchanged": ("/hint", 304, {"If-None-Match": hint.headers["ETag"]}),
                "root, newest": (f"/root/{self.seq:020}", 200),
                "root, next": (f"/root/{self.seq + 1:020}", 404)}
            for name, question in questions.items():
                pages = self.pages()
                times = [round(ask(*question)[0], 2) for _ in range(PROBES)]
                _, answer = ask(*question)
                yield {"record": "probe", "versions": self.seq, "question": name,
                       "store_delay_s": delay_s, "times_ms": times,
                       "listing_pages": (self.pages() - pages) / (PROBES + 1),
                       "cache_control": answer.headers["Cache-Control"]}


def run_measurement(args):
    """Measure every history, write DIR/results.jsonl and print its summary."""
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    REQUIRE(sys.platform == "linux" and os.geteuid() == 0, "run it on Linux as root")
    args.results = without_links(args.results)
    args.results.mkdir(0o755)
    # The shield benchmark builds, checks and describes the programs in the same way.
    args.gran, args.granary_server = SHIELD["build_programs"]()
    harness = SCRIPTS / "minio-harness.sh"
    subprocess.run([harness, "ensure"], check=True)
    args.minio = SCRIPTS.parent / RUN(harness, "path").decode().strip()
    commit = RUN("git", "-C", SCRIPTS, "describe", "--always", "--dirty", "--abbrev=40",
                 "--exclude", "*").decode().strip()
    with (open(args.results / "results.jsonl", "w", encoding="utf-8") as output,
          tempfile.TemporaryDirectory(dir=args.results, prefix="work-") as temporary,
          ExitStack() as scope):
        def write(record):
            output.write(json.dumps(record, sort_keys=True) + "\n")
            output.flush()

        work = Path(temporary)
        (work / "private").mkdir(0o700)
        store = scope.enter_context(LAB["object_store"](
            args, work, work / "private", {"MINIO_PROMETHEUS_AUTH_TYPE": "public"}))
        cert, key, pin = LAB["tls_keys"](work)
        key.chmod(0o600)
        log = args.results / "server.log"
        _, address = scope.enter_context(LAB["writable_server_process"](
            args.granary_server, log, store, cert, key))
        bench = Bench(args, work, store, log, address, pin, cert, key)
        write({"record": "measurement", "date": time.strftime("%Y-%m-%d", time.gmtime()),
               "venue": SHIELD["venue"](), "commit": commit, "window_s": args.window,
               "debug_build": SHIELD["is_debug_build"](args.granary_server),
               "sha256": {path.name: LAB["file_hash"](path)
                          for path in (args.gran, args.granary_server, args.minio)}})
        for position, history in enumerate(args.versions):
            print(f"publishing up to version {history}", file=sys.stderr, flush=True)
            while bench.seq < history:
                bench.publish()
            for number in range(1, args.repetitions + 1):
                print(f"{history} versions, repetition {number}", file=sys.stderr, flush=True)
                for record in bench.repetition(number, 0 if position else args.window):
                    write(record)
            for record in bench.probes(address, 0):
                write(record)
            # The delay proxy of the shield benchmark, in front of a second server.
            proxy = SHIELD["Bench"].proxy
            slow = SimpleNamespace(endpoint=store["GRANARY_STORE_ENDPOINT"], lab=LAB)
            with (proxy(slow, STORE_DELAY_S, args.results / "proxy.log") as endpoint,
                  LAB["granary_server"](args.granary_server, args.results / "slow-server.log",
                                        store | {"GRANARY_STORE_ENDPOINT": endpoint}, cert, key)
                  as (_, slow_address)):
                for record in bench.probes(slow_address, STORE_DELAY_S):
                    write(record)
    return print_table(args.results / "results.jsonl")


def middle(values, digits=0):
    """The median of VALUES with their range, or one number when they read the same."""
    if not values:
        return ""
    spread = SHIELD["spread"](values, digits)
    return f"{statistics.median(values):.{digits}f} ({spread})" if " to " in spread else spread


def head_requests(group):
    """How many requests of each head operation the steps in GROUP made, as one table cell."""
    names = {name for record in group for name in record["requests"]
             if name.split()[0] in HEAD_OPERATIONS}
    return ", ".join(f"{name}: " + SHIELD["spread"]([record["requests"].get(name, 0) for record in group])
                     for name in sorted(names)) or "none"


def print_table(path):
    """Print the medians and ranges of a results file."""
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    markdown = SHIELD["markdown"]
    steps, probes = defaultdict(list), []
    for record in records:
        if record["record"] == "step":
            base = record["versions"] - record["repetition"] + 1
            steps[base, record["step"]].append(record)
        elif record["record"] == "probe":
            probes.append(record)
    def field(group, name):
        return middle([record[name] for record in group if name in record])

    print(markdown(
        ["versions", "step", "runs", "stop, ms", "first bytes, ms", "prepare, ms", "memory, KiB",
         "head requests", "listing pages"],
        [[f"{base:,}", name, len(group), *(field(group, column) for column in (
            "stop_ms", "first_bytes_ms", "prepare_ms", "resident_kib")), head_requests(group),
          field(group, "listing_pages")] for (base, name), group in steps.items()]))
    print(markdown(["versions", "store delay", "question", "ms", "listing pages", "Cache-Control"],
                   [[f"{probe['versions']:,}", f"{probe['store_delay_s'] * 1000:.0f} ms",
                     probe["question"], middle(probe["times_ms"], 1),
                     f"{probe['listing_pages']:g}", probe["cache_control"] or "none"]
                    for probe in probes]))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="measure and write DIR/results.jsonl")
    run.add_argument("results", metavar="DIR", type=Path)
    run.add_argument("--versions", type=int, nargs="+", default=HISTORIES)
    run.add_argument("--repetitions", type=int, default=REPETITIONS)
    run.add_argument("--window", type=int, default=WINDOW_S, help="seconds of each watch in the first history")
    run.add_argument("--files", type=int, default=0, help="small files in every version")
    table = commands.add_parser("table", help="print the summary of a results file")
    table.add_argument("results", metavar="FILE", type=Path)
    args = parser.parse_args(argv)
    args.results = args.results.absolute()
    if args.command == "table":
        return print_table(args.results)
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("the mounts need Linux and root")
    return run_measurement(args)


if __name__ == "__main__":
    sys.exit(main())
