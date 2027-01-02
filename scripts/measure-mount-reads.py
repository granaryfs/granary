#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Measure read-only FUSE latency with a disposable loopback origin on Linux.

Run from the repository root after building gran and granary-server.

sudo python3 -I scripts/measure-mount-reads.py

O_DIRECT bypasses the FUSE page cache. Each metadata sample uses a fresh name.
RAM, disk, ls and stat probes run side by side, one outstanding request per
kind. Each loop waits 100 ms after completion, and stops starting probes when
the hold ends. The quiet row samples each kind 20 times. Each row shows the
sample counts and latencies together under that load.
"""

import argparse
import http.client
import json
import os
import random
import runpy
import shlex
import shutil
import signal
import ssl
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from threading import Event, Lock, Thread
from time import monotonic, sleep
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
BINARIES = SCRIPTS.parent / "target/debug"
LAB = runpy.run_path(SCRIPTS / "artifact-gateway-lab.py")
FLEET = runpy.run_path(SCRIPTS / "fleet-loadgen.py")
PERCENTILE = FLEET["percentile"]
SAMPLES, GRAIN_BYTES = 20, 64 * 1024
READERS = 32
HOLD_SECONDS, PROBE_INTERVAL = 10, 0.1
MOUNT_COMMAND = "sudo python3 -I scripts/measure-mount-reads.py"
CELLS = {"quiet": 0, "1": 1, "4": 4, "32": READERS, "burst": READERS}
RUN = LAB["run"]


class BodyDelay:
    """Track ranges in progress and schedule either a shared release or per-body delay."""

    def __init__(self, seconds, hold=False):
        self.seconds, self.hold = seconds, hold
        self.lock, self.started = Lock(), Event()
        self.active = self.peak = self.requests = 0
        self.extents = set()

    def begin(self, extent, now):
        """Count a new request and return how long its response must wait."""
        with self.lock:
            if not self.started.is_set():
                self.release = now + self.seconds
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.requests += 1
            self.extents.add(extent)
            self.started.set()
            return max(0, self.release - now) if self.hold else self.seconds

    def end(self):
        """Retire one request after the response has left the fixture."""
        with self.lock:
            self.active -= 1


@contextmanager
def delaying_origin(address, cert, key):
    """Relay verified loopback GETs and delay only bin range bodies."""
    stopping = Event()
    upstream = ssl.create_default_context(cafile=str(cert))
    upstream.set_alpn_protocols(["http/1.1"])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.set_alpn_protocols(["http/1.1"])
    tls.load_cert_chain(cert, key)

    class Server(ThreadingHTTPServer):
        request_queue_size = READERS
        daemon_threads = False
        timeout = 0.5

        def finish_request(self, request, client_address):
            """Handshake with a deadline in the worker before serving HTTP."""
            request.settimeout(5)
            try:
                secure = tls.wrap_socket(request, server_side=True)
            except (TimeoutError, ssl.SSLError):
                return
            with secure:
                super().finish_request(secure, client_address)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            extent = self.headers.get("Range")
            delay = self.server.delay if extent and self.path.startswith("/bin/") else None
            arrival = monotonic()
            wait = delay.begin((self.path, extent), arrival) if delay else 0
            peer = http.client.HTTPSConnection(address, context=upstream, timeout=10)
            try:
                peer.request("GET", self.path, headers={"Range": extent} if extent else {})
                reply = peer.getresponse()
                body = reply.read()
                self.send_response_only(reply.status)
                self.send_header("Content-Length", str(len(body)))
                for name in ("Content-Range", "Content-Type", "ETag"):
                    if value := reply.getheader(name):
                        self.send_header(name, value)
                self.end_headers()
                remaining = max(0, arrival + wait - monotonic()) if delay and delay.hold else wait
                if stopping.wait(remaining):
                    self.close_connection = True
                else:
                    self.wfile.write(body)
            finally:
                peer.close()
                if delay:
                    delay.end()

    with Server(("127.0.0.1", 0), Handler) as server:
        # Readiness can go stale before accept, so bound that wait too.
        server.socket.settimeout(server.timeout)
        server.delay = BodyDelay(0)

        def accept():
            """Poll for requests until the fixture signals that it is stopping."""
            while not stopping.is_set():
                server.handle_request()

        worker = Thread(target=accept)
        try:
            # Defer signals until start has either assigned an ident or failed.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
            try:
                worker.start()
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            yield server
        finally:
            stopping.set()
            if worker.ident is not None:
                worker.join()


def latencies(samples):
    """Summarize observed milliseconds using nearest ranks."""
    return PERCENTILE(samples, 50), PERCENTILE(samples, 95), max(samples)


def probe(operation, deadline):
    """Time the probes and count those that finish before the held bodies are released."""
    samples = []
    completed_before_release = 0
    for i in range(SAMPLES) if deadline is None else count():
        start = monotonic()
        if deadline is not None and start >= deadline:
            break
        operation(i)
        end = monotonic()
        samples.append((end - start) * 1000)
        if deadline is not None and end < deadline:
            completed_before_release += 1
        sleep(PROBE_INTERVAL)
    return samples, completed_before_release


def status_fields(path):
    """Read the kernel's status fields for the running mount daemon."""
    return dict(line.split(":", 1) for line in path.read_text().splitlines() if ":" in line)


def thread_peak(status, done):
    """Sample the daemon's thread count until the cold-read cell finishes."""
    peak = int(status_fields(status)["Threads"])
    while not done.wait(PROBE_INTERVAL):
        peak = max(peak, int(status_fields(status)["Threads"]))
    return peak


def read_grain(file, expected):
    """Read and compare the bytes of one direct FUSE request."""
    LAB["require"](os.pread(file.fileno(), GRAIN_BYTES, 0) == expected,
                   "the mounted grain differs from the published bytes")


def cell(pool, origin, view, data, hot, label, status=None):
    """Read distinct cold grains and time the four probes while the origin holds bodies."""
    readers, probes = CELLS[label], label != "burst"
    delay = origin.delay = BodyDelay(HOLD_SECONDS if probes else 0.02, hold=probes)

    def read_cold(grain):
        """Record completion before the probe schedule can affect the cold measurement."""
        read_grain(*grain)
        return monotonic()

    with ExitStack() as files:
        names = [f"cold-{label}-{i}" for i in range(readers)]
        cold = [(files.enter_context(open(view / name, "rb", opener=direct)), data[name])
                for name in names]
        start = monotonic()
        reads = [pool.submit(read_cold, grain) for grain in cold]
        done = Event()
        threads = pool.submit(thread_peak, status, done) if status is not None else None
        try:
            if readers:
                LAB["require"](delay.started.wait(10), "no cold range reached the loopback origin")
            jobs = {}
            if probes:
                operations = {name: lambda _, grain=grain: read_grain(*grain)
                              for name, grain in hot.items()}
                operations["ls"] = lambda i: RUN("ls", "--", view / f"ls-{label}-{i}")
                operations["stat"] = lambda i: (view / f"stat-{label}-{i}").stat()
                deadline = delay.release if readers else None
                jobs = {name: pool.submit(probe, operation, deadline)
                        for name, operation in operations.items()}
            completed = max((read.result(timeout=30) for read in reads), default=None)
        finally:
            done.set()
        probes = {name: job.result(timeout=30) for name, job in jobs.items()}
        samples = {name: values for name, (values, _) in probes.items()}
        LAB["require"](len(delay.extents) == readers, "the cell did not fetch its distinct cold grains")
        row = {"latency_ms": {name: latencies(values) if values else None for name, values in samples.items()},
               "samples": {name: len(values) for name, values in samples.items()},
               "completed_before_release": {name: completed for name, (_, completed) in probes.items()}
               if delay.hold and readers else {},
               "cold_ms": (completed - start) * 1000 if completed is not None else None,
               "origin_peak": delay.peak, "origin_requests": delay.requests}
        if threads is not None:
            row["sampled_peak_threads"] = threads.result(timeout=5)
        return row


def direct(path, flags):
    """Open a file with the Linux page-cache bypass flag."""
    return os.open(path, flags | os.O_DIRECT)


def fixture(source):
    """Write distinct sub-minimum-grain files and separate fresh metadata names."""
    names = ["ram", "disk"]
    for label, count in CELLS.items():
        names.extend(f"cold-{label}-{i}" for i in range(count))
        if label != "burst":
            # One probe per interval is the maximum even if every probe is instantaneous.
            for i in range(int(HOLD_SECONDS / PROBE_INTERVAL) + 1 if count else SAMPLES):
                (source / f"ls-{label}-{i}").mkdir()
                (source / f"stat-{label}-{i}").touch()
    generator = random.Random(217)
    data = {name: generator.randbytes(GRAIN_BYTES) for name in names}
    for name, payload in data.items():
        (source / name).write_bytes(payload)
    return data


def unmount_fixture(target, image=None):
    """Detach the fixture mount at its private target if its source matches."""
    if LAB["mount_id"](target) is None:
        return
    source, filesystem = RUN("findmnt", "--noheadings", "--nocanonicalize",
                             "--output", "SOURCE,FSTYPE", "--mountpoint", target).split()
    if image is None:
        if source == b"gran" and filesystem in (b"fuse", b"fuse.gran"):
            RUN("umount", "-l", "--", target)
    else:
        devices = RUN("losetup", "--associated", image, "--list", "--noheadings", "--output", "NAME")
        if filesystem == b"ext4" and source in devices.split():
            RUN("umount", "--", target)


def cache_hits(log, rows):
    """Read the teardown event and verify the counters cover the completed cache probes."""
    events = (json.loads(line) for line in log.splitlines() if line.startswith("{"))
    counters, = (event for event in events if event.get("event") == "client.mount.read_counters")
    hits = {"ram": counters["ram_hits"], "disk": counters["cache_hits"]}
    LAB["require"](all(actual >= sum(row["samples"].get(tier, 0) for row in rows.values())
                       for tier, actual in hits.items()),
                   "the mount counters did not record both sets of cache hits")
    return hits


def baseline(work):
    """Publish and measure one volume with an owned mount and disk image."""
    args = SimpleNamespace(gran=BINARIES / "gran", results=work)
    environment = {"PATH": os.environ["PATH"], "HOME": str(work), "GRANARY_STORE": "memory:",
                   "GRANARY_ALLOW_UNAUTHENTICATED_WRITES": "true", "RUST_LOG": "info"}
    source, view, disk = (work / name for name in ("source", "view", "disk"))
    for folder in (source, view, disk):
        folder.mkdir()
    data = fixture(source)
    cert, key, pin = LAB["tls_keys"](work)
    image = work / "cache.ext4"
    RUN("truncate", "-s", "2G", image)
    RUN("mkfs.ext4", "-q", "-F", image)
    log = work / "mount.log"
    with ExitStack() as cleanup:
        cleanup.callback(unmount_fixture, disk, image)
        RUN("mount", "-o", "loop", image, disk)
        pool = cleanup.enter_context(ThreadPoolExecutor(max_workers=READERS + 5))
        _, address = cleanup.enter_context(LAB["granary_server"](
            BINARIES / "granary-server", work / "server.log", environment, cert, key))
        LAB["publish"](args, work, source, 1, ["--endpoint", "https://" + address, "--pin", pin],
                       show_failure_stdout=True)
        origin = cleanup.enter_context(delaying_origin(address, cert, key))
        daemon = cleanup.enter_context(ExitStack())
        cleanup.callback(unmount_fixture, view)
        child = daemon.enter_context(LAB["process"](
            [args.gran, "--log-format", "json", "mount", "artifact-releases", view,
             "--endpoint", f"https://127.0.0.1:{origin.server_port}", "--pin", pin,
             "--root-key", LAB["publisher_key"](work), "--cache-dir", disk / "cache",
             "--seq", "1", "--no-manifest-prefetch"], log, environment))
        LAB["wait_for"](child, lambda: LAB["mount_id"](view), log)
        hot = {name: (cleanup.enter_context(open(view / name, "rb", opener=direct)), data[name])
               for name in ("ram", "disk")}
        read_grain(*hot["disk"])
        filler = disk / "watermark"
        RUN("fallocate", "-l", "1100M", filler)
        read_grain(*hot["ram"])
        filler.unlink()
        status = Path(f"/proc/{child.pid}/status")
        rows = {label: cell(pool, origin, view, data, hot, label, status if label == "32" else None)
                for label in CELLS}
        daemon_stats = {"peak_rss_kib": int(status_fields(status)["VmHWM"].split()[0]),
                        "sampled_peak_threads": rows["32"].pop("sampled_peak_threads")}
        for file, _ in hot.values():
            file.close()
        RUN(args.gran, "umount", view)
        LAB["require"](child.wait(timeout=15) == 0, "the mount daemon did not shut down cleanly")
        rows["cache_hits"] = cache_hits(log.read_text(), rows)
        rows["daemon"] = daemon_stats
    return rows


def measure():
    """Run in the private mount namespace and remove scratch only after both mounts clear."""
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    RUN("mount", "-t", "tmpfs", "-o", "mode=0755,nodev,nosuid", "tmpfs", "/run")
    target = SCRIPTS.parent / "target"
    # The mount lookups use the kernel's target spelling without canonicalizing.
    scratch = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="gran-mount-reads-")).resolve(strict=True)
    try:
        path = os.environ["PATH"]
        os.environ.clear()
        os.environ.update(PATH=path, HOME=str(scratch), LC_ALL="C")
        rows = baseline(scratch)
    finally:
        try:
            for mount in (scratch / "view", scratch / "disk"):
                LAB["require"](LAB["mount_id"](mount) is None, f"a filesystem is still mounted at {mount}")
        except (Exception, KeyboardInterrupt) as error:
            detail = "interrupted" if isinstance(error, KeyboardInterrupt) else str(error)
            print(f"Mount cleanup could not be verified ({detail}), so inspect the retained scratch directory "
                  f"with sudo ls -la -- {shlex.quote(str(scratch))}", file=sys.stderr)
            raise SystemExit(1) from error
        shutil.rmtree(scratch)
    with tempfile.NamedTemporaryFile("w", prefix="gran-mount-reads-", suffix=".json", delete=False,
                                     dir=target) as output:
        json.dump(rows, output, indent=2)
        output.write("\n")
        os.fchmod(output.fileno(), 0o644)
    print("cold readers  origin peak         RAM n/p50/p95/max        disk n/p50/p95/max"
          "          ls n/p50/p95/max        stat n/p50/p95/max (ms)")
    for name in ("quiet", "1", "4", "32"):
        row = rows[name]
        values = ["/".join([str(row["samples"][key]), *(f"{v:.2f}" for v in row["latency_ms"][key] or ())])
                  for key in ("ram", "disk", "ls", "stat")]
        print(f"{name:>12}  {row['origin_peak']:>11}", *(value.rjust(25) for value in values))
        if row["completed_before_release"]:
            counts = row["completed_before_release"]
            print("  Completed before origin release", *(f"{probe} {n}" for probe, n in counts.items()))
    burst, daemon = rows["burst"], rows["daemon"]
    print(f"{READERS}-reader burst with 20 ms bodies took {burst['cold_ms']:.2f} ms "
          f"with origin peak {burst['origin_peak']}. Daemon peak RSS {daemon['peak_rss_kib']} KiB, "
          f"sampled peak threads during the 32-reader cell {daemon['sampled_peak_threads']}.")
    print(output.name)


def main():
    """Enter an isolated mount namespace before running the root fixture."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error(f"the mount fixture requires Linux and root. Run {MOUNT_COMMAND}")
    if not all(os.access(BINARIES / name, os.X_OK) for name in ("gran", "granary-server")):
        parser.error("the fixture binaries are missing or not executable. Run "
                     "cargo build --locked -p granary-cli -p granary-server")
    if missing := FLEET["missing_key_exchange"]():
        parser.error(missing)
    os.execvp("unshare", ["unshare", "--mount", "--propagation", "private", "--",
                         sys.executable, "-I", "-c", "import runpy, sys; runpy.run_path(sys.argv[1])['measure']()",
                         str(Path(__file__).resolve())])


if __name__ == "__main__":
    main()
