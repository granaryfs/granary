#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Measure whole-process memory for GranaryFS on Linux."""

import argparse
import http.client
import json
import math
import os
import platform
import random
import re
import resource
import runpy
import secrets
import select
import shlex
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import xml.etree.ElementTree as ElementTree
from collections import Counter
from contextlib import ExitStack, closing, contextmanager, suppress
from pathlib import Path
from time import monotonic, sleep
from types import SimpleNamespace
from urllib.parse import quote

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
TARGET = ROOT / "target"
SCRATCH = TARGET / "tmp"
GRAN = TARGET / "release/gran"
SERVER = TARGET / "release/granary-server"
BIN_FIXTURE = TARGET / "release/examples/measure_memory_bin"
LAB = runpy.run_path(SCRIPTS / "artifact-gateway-lab.py")
MOUNTS = runpy.run_path(SCRIPTS / "measure-mount-reads.py")
PARSE_MOUNT_TABLE = runpy.run_path(SCRIPTS / "mountinfo-fuse-options.py")["parse_table"]
POSIX = runpy.run_path(SCRIPTS / "posix-conformance.py")
FLEET = runpy.run_path(SCRIPTS / "fleet-loadgen.py")
SHIELD_BENCHMARK = runpy.run_path(SCRIPTS / "shield-benchmark.py")
RESET_PEAK_MEMORY = SHIELD_BENCHMARK["reset_peak_memory"]
PROC_STAT_FIELDS = SHIELD_BENCHMARK["proc_stat_fields"]
RUN, REQUIRE = LAB["run"], LAB["require"]
STATUS = MOUNTS["status_fields"]
CAPTURE = POSIX["capture"]
BUILD = "cargo build --offline --locked --release --jobs 4 -p granary-cli -p granary-server"
BUILD_BIN = ("cargo build --offline --locked --release --jobs 4 -p granary-store "
             "--no-default-features --features codec --example measure_memory_bin")
BUILD_MEASURED = BUILD + " --features granary-server/measure-bodies"
CURL_REQUIREMENT = "uploads and slow-clients need curl 8.3 or later with HTTP/2 support"

GIB = 1024**3
MIB = 1024**2
INDEX_LIMIT = 64 * MIB
SNAPSHOT_HEADER = b"GRNI\x00\x01\x01"
JOURNAL_HEADER = b"GRNI\x00\x01\x02"
TOUCH_ID = b"\x55" * 32
# The complete touch record from cacheindex::tests::JOURNAL_GOLDEN_HEX.
TOUCH_RECORD = b"\x02" + TOUCH_ID + bytes.fromhex("ed887ad1")
STATUS_KEYS = ("VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem")
ROLLUP_KEYS = ("Rss", "Pss", "Pss_Anon", "Pss_File", "Pss_Shmem")
MOUNT_CASES = {"cache-compact", "equal-folders", "mounts", "kernel-names"}
SIZES = {
    "server-start": (300, 3_000),
    "signature-suites": (300, 3_000),
    "cache-start": (140_000, 1_400_000),
    "cache-compact": (140_000, 1_400_000),
    "equal-folders": (5_000, 50_000),
    "mounts": (5_000, 50_000),
    "kernel-names": (5_000, 50_000),
    "uploads": (1, 10),
    "slow-clients": (8, 80),
    "large-answer": (1, 1),
    "upload-growth": (1, 10),
    "half-answer": (1, 1),
}
CASES = tuple(SIZES)
MINIO_CASES = {"large-answer", "upload-growth", "half-answer"}
HTTP_CASES = {"uploads", "slow-clients"} | MINIO_CASES
BIN_BYTES = 64 * MIB
GROWTH_BYTES = BIN_BYTES + 64 * 1024
LARGE_ANSWER_BYTES = 78_479_383  # The server's DECLARED_MAX_EXTENT.
HALF_HOLD_SECONDS = 3
SLOW_BYTES = 8 * MIB
SLOW_RATE = 16 * 1024
SLOW_SECONDS = 60
SLOW_MIN_RATE_PERCENT = 90
PROBE_BYTES = 4096
SAMPLE_INTERVAL = 0.05
SHORT_PHASE_INTERVAL = 0.001
SUITE_REPETITIONS = 5
SUITE_SAMPLES = 20
SUITE_OPENS = 10
# The TLS numbers of the key exchanges that a GranaryFS server can choose.
KEY_EXCHANGES = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x001D: "x25519", 0x11EC: "X25519MLKEM768"}
MINIO_LIMITS = ("The traffic between the server and MinIO is not in the received bytes. The time of a publication "
                "includes MinIO, and the server peak does not.")
BODY_BUDGETS = ("counted_upload_bytes", "counted_answer_bytes")
RECEIVED_BYTES = 'transport_body_bytes_total{direction="up"}'
READ_REQUESTS = {
    operation: tuple(f'requests_total{{operation="{operation}",result="{result}"}}'
                     for result in ("ok", "redirect", "refused", "failed", "cancelled"))
    for operation in ("get_root", "get_meta", "get_bin_range")
}
CLIENT_COUNTERS = (RECEIVED_BYTES, *(name for names in READ_REQUESTS.values() for name in names))
READY_TIMEOUT = 90
VOLUME = "artifact-releases"
SENTINEL = b"GranaryFS memory baseline\n"


def memory_fields(fields, names):
    """Read the named Linux memory counters in KiB."""
    values = {}
    for name in names:
        match = re.fullmatch(r"\s*([0-9]+)\s+kB\s*", fields.get(name) or "")
        if not match:
            raise ValueError(f"missing or invalid kernel memory counter {name}")
        values[name] = int(match[1])
    return values


def file_cache_kib(fields):
    """Estimate host file cache from Cached with shared memory subtracted."""
    values = memory_fields(fields, ("Cached", "Shmem"))
    return max(0, values["Cached"] - values["Shmem"])


def check_resources(available_ram, free_disk, ram_required, disk_required):
    """Refuse before making a fixture when free capacity is below its reserves."""
    if available_ram < ram_required:
        raise ValueError(f"the case needs {ram_required / GIB:g} GiB of available RAM, "
                         f"and {available_ram / GIB:.2f} GiB is available")
    if free_disk < disk_required:
        raise ValueError(f"the case needs {disk_required / GIB:g} GiB of free disk, "
                         f"and {free_disk / GIB:.2f} GiB is free")


def check_scratch_permissions(scratch):
    """Check the ancestor write modes that authority startup would refuse."""
    scratch = scratch.resolve(strict=True)
    for path in (*reversed(scratch.parents), scratch):
        mode = stat.S_IMODE(path.stat().st_mode)
        writable = mode & (stat.S_IWGRP | stat.S_IWOTH)
        if writable and not mode & stat.S_ISVTX:
            who = {stat.S_IWGRP: "g", stat.S_IWOTH: "o", stat.S_IWGRP | stat.S_IWOTH: "go"}[writable]
            raise ValueError(f"{path}: mode {mode:04o} lets group or other write, and it is not sticky, "
                             f"run chmod {who}-w {shlex.quote(str(path))}")


def drop_from_file_cache(path):
    """Write a file's pages to storage and ask the kernel to drop them from its file cache."""
    with path.open("rb") as stream:
        os.fsync(stream.fileno())
        os.posix_fadvise(stream.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


def storage_read_bytes(pid):
    """Read how many bytes the kernel fetched from storage for a process."""
    return int(STATUS(Path("/proc") / str(pid) / "io")["read_bytes"])


def check_scratch_storage(scratch):
    """Refuse a folder whose files cannot leave memory, because uncached-open would measure nothing."""
    with tempfile.NamedTemporaryFile(dir=scratch) as probe:
        path = Path(probe.name)
        path.write_bytes(os.urandom(MIB))
        drop_from_file_cache(path)
        before = storage_read_bytes("self")
        path.read_bytes()
        if storage_read_bytes("self") - before < MIB:
            raise ValueError(f"the files in {scratch} stay in memory, as on tmpfs, so uncached-open cannot read "
                             "the log from storage. Use a checkout in a folder on a disk, such as /var/tmp")


def memory_cgroups():
    """Find the current group and visible ancestors on a conventional cgroup v2 mount."""
    root = Path("/sys/fs/cgroup")
    for row in Path("/proc/self/cgroup").read_text().splitlines():
        if row.startswith("0::/"):
            group = root / row.removeprefix("0::/")
            if not group.is_relative_to(root) or ".." in group.parts:
                break
            return tuple(path for path in (group, *group.parents)
                         if path.is_relative_to(root) and (path / "memory.current").is_file())
    return ()


def read_memory_stat(group):
    """Read the counters from a cgroup v2 memory.stat file."""
    return dict(row.split() for row in (group / "memory.stat").read_text().splitlines())


def available_ram_bytes(meminfo, groups):
    """Use the tightest known host or cgroup limit for the preflight."""
    available = memory_fields(meminfo, ("MemAvailable",))["MemAvailable"] * 1024
    for group in groups:
        limit = (group / "memory.max").read_text().strip()
        if limit != "max":
            used = int((group / "memory.current").read_text())
            # Inactive file pages are a conservative estimate of reclaimable cache.
            reclaimable = int(read_memory_stat(group)["inactive_file"])
            available = min(available, max(0, int(limit) - max(0, used - reclaimable)))
    return available


def page_cache_sample(groups):
    """Sample host file cache and, if available, the benchmark group's file cache."""
    result = {"host_file_cache_kib": file_cache_kib(STATUS(Path("/proc/meminfo")))}
    if groups:
        fields = read_memory_stat(groups[0])
        result["cgroup_file_cache_kib"] = max(0, int(fields["file"]) - int(fields["shmem"])) // 1024
    return result


class MemoryPeaks:
    """Keep kernel process peaks and independently sampled cohort peaks."""

    def __init__(self):
        """Start with no samples and no reported processes."""
        self.processes = {}
        self.cohort_sampled_peak_rss_shared_pages_counted_per_process_kib = 0
        self.cohort_sampled_peak_pss_kib = None
        self.samples = 0

    def record(self, rows, *, complete=True):
        """Record process counters from one sweep and cohort totals from a full sweep."""
        if not rows:
            return
        self.samples += 1
        if complete:
            rss = sum(row["VmRSS"] for row in rows.values())
            self.cohort_sampled_peak_rss_shared_pages_counted_per_process_kib = max(
                self.cohort_sampled_peak_rss_shared_pages_counted_per_process_kib, rss)
            if all("smaps_rollup_Pss" in row for row in rows.values()):
                pss = sum(row["smaps_rollup_Pss"] for row in rows.values())
                self.cohort_sampled_peak_pss_kib = max(self.cohort_sampled_peak_pss_kib or 0, pss)
        for pid, row in rows.items():
            peak = self.processes.setdefault(pid, {"VmHWM": 0})
            peak["VmHWM"] = max(peak["VmHWM"], row["VmHWM"])
            previous = peak.get("sampled_at_peak_rss_kib")
            if previous is None or row["VmRSS"] > previous["VmRSS"]:
                peak["sampled_at_peak_rss_kib"] = {
                    name: value for name, value in row.items() if name != "VmHWM"
                }


def check_sample_process(child, log):
    """Report a measured child's exit with the tail of its own log."""
    if (status := child.poll()) is not None:
        error = subprocess.CalledProcessError(status, child.args, stderr=log.read_bytes())
        raise LAB["command_failure"]("sample measured process", error) from None


@contextmanager
def report_child_exit(child, log):
    """Report the child's exit instead of the read error that it caused."""
    check_sample_process(child, log)
    try:
        yield
    except (OSError, RuntimeError, ValueError):
        # An exiting process can lose its endpoint and counters before wait reports its status.
        with suppress(subprocess.TimeoutExpired):
            child.wait(timeout=1)
        check_sample_process(child, log)
        raise


class MemoryReleased(ValueError):
    """The status of an ending process no longer has any memory counter."""


def sample_process(child):
    """Read required status fields and the available smaps rollup counters."""
    proc = Path("/proc") / str(child.pid)
    fields = STATUS(proc / "status")
    if not any(name in fields for name in STATUS_KEYS):
        raise MemoryReleased("the process has no kernel memory counters")
    row = memory_fields(fields, STATUS_KEYS)
    try:
        rollup = STATUS(proc / "smaps_rollup")
    except (FileNotFoundError, PermissionError):
        return row
    row.update({f"smaps_rollup_{name}": value for name, value in
                memory_fields(rollup, [name for name in ROLLUP_KEYS if name in rollup]).items()})
    return row


class Observation:
    """Collect memory through one measured phase, including a final live sample."""

    def __init__(self, groups):
        """Take the file-cache baseline before the caller starts the clock at launch."""
        self.groups = groups
        self.cache_before = page_cache_sample(groups)
        self.cache_peak = {}
        self.peaks = MemoryPeaks()
        self.body_budgets = self.store = self.observe_body = None

    def sample_memory(self, child, log):
        """Read process memory, with separate budget scrapes on either side when enabled."""
        with report_child_exit(child, log):
            if self.body_budgets is not None:
                before = self.body_budgets()
            row = sample_process(child)
            if self.body_budgets is not None:
                row["body_budget_bytes_before_memory"] = before
                row["body_budget_bytes_after_memory"] = self.body_budgets()
        return row

    def sample(self, children, *, complete=True):
        """Sweep process memory and file-cache counters and reject an exit during the sweep."""
        rows = {}
        if self.store is not None:
            check_measured_store(self.store)
        if self.observe_body is not None:
            self.observe_body()
        for child, log in children:
            rows[child.pid] = self.sample_memory(child, log)
        self.cache_after = page_cache_sample(self.groups)
        for child, log in children:
            check_sample_process(child, log)
        if self.store is not None:
            check_measured_store(self.store)
            self.after, = rows.values()
        self.peaks.record(rows, complete=complete)
        for name, value in self.cache_after.items():
            self.cache_peak[name] = max(self.cache_peak.get(name, 0), value)
        return rows

    def wait(self, children, ready, *, timeout=None, sampled=None, interval=SAMPLE_INTERVAL):
        """Check readiness before each sweep and close the phase after its final live sample."""
        timeout = READY_TIMEOUT if timeout is None else timeout
        while monotonic() - self.start < timeout:
            finished = ready()
            rows = self.sample(children)
            if sampled is not None:
                sampled(rows)
            if finished:
                return monotonic()
            sleep(interval)
        raise RuntimeError(f"the measured processes did not reach readiness within {timeout} seconds")

    def result(self, finished, count, unit):
        """Calculate throughput and report the peaks from the same observation window."""
        elapsed = finished - self.start
        return {
            "work_count": count,
            "throughput_unit": unit + "/s",
            "throughput_per_s": count / elapsed,
            "waiting_ms": elapsed * 1000,
            "process_kernel_peak_rss_kib": max(
                row["VmHWM"] for row in self.peaks.processes.values()),
            "cohort_sampled_peak_pss_kib": self.peaks.cohort_sampled_peak_pss_kib,
            "cohort_sampled_peak_rss_shared_pages_counted_per_process_kib": (
                self.peaks.cohort_sampled_peak_rss_shared_pages_counted_per_process_kib),
            "processes": self.peaks.processes,
            "sample_count": self.peaks.samples,
            "page_cache_before_kib": self.cache_before,
            "page_cache_after_kib": self.cache_after,
            "page_cache_sampled_peak_kib": self.cache_peak,
        }


def write_cache_index(index, snapshot_count, journal_count):
    """Populate an owned cache index with sorted rows and independently sized touches."""
    if not (1 <= snapshot_count and 1 <= journal_count
            and 15 + snapshot_count * 36 <= INDEX_LIMIT
            and 7 + journal_count * len(TOUCH_RECORD) <= INDEX_LIMIT):
        raise ValueError("snapshot and journal counts must be positive and fit within 64 MiB each")
    with (index / "snapshot").open("wb") as stream:
        stream.write(SNAPSHOT_HEADER)
        stream.write(struct.pack(">Q", snapshot_count))
        for i in range(snapshot_count - 1):
            stream.write(i.to_bytes(32, "big") + b"\x00\x00\x00\x01")
        stream.write(TOUCH_ID + b"\x00\x00\x00\x01")
    with (index / "journal").open("wb") as stream:
        stream.write(JOURNAL_HEADER)
        block_count, tail_count = divmod(journal_count, 4096)
        block = TOUCH_RECORD * 4096
        for _ in range(block_count):
            stream.write(block)
        stream.write(TOUCH_RECORD * tail_count)


def publisher_fixture(work):
    """Make a private signing seed in the format used by gran publish."""
    key, _ = LAB["asset_keys"](work)
    private = RUN("openssl", "pkey", "-in", key, "-outform", "DER", step="encode publisher seed")
    public = RUN("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", step="encode publisher key")
    REQUIRE(len(private) == 48 and private[:16].hex() == "302e020100300506032b657004220420"
            and len(public) == 44 and public[:12].hex() == "302a300506032b6570032100",
            "unexpected Ed25519 fixture key encoding")
    (work / "publisher").write_bytes(private[16:])
    (work / "publisher.pub").write_bytes(public[12:])
    return LAB["publisher_key"](work)


def read_command(cache, root_key, connection, gran=None):
    """Build the pinned read used to initialize or open the fixture cache, with this checkout's gran by default."""
    trust = ["--root-key", root_key] if root_key else []
    return [gran or GRAN, "cat", VOLUME, "sentinel", "--cache-dir", cache, "--seq", "1", *trust, *connection]


def listening_address(log):
    """Find the loopback address of the newly listening server."""
    match = re.search(r'"addr":"(127\.0\.0\.1:[1-9][0-9]*)"', log.read_text())
    return match[1] if match else None


def stop_server(child):
    """Observe a clean shutdown before reusing the authority directory."""
    REQUIRE(child.poll() is None, "server exited before shutdown")
    child.terminate()
    REQUIRE(child.wait(timeout=20) == 0, "server did not shut down cleanly")


def count_log_records(log):
    """Count v1 record and commit-mark pairs in the clean fixture decision log."""
    # Frame layout from granary_core::authlog. The server checks record contents on replay.
    with log.open("rb") as stream:
        envelope = stream.read(12)
        if len(envelope) != 12 or not envelope.startswith(b"GRNALOG\0\x00\x01"):
            raise ValueError("invalid fixture decision log envelope")
        length = int.from_bytes(envelope[10:12], "big")
        if not 62 <= length <= 124:
            raise ValueError("invalid fixture decision log envelope")
        if len(stream.read(length - 12)) != length - 12:
            raise ValueError("truncated fixture decision log envelope")
        count = 0
        while header := stream.read(31):
            body_length = int.from_bytes(header[27:31], "big")
            if len(header) != 31 or body_length > 262_144:
                raise ValueError("invalid fixture decision log record frame")
            stream.seek(body_length + 32, os.SEEK_CUR)
            mark = stream.read(97)
            if len(mark) != 97 or not mark.startswith(b"GRNCOMIT"):
                raise ValueError("invalid fixture decision log commit mark")
            count += 1
    if not count:
        raise ValueError("fixture decision log contains no records")
    return count


def authority_fixture(work, env, root_key, server):
    """Prepare an authority volume with a server program.

    Return its server settings, TLS files, pin and writer options.
    """
    cert, key, pin = LAB["tls_keys"](work)
    # The fixture CA and the client identity are confined to this scratch directory.
    RUN("openssl", "req", "-x509", "-sha384", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:secp384r1", "-nodes", "-subj", "/CN=memory fixture CA",
        "-days", "1", "-keyout", work / "ca.key", "-out", work / "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE", step="create fixture CA")
    with LAB["command_step"]("create fixture client certificate"):
        POSIX["certificate"](work, "client")
    state, enrollment, source = (work / name for name in ("state", "enrollment", "source"))
    for directory in (state, enrollment, source):
        directory.mkdir(mode=0o700)
    with LAB["command_step"]("initialise fixture authority"):
        CAPTURE([server, "initialise", "--state-dir", state, "--volume", VOLUME], env=env)
    with LAB["command_step"]("mint fixture enrollment"):
        CAPTURE([server, "enrollment", "mint", "--dir", enrollment,
                 "--tenant", "memory", "--credential", work / "client.pem"], env=env)
    settings = env | {
        "GRANARY_AUTHORITY": "single-process",
        "GRANARY_AUTHORITY_STATE_DIR": str(state),
        "GRANARY_AUTHORITY_ENROLLMENT_DIR": str(enrollment),
        "GRANARY_AUTHORITY_CLIENT_CA": str(work / "ca.pem"),
        "GRANARY_AUTHORITY_VOLUMES": VOLUME,
        "GRANARY_AUTHORITY_VOLUME_ARTIFACT_RELEASES_PUBLISHER_KEYS": root_key,
        "GRANARY_LISTEN": "127.0.0.1:0",
        "GRANARY_TLS_CERT": str(cert),
        "GRANARY_TLS_KEY": str(key),
    }
    return settings, (cert, key), pin, ["--client-cert", work / "client.pem",
                                        "--client-key", work / "client.key", "--credential-context", "memory"]


@contextmanager
def authority_history(work, count, settings, tls, pin, writer, programs):
    """Publish a real decision history, then yield its live server and a reader's connection options."""
    args = SimpleNamespace(gran=programs.gran, results=work)
    with LAB["granary_server"](programs.server, work / "prepare.log", settings, *tls) as (child, addr):
        connection = ["--endpoint", "https://" + addr, "--pin", pin]
        for seq in range(1, count + 1):
            (work / "source/sentinel").write_text(f"version {seq}\n")
            LAB["publish"](args, work, work / "source", seq, [*connection, *writer], mode="authority",
                           show_failure_stdout=True)
        yield child, connection
        stop_server(child)


def pooled_samples(samples):
    """Report the middle sample of each number, the range of a count that differs, and every sample."""
    columns = {name: [sample[name] for sample in samples] for name in samples[0]}
    times = columns.pop("waiting_ms")
    return {name: statistics.median_low(values) for name, values in columns.items()} | {
        "waiting_ms": statistics.median(times),
        "count_ranges": {name: [min(values), max(values)]
                         for name, values in columns.items() if len(set(values)) > 1},
        "samples": samples,
    }


def log_opens(work, publications, settings, groups, start, server, *, interval=SAMPLE_INTERVAL, repeats=None):
    """Measure two clean starts from the finished decision log.

    With repeats, time the second start that many times, and then as many starts after the log
    has left the kernel's file cache. Report how much each start read from storage.
    """
    log_path = work / "state" / f"{VOLUME}.log"
    log_bytes = log_path.stat().st_size
    log_records = count_log_records(log_path)
    log_digest = LAB["file_hash"](log_path)
    prep_seconds = monotonic() - start
    phases = {"first-open": 1, "second-open": repeats or 1} | ({"uncached-open": repeats} if repeats else {})
    for phase, starts in phases.items():
        observation, samples = None, []
        for number in range(1, starts + 1):
            log = work / f"{phase}-{number}.log"
            if phase == "uncached-open":
                drop_from_file_cache(log_path)
            # The file-cache baseline of uncached-open is taken without the log.
            observation = observation or Observation(groups)
            observation.start = monotonic()
            with LAB["process"]([server], log, settings) as child:
                finished = observation.wait([(child, log)], lambda: listening_address(log), interval=interval)
                storage = storage_read_bytes(child.pid) if repeats else None
                stop_server(child)
            REQUIRE(LAB["file_hash"](log_path) == log_digest,
                    "the authority rewrote the decision log during replay")
            samples.append({"waiting_ms": (finished - observation.start) * 1000, "storage_read_bytes": storage})
            if phase == "second-open" and repeats:
                REQUIRE(storage < log_bytes,
                        f"second-open read {storage} bytes from storage, and the log has {log_bytes}, so the log may "
                        "not have come from the kernel's file cache. The machine may be short of memory, so free some "
                        "and run the case again")
            if phase == "uncached-open":
                REQUIRE(storage >= log_bytes,
                        f"uncached-open read only {storage} of {log_bytes} log bytes from storage")
        # The clock ran only while a server started.
        finished = observation.start + sum(sample["waiting_ms"] for sample in samples) / 1000
        yield observation.result(finished, log_records * starts, "records") | (
            pooled_samples(samples) if repeats else {}) | {
            "phase": phase, "fixture_seconds": prep_seconds, "publications": publications,
            "log_bytes": log_bytes, "log_unchanged": True,
        }


def server_start(work, count, env, groups):
    """Publish a real decision history, then measure two clean starts from it."""
    start = monotonic()
    settings, tls, pin, writer = authority_fixture(work, env, publisher_fixture(work), SERVER)
    with authority_history(work, count, settings, tls, pin, writer, SimpleNamespace(gran=GRAN, server=SERVER)):
        pass
    yield from log_opens(work, count, settings, groups, start, SERVER)


# Each suite's name, with the function that writes its publisher key and returns the trust text
# for --root-key. Add a suite here once the release programs sign and check its versions.
SIGNATURE_SUITES = {"ed25519": publisher_fixture}
# The one suite of a --baseline checkout, which signs as the programs did before the new suites.
BASELINE_SUITE = ("ed25519", publisher_fixture)


def program_identity(checkout, programs):
    """Name the commit of a checkout and the hashes of the programs in it."""
    return {
        "commit": CAPTURE(["git", "-c", f"safe.directory={checkout}", "rev-parse", "HEAD"],
                          cwd=checkout).decode().strip(),
        "binary_sha256": {path.name: LAB["file_hash"](path) for path in programs},
    }


def measured_builds(baseline):
    """List what signature-suites measures: each suite of this checkout, and the baseline's one."""
    builds = [SimpleNamespace(name="current", suite=suite, make_key=make_key, checkout=ROOT,
                              gran=GRAN, server=SERVER, command=BUILD)
              for suite, make_key in SIGNATURE_SUITES.items()]
    if baseline is not None:
        suite, make_key = BASELINE_SUITE
        release = baseline / "target/release"
        builds.insert(0, SimpleNamespace(
            name="baseline", suite=suite, make_key=make_key, checkout=baseline, gran=release / GRAN.name,
            server=release / SERVER.name, command=f"(cd {shlex.quote(str(baseline))} && {BUILD})"))
    return builds


def counter_growth(before, after):
    """Return how far each server counter moved, and refuse one that went back."""
    for name, value in after.items():
        REQUIRE(value >= before[name], f"the server counter {name} went down from {before[name]} to {value}")
    return {name: value - before[name] for name, value in after.items()}


def received_body_bytes(snapshot):
    """Read the response body bytes that gran counted as received in its wire snapshot."""
    REQUIRE(snapshot.is_file(), "gran did not write its wire snapshot")
    received = json.loads(snapshot.read_text()).get("response_bytes")
    REQUIRE(type(received) is int and received >= 0, "gran gave no valid count of the response body bytes")
    return received


def tree_bytes(root):
    """Add up the sizes of the files below root, and raise for a folder that cannot be read."""
    def raise_walk_error(error):
        raise error

    return sum((Path(directory) / name).lstat().st_size
               for directory, _, files in os.walk(root, onerror=raise_walk_error) for name in files)


def chosen_key_exchange(answer):
    """Name the key exchange in the ServerHello that starts a TLS 1.3 server's answer."""
    # RFC 8446 sections 4.1.3, 4.2.8 and 5.1. The ServerHello is the one readable answer.
    REQUIRE(len(answer) > 44 and answer[0] == 22 and answer[5] == 2, "the server did not answer with a ServerHello")
    offset = 44 + answer[43] + 3
    end = offset + 2 + int.from_bytes(answer[offset:offset + 2], "big")
    offset += 2
    while offset + 4 <= end <= len(answer):
        kind, length = struct.unpack_from(">HH", answer, offset)
        if kind == 51 and length >= 2 and offset + 4 + length <= end:
            group = int.from_bytes(answer[offset + 4:offset + 6], "big")
            return KEY_EXCHANGES.get(group, f"0x{group:04x}")
        offset += 4 + length
    raise RuntimeError("the server's ServerHello names no key exchange")


@contextmanager
def handshake_relay(address):
    """Forward loopback connections to address, and yield the relay's address and each answer's first bytes."""
    host, _, port = address.partition(":")
    answers = []

    class Relay(socketserver.BaseRequestHandler):
        """Copy one connection in both directions until either side closes it."""

        def handle(self):
            """Keep the first 16 KiB of the server's answer, which hold its ServerHello."""
            answer = bytearray()
            answers.append(answer)
            with suppress(ConnectionError), socket.create_connection((host, int(port))) as server:
                peers = {self.request: server, server: self.request}
                while True:
                    for source in select.select(list(peers), [], [])[0]:
                        if not (data := source.recv(65_536)):
                            return
                        if source is server and len(answer) < 16_384:
                            answer += data
                        peers[source].sendall(data)

    class Server(socketserver.ThreadingTCPServer):
        """Close without waiting for a connection that stays open."""
        daemon_threads = True

    with Server(("127.0.0.1", 0), Relay) as relay:
        thread = threading.Thread(target=relay.serve_forever)
        try:
            # Defer signals until start has either assigned an ident or failed.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
            try:
                thread.start()
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            yield f"127.0.0.1:{relay.server_address[1]}", answers
        finally:
            # Without its thread, shutdown would wait forever.
            if thread.ident is not None:
                relay.shutdown()
                thread.join()


def certificate_key(cert):
    """Name the curve of a certificate's key, or its algorithm when it has no curve."""
    text = RUN("openssl", "x509", "-in", cert, "-noout", "-text", step="read a fixture certificate").decode()
    return (re.search(r"ASN1 OID: (\S+)", text) or re.search(r"Public Key Algorithm: (\S+)", text))[1]


def tls_settings(work, root_key, cert, connection, gran):
    """Observe the key exchange of one untimed read, and name the keys of the two certificates."""
    endpoint, *pin = connection[1:]
    with handshake_relay(endpoint.removeprefix("https://")) as (address, answers):
        output = RUN(*read_command(work / "tls-cache", root_key, ["--endpoint", f"https://{address}", *pin], gran),
                     step="read through the TLS relay")
    REQUIRE(output == b"version 1\n", "the read through the TLS relay did not return the published version")
    exchange, *others = {chosen_key_exchange(answer) for answer in answers}
    REQUIRE(not others, f"one read used several key exchanges: {[exchange, *others]}")
    return {"key_exchange": exchange, "server_certificate_key": certificate_key(cert),
            "client_certificate_key": certificate_key(work / "client.pem")}


def stored_objects(store):
    """List every object in the fixture's bucket with its size."""
    # The signature covers the parameters in sorted order, and not every curl sorts them.
    sizes, page = {}, ""
    while True:
        listing = ElementTree.fromstring(LAB["bucket_request"](store, f"?{page}list-type=2"))
        for entry in listing.iterfind("{*}Contents"):
            sizes[entry.findtext("{*}Key")] = int(entry.findtext("{*}Size"))
        truncated = listing.findtext("{*}IsTruncated")
        REQUIRE(truncated in ("true", "false"),
                f"the store's listing does not say whether it is complete: IsTruncated is {truncated!r}")
        if truncated == "false":
            return sizes
        token = listing.findtext("{*}NextContinuationToken")
        REQUIRE(token, "the store's listing is incomplete and gives no token for its next page")
        page = f"continuation-token={quote(token, safe='')}&"


def added_objects(before, after):
    """Add up the objects that one publication stored, and give its version record on its own."""
    REQUIRE(before.items() <= after.items(), "the store lost or changed an object during a publication")
    added = {key: size for key, size in after.items() if key not in before}
    records = [size for key, size in added.items() if key.startswith(f"root/{VOLUME}/")]
    REQUIRE(len(records) == 1, f"one publication stored {len(records)} version records")
    return {"store_bytes_added": sum(added.values()), "version_record_bytes": records[0]}


class ClientGroup:
    """Clients of one phase that run one after the other, with both programs' peaks over all of them."""

    def __init__(self, phase, work, env, groups, server, read_counters):
        """Start new peaks for the clients and for the serving process."""
        self.phase, self.work, self.env, self.server = phase, work, env, server
        self.read_counters = read_counters
        self.client_peaks = MemoryPeaks()
        self.samples = []
        RESET_PEAK_MEMORY(server[0].pid)
        self.observation = Observation(groups)

    def run(self, command, *, show_failure_stdout=False):
        """Run one client to its end, and return its stdout and its sample for the caller to complete."""
        name = f"{self.phase}-{len(self.samples) + 1}"
        log, snapshot = self.work / f"{name}.log", self.work / f"{name}.wire.json"
        command = [*command, "--wire-snapshot", snapshot, "--wire-run-id", self.phase,
                   "--wire-role", "publisher" if self.phase == "publish" else "client-1"]
        finished = None
        sampled = self.client_peaks.samples
        before = self.read_counters()
        self.observation.start = monotonic()
        with LAB["process"](command, log, self.env, pipe_stdout=True) as client:
            def ready():
                """Note the client's exit, or read its memory while it still runs."""
                nonlocal finished
                if client.poll() is None:
                    try:
                        self.client_peaks.record({client.pid: sample_process(client)})
                        return False
                    except (MemoryReleased, ProcessLookupError):
                        # The kernel drops all memory counters of an ending client before wait reports its
                        # status. The rollup then fails with ESRCH. Every other error stops the run.
                        with suppress(subprocess.TimeoutExpired):
                            client.wait(timeout=1)
                        if client.poll() is None:
                            raise
                finished = monotonic()
                return True

            self.observation.wait([self.server], ready, interval=SHORT_PHASE_INTERVAL)
            output = client.stdout.read()
            if client.returncode != 0:
                failure = LAB["command_failure"](
                    self.phase, subprocess.CalledProcessError(client.returncode, command, stderr=log.read_bytes()))
                if show_failure_stdout:
                    raise RuntimeError(f"{failure}\n{output.decode(errors='replace').rstrip()}")
                raise failure
        REQUIRE(self.client_peaks.samples > sampled, f"{self.phase}: the client exited before its memory was read")
        growth = counter_growth(before, self.read_counters())
        self.samples.append({
            "waiting_ms": (finished - self.observation.start) * 1000,
            "body_bytes_received_by_server": growth[RECEIVED_BYTES],
            "body_bytes_received_by_client": received_body_bytes(snapshot),
            "read_requests": {operation: sum(growth[name] for name in names)
                              for operation, names in READ_REQUESTS.items()},
        })
        return output, self.samples[-1]

    def row(self):
        """Report the samples with the memory peaks over the whole group."""
        requests = [sample["read_requests"] for sample in self.samples]
        # The clock ran only while a client did.
        finished = self.observation.start + sum(sample["waiting_ms"] for sample in self.samples) / 1000
        unit = "publications" if self.phase == "publish" else "reads"
        return self.observation.result(finished, len(self.samples), unit) | pooled_samples(
            [{name: value for name, value in sample.items() if name != "read_requests"} for sample in self.samples]
        ) | {
            "phase": self.phase,
            "read_requests": {operation: sum(row[operation] for row in requests) for operation in READ_REQUESTS},
            "samples": self.samples,
            "client_peak_rss_kib": max(row["VmHWM"] for row in self.client_peaks.processes.values()),
            "client_sample_count": self.client_peaks.samples,
            "server_peak_rss_kib": self.observation.peaks.processes[self.server[0].pid]["VmHWM"],
        }


def signature_suite(work, count, env, groups, build, samples, opens, minio):
    """Measure publications, fresh and warm verified reads, and three kinds of log opens for one build and key."""
    start = monotonic()
    with ExitStack() as venue:
        store, minio_process = measured_store(venue, work, env) if minio else (env, None)

        def checked(row):
            """Give a row only while the measured MinIO still runs."""
            if minio:
                check_measured_store(minio_process)
            return row

        root_key = build.make_key(work)
        settings, tls, pin, writer = authority_fixture(work, store, root_key, build.server)
        scraped, read_counters = server_metrics_reader(work, settings, *tls, CLIENT_COUNTERS, build.command)
        log_path = work / "state" / f"{VOLUME}.log"
        with authority_history(work, count, scraped, tls, pin, writer, build) as (child, connection):
            common = {"tls": tls_settings(work, root_key, tls[0], connection, build.gran)}
            clients = common | {"fixture_seconds": monotonic() - start, "publications": count}
            venue_args = (work, env, groups, (child, work / "prepare.log"), read_counters)
            args = SimpleNamespace(gran=build.gran, results=work)
            group = ClientGroup("publish", *venue_args)
            objects = stored_objects(store) if minio else {}
            for seq in range(count + 1, count + samples + 1):
                (work / "source/sentinel").write_text(f"version {seq}\n")
                log_bytes = log_path.stat().st_size
                output, sample = group.run(
                    LAB["publish_command"](args, work, work / "source", seq, [*connection, *writer], mode="authority"),
                    show_failure_stdout=True)
                # The next publication reads its parent from this report.
                (work / f"publish-{seq}.json").write_text(json.dumps(LAB["landed_report"](output, seq)))
                sample["log_bytes_added"] = log_path.stat().st_size - log_bytes
                if minio:
                    before, objects = objects, stored_objects(store)
                    sample.update(added_objects(before, objects))
            yield checked(group.row() | clients)
            for phase in ("read-fresh-cache", "read-warm-cache"):
                group = ClientGroup(phase, *venue_args)
                for number in range(1, samples + 1):
                    cache = work / f"cache-{number}"
                    REQUIRE(phase == "read-warm-cache" or not cache.exists(),
                            "the client cache exists before the first read")
                    output, sample = group.run(read_command(cache, root_key, connection, build.gran))
                    REQUIRE(output == b"version 1\n", f"{phase} did not return the published version")
                    # A read of a fixed version always asks for its record. A full cache holds all the rest.
                    requests = sample["read_requests"]
                    REQUIRE(requests["get_root"] > 0
                            and all((requests[name] > 0) == (phase == "read-fresh-cache")
                                    for name in ("get_meta", "get_bin_range")),
                            f"{phase} made unexpected requests for its cache state: {requests}")
                    record, = (cache / "roots" / VOLUME).iterdir()
                    sample.update(version_record_bytes=record.stat().st_size, client_cache_bytes=tree_bytes(cache))
                yield checked(group.row() | clients)
        # These servers run without metrics, as in server-start.
        with closing(log_opens(work, count + samples, settings, groups, start, build.server,
                               interval=SHORT_PHASE_INTERVAL, repeats=opens)) as rows:
            for row in rows:
                yield checked(row | common | {"server_peak_rss_kib": row["process_kernel_peak_rss_kib"]})


def signature_suites(work, count, env, groups, builds, repeat, *, minio=False):
    """Measure every build in turn, each with its own key, volume, history, store and client caches.

    The first repetition first tries the whole case with a history of one version on each build,
    so that a command which does not fit a build fails before any long history starts.
    Each repetition starts with another build.
    """
    tls = []

    def measure(folder, build, history, samples, opens):
        """Measure one build in its own folder, and require the TLS settings of the first one."""
        suite_work = work / folder
        suite_work.mkdir(mode=0o700)
        with closing(signature_suite(suite_work, history, env, groups, build, samples, opens, minio)) as rows:
            for row in rows:
                tls.append(row["tls"])
                REQUIRE(row["tls"] == tls[0], f"the builds use different TLS settings: {tls[0]} and {row['tls']}")
                yield row | build.identity | {"build": build.name, "signature_suite": build.suite,
                                              "store": "minio" if minio else "memory"}
        shutil.rmtree(suite_work)

    if repeat == 1:
        for build in builds:
            label = f"{build.name}-{build.suite}"
            try:
                with closing(measure(f"trial-{label}", build, 1, 1, 1)) as rows:
                    for _ in rows:
                        pass
            except (OSError, RuntimeError, ValueError) as error:
                raise RuntimeError(f"the trial run of {label} failed before any history: {error}") from error
    first = (repeat - 1) % len(builds)
    for build in builds[first:] + builds[:first]:
        yield from measure(f"{build.name}-{build.suite}", build, count, SUITE_SAMPLES, SUITE_OPENS)


def cache_start(work, count, env, groups):
    """Isolate cache open at the first TCP connection, before any remote cache work."""
    start = monotonic()
    _, _, pin = LAB["tls_keys"](work)
    cache = work / "cache"
    with socket.socket() as listener:
        # Keep the port reserved but not listening while gran creates its cache marker.
        listener.bind(("127.0.0.1", 0))
        addr, port = listener.getsockname()
        command = read_command(cache, None, ["--endpoint", f"https://{addr}:{port}", "--pin", pin])
        index = cache / "index"
        with LAB["command_step"]("cache preparation"):
            creation = subprocess.run(command, env=env, capture_output=True, timeout=60)
        refused = creation.returncode != 0 and b"Connection refused" in creation.stderr
        if not refused or not all((index / name).is_file() for name in ("snapshot", "journal")):
            step = ("cache preparation left an incomplete index" if refused
                    else "cache preparation did not observe a connection refusal")
            error = subprocess.CalledProcessError(creation.returncode, command, stderr=creation.stderr)
            raise LAB["command_failure"](step, error)
        write_cache_index(index, count, count)
        expected = {name: (index / name).stat() for name in ("snapshot", "journal")}
        prep_seconds = monotonic() - start
        listener.listen(1)
        listener.setblocking(False)
        with ExitStack() as cleanup:
            def connect():
                """Hold the first peer without replying to its TLS handshake."""
                try:
                    peer, _ = listener.accept()
                except BlockingIOError:
                    return False
                cleanup.enter_context(peer)
                return True

            observation = Observation(groups)
            observation.start = monotonic()
            log = work / "cache-read.log"
            child = cleanup.enter_context(LAB["process"](command, log, env))
            finished = observation.wait([(child, log)], connect)
            for name, before in expected.items():
                after = (index / name).stat()
                REQUIRE((after.st_ino, after.st_size, after.st_mtime_ns)
                        == (before.st_ino, before.st_size, before.st_mtime_ns),
                        f"cache open repaired or replaced the fixture {name}")
    yield observation.result(finished, 2 * count, "index rows") | {
        "phase": "cache-open-to-first-connect", "fixture_seconds": prep_seconds,
        "snapshot_rows": count, "journal_records": count,
        "index_bytes": {name: meta.st_size for name, meta in expected.items()},
    }


def mounted_paths(targets, *, fuse_only=True, table=Path("/proc/self/mountinfo")):
    """Select exact fixture paths from one kernel mount table read."""
    if not targets:
        return set()
    names = {os.fsencode(path): path for path in targets}
    return {names[row.point] for row in PARSE_MOUNT_TABLE(table.read_bytes())
            if row.point in names and (row.fuse or not fuse_only)}


def kernel_names(count):
    """Generate the distinct names shared by the fixture and the driver."""
    return ["sentinel", *(f"file-{i:06}" for i in range(count - 1))]


def verify_names(view, archive, names, env):
    """Verify the full path set from find and the file contents from tar."""
    paths = CAPTURE(["find", ".", "-print0"], cwd=view, env=env, timeout=90).split(b"\0")
    expected = {b".", b"", *(os.fsencode(f"./{name}") for name in names)}
    REQUIRE(len(paths) == len(expected) and set(paths) == expected,
            "find did not list exactly the published names")
    CAPTURE(["tar", "-cf", archive, "."], cwd=view, env=env | {"COPYFILE_DISABLE": "1"}, timeout=90)
    remaining = set(names)
    with tarfile.open(archive, "r|") as stream:
        root_seen = False
        for entry in stream:
            if entry.name == "." and entry.isdir() and not root_seen:
                root_seen = True
                continue
            name = entry.name.removeprefix("./")
            REQUIRE(entry.isfile() and name in remaining, "tar did not archive the published names")
            REQUIRE(entry.size == len(SENTINEL) and stream.extractfile(entry).read() == SENTINEL,
                    f"tar content did not match the published bytes for {name}")
            remaining.remove(name)
    REQUIRE(root_seen and not remaining, "tar did not archive all the published names")


def kernel_names_driver(view, count, receipt):
    """Keep every descriptor open until the mount has been sampled, then verify traversal."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    required = count + 32
    if soft != resource.RLIM_INFINITY and soft < required:
        resource.setrlimit(resource.RLIMIT_NOFILE, (required, hard))
    names = kernel_names(count)
    delays = []
    with ExitStack() as files:
        started = monotonic()
        for name in names:
            opening = monotonic()
            files.enter_context((view / name).open("rb", buffering=0))
            delays.append((monotonic() - opening) * 1000)
        elapsed = monotonic() - started
        pending = receipt.with_suffix(".tmp")
        pending.write_text(json.dumps({"work_count": len(delays), "open_seconds": elapsed,
                                       "p95_open_ms": FLEET["percentile"](delays, 95)}))
        pending.replace(receipt)
        deadline = monotonic() + READY_TIMEOUT
        while receipt.exists():
            REQUIRE(monotonic() < deadline, "the driver did not receive the mount sample")
            sleep(SAMPLE_INTERVAL)
    verify_names(view, receipt.with_suffix(".tar"), set(names), os.environ)


def measure_kernel_names(work, view, count, env, observation, children):
    """Sample the live mount with all names open and require a complete traversal."""
    receipt = work / "names-ready.json"
    log = work / "names-driver.log"
    command = [sys.executable, "-I", "-c",
               "from pathlib import Path; import runpy, sys; "
               "runpy.run_path(sys.argv[1])['kernel_names_driver']"
               "(Path(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]))",
               str(Path(__file__).resolve()), view, str(count), receipt]
    observation.start = monotonic()
    with LAB["process"](command, log, env, wait_group=POSIX["wait_case_group"]) as driver:
        def ready():
            """Detect a driver exit or the receipt that marks the held descriptors."""
            check_sample_process(driver, log)
            return receipt.is_file()

        observation.wait(children, ready)
        check_sample_process(driver, log)
        info = json.loads(receipt.read_text())
        observed = info["work_count"]
        REQUIRE(observed == count, f"the driver opened {observed} of {count} names")
        receipt.unlink()
        with LAB["command_step"]("verify find and tar on the mount"):
            status = driver.wait(timeout=185)
            if status != 0:
                raise subprocess.CalledProcessError(status, command, stderr=log.read_bytes())
        for child, child_log in children:
            check_sample_process(child, child_log)
    duration = info["open_seconds"]
    return observation.result(observation.start + duration, count, "opens") | {
        "waiting_ms": info["p95_open_ms"], "open_seconds": duration,
        "find_verified": True, "tar_verified": True, "first_limit": None,
    }


def mount_batch(work, views, cache, connection, root_key, env, groups, snapshot_before=None,
                *, measure=None):
    """Measure mount readiness and run any additional workload before shutting down."""
    ready_at = {}
    started = {}
    compacted_rows = None

    def ready():
        """Record mount registration and check the on-disk compaction result, if required."""
        nonlocal compacted_rows
        mounted = mounted_paths(started.keys() - ready_at.keys())
        checked = monotonic()
        for view in mounted:
            ready_at[view] = checked
        if len(ready_at) != len(views):
            return False
        if snapshot_before is None:
            return True
        index = cache / views[0].name / "index"
        if ((index / "snapshot").stat().st_ino == snapshot_before
                or (index / "journal").stat().st_size >= MIB):
            return False
        with (index / "snapshot").open("rb") as snap:
            header = snap.read(15)
        REQUIRE(len(header) == 15 and header.startswith(SNAPSHOT_HEADER),
                "compacted snapshot has invalid header")
        compacted_rows = int.from_bytes(header[7:], "big")
        return True

    with ExitStack() as processes:
        # Stop each daemon first on error, then verify separation from its underlay.
        for view in views:
            processes.callback(MOUNTS["unmount_fixture"], view)
        children = []
        observation = Observation(groups)
        for view in views:
            command = [GRAN, "mount", VOLUME, view, "--foreground", "--root-key", root_key,
                       "--seq", "1", "--cache-dir", cache / view.name, *connection]
            log = work / f"{view.parent.name}-{view.name}.log"
            process = LAB["process"](command, log, env)
            if children:
                ready()
                if monotonic() >= next_sample:
                    observation.sample(children, complete=False)
                    next_sample = monotonic() + SAMPLE_INTERVAL
            started[view] = monotonic()
            if not children:
                observation.start = started[view]
                next_sample = observation.start + SAMPLE_INTERVAL
            children.append((processes.enter_context(process), log))

        finished = observation.wait(children, ready)
        for view in views:
            REQUIRE(CAPTURE(["cat", "--", view / "sentinel"], env=env, timeout=15) == SENTINEL,
                    "mounted sentinel did not match the published bytes")
        workload = measure(children) if measure is not None else {}
        for view, (child, _) in zip(views, children):
            CAPTURE([GRAN, "umount", view], env=env, timeout=35)
            REQUIRE(child.wait(timeout=15) == 0, "mount did not shut down cleanly")
    return observation, finished, {
        "mount_count": len(views),
        "mount_pids": {view.name: child.pid for view, (child, _) in zip(views, children)},
        "mount_waiting_ms": {view.name: (ready_at[view] - started[view]) * 1000 for view in views},
        "compacted_snapshot_rows": compacted_rows,
        **workload,
    }


def mounted_case(case, work, count, env, groups):
    """Publish one volume and run the chosen mount workload against it."""
    start = monotonic()
    cert, key, pin = LAB["tls_keys"](work)
    root_key = publisher_fixture(work)
    source = work / "source"
    source.mkdir()
    names = kernel_names(count) if case == "kernel-names" else ["sentinel"]
    for name in names:
        (source / name).write_bytes(SENTINEL)
    folders = count if case in ("equal-folders", "mounts") else 0
    for i in range(folders):
        path = source / f"dir-{i:06}"
        path.mkdir()
        os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    args = SimpleNamespace(gran=GRAN, results=work)
    with LAB["writable_server"](SERVER, work / "origin.log", env, cert, key, pin) as connection:
        LAB["publish"](args, work, source, 1, connection, show_failure_stdout=True)
        cache = work / "caches"
        cache.mkdir()
        snapshot_before = None
        if case == "cache-compact":
            cache_path = cache / "view-00"
            REQUIRE(CAPTURE(read_command(cache_path, root_key, connection), env=env) == SENTINEL,
                    "cache seed read did not return the published sentinel")
            index = cache_path / "index"
            write_cache_index(index, count, count)
            snapshot_before = (index / "snapshot").stat().st_ino
        prep_seconds = monotonic() - start
        for mounts in (1, 20) if case == "mounts" else (1,):
            # Batch paths differ so the 20-mount comparison starts with fresh caches.
            # Cache compaction uses the one preloaded cache and the matching path suffix.
            batch = work / f"batch-{mounts}"
            batch.mkdir()
            views = [batch / f"view-{i:02}" for i in range(mounts)]
            for view in views:
                view.mkdir()
            batch_cache = cache if case == "cache-compact" else cache / batch.name
            batch_cache.mkdir(exist_ok=True)
            if case == "kernel-names":
                def measure(children):
                    """Observe the name workload separately from mount readiness."""
                    return measure_kernel_names(work, views[0], count, env, Observation(groups), children)

                _, _, details = mount_batch(
                    work, views, batch_cache, connection, root_key, env, groups, measure=measure)
                yield details | {"phase": case, "fixture_seconds": prep_seconds}
                continue
            observation, finished, details = mount_batch(
                work, views, batch_cache, connection, root_key, env, groups, snapshot_before)
            if case == "cache-compact":
                REQUIRE(details["compacted_snapshot_rows"] >= count,
                        "compaction retained fewer rows than the loaded snapshot")
                measure, unit = count, "snapshot rows"
            elif case == "equal-folders":
                measure, unit = count, "directory references"
            else:
                measure, unit = mounts, "mounts"
            yield observation.result(finished, measure, unit) | details | {
                "phase": f"{mounts}-mount" if case == "mounts" else case,
                "fixture_seconds": prep_seconds, "equal_folder_references": folders,
                "snapshot_rows": count if case == "cache-compact" else None,
                "journal_records": count if case == "cache-compact" else None,
            }


def http_load_result(case, rows, count, probe, *, bin_bytes=BIN_BYTES):
    """Accept only complete PUTs or range reads held for the full observation window."""
    uploads = case == "uploads"
    completed = []
    for row in filter(None, rows):
        if uploads:
            complete = (row["returncode"] == 0 and row["status"] == 201
                        and row["uploaded"] == bin_bytes)
        else:
            complete = (row["returncode"] is None and row["status"] == 206
                        and row["http_version"] == "2" and row["range_ok"]
                        and row["held_seconds"] >= SLOW_SECONDS
                        and SLOW_RATE * row["held_seconds"] * SLOW_MIN_RATE_PERCENT <= 100 * row["downloaded"]
                        and row["downloaded"] <= SLOW_RATE * (math.ceil(row["held_seconds"]) + 1) < SLOW_BYTES)
        if complete:
            completed.append(row)
    REQUIRE(len(completed) == count and len(rows) == count,
            f"completed {len(completed)} of {count} {case}, with "
            f"HTTP statuses {sorted(row['status'] for row in rows if row is not None)}")
    if not uploads:
        REQUIRE(probe is not None and probe["returncode"] == 0 and probe["status"] == 206
                and probe["range_ok"] and probe["downloaded"] == PROBE_BYTES,
                "the independent fast probe did not complete within the slow-client window")
    delay = "total" if uploads else "first_byte"
    return {
        "work_count": sum(row["uploaded" if uploads else "downloaded"] for row in completed) / MIB,
        "waiting_ms": FLEET["percentile"]([row[delay] * 1000 for row in completed], 95),
        "overload_refusals": 0,
        "first_limit": None if uploads else "60-second observation window",
    } | ({"uploads": count, "bin_bytes": bin_bytes} if uploads else {
        "clients": count, "range_bytes": SLOW_BYTES, "bytes_per_second_per_client": SLOW_RATE,
        "hold_seconds": SLOW_SECONDS, "fast_probe_ms": probe["total"] * 1000,
    })


def curl_request(cert, url, headers, options, body, *, write_out=""):
    """Build curl's per-request arguments for the headers, body and final receipt."""
    return ["--http2", "--silent", "--show-error", "--noproxy", "*",
            "--cacert", cert, "--output", body, "--dump-header", headers,
            "--write-out", write_out + "\nreceipt %{response_code} %{size_upload} %{size_download} "
            "%{time_total} %{http_version} %{exitcode}\n", *options, url]


def curl_transfer(processes, work, label, env, curl, cert, url, *options, body=os.devnull, pipe_stdout=False):
    """Start one TLS transfer with separate headers, receipt and body output."""
    headers, log = work / f"{label}.headers", work / f"{label}.log"
    output, write_out = ("-", "%{stderr}") if pipe_stdout else (body, "")
    command = [curl, "--disable", *curl_request(cert, url, headers, options, output, write_out=write_out)]
    return processes.enter_context(LAB["process"](command, log, env, pipe_stdout=pipe_stdout)), headers, log


def curl_parallel_uploads(processes, work, env, curl, cert, origin, digests, log):
    """Start uploads in one curl process with one log and a receipt file per PUT."""
    command = [curl, "--disable", "--parallel", "--parallel-immediate",
               "--verbose", "--trace-time", "--trace-ids"]
    files = []
    for index, digest in enumerate(digests):
        headers, receipt = work / f"put-{index}.headers", work / f"put-{index}.log"
        options = ("--max-time", "60", "--upload-file", work / digest)
        command.extend(curl_request(cert, origin + digest, headers, options, os.devnull,
                                    write_out=f"%output{{{receipt.name}}}"))
        command.append("--next")
        files.append((headers, receipt))
    child = processes.enter_context(LAB["process"](command[:-1], log, env, cwd=work))
    return [(child, headers, receipt) for headers, receipt in files]


def curl_response(headers, extent):
    """Return the final HTTP status, version and whether the range framing matches."""
    try:
        data = headers.read_bytes().lower()
    except FileNotFoundError:
        return None, None, False
    heads = list(re.finditer(rb"^http/([\d.]+) ([2-5][0-9]{2})(?: [^\r\n]*)?\r\n",
                             data, re.MULTILINE))
    if not heads:
        return None, None, False
    head = heads[-1]
    framing, end, _ = data[head.end() - 2:].partition(b"\r\n\r\n")
    expected = [f"content-length: {extent}".encode(),
                f"content-range: bytes 0-{extent - 1}/*".encode()]
    range_ok = bool(end) and sorted(line for line in framing.splitlines()
                                    if line.startswith((b"content-length:", b"content-range:"))) == expected
    return int(head[2]), head[1].decode(), range_ok


def curl_receipt(transfer, extent):
    """Read a finished transfer's receipt, returning None if it is missing or unreadable."""
    child, headers, log = transfer
    REQUIRE(child.poll() is not None, "the transfer was still running without a final receipt")
    with suppress(OSError):
        if match := re.search(rb"^receipt (\d{3}) (\d+) (\d+) (\d+\.\d+) ([\d.]+) (\d+)$",
                              log.read_bytes(), re.MULTILINE):
            code, uploaded, downloaded, elapsed, version, exitcode = match.groups()
            version = version.decode()
            return dict(status=int(code), uploaded=int(uploaded), downloaded=int(downloaded),
                        total=float(elapsed), http_version=version, returncode=int(exitcode),
                        range_ok=extent > 0 and curl_response(headers, extent) == (206, version, True))
    return None


def curl_refusals(transfers):
    """Count HTTP refusal statuses, including those without a final receipt."""
    counts = Counter()
    for _, headers, log in transfers:
        status = None
        with suppress(OSError):
            status, _, _ = curl_response(headers, 0)
        if status is None:
            with suppress(OSError):
                match = re.search(rb"^receipt ([1-5][0-9]{2})\b", log.read_bytes(), re.MULTILINE)
                status = int(match[1]) if match else None
        if status is not None and status >= 400:
            counts[status] += 1
    return counts


def curl_overloads(transfers):
    """Count observed overload statuses even when the transfer has no complete receipt."""
    return sum(count for status, count in curl_refusals(transfers).items() if status in FLEET["UNAVAILABLE"])


def curl_times(log, count, *markers, line_order=False):
    """Read when each transfer first logged each event, as time of day or as position among the timed lines.

    Every marker is a tuple of the wordings that curl uses for that event.
    """
    prefix = rb"^(\d\d):(\d\d):(\d\d)\.(\d{6}) (?:\[(\d+)-\d+\] )?(.*)"
    events = [{} for _ in markers]
    for index, match in enumerate(re.finditer(prefix, log.read_bytes(), re.MULTILINE)):
        for marker, times in zip(markers, events, strict=True):
            if match[6].startswith(marker):
                value = index
                if not line_order:
                    hours, minutes, seconds, micros = map(int, match.groups()[:4])
                    value = (hours * 3600 + minutes * 60 + seconds) * 1_000_000 + micros
                times.setdefault(match[5], value)
    expected = {None} if count == 1 else {str(index).encode() for index in range(count)}
    for marker, times in zip(markers, events, strict=True):
        names = " or ".join(repr(option.decode()) for option in marker)
        REQUIRE(times.keys() == expected, f"missing curl verbose line {names} for one or more transfers")
    order = (None,) if count == 1 else tuple(str(index).encode() for index in range(count))
    return [tuple(times[identity] for identity in order) for times in events]


class TcpRangeSizeReached(RuntimeError):
    """The receive counter reached the range size, including protocol framing."""


def slow_wire_bytes(address, pids, env, *, extent=SLOW_BYTES):
    """Read the largest TCP receive counter and require it to be below the range size."""
    sockets = CAPTURE(["ss", "-H", "-O", "-tinp", "state", "established", "dst", address],
                      env=env, timeout=5)
    received = {}
    for line in sockets.splitlines():
        owners = {int(pid) for pid in re.findall(rb'\bpid=([0-9]+),', line)} & pids
        if owners:
            value = re.search(rb"\bbytes_received:([0-9]+)\b", line)
            REQUIRE(len(owners) == 1 and owners.isdisjoint(received) and value is not None,
                    "could not verify the TCP counters for every slow client")
            received[owners.pop()] = int(value[1])
    REQUIRE(received.keys() == pids, "could not verify the TCP counters for every slow client")
    maximum = max(received.values())
    if maximum >= extent:
        raise TcpRangeSizeReached(f"a reader received {maximum} TCP bytes including TLS and HTTP/2 framing "
                                  f"for a {extent}-byte range")
    return maximum


def upload_result(uploads, log, *, bin_bytes=BIN_BYTES):
    """Require full PUT receipts and report curl's exit status and log tail on failure."""
    child = uploads[0][0]
    try:
        details = http_load_result("uploads", [curl_receipt(transfer, 0) for transfer in uploads],
                                   len(uploads), None, bin_bytes=bin_bytes)
        REQUIRE(child.poll() == 0, "could not complete the PUTs")
        return details
    except RuntimeError as error:
        failure = subprocess.CalledProcessError(child.poll(), child.args)
        with suppress(OSError):
            failure.stderr = log.read_bytes()
        raise LAB["command_failure"](str(error), failure) from None


def measure_uploads(observation, server, uploads, log, *, bin_bytes=BIN_BYTES, measured=False):
    """Require full PUT receipts and check parallel upload overlap from verbose output."""
    end = observation.wait([server], lambda: uploads[0][0].poll() is not None)
    details = upload_result(uploads, log, bin_bytes=bin_bytes)
    markers = ((b"> PUT ",), (b"* upload completely sent off", b"* We are completely uploaded and fine"))
    if len(uploads) > 1:
        starts, ends = curl_times(log, len(uploads), *markers, line_order=True)
        REQUIRE(max(starts) < min(ends), "could not verify upload overlap from PUT headers and upload completions")
    if measured:
        starts, ends = curl_times(log, len(uploads), *markers)
        delays = [(last - first) % 86_400_000_000 / 1000 for first, last in zip(starts, ends, strict=True)]
        REQUIRE(max(delays) <= 60_000, "could not verify when each upload finished sending")
        details["upload_send_p95_ms"] = FLEET["percentile"](delays, 95)
        details["upload_complete_p95_ms"] = details["waiting_ms"]
    return end, details


def measure_slow_clients(observation, server, start_transfer, address, bin_url, work, count, env):
    """Measure the cohort from verified in-flight responses to a shared cutoff."""
    child, log = server
    check_sample_process(child, log)
    try:
        baseline = sample_process(child)["RssAnon"]
    except (OSError, ValueError) as error:
        raise RuntimeError(f"could not sample RssAnon with the bin loaded and no readers: {error}") from error
    check_sample_process(child, log)
    observation.start = monotonic()
    readers = []
    safety_timeout = READY_TIMEOUT + SLOW_SECONDS + 5
    for index in range(count):
        body = work / f"read-{index}.body"
        transfer = start_transfer(f"read-{index}", bin_url, "--range", f"0-{SLOW_BYTES - 1}",
                                  "--limit-rate", str(SLOW_RATE), "--no-buffer", "--verbose", "--trace-time",
                                  "--max-time", str(safety_timeout), body=body)
        readers.append((transfer, body))

    pids = {reader.pid for (reader, _, _), _ in readers}
    before, downloaded = [], []
    hold_started = held_seconds = probe = wire_max = None

    def check_readers():
        """Reject any reader exit through the final live sample."""
        REQUIRE(all(transfer[0].poll() is None for transfer, _ in readers),
                "a slow reader exited before the end of the held window")

    def ready():
        """Start the clock after all ranges are in flight and verify the cutoff."""
        nonlocal hold_started, held_seconds, probe, wire_max
        check_readers()
        if hold_started is None:
            REQUIRE(monotonic() - observation.start < READY_TIMEOUT,
                    "could not verify every range response before the held window")
            if not all(curl_response(headers, SLOW_BYTES) == (206, "2", True)
                       and body.is_file() and body.stat().st_size > 0
                       for (_, headers, _), body in readers):
                return False
            slow_wire_bytes(address, pids, env)
            check_readers()
            before.extend(body.stat().st_size for _, body in readers)
            hold_started = monotonic()
            probe = start_transfer("probe", bin_url, "--range", f"0-{PROBE_BYTES - 1}", "--max-time", "5")
        if monotonic() - hold_started < SLOW_SECONDS:
            return False
        REQUIRE(probe[0].poll() is not None,
                "the independent fast probe did not complete within the slow-client window")
        wire_max = slow_wire_bytes(address, pids, env)
        downloaded.extend(body.stat().st_size - initial for (_, body), initial in zip(readers, before, strict=True))
        held_seconds = monotonic() - hold_started
        return True

    anon = []
    end = observation.wait([server], ready, timeout=safety_timeout,
                           sampled=lambda rows: anon.append(rows[child.pid]["RssAnon"]))
    check_readers()
    peak_anon = max(anon)
    rows = []
    for ((_, headers, trace), _), size in zip(readers, downloaded, strict=True):
        (start,), (answer,) = curl_times(trace, 1, (b"*   Trying ",), (b"< HTTP/",))
        delay_us = (answer - start) % 86_400_000_000  # The UTC time of day wraps at midnight.
        REQUIRE(delay_us < READY_TIMEOUT * 1_000_000, "could not verify the slow reader's response delay")
        status, version, range_ok = curl_response(headers, SLOW_BYTES)
        rows.append(dict(returncode=None, status=status, http_version=version, range_ok=range_ok,
                         held_seconds=held_seconds, downloaded=size, first_byte=delay_us / 1_000_000))
    details = http_load_result("slow-clients", rows, count, curl_receipt(probe, PROBE_BYTES))
    REQUIRE(probe[0].poll() == 0, "the independent fast probe did not complete within the slow-client window")
    details["throughput_per_s"] = details["work_count"] / held_seconds
    details["max_tcp_received_bytes_at_60_seconds"] = wire_max
    details["sampled_peak_rss_anon_kib"] = peak_anon
    details["bin_loaded_idle_rss_anon_kib"] = baseline
    details["sampled_rss_anon_delta_divided_by_readers_kib"] = (peak_anon - baseline) / count
    return end, details


def check_measured_store(store):
    """Require the MinIO process reported by the supervisor to still be its live child."""
    supervisor, pid = store
    message = "MinIO exited during the server measurement"
    REQUIRE(supervisor.poll() is None, message)
    try:
        fields = PROC_STAT_FIELDS(pid)
    except (FileNotFoundError, ProcessLookupError):
        raise RuntimeError(message) from None
    REQUIRE(len(fields) >= 2 and fields[0] not in ("Z", "X", "x")
            and fields[1] == str(supervisor.pid), message)


def measured_store(processes, work, env):
    """Start the pinned offline MinIO fixture and identify its supervised process."""
    harness = SCRIPTS / "minio-harness.sh"
    port = LAB["local_port"]()
    user, password = "granary-memory", secrets.token_hex(32)
    log = work / "store.log"
    child = processes.enter_context(LAB["process"](
        [harness, "serve-offline", work / "objects", str(port)], log,
        env | {"MINIO_ROOT_USER": user, "MINIO_ROOT_PASSWORD": password},
        wait_group=POSIX["wait_case_group"]))
    try:
        pid = int(LAB["listening"](child, log, rf"(?m)^minio ready on 127\.0\.0\.1:{port} \(pid ([1-9][0-9]*)\)$"))
    except RuntimeError:
        # The store log can contain the private fixture's login.
        raise RuntimeError("MinIO did not become ready, so check the pinned cache location with "
                           "scripts/minio-harness.sh path") from None
    store = (child, pid)
    check_measured_store(store)
    return env | LAB["s3_environment"](f"http://127.0.0.1:{port}", "granary-test", user, password), store


def server_metrics_reader(work, env, cert, key, names=BODY_BUDGETS, build=BUILD_MEASURED):
    """Configure the authenticated loopback scrape and return the reader of its named samples."""
    directory = work / "metrics"
    directory.mkdir(mode=0o700)
    shutil.copyfile(cert, directory / "tls.crt")
    shutil.copyfile(key, directory / "tls.key")
    token = secrets.token_hex(32)
    (directory / "token").write_text(token)
    port = LAB["local_port"]()
    context = ssl.create_default_context(cafile=str(cert))

    def read_samples():
        """Read exactly one unsigned sample per name from a bounded TLS response."""
        try:
            with closing(http.client.HTTPSConnection("127.0.0.1", port, timeout=1, context=context)) as conn:
                conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {token}"})
                with conn.getresponse() as response:
                    lengths = response.headers.get_all("Content-Length", [])
                    REQUIRE(response.status == 200 and response.headers.get("Transfer-Encoding") is None
                            and len(lengths) == 1 and re.fullmatch(r"[0-9]{1,5}", lengths[0])
                            and 0 < int(lengths[0]) <= 65_536, "could not scrape the server metrics")
                    length = int(lengths[0])
                    data = response.read(length)
                    REQUIRE(len(data) == length, "the server metrics response was incomplete")
        except http.client.HTTPException as error:
            raise RuntimeError("the server metrics response was incomplete or malformed") from error
        samples = {}
        for name in names:
            values = re.findall(rb"^granary_server_" + re.escape(name.encode()) + rb" ([^\n]*)$",
                                data, re.MULTILINE)
            REQUIRE(len(values) == 1 and re.fullmatch(rb"[0-9]{1,20}", values[0]) and int(values[0]) < 2**64,
                    f"the server did not expose one valid {name} sample, so run {build}")
            samples[name] = int(values[0])
        return samples

    return env | {"GRANARY_METRICS_LISTEN": f"127.0.0.1:{port}"}, read_samples


def measure_large_answer(case, observation, server, start_transfer, address, bin_url, work, env):
    """Verify one exact range or a live reader held at its halfway point."""
    if case == "half-answer":
        return measure_half_answer(observation, server, start_transfer, address, bin_url, env)
    extent = LARGE_ANSWER_BYTES
    transfer = start_transfer("answer", bin_url, "--range", f"0-{extent - 1}", "--max-time", "60",
                              "--no-buffer", body=work / "answer.body")
    child = transfer[0]
    end = observation.wait([server], lambda: child.poll() is not None)
    row = curl_receipt(transfer, extent)
    REQUIRE(child.poll() == 0 and row is not None and row["returncode"] == 0 and row["http_version"] == "2"
            and row["range_ok"] and row["downloaded"] == extent, "the large answer did not complete")
    return end, {"work_count": extent / MIB, "range_bytes": extent, "downloaded_bytes": extent,
                 "completed_answers": 1, "hold_seconds": 0}


def measure_half_answer(observation, server, start_transfer, address, bin_url, env):
    """Drain exactly half a range from curl's pipe, then keep its read end open without draining it."""
    extent = LARGE_ANSWER_BYTES
    halfway = extent // 2
    started = monotonic()
    transfer = start_transfer("answer", bin_url, "--range", f"0-{extent - 1}", "--max-time", "60",
                              "--no-buffer", pipe_stdout=True)
    child, headers, _ = transfer
    downloaded = 0
    first_body_ms = halfway_at = None

    def ready():
        """Drain available bytes up to halfway and time the hold from the last read."""
        nonlocal downloaded, first_body_ms, halfway_at
        if halfway_at is not None:
            return monotonic() - halfway_at >= HALF_HOLD_SECONDS
        # Let curl refill the pipe between reads without delaying the next memory sweep indefinitely.
        deadline = min(observation.start + READY_TIMEOUT, monotonic() + SAMPLE_INTERVAL)
        while downloaded < halfway and (remaining := deadline - monotonic()) > 0:
            try:
                data = os.read(fd, min(64 * 1024, halfway - downloaded))
            except BlockingIOError:
                if not pipe_events.poll(math.ceil(remaining * 1000)):
                    return False
                continue
            REQUIRE(data, "the half-answer reader closed its output before halfway")
            downloaded += len(data)
            if first_body_ms is None:
                first_body_ms = (monotonic() - started) * 1000
        if downloaded == halfway:
            halfway_at = monotonic()
        return False

    # A single unbuffered read can never drain bytes beyond its requested count.
    fd = child.stdout.fileno()
    os.set_blocking(fd, False)
    pipe_events = select.poll()
    pipe_events.register(fd, select.POLLIN)
    end = observation.wait([server], ready)
    REQUIRE(downloaded == halfway, "the reader did not hold exactly half the range")
    REQUIRE(curl_response(headers, extent) == (206, "2", True), "the half-answer range response did not match")
    REQUIRE(child.poll() is None, "the half-answer reader exited before its held window ended")
    slow_wire_bytes(address, {child.pid}, env, extent=extent)
    REQUIRE(child.poll() is None, "the half-answer reader exited before its held window ended")
    # After a failure the process helper ends the reader, so that the first error is the one reported.
    child.terminate()
    child.wait(timeout=5)
    # A SIGKILL before this, as from a kernel that is out of memory, has another status.
    REQUIRE(child.returncode == -signal.SIGTERM, "the half-answer reader exited before its held window ended")
    return end, {"work_count": downloaded / MIB, "range_bytes": extent, "downloaded_bytes": downloaded,
                 "completed_answers": 0, "hold_seconds": HALF_HOLD_SECONDS,
                 "first_body_byte_sweep_upper_bound_p95_ms": first_body_ms}


def server_load(case, work, count, env, groups, curl, *, minio=False):
    """Replay exact-size packed bins on a private server and measure the completed load."""
    prepare = monotonic()
    cert, key, _ = LAB["tls_keys"](work)
    uploads = case in ("uploads", "upload-growth")
    bin_bytes = GROWTH_BYTES if case == "upload-growth" else LARGE_ANSWER_BYTES if case in MINIO_CASES else BIN_BYTES
    fixture_profile = [case if uploads else "large-answer"] if case in MINIO_CASES else []
    fixture_count = count if uploads else 1
    digests = CAPTURE([BIN_FIXTURE, work, str(fixture_count), *fixture_profile],
                      env=env, timeout=90).decode().splitlines()
    size_label = "64 MiB" if bin_bytes == BIN_BYTES else f"{bin_bytes}-byte"
    REQUIRE(len(set(digests)) == len(digests) == fixture_count
            and all(re.fullmatch(r"[0-9a-f]{64}", digest) and (work / digest).stat().st_size == bin_bytes
                    for digest in digests), f"the bin fixture did not produce the exact distinct {size_label} bins")
    log = work / "origin.log"
    curl_env = env | {"TZ": "UTC"}
    with ExitStack() as venue:
        store = read_budgets = None
        if minio:
            env, store = measured_store(venue, work, env)
            env, read_budgets = server_metrics_reader(work, env, cert, key)
        child, address = venue.enter_context(LAB["writable_server_process"](SERVER, log, env, cert, key))
        if minio:
            with report_child_exit(child, log):
                read_budgets()
        origin = f"https://{address}/bin/"
        transfers = []
        body_starts, first_body = {}, {}
        with ExitStack() as processes:
            def start_transfer(label, url, *options, **kwargs):
                """Retain each transfer's paths for failure diagnostics."""
                if minio and "body" in kwargs:
                    body_starts[kwargs["body"]] = monotonic()
                transfer = curl_transfer(processes, work, label, curl_env, curl, cert, url, *options, **kwargs)
                transfers.append(transfer)
                return transfer

            def observe_body():
                """Record the elapsed time by which each sweep sees a nonempty body file."""
                for body, started in body_starts.items():
                    if body not in first_body and body.is_file() and body.stat().st_size > 0:
                        first_body[body] = (monotonic() - started) * 1000

            try:
                if not uploads:
                    bin_url = origin + digests[0]
                    seed = start_transfer("seed", bin_url, "--max-time", "30", "--upload-file", work / digests[0])
                    label = "slow-client" if case == "slow-clients" else case
                    with LAB["command_step"](f"load the {label} fixture bin"):
                        seed[0].wait(timeout=35)
                    upload_result([seed], seed[2], bin_bytes=bin_bytes)
                fixture_seconds = monotonic() - prepare
                observation = Observation(groups)
                if minio:
                    RESET_PEAK_MEMORY(child.pid)
                    observation.body_budgets, observation.store, observation.observe_body = read_budgets, store, observe_body
                observation.start = monotonic()
                if uploads:
                    if len(digests) == 1:
                        digest, = digests
                        trace = ("--verbose", "--trace-time") if minio else ()
                        _, _, puts_log = start_transfer(
                            "put-0", origin + digest, "--max-time", "60", "--upload-file", work / digest, *trace)
                    else:
                        puts_log = work / "puts.log"
                        transfers.extend(curl_parallel_uploads(processes, work, curl_env, curl, cert, origin, digests, puts_log))
                    end, details = measure_uploads(observation, (child, log), transfers, puts_log,
                                                   bin_bytes=bin_bytes, measured=minio)
                elif case == "slow-clients":
                    end, details = measure_slow_clients(
                        observation, (child, log), start_transfer, address, bin_url, work, count, env)
                else:
                    end, details = measure_large_answer(
                        case, observation, (child, log), start_transfer, address, bin_url, work, env)
                if minio and not uploads and case != "half-answer":
                    REQUIRE(first_body.keys() == body_starts.keys() and first_body,
                            "could not verify the first body byte for every reader")
                    details["first_body_byte_sweep_upper_bound_p95_ms"] = (
                        FLEET["percentile"](list(first_body.values()), 95))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                if minio:
                    raise RuntimeError(f"incomplete {case}, HTTP refusals by status: "
                                       f"{dict(curl_refusals(transfers))}; {error}") from error
                overload = curl_overloads(transfers)
                if overload:
                    refusal = "refusal" if overload == 1 else "refusals"
                    raise RuntimeError(f"{overload} overload {refusal} observed. {error}") from error
                raise
        if minio:
            check_measured_store(store)
            details.update(store="minio", sample_sleep_ms=SAMPLE_INTERVAL * 1000,
                           server_memory_at_end=observation.after, http_refusals_by_status={},
                           server_memory_after_clients=observation.sample_memory(child, log))
            check_sample_process(child, log)
            check_measured_store(store)
        stop_server(child)
        if minio:
            check_measured_store(store)
    yield observation.result(end, details["work_count"], "MiB") | details | {
        "phase": case, "fixture_seconds": fixture_seconds,
    }


def middle_and_range(values):
    """Summarize repetitions using the median and full range."""
    return {"median": statistics.median(values), "min": min(values), "max": max(values)}


def write_run(stream, row):
    """Emit one machine-readable result for each completed run."""
    print(json.dumps(row, sort_keys=True, allow_nan=False), file=stream, flush=True)


def summary_cell(values):
    """Format the median and range of one metric."""
    stats = middle_and_range(values)
    return f"{stats['median']:.2f} [{stats['min']:.2f}, {stats['max']:.2f}]"


def write_suite_summary(stream, size, rows):
    """Print one line per suite and phase, with a dash for a metric that the phase does not have."""
    width = max(len(phase) for phase in (*rows, "suite and phase"))
    print(f"{'suite and phase':<{width}} size  runs   {'time ms':>28}   {'server received (bytes)':>30}   "
          f"{'client received (bytes)':>30}   {'stored bytes':>34}   {'new objects (bytes)':>30}   "
          f"{'client peak (KiB)':>31}   {'server peak (KiB)':>31}", file=stream)
    for phase, runs in rows.items():
        # A count covers every single sample, and a time or a peak is one value of each run.
        clients = [run | sample for run in runs for sample in run["samples"]]
        stored, = {"log_bytes_added", "client_cache_bytes", "log_bytes"} & runs[0].keys()
        columns = [summary_cell([row[key] for row in group]) if key in runs[0] else "-"
                   for key, group in (("waiting_ms", runs), ("body_bytes_received_by_server", clients),
                                      ("body_bytes_received_by_client", clients), (stored, clients),
                                      ("store_bytes_added", clients), ("client_peak_rss_kib", runs),
                                      ("server_peak_rss_kib", runs))]
        print(f"{phase:<{width}} {size:<5} {len(runs):>4}   {columns[0]:>28}   {columns[1]:>30}   "
              f"{columns[2]:>30}   {columns[3]:>34}   {columns[4]:>30}   {columns[5]:>31}   {columns[6]:>31}",
              file=stream)


def write_summary(stream, phase, size, rows, phase_width):
    """Print the median and range of each benchmark metric."""
    columns = []
    for key in ("waiting_ms", "throughput_per_s", "cohort_sampled_peak_pss_kib",
                "cohort_sampled_peak_rss_shared_pages_counted_per_process_kib",
                "process_kernel_peak_rss_kib"):
        values = [row.get(key) for row in rows]
        if key.startswith("cohort_") and rows[0].get("mount_count", 1) == 1:
            columns.append("-")
            continue
        if None in values:
            columns.append("unavailable")
            continue
        columns.append(summary_cell(values))
    throughput = f"{columns[1]} {rows[0]['throughput_unit']}"
    print(f"{phase:<{phase_width}} {size:<5} {len(rows):>4}   "
          f"{columns[0]:>32}   {throughput:>55}   "
          f"{columns[2]:>32}   {columns[3]:>38}   {columns[4]:>32}", file=stream)


def run_case(args, metadata, groups, scratch):
    """Run independent repetitions with one private directory per repetition."""
    rows = {}
    count = SIZES[args.case][args.size == "large"]
    minio = getattr(args, "store", None) == "minio"
    ram = 6 * GIB if args.case == "mounts" else 2 * GIB
    if args.case == "uploads":
        ram = 3 * GIB
    disk = {"kernel-names": GIB, "slow-clients": GIB, "uploads": 3 * GIB}.get(args.case, 2 * GIB)
    if minio:
        ram, disk = 4 * GIB, 3 * GIB
    for repeat in range(1, args.repetitions + 1):
        check_resources(available_ram_bytes(STATUS(Path("/proc/meminfo")), groups),
                        shutil.disk_usage(scratch).free, ram, disk)
        work = Path(tempfile.mkdtemp(prefix="gran-memory-", dir=scratch)).resolve()
        try:
            env = dict(os.environ, HOME=str(work), TMPDIR=str(work))
            # The lab's short fixture commands inherit this private environment.
            os.environ.update(HOME=env["HOME"], TMPDIR=env["TMPDIR"])
            if args.case == "server-start":
                runs = server_start(work, count, env, groups)
            elif args.case == "signature-suites":
                runs = signature_suites(work, count, env, groups, args.builds, repeat, minio=minio)
            elif args.case == "cache-start":
                runs = cache_start(work, count, env, groups)
            elif args.case in HTTP_CASES:
                runs = server_load(args.case, work, count, env, groups, args.curl, minio=minio)
            else:
                runs = mounted_case(args.case, work, count, env, groups)
            with ExitStack() as cleanup:
                cleanup.callback(runs.close)
                for run in runs:
                    build = run.get("build") if getattr(args, "baseline", None) else None
                    phase = " ".join(filter(None, (build, run.get("signature_suite"), run["phase"])))
                    rows.setdefault(phase, []).append(run)
                    write_run(sys.stdout, metadata | run | {
                        "case": args.case, "size": args.size, "repetition": repeat,
                    })
        finally:
            # Never recurse into a live mount, even following an interrupted setup.
            views = list(work.glob("batch-*/view-*")) if args.case in MOUNT_CASES else []
            REQUIRE(not mounted_paths(views, fuse_only=False), f"a fixture mount remains under {work}")
            shutil.rmtree(work)

    if args.case == "signature-suites":
        write_suite_summary(sys.stderr, args.size, rows)
        print("Each cell shows the median [min, max]. Each run times "
              f"{SUITE_SAMPLES} publications, {SUITE_SAMPLES} reads with a fresh cache and {SUITE_SAMPLES} with a warm "
              f"one, one first open, and {SUITE_OPENS} second and {SUITE_OPENS} uncached opens, one after the other. "
              "Their time is the median of each run, their bytes cover every single one, and their peaks cover the "
              "whole group. "
              "A publication stores its growth of the authority log, a read its client cache, and an open replays "
              "the whole log. Each program counts the HTTP body bytes that it received, without headers and TLS. "
              "The server peak is the kernel's. The client peak is the last one read before it exits, about every "
              f"{SHORT_PHASE_INTERVAL * 1000:g} ms.", file=sys.stderr)
        if minio:
            print(MINIO_LIMITS, file=sys.stderr)
        return
    width = max(len(phase) for phase in (*rows, "phase"))
    print(f"{'phase':<{width}} size  runs   "
          f"{'waiting ms':>32}   {'throughput':>55}   "
          f"{'sampled PSS sum (KiB)':>32}   {'sampled RSS sum, shared repeated (KiB)':>38}   "
          f"{'highest process VmHWM (KiB)':>32}", file=sys.stderr)
    for phase, runs in rows.items():
        write_summary(sys.stderr, phase, args.size, runs, width)
    print("Each cell shows the median [min, max]. The phase ends after the final live sample. "
          "VmHWM is the kernel peak RSS of a process. Cohort columns show each run's highest "
          "sampled sums. PSS divides shared pages among their users. RSS counts shared pages "
          "for each process. "
          "Kernel file cache is reported separately in JSON.", file=sys.stderr)
    if getattr(args, "store", None) == "minio":
        print("Body-budget bytes come from separate scrapes before and after the sampled peak RSS, phase-end and "
              "post-client memory readings. The first-body-byte upper bound measures time through the sweep that "
              "saw the first body bytes for each reader.", file=sys.stderr)


def main(argv=None, *, private_mounts=False):
    """Check prerequisites and run the benchmark in the required Linux venue."""
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter,
        epilog=f"Build the release programs first with\n  {BUILD}\n"
               f"For the HTTP cases, also run\n  {BUILD_BIN}\n"
               "All HTTP cases need curl 8.3 or later with HTTP/2 support.\n"
               "MinIO measurements use a cached pinned binary. signature-suites needs only\n"
               f"the first build for them, and the HTTP cases need\n  {BUILD_MEASURED}\n"
               f"signature-suites compares {', '.join(SIGNATURE_SUITES)}, the suites that these programs sign with.\n"
               f"With --store minio it also counts stored objects.\n{MINIO_LIMITS}")
    parser.add_argument("case", nargs="?", choices=CASES, default="server-start")
    parser.add_argument("--size", choices=("small", "large"), default="small")
    parser.add_argument("--repetitions", type=FLEET["positive_count"],
                        help=f"default: {SUITE_REPETITIONS} for signature-suites, 1 for the other cases")
    parser.add_argument("--store", choices=("memory", "minio"),
                        help="store of the HTTP cases and of signature-suites.\n"
                             "MinIO is implicit for large-answer, upload-growth,\nand half-answer.")
    parser.add_argument("--baseline", type=Path, metavar="CHECKOUT",
                        help=f"with signature-suites, also measure the {BASELINE_SUITE[0]} programs\n"
                             "built in this other checkout, in the same run")
    args = parser.parse_args(argv)
    if args.repetitions is None:
        args.repetitions = SUITE_REPETITIONS if args.case == "signature-suites" else 1
    case_command = (f"python3 -I scripts/measure-memory.py {args.case} --size {args.size} "
                    f"--repetitions {args.repetitions}")
    if ((args.store is not None and args.case not in HTTP_CASES | {"signature-suites"})
            or (args.case in MINIO_CASES and args.store == "memory")):
        reason = (f"{args.case} requires MinIO" if args.case in MINIO_CASES
                  else "--store applies to HTTP cases and signature-suites")
        parser.error(f"{reason}, so run {case_command}")
    if args.baseline is not None:
        if args.case != "signature-suites":
            store = f" --store {args.store}" if args.store else ""
            parser.error(f"--baseline applies to signature-suites, so run {case_command}{store}")
        args.baseline = args.baseline.resolve()
    if args.case in MINIO_CASES:
        args.store = "minio"
    measuring_http = False
    try:
        if sys.platform != "linux":
            command = shlex.join(["python3", "-I", "scripts/measure-memory.py", *argv])
            raise ValueError(f"the memory baseline needs Linux and /proc; run on Linux with {command}")
        if args.case in MOUNT_CASES and not private_mounts:
            if os.geteuid() != 0:
                command = shlex.join(["sudo", "python3", "-I", "scripts/measure-memory.py", *argv])
                raise ValueError(f"the {args.case} case needs a private root FUSE namespace; run {command}")
            os.execvp("unshare", ["unshare", "--mount", "--propagation", "private", "--",
                                 sys.executable, "-I", "-c",
                                 "import runpy, sys; runpy.run_path(sys.argv[1])['main']("
                                 "sys.argv[2:], private_mounts=True)",
                                 str(Path(__file__).resolve()), *argv])
        if args.case == "kernel-names":
            required = SIZES[args.case][args.size == "large"] + 32
            _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            if hard != resource.RLIM_INFINITY and hard < required:
                command = shlex.join(["sudo", "prlimit", f"--nofile={required}:{required}", "--",
                                      "python3", "-I", "scripts/measure-memory.py", *argv])
                raise ValueError(f"the driver needs RLIMIT_NOFILE of {required} and the ceiling is {hard}, "
                                 f"so run {command}")
        if not all(os.access(path, os.X_OK) for path in (GRAN, SERVER)):
            build = BUILD_MEASURED if args.store == "minio" and args.case in HTTP_CASES else BUILD
            raise ValueError(f"the release programs are missing; run {build}")
        args.builds = measured_builds(args.baseline) if args.case == "signature-suites" else []
        for build in args.builds:
            if not all(os.access(path, os.X_OK) for path in (build.gran, build.server)):
                raise ValueError(f"the release programs of the {build.name} build are missing; run {build.command}")
        if args.case in HTTP_CASES and not os.access(BIN_FIXTURE, os.X_OK):
            raise ValueError(f"the release bin fixture is missing, so run {BUILD_BIN}")
        # Python itself connects only to read the metrics. curl makes the other requests.
        if (args.case == "signature-suites" or args.store == "minio") and (missing := FLEET["missing_key_exchange"]()):
            raise ValueError(missing)
        if args.case in MOUNT_CASES and not Path("/dev/fuse").exists():
            raise ValueError("this Linux host has no /dev/fuse")
        path = os.environ.get("PATH", os.defpath)
        os.environ.clear()
        os.environ.update(PATH=path, LC_ALL="C", GRANARY_STORE="memory:", RUST_LOG="info")
        os.umask(0o077)
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        measuring_http = args.case in HTTP_CASES
        if measuring_http:
            curl, build_info = shutil.which("curl"), b""
            if curl is not None:
                args.curl = str(Path(curl).absolute())
                with suppress(OSError, subprocess.SubprocessError):
                    build_info = CAPTURE([args.curl, "--disable", "--version"], timeout=5)
            version = re.match(rb"curl (\d+)\.(\d+)\.(\d+)\b", build_info)
            if (version is None or tuple(map(int, version.groups())) < (8, 3)
                    or not re.search(rb"^Features: .*\bHTTP2\b", build_info, re.MULTILINE)):
                command = shlex.join(["python3", "-I", "scripts/measure-memory.py", *argv])
                requirement = CURL_REQUIREMENT if args.case not in MINIO_CASES else (
                    f"{args.case} needs curl 8.3 or later with HTTP/2 support")
                parser.exit(1, f"memory baseline: {requirement}. Install such a curl, then run {command}\n")
            openssl = re.search(rb"^curl .*?\b(OpenSSL/\S+)", build_info)
            if openssl and (missing := FLEET["missing_key_exchange"]("curl", openssl[1].decode())):
                raise ValueError(missing)
        scratch = Path("/var/tmp") if private_mounts else SCRATCH
        scratch.mkdir(parents=True, exist_ok=True)
        if args.case in ("server-start", "signature-suites"):
            check_scratch_permissions(scratch)
        if args.case == "signature-suites":
            check_scratch_storage(scratch)
        if private_mounts:
            RUN("mount", "-t", "tmpfs", "-o", "mode=0755,nodev,nosuid", "tmpfs", "/run",
                step="prepare private mount namespace")
        metadata = program_identity(ROOT, (GRAN, SERVER)) | {
            "build_kind": "release",
            "kernel": platform.release(),
            "cpu_count": os.cpu_count(),
            "ram_kib": memory_fields(STATUS(Path("/proc/meminfo")), ("MemTotal",))["MemTotal"],
        }
        for build in args.builds:
            build.identity = program_identity(build.checkout, (build.gran, build.server))
        if measuring_http:
            metadata["binary_sha256"][BIN_FIXTURE.name] = LAB["file_hash"](BIN_FIXTURE)
        run_case(args, metadata, memory_cgroups(), scratch)
    except KeyboardInterrupt:
        parser.exit(130, "memory baseline interrupted\n")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, RuntimeError, ValueError) as error:
        command_error = isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired))
        failure = LAB["command_failure"]("benchmark command", error) if command_error else error
        if args.case == "slow-clients" and (
                isinstance(error, TcpRangeSizeReached) or isinstance(error.__cause__, TcpRangeSizeReached)):
            parser.exit(1, f"memory baseline: {failure}, and {version[0].decode()} may receive ahead of its slow "
                        "output, so run python3 -I scripts/measure-memory.py half-answer\n")
        retry = ""
        # The step wrapper retains the original timeout as its exception context.
        if measuring_http or isinstance(error, subprocess.TimeoutExpired) or (
                isinstance(error, RuntimeError) and isinstance(error.__context__, subprocess.TimeoutExpired)):
            command = ["sudo"] if private_mounts else []
            command += ["python3", "-I", "scripts/measure-memory.py", *argv]
            retry = f"\nRetry with {shlex.join(command)}"
        parser.exit(1, f"memory baseline: {failure}{retry}\n")


if __name__ == "__main__":
    main()
