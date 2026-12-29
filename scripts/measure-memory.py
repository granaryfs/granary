#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Measure whole-process memory for GranaryFS on Linux."""

import argparse
import json
import os
import platform
import random
import re
import runpy
import shlex
import shutil
import signal
import socket
import stat
import statistics
import struct
import subprocess
import sys
import tempfile
from contextlib import ExitStack, suppress
from pathlib import Path
from time import monotonic, sleep
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
TARGET = ROOT / "target"
SCRATCH = TARGET / "tmp"
GRAN = TARGET / "release/gran"
SERVER = TARGET / "release/granary-server"
LAB = runpy.run_path(SCRIPTS / "artifact-gateway-lab.py")
MOUNTS = runpy.run_path(SCRIPTS / "measure-mount-reads.py")
PARSE_MOUNT_TABLE = runpy.run_path(SCRIPTS / "mountinfo-fuse-options.py")["parse_table"]
POSIX = runpy.run_path(SCRIPTS / "posix-conformance.py")
FLEET = runpy.run_path(SCRIPTS / "fleet-loadgen.py")
RUN, REQUIRE = LAB["run"], LAB["require"]
STATUS = MOUNTS["status_fields"]
CAPTURE = POSIX["capture"]
BUILD = "cargo build --offline --locked --release --jobs 4 -p granary-cli -p granary-server"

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
MOUNT_CASES = {"cache-compact", "equal-folders", "mounts"}
CASES = ("server-start", "cache-start", "cache-compact", "equal-folders", "mounts")
SIZES = {
    "server-start": (300, 3_000),
    "cache-start": (140_000, 1_400_000),
    "cache-compact": (140_000, 1_400_000),
    "equal-folders": (5_000, 50_000),
    "mounts": (5_000, 50_000),
}
SAMPLE_INTERVAL = 0.05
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


def sample_process(child):
    """Read required status fields and the available smaps rollup counters."""
    proc = Path("/proc") / str(child.pid)
    row = memory_fields(STATUS(proc / "status"), STATUS_KEYS)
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

    def sample(self, children, *, complete=True):
        """Sweep process memory and file-cache counters and reject an exit during the sweep."""
        rows = {}
        for child, log in children:
            check_sample_process(child, log)
            try:
                rows[child.pid] = sample_process(child)
            except (OSError, ValueError):
                # An exiting process loses its counters before its status can be collected.
                with suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=1)
                check_sample_process(child, log)
                raise
        self.cache_after = page_cache_sample(self.groups)
        for child, log in children:
            check_sample_process(child, log)
        self.peaks.record(rows, complete=complete)
        for name, value in self.cache_after.items():
            self.cache_peak[name] = max(self.cache_peak.get(name, 0), value)

    def wait(self, children, ready):
        """Check readiness before each sweep and close the phase after its final live sample."""
        while monotonic() - self.start < READY_TIMEOUT:
            finished = ready()
            self.sample(children)
            if finished:
                return monotonic()
            sleep(SAMPLE_INTERVAL)
        raise RuntimeError("the measured processes did not reach readiness within 90 seconds")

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


def read_command(cache, root_key, connection):
    """Build the pinned read used to initialize or open the fixture cache."""
    trust = ["--root-key", root_key] if root_key else []
    return [GRAN, "cat", VOLUME, "sentinel", "--cache-dir", cache, "--seq", "1", *trust, *connection]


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


def server_start(work, count, env, groups):
    """Publish a real decision history, then measure two clean starts from it."""
    start = monotonic()
    root_key = publisher_fixture(work)
    cert, key, pin = LAB["tls_keys"](work)
    # The fixture CA and the client identity are confined to this scratch directory.
    RUN("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=memory fixture CA",
        "-days", "1", "-keyout", work / "ca.key", "-out", work / "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE", step="create fixture CA")
    with LAB["command_step"]("create fixture client certificate"):
        POSIX["certificate"](work, "client")
    state, enrollment, source = (work / name for name in ("state", "enrollment", "source"))
    for directory in (state, enrollment, source):
        directory.mkdir(mode=0o700)
    with LAB["command_step"]("initialise fixture authority"):
        CAPTURE([SERVER, "initialise", "--state-dir", state, "--volume", VOLUME], env=env)
    with LAB["command_step"]("mint fixture enrollment"):
        CAPTURE([SERVER, "enrollment", "mint", "--dir", enrollment,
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
    args = SimpleNamespace(gran=GRAN, results=work)
    with LAB["granary_server"](SERVER, work / "prepare.log", settings, cert, key) as (child, addr):
        connection = ["--endpoint", "https://" + addr, "--pin", pin,
                      "--client-cert", work / "client.pem", "--client-key", work / "client.key",
                      "--credential-context", "memory"]
        for seq in range(1, count + 1):
            (source / "sentinel").write_text(f"version {seq}\n")
            LAB["publish"](args, work, source, seq, connection, mode="authority",
                           show_failure_stdout=True)
        stop_server(child)
    log_path = state / f"{VOLUME}.log"
    log_bytes = log_path.stat().st_size
    log_records = count_log_records(log_path)
    log_digest = LAB["file_hash"](log_path)
    prep_seconds = monotonic() - start
    for phase in ("first-open", "second-open"):
        log = work / f"{phase}.log"
        observation = Observation(groups)
        observation.start = monotonic()
        with LAB["process"]([SERVER], log, settings) as child:
            finished = observation.wait([(child, log)], lambda: listening_address(log))
            stop_server(child)
        REQUIRE(LAB["file_hash"](log_path) == log_digest,
                "the authority rewrote the decision log during replay")
        yield observation.result(finished, log_records, "records") | {
            "phase": phase, "fixture_seconds": prep_seconds, "publications": count,
            "log_bytes": log_bytes, "log_unchanged": True,
        }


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


def mount_batch(work, views, cache, connection, root_key, env, groups, snapshot_before=None):
    """Measure a mount batch through readiness and any required cache compaction."""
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
        for view, (child, _) in zip(views, children):
            CAPTURE([GRAN, "umount", view], env=env, timeout=35)
            REQUIRE(child.wait(timeout=15) == 0, "mount did not shut down cleanly")
    return observation, finished, {
        "mount_count": len(views),
        "mount_pids": {view.name: child.pid for view, (child, _) in zip(views, children)},
        "mount_waiting_ms": {view.name: (ready_at[view] - started[view]) * 1000 for view in views},
        "compacted_snapshot_rows": compacted_rows,
    }


def mounted_case(case, work, count, env, groups):
    """Publish one volume and run the chosen mount workload against it."""
    start = monotonic()
    cert, key, pin = LAB["tls_keys"](work)
    root_key = publisher_fixture(work)
    source = work / "source"
    source.mkdir()
    (source / "sentinel").write_bytes(SENTINEL)
    folders = count if case != "cache-compact" else 0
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


def middle_and_range(values):
    """Summarize repetitions using the median and full range."""
    return {"median": statistics.median(values), "min": min(values), "max": max(values)}


def write_run(stream, row):
    """Emit one machine-readable result for each completed run."""
    print(json.dumps(row, sort_keys=True, allow_nan=False), file=stream, flush=True)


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
        stats = middle_and_range(values)
        columns.append(f"{stats['median']:.2f} [{stats['min']:.2f}, {stats['max']:.2f}]")
    throughput = f"{columns[1]} {rows[0]['throughput_unit']}"
    print(f"{phase:<{phase_width}} {size:<5} {len(rows):>4}   "
          f"{columns[0]:>32}   {throughput:>55}   "
          f"{columns[2]:>32}   {columns[3]:>38}   {columns[4]:>32}", file=stream)


def run_case(args, metadata, groups, scratch):
    """Run independent repetitions with one private directory per repetition."""
    rows = {}
    count = SIZES[args.case][args.size == "large"]
    ram = 6 * GIB if args.case == "mounts" else 2 * GIB
    for repeat in range(1, args.repetitions + 1):
        check_resources(available_ram_bytes(STATUS(Path("/proc/meminfo")), groups),
                        shutil.disk_usage(scratch).free, ram, 2 * GIB)
        work = Path(tempfile.mkdtemp(prefix="gran-memory-", dir=scratch)).resolve()
        try:
            env = dict(os.environ, HOME=str(work), TMPDIR=str(work))
            # The lab's short fixture commands inherit this private environment.
            os.environ.update(HOME=env["HOME"], TMPDIR=env["TMPDIR"])
            if args.case == "server-start":
                runs = server_start(work, count, env, groups)
            elif args.case == "cache-start":
                runs = cache_start(work, count, env, groups)
            else:
                runs = mounted_case(args.case, work, count, env, groups)
            with ExitStack() as cleanup:
                cleanup.callback(runs.close)
                for run in runs:
                    phase = run["phase"]
                    rows.setdefault(phase, []).append(run)
                    write_run(sys.stdout, metadata | run | {
                        "case": args.case, "size": args.size, "repetition": repeat,
                    })
        finally:
            # Never recurse into a live mount, even following an interrupted setup.
            views = list(work.glob("batch-*/view-*")) if args.case in MOUNT_CASES else []
            REQUIRE(not mounted_paths(views, fuse_only=False), f"a fixture mount remains under {work}")
            shutil.rmtree(work)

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


def main(argv=None, *, private_mounts=False):
    """Check the Linux venue and enter a private mount namespace when needed."""
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(
        description=__doc__, epilog=f"Build the release programs first with {BUILD}")
    parser.add_argument("case", nargs="?", choices=CASES, default="server-start")
    parser.add_argument("--size", choices=("small", "large"), default="small")
    parser.add_argument("--repetitions", type=FLEET["positive_count"], default=1)
    args = parser.parse_args(argv)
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
        if not all(os.access(path, os.X_OK) for path in (GRAN, SERVER)):
            raise ValueError(f"the release programs are missing; run {BUILD}")
        if args.case in MOUNT_CASES and not Path("/dev/fuse").exists():
            raise ValueError("this Linux host has no /dev/fuse")
        path = os.environ.get("PATH", os.defpath)
        os.environ.clear()
        os.environ.update(PATH=path, LC_ALL="C", GRANARY_STORE="memory:", RUST_LOG="info")
        os.umask(0o077)
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        scratch = Path("/var/tmp") if private_mounts else SCRATCH
        scratch.mkdir(parents=True, exist_ok=True)
        if args.case == "server-start":
            check_scratch_permissions(scratch)
        if private_mounts:
            RUN("mount", "-t", "tmpfs", "-o", "mode=0755,nodev,nosuid", "tmpfs", "/run",
                step="prepare private mount namespace")
        metadata = {
            "commit": CAPTURE(["git", "-c", f"safe.directory={ROOT}", "rev-parse", "HEAD"],
                              cwd=ROOT).decode().strip(),
            "build_kind": "release",
            "kernel": platform.release(),
            "cpu_count": os.cpu_count(),
            "ram_kib": memory_fields(STATUS(Path("/proc/meminfo")), ("MemTotal",))["MemTotal"],
            "binary_sha256": {path.name: LAB["file_hash"](path) for path in (GRAN, SERVER)},
        }
        run_case(args, metadata, memory_cgroups(), scratch)
    except KeyboardInterrupt:
        parser.exit(130, "memory baseline interrupted\n")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, RuntimeError, ValueError) as error:
        command_error = isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired))
        failure = LAB["command_failure"]("benchmark command", error) if command_error else error
        retry = ""
        # The step wrapper retains the original timeout as its exception context.
        if isinstance(error, subprocess.TimeoutExpired) or (
                isinstance(error, RuntimeError) and isinstance(error.__context__, subprocess.TimeoutExpired)):
            command = ["sudo"] if private_mounts else []
            command += ["python3", "-I", "scripts/measure-memory.py", *argv]
            retry = f"\nRetry with {shlex.join(command)}"
        parser.exit(1, f"memory baseline: {failure}{retry}\n")


if __name__ == "__main__":
    main()
