#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check memory baseline accounting and fixture data without mounting."""

import io
import json
import os
import re
import runpy
import select
import shlex
import shutil
import signal
import subprocess
import sys
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout, suppress
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

BENCH = runpy.run_path(Path(__file__).with_name("measure-memory.py"))
WRITE_EXECUTABLE = runpy.run_path(Path(__file__).with_name("executable-test-support.py"))["write_executable"]
GLOBALS = BENCH["main"].__globals__
FAILING_COMMAND = [
    sys.executable, "-I", "-c",
    "import sys; print('ignored stdout'); "
    "print('earlier detail\\n' * 30 + 'final detail', file=sys.stderr); sys.exit(7)",
]


class MemoryTest(unittest.TestCase):
    def test_kib_fields_require_the_kernel_units(self):
        fields = {"VmHWM": "  200 kB", "VmRSS": "\t120 kB", "RssAnon": "60 kB",
                  "RssFile": "55 kB", "Threads": "3"}
        self.assertEqual(BENCH["memory_fields"](fields, ("VmHWM", "RssAnon", "RssFile")),
                         {"VmHWM": 200, "RssAnon": 60, "RssFile": 55})
        for value in (None, "200", "200 MB", "-1 kB"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                BENCH["memory_fields"]({"VmHWM": value}, ("VmHWM",))

    def test_cohort_peak_uses_simultaneous_rss_and_keeps_per_process_hwm(self):
        peaks = BENCH["MemoryPeaks"]()
        peaks.record({1: {"VmRSS": 90, "VmHWM": 120, "RssAnon": 30, "RssFile": 60,
                          "smaps_rollup_Pss": 40},
                      2: {"VmRSS": 20, "VmHWM": 35, "smaps_rollup_Pss": 10}})
        peaks.record({1: {"VmRSS": 50, "VmHWM": 125, "RssAnon": 50, "RssFile": 0,
                          "smaps_rollup_Pss": 50},
                      2: {"VmRSS": 55, "VmHWM": 110, "smaps_rollup_Pss": 40}})
        self.assertEqual(peaks.cohort_sampled_peak_pss_kib, 90)
        self.assertEqual(peaks.cohort_sampled_peak_rss_shared_pages_counted_per_process_kib, 110)
        self.assertEqual(peaks.processes[1]["VmHWM"], 125)
        self.assertEqual(peaks.processes[2]["VmHWM"], 110)
        self.assertEqual(peaks.processes[1].get("sampled_at_peak_rss_kib"),
                         {"VmRSS": 90, "RssAnon": 30, "RssFile": 60, "smaps_rollup_Pss": 40})

    def test_pss_total_requires_every_process_in_the_sweep(self):
        peaks = BENCH["MemoryPeaks"]()
        peaks.record({})
        self.assertIsNone(peaks.cohort_sampled_peak_pss_kib)
        peaks.record({1: {"VmRSS": 90, "VmHWM": 120, "smaps_rollup_Pss": 80},
                      2: {"VmRSS": 20, "VmHWM": 35}})
        self.assertIsNone(peaks.cohort_sampled_peak_pss_kib)
        self.assertEqual(peaks.cohort_sampled_peak_rss_shared_pages_counted_per_process_kib, 110)
        self.assertEqual(peaks.processes[1]["VmHWM"], 120)

    def test_exit_between_proc_reads_refuses_the_final_sample(self):
        """Report the child's diagnostic if it exits during a proc read."""
        child = SimpleNamespace(pid=42, returncode=None, args=FAILING_COMMAND)
        child.poll = lambda: child.returncode

        def wait(timeout):
            """Make the exit status available only to a caller that waits one second."""
            self.assertEqual(timeout, 1)
            child.returncode = 0
            return child.returncode

        child.wait = wait

        def status(path):
            """Lose the rollup before the child's exit status is available."""
            if path.name == "smaps_rollup":
                raise ProcessLookupError
            return dict.fromkeys(BENCH["STATUS_KEYS"], "40 kB")

        with (TemporaryDirectory() as directory,
              patch.dict(GLOBALS, STATUS=status, page_cache_sample=lambda groups: {})):
            log = Path(directory) / "child.log"
            log.write_text("final detail\n")
            observation = BENCH["Observation"]([])
            observation.start = BENCH["monotonic"]()
            with self.assertRaises(RuntimeError) as refused:
                observation.wait([(child, log)], lambda: True)
        self.assertIn(f"sample measured process: {Path(sys.executable).name} exited with status 0",
                      str(refused.exception))
        self.assertIn("final detail", str(refused.exception))

    def test_rollup_reads_pss_with_a_real_kernel_header(self):
        child = SimpleNamespace(pid=42, poll=lambda: None, returncode=None)
        files = {
            "status": "VmHWM:\t120 kB\nVmRSS:\t80 kB\nRssAnon:\t20 kB\n"
                      "RssFile:\t60 kB\nRssShmem:\t0 kB\n",
            "smaps_rollup": "55ec03000000-7ffeb9000000 ---p 00000000 00:00 0 [rollup]\n"
                            "Rss:   80 kB\nPss:   45 kB\nPss_Anon:   20 kB\n"
                            "Pss_File:   25 kB\nPss_Shmem:   0 kB\n",
        }
        with patch.object(Path, "read_text", lambda path: files[path.name]):
            row = BENCH["sample_process"](child)
        self.assertEqual(row["smaps_rollup_Pss"], 45)
        self.assertEqual(row["smaps_rollup_Rss"], 80)

    def test_exited_process_refuses_sampling(self):
        """Report the log tail of a child that has already exited."""
        with (TemporaryDirectory() as directory,
              patch.dict(GLOBALS, page_cache_sample=lambda groups: {})):
            log = Path(directory) / "child.log"
            observation = BENCH["Observation"]([])
            with BENCH["LAB"]["process"](FAILING_COMMAND, log) as child:
                child.wait(timeout=5)
                with self.assertRaises(RuntimeError) as refused:
                    observation.sample([(child, log)])
        message = str(refused.exception)
        self.assertIn(f"sample measured process: {Path(sys.executable).name} exited with status 7", message)
        self.assertIn("final detail", message)
        self.assertNotIn("-I", message)
        self.assertLessEqual(len(message.splitlines()), 11)

    def test_disk_and_memory_preflight_refuse_independently(self):
        check = BENCH["check_resources"]
        check(1024, 1024, 1024, 1024)
        with self.assertRaisesRegex(ValueError, "RAM"):
            check(1023, 1024, 1024, 1024)
        with self.assertRaisesRegex(ValueError, "disk"):
            check(1024, 1023, 1024, 1024)

    def test_middle_and_range_keep_all_samples(self):
        self.assertEqual(BENCH["middle_and_range"]([8, 2, 10, 4]),
                         {"median": 6, "min": 2, "max": 10})

    def test_reads_file_cache_separately(self):
        page_cache = BENCH["file_cache_kib"]
        self.assertEqual(page_cache({"Cached": "80 kB", "Shmem": "30 kB",
                                     "Buffers": "9 kB", "SReclaimable": "15 kB"}), 50)

    def test_cgroup_headroom_includes_reclaimable_file_cache(self):
        with TemporaryDirectory() as directory:
            group = Path(directory)
            (group / "memory.max").write_text("8388608\n")
            (group / "memory.current").write_text("3670016\n")
            (group / "memory.stat").write_text("file 3145728\nshmem 0\ninactive_file 3145728\n")
            self.assertEqual(BENCH["available_ram_bytes"]({"MemAvailable": "8192 kB"}, [group]),
                             7864320)

    def test_page_cache_reports_the_current_cgroup_and_host(self):
        with TemporaryDirectory() as directory:
            group = Path(directory)
            (group / "memory.stat").write_text("file 81920\nshmem 30720\ninactive_file 20480\n")
            with patch.dict(GLOBALS, STATUS=lambda path: {"Cached": "140 kB", "Shmem": "40 kB"}):
                self.assertEqual(BENCH["page_cache_sample"]([group]),
                                 {"host_file_cache_kib": 100, "cgroup_file_cache_kib": 50})

    def test_page_cache_peak_excludes_the_prelaunch_baseline(self):
        child = SimpleNamespace(pid=42, poll=lambda: None, returncode=None)
        with patch.dict(GLOBALS, page_cache_sample=Mock(side_effect=[
            {"host_file_cache_kib": 150}, {"host_file_cache_kib": 100}, {"host_file_cache_kib": 80},
        ]), sample_process=lambda child: {"VmHWM": 100, "VmRSS": 50}):
            observation = BENCH["Observation"]([])
            observation.start = 1
            observation.sample([(child, None)])
            observation.sample([(child, None)])
            result = observation.result(2, 1, "mounts")
        self.assertEqual(result["page_cache_before_kib"], {"host_file_cache_kib": 150})
        self.assertEqual(result["page_cache_sampled_peak_kib"], {"host_file_cache_kib": 100})
        self.assertEqual(result["page_cache_after_kib"], {"host_file_cache_kib": 80})

    def test_memory_cgroups_finds_the_current_group_and_ancestors(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            group = root / "slice" / "bench"
            group.mkdir(parents=True)
            for path in (group, group.parent):
                (path / "memory.current").write_text("0\n")
            membership = root / "membership"
            membership.write_text("0::/slice/bench\n")
            paths = {"/sys/fs/cgroup": root, "/proc/self/cgroup": membership}
            with patch.dict(GLOBALS, Path=paths.__getitem__):
                self.assertEqual(BENCH["memory_cgroups"](), (group, group.parent))

    def test_readiness_is_checked_before_the_endpoint_sample(self):
        events = []
        with patch.dict(GLOBALS, page_cache_sample=lambda groups: {}):
            observation = BENCH["Observation"]([])
            observation.start = BENCH["monotonic"]()
            with patch.object(observation, "sample", lambda children: events.append("sample")):
                observation.wait([], lambda: events.append("ready") or True)
        self.assertEqual(events, ["ready", "sample"])


class CacheFixtureTest(unittest.TestCase):
    def test_cache_preparation_requires_connection_refusal(self):
        with TemporaryDirectory() as directory:
            work = Path(directory)
            index = work / "cache" / "index"
            index.mkdir(parents=True)
            BENCH["write_cache_index"](index, 1, 1)
            listener = Mock()
            listener.getsockname.return_value = ("127.0.0.1", 12345)
            listener.listen.side_effect = AssertionError("invalid preparation reached measured launch")
            with (patch.dict(BENCH["LAB"], tls_keys=lambda work: (None, None, "fixture-pin")),
                  patch.object(BENCH["socket"], "socket") as socket,
                  patch.object(subprocess, "run", return_value=SimpleNamespace(
                      returncode=1, stderr=b"invalid fixture pin"))):
                socket.return_value.__enter__.return_value = listener
                with self.assertRaisesRegex(RuntimeError, "(?s)cache preparation.*invalid fixture pin"):
                    next(BENCH["cache_start"](work, 1, {}, []))

    def test_snapshot_and_journal_each_keep_their_own_count(self):
        with TemporaryDirectory() as directory:
            index = Path(directory)
            touch = b"\x02" + b"\x55" * 32 + b"\xed\x88\x7a\xd1"
            for count in (2, 4097):
                with self.subTest(journal_count=count):
                    BENCH["write_cache_index"](index, 3, count)
                    with (index / "snapshot").open("rb") as snapshot:
                        self.assertEqual(snapshot.read(15), b"GRNI\x00\x01\x01" + (3).to_bytes(8, "big"))
                        rows = snapshot.read()
                    digests = [rows[i:i + 32] for i in range(0, len(rows), 36)]
                    self.assertEqual(len(rows), 108)
                    self.assertEqual(digests, sorted(set(digests)))
                    self.assertIn(b"\x55" * 32, digests)
                    self.assertEqual((index / "journal").read_bytes(), b"GRNI\x00\x01\x02" + touch * count)

    def test_too_large_index_refuses_before_writing_either_file(self):
        with TemporaryDirectory() as directory:
            index = Path(directory)
            with self.assertRaisesRegex(ValueError, "64 MiB"):
                BENCH["write_cache_index"](index, 2, 2_000_000)
            self.assertEqual(list(index.iterdir()), [])

    def test_nonpositive_index_counts_refuse_before_writing(self):
        with TemporaryDirectory() as directory:
            index = Path(directory)
            for counts in ((0, 1), (1, -1)):
                with self.subTest(counts=counts), self.assertRaisesRegex(ValueError, "positive"):
                    BENCH["write_cache_index"](index, *counts)
            self.assertEqual(list(index.iterdir()), [])


class MountTableTest(unittest.TestCase):
    def test_selects_only_exact_decoded_mountpoints(self):
        with TemporaryDirectory() as directory:
            table = Path(directory) / "mountinfo"
            table.write_bytes(
                b"1 0 8:0 / / rw - ext4 disk rw\n"
                b"2 1 0:1 / /private/a\\040b rw - fuse.gran gran rw\n"
                b"3 1 8:1 / /private/disk rw - ext4 disk rw\n"
            )
            fuse = Path("/private/a b")
            disk = Path("/private/disk")
            paths = [fuse, disk, Path("/private/a"), fuse / "child"]
            self.assertEqual(BENCH["mounted_paths"](paths, table=table), {fuse})
            self.assertEqual(BENCH["mounted_paths"](paths, fuse_only=False, table=table), {fuse, disk})


class MountBatchTest(unittest.TestCase):
    @contextmanager
    def mount_fixture(self, compact=()):
        """Model mount registration and delayed compaction without using FUSE."""
        with TemporaryDirectory() as directory:
            work = Path(directory)
            views = [work / "batch-1" / "view-00"] if compact else [
                work / "batch-20" / f"view-{i:02}" for i in range(20)]
            cache = work / "cache"
            index = cache / views[0].name / "index"
            index.mkdir(parents=True)
            if compact:
                BENCH["write_cache_index"](index, 3, 30_000)
            inode = (index / "snapshot").stat().st_ino if compact else None
            now = 0.0
            active = set()
            logs = []
            samples = []
            sentinels = []

            @contextmanager
            def process(command, log, env):
                """Make the new mount visible after a simulated launch delay."""
                nonlocal now
                view = command[3]
                now += 0.01
                if not compact:
                    active.add(view)
                logs.append(log.name)
                yield SimpleNamespace(pid=len(logs), poll=lambda: None, returncode=None,
                                      wait=lambda **kwargs: 0)

            def mounted(paths):
                return set(paths) & active

            def page_cache(groups):
                """Advance the clock while reading file-cache counters."""
                nonlocal now
                now += 0.01
                return {}

            def sample(child):
                """Make one readiness predicate true per sample during compaction."""
                samples.append(now)
                if len(samples) <= len(compact):
                    step = compact[len(samples) - 1]
                    if step == "snapshot":
                        (index / "snapshot").rename(index / "old-snapshot")
                        (index / "snapshot").write_bytes((index / "old-snapshot").read_bytes())
                    elif step == "journal":
                        (index / "journal").write_bytes(BENCH["JOURNAL_HEADER"])
                    else:
                        active.add(views[0])
                if len(active) < len(views):
                    return {"VmHWM": 2100, "VmRSS": 2000, "smaps_rollup_Pss": 1500}
                return {"VmHWM": 100, "VmRSS": 50}

            def capture(command, **kwargs):
                """Record the phase boundary at the start of sentinel reads."""
                nonlocal now
                if command[0] == "cat":
                    sentinels.append((now, len(samples)))
                    now += 1.0
                    return BENCH["SENTINEL"]
                return b""

            def sleep(seconds):
                nonlocal now
                now += seconds

            with (patch.dict(GLOBALS, CAPTURE=capture, mounted_paths=mounted,
                             sample_process=sample, page_cache_sample=page_cache,
                             monotonic=lambda: now, sleep=sleep),
                  patch.dict(BENCH["LAB"], process=process),
                  patch.dict(BENCH["MOUNTS"], unmount_fixture=lambda view: None)):
                observation, finished, details = BENCH["mount_batch"](
                    work, views, cache, [], "test-root", {}, [], inode)
                yield observation, finished, details, logs, samples, sentinels

    def test_delayed_compaction_extends_the_sampled_window_through_verification(self):
        for steps in (("mount", "journal", "snapshot"), ("mount", "snapshot", "journal"),
                      ("snapshot", "journal", "mount")):
            with (self.subTest(last=steps[-1]),
                  self.mount_fixture(compact=steps) as (observation, end, details, _, samples, sentinels)):
                self.assertEqual(details["compacted_snapshot_rows"], 3)
                self.assertEqual(len(samples), 4)
                self.assertLessEqual(max(samples), end)
                self.assertEqual(sentinels, [(end, len(samples))])
                self.assertAlmostEqual(observation.start, 0.01)

    def test_batch_launch_samples_do_not_supply_cohort_totals(self):
        with self.mount_fixture() as (observation, end, _, _, _, _):
            result = observation.result(end, 20, "mounts")
        self.assertIsNone(result["cohort_sampled_peak_pss_kib"])
        self.assertEqual(result["cohort_sampled_peak_rss_shared_pages_counted_per_process_kib"], 1000)
        self.assertEqual(result["process_kernel_peak_rss_kib"], 2100)

    def test_batch_observes_readiness_during_launch_and_prefixes_log_names(self):
        with self.mount_fixture() as (_, _, details, logs, _, _):
            with self.subTest("first mount"):
                self.assertAlmostEqual(details["mount_waiting_ms"]["view-00"], 10)
            with self.subTest("log name"):
                self.assertEqual(logs[0], "batch-20-view-00.log")


class DecisionLogTest(unittest.TestCase):
    def test_startup_reports_the_records_in_the_prepared_log(self):
        @contextmanager
        def server(*args):
            """Stand in for the Linux daemon while startup counts and reads the fixture log."""
            yield None, "127.0.0.1:12345"

        with TemporaryDirectory() as directory:
            work = Path(directory)

            def publish(*args, **kwargs):
                """Leave the two committed frames from the single fixture publication."""
                log = work / "state" / "artifact-releases.log"
                envelope = b"GRNALOG\0\x00\x01\x00\x3e" + bytes(50)
                body = b"includes GRNCOMIT inside the body"
                frame = bytes(27) + len(body).to_bytes(4, "big") + body + bytes(32)
                log.write_bytes(envelope + (frame + b"GRNCOMIT" + bytes(89)) * 2)

            observation = Mock()
            observation.result = lambda finished, count, unit: {"work_count": count}
            with (patch.dict(GLOBALS, publisher_fixture=lambda work: "root", RUN=Mock(),
                             CAPTURE=Mock(), Observation=lambda groups: observation, stop_server=Mock()),
                  patch.dict(BENCH["POSIX"], certificate=Mock()),
                  patch.dict(BENCH["LAB"], tls_keys=lambda work: (None, None, "pin"),
                             granary_server=server, process=server, publish=publish)):
                self.assertEqual([row["work_count"] for row in BENCH["server_start"](work, 1, {}, [])],
                                 [2, 2])
            log = work / "state" / "artifact-releases.log"
            log.write_bytes(log.read_bytes()[:-1])
            with self.assertRaisesRegex(ValueError, "decision log"):
                BENCH["count_log_records"](log)
            log.write_bytes(b"GRNALOG\0\x00\x01\x3e")
            with self.assertRaisesRegex(ValueError, "^invalid fixture decision log envelope$"):
                BENCH["count_log_records"](log)

    def test_fixture_publications_report_the_program_refusal(self):
        """Surface the publisher's refusal for both fixture types."""
        @contextmanager
        def server(*args):
            """Supply an unused address while the fixture publisher fails."""
            yield None, "127.0.0.1:12345"

        refusal = b'{"reason":"expected root is stale"}'
        for case in ("server-start", "mounts"):
            with (self.subTest(case=case), TemporaryDirectory() as directory,
                  patch.dict(GLOBALS, publisher_fixture=lambda work: "root", RUN=Mock(), CAPTURE=Mock()),
                  patch.dict(BENCH["POSIX"], certificate=Mock()),
                  patch.dict(BENCH["LAB"], tls_keys=lambda work: (None, None, "pin"),
                             granary_server=server),
                  patch.dict(BENCH["LAB"]["writable_server"].__wrapped__.__globals__, granary_server=server),
                  patch.object(subprocess, "run", return_value=SimpleNamespace(
                      returncode=7, stderr=b"", stdout=refusal))):
                work = Path(directory)
                rows = (BENCH["server_start"](work, 1, {}, []) if case == "server-start"
                        else BENCH["mounted_case"](case, work, 1, {}, []))
                with self.assertRaisesRegex(RuntimeError, "expected root is stale"):
                    next(rows)


class ReportTest(unittest.TestCase):
    def test_server_preflight_names_the_unsafe_directory_before_work(self):
        with TemporaryDirectory() as directory:
            parent = Path(directory).resolve() / "checkout with space"
            scratch = parent / "tmp"
            scratch.mkdir(parents=True)
            real_stat = Path.stat

            def fixture_stat(path, **kwargs):
                """Read fixture modes and give the host ancestors safe modes."""
                if path in parent.parents:
                    return SimpleNamespace(st_mode=0o755)
                return real_stat(path, **kwargs)

            for folder, mode, who in ((parent, 0o775, "g"), (scratch, 0o757, "o"),
                                     (parent, 0o777, "go"), (parent, 0o1777, None)):
                parent.chmod(0o755)
                scratch.chmod(0o755)
                folder.chmod(mode)
                table = io.StringIO()
                capture = Mock(side_effect=RuntimeError("setup started"))
                with (self.subTest(path=folder, mode=oct(mode)), patch.dict(GLOBALS, SCRATCH=scratch),
                      patch.dict(os.environ), patch.object(sys, "platform", "linux"),
                      patch.object(os, "access", return_value=True), patch.object(os, "umask"),
                      patch.object(signal, "signal"), redirect_stderr(table),
                      patch.object(Path, "stat", fixture_stat), patch.dict(GLOBALS, CAPTURE=capture)):
                    with self.assertRaises(SystemExit) as refused:
                        BENCH["main"]([])
                    self.assertEqual(refused.exception.code, 1)
                    if who is None:
                        capture.assert_called_once()
                        self.assertIn("setup started", table.getvalue())
                    else:
                        capture.assert_not_called()
                        self.assertIn(f"{folder}: mode {mode:04o}", table.getvalue())
                        self.assertTrue(table.getvalue().rstrip().endswith(f"chmod {who}-w '{folder}'"))

    def test_per_run_json_and_human_summary_use_independent_streams(self):
        output, table = io.StringIO(), io.StringIO()
        with TemporaryDirectory() as directory:
            scratch = Path(directory) / "scratch"
            scratch.symlink_to(Path(directory).resolve(), target_is_directory=True)

            def case(work, count, env, groups):
                """Yield one result through the command's normal output path."""
                yield {"phase": "open", "waiting_ms": 400000,
                       "throughput_unit": "directory references/s", "throughput_per_s": 400001,
                       "mount_count": 20, "cohort_sampled_peak_pss_kib": 400002,
                       "cohort_sampled_peak_rss_shared_pages_counted_per_process_kib": 400003,
                       "process_kernel_peak_rss_kib": 400004,
                       "work": str(work)}

            with (patch.dict(GLOBALS, SCRATCH=scratch, cache_start=case,
                             CAPTURE=lambda *args, **kwargs: b"test-commit\n",
                             STATUS=lambda path: {"MemTotal": "8388608 kB",
                                                  "MemAvailable": "8388608 kB"},
                             memory_cgroups=lambda: ()),
                  patch.dict(BENCH["LAB"], file_hash=lambda path: "test-digest"),
                  patch.dict(os.environ), patch.object(sys, "platform", "linux"),
                  patch.object(os, "access", return_value=True), patch.object(os, "umask"),
                  patch.object(BENCH["shutil"], "disk_usage", return_value=SimpleNamespace(free=4 << 30)),
                  patch.object(BENCH["signal"], "signal"), redirect_stdout(output),
                  redirect_stderr(table)):
                BENCH["main"](["cache-start"])
            row, = (json.loads(line) for line in output.getvalue().splitlines())
            self.assertEqual(Path(row["work"]).parent, scratch.resolve())
            self.assertEqual(row["case"], "cache-start")
            self.assertEqual(row["waiting_ms"], 400000)
        header, result, *_ = table.getvalue().splitlines()
        self.assertEqual(header.index("size"), result.index("small"))
        self.assertTrue(result.startswith("open"))
        self.assertEqual(
            [header.index(label) + len(label) for label in (
                "waiting ms", "throughput", "sampled PSS sum (KiB)",
                "sampled RSS sum, shared repeated (KiB)", "highest process VmHWM (KiB)")],
            [result.index(tail) + len(tail) for tail in (
                "400000.00]", "directory references/s", "400002.00]", "400003.00]", "400004.00]")],
        )

    def test_multi_mount_summary_displays_pss_and_rss_in_their_columns(self):
        row = {"waiting_ms": 8, "throughput_per_s": 12, "throughput_unit": "mounts/s",
               "process_kernel_peak_rss_kib": 200, "mount_count": 20,
               "cohort_sampled_peak_pss_kib": 80,
               "cohort_sampled_peak_rss_shared_pages_counted_per_process_kib": 140}
        for pss, expected in ((100, "90.00 [80.00, 100.00]"), (None, "unavailable")):
            with self.subTest(pss=pss):
                output = io.StringIO()
                BENCH["write_summary"](output, "20-mount", "small",
                                       [row, row | {"cohort_sampled_peak_pss_kib": pss}], 8)
                self.assertIn(f"{expected} 140.00 [140.00, 140.00]",
                              " ".join(output.getvalue().split()))

    def test_single_process_summary_displays_two_dashes(self):
        """Mark both cohort totals inapplicable in the single-process summary."""
        row = {"waiting_ms": 8, "throughput_per_s": 12, "throughput_unit": "records/s",
               "process_kernel_peak_rss_kib": 200, "mount_count": 1}
        output = io.StringIO()
        BENCH["write_summary"](output, "first-open", "small", [row], 10)
        self.assertRegex(output.getvalue(),
                         r"\] records/s +- +- +200\.00 \[200\.00, 200\.00\]\n$")

    def test_command_failures_report_stderr_without_arguments_or_stdout(self):
        """Check the command diagnostics and retry line printed by the CLI."""
        timeout = subprocess.TimeoutExpired("/test/bin/fixture", 3, output=b"ignored stdout",
                                            stderr=b"failure detail")
        with self.assertRaises(RuntimeError) as wrapped:
            with BENCH["LAB"]["command_step"]("prepare fixture"):
                raise timeout
        with TemporaryDirectory() as directory:
            log = Path(directory) / "child.log"
            log.write_text("failure detail\n")
            child = SimpleNamespace(args="/test/bin/fixture", poll=lambda: None)
            with (patch.object(BENCH["LAB"]["time"], "monotonic", side_effect=[0, 15]),
                  self.assertRaises(RuntimeError) as readiness):
                BENCH["LAB"]["wait_for"](child, lambda: False, log)
        for error, expected in (
            (timeout, "timed out after 3"),
            (wrapped.exception, "timed out after 3"),
            (readiness.exception, "timed out after 15"),
            (subprocess.CalledProcessError(7, Path("/test/bin/fixture"), output=b"ignored stdout",
                                           stderr=b"failure detail"), "exited with status 7"),
            (subprocess.CalledProcessError(7, ["/test/bin/fixture", "--unused"],
                                           stderr=b"failure detail"), "exited with status 7"),
        ):
            table = io.StringIO()
            with (self.subTest(expected=expected), TemporaryDirectory() as directory,
                  patch.dict(GLOBALS, SCRATCH=Path(directory),
                             CAPTURE=Mock(side_effect=error)),
                  patch.dict(os.environ), patch.object(sys, "platform", "linux"),
                  patch.object(os, "access", return_value=True), patch.object(os, "umask"),
                  patch.object(BENCH["signal"], "signal"),
                  redirect_stderr(table)):
                with self.assertRaises(SystemExit) as refused:
                    BENCH["main"](["cache-start"])
                self.assertEqual(refused.exception.code, 1)
                self.assertIn(f"fixture {expected}", table.getvalue())
                self.assertIn("failure detail", table.getvalue())
                if expected.startswith("timed out"):
                    self.assertTrue(table.getvalue().endswith(
                        "\nRetry with python3 -I scripts/measure-memory.py cache-start\n"))
                for private in ("/test/bin", "--unused", "ignored stdout"):
                    self.assertNotIn(private, table.getvalue())

    def test_shared_fixture_command_reports_only_the_stderr_tail(self):
        with self.assertRaises(RuntimeError) as refused:
            BENCH["RUN"](*FAILING_COMMAND)
        message = str(refused.exception)
        self.assertIn(f"fixture command: {Path(sys.executable).name} exited with status 7", message)
        self.assertIn("final detail", message)
        self.assertNotIn("ignored stdout", message)
        self.assertLessEqual(len(message.splitlines()), 11)

    def test_shared_readiness_failure_reports_the_child_status_and_log_tail(self):
        with TemporaryDirectory() as directory:
            log = Path(directory) / "child.log"
            with BENCH["LAB"]["process"](FAILING_COMMAND, log) as child:
                child.wait(timeout=5)
                with self.assertRaises(RuntimeError) as refused:
                    BENCH["LAB"]["wait_for"](child, lambda: False, log)
        message = str(refused.exception)
        self.assertIn(f"wait for fixture readiness: {Path(sys.executable).name} exited with status 7", message)
        self.assertIn("final detail", message)
        self.assertLessEqual(len(message.splitlines()), 11)

    def test_interrupt_during_launch_reaps_the_child(self):
        popen = subprocess.Popen
        with TemporaryDirectory() as directory:
            children = []

            def interrupted_launch(*args, **kwargs):
                """Deliver cancellation as Popen returns its newly started child."""
                child = popen(*args, **kwargs)
                children.append(child)
                signal.raise_signal(signal.SIGTERM)
                signal.raise_signal(signal.SIGINT)
                return child

            previous = signal.signal(signal.SIGTERM, signal.default_int_handler)
            second = Mock()
            previous_int = signal.signal(signal.SIGINT, second)
            try:
                with patch.object(subprocess, "Popen", interrupted_launch):
                    with self.assertRaises(KeyboardInterrupt):
                        with BENCH["LAB"]["process"](
                                [sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                                Path(directory) / "child.log"):
                            self.fail("cancelled launch entered the body")
                child, = children
                self.assertIsNotNone(child.poll(), "cancelled launch left its child running")
                self.assertIs(signal.getsignal(signal.SIGTERM), signal.default_int_handler)
                second.assert_not_called()
            finally:
                signal.signal(signal.SIGTERM, previous)
                signal.signal(signal.SIGINT, previous_int)
                for child in children:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=5)

    def test_interrupt_during_failed_launch_is_delivered(self):
        def failed_launch(*args, **kwargs):
            """Deliver SIGINT before reporting an unsuccessful spawn."""
            signal.raise_signal(signal.SIGINT)
            raise FileNotFoundError("fixture")

        with (TemporaryDirectory() as directory,
              patch.object(subprocess, "Popen", failed_launch)):
            with self.assertRaises(KeyboardInterrupt):
                with BENCH["LAB"]["process"](["fixture"], Path(directory) / "child.log"):
                    self.fail("failed launch entered the body")

    def test_unknown_signal_handler_is_left_alone(self):
        with (TemporaryDirectory() as directory,
              patch.object(signal, "getsignal", return_value=None),
              patch.object(signal, "signal") as install):
            with BENCH["LAB"]["process"](FAILING_COMMAND, Path(directory) / "child.log") as child:
                self.assertEqual(child.wait(timeout=5), 7)
            install.assert_not_called()


class KernelNamesTest(unittest.TestCase):
    def test_sizes_and_mount_preflight(self):
        """Check the two planned counts and both venue refusals."""
        self.assertIn("kernel-names", BENCH["SIZES"])
        self.assertEqual(BENCH["SIZES"]["kernel-names"], (5_000, 50_000))
        for platform, message in (("darwin", "run on Linux with python3"),
                                  ("linux", "run sudo python3")):
            with (self.subTest(platform=platform), patch.object(sys, "platform", platform),
                  patch.object(os, "geteuid", return_value=1000),
                  redirect_stderr(io.StringIO()) as diagnostic,
                  self.assertRaises(SystemExit) as refused):
                BENCH["main"](["kernel-names", "--size", "large"])
            self.assertEqual(refused.exception.code, 1)
            self.assertIn(f"{message} -I scripts/measure-memory.py kernel-names --size large",
                          diagnostic.getvalue())

    def test_find_and_tar_check_every_name_and_its_content(self):
        """Reject the wrong pathname even if the count matches, and reject changed bytes."""
        self.assertIn("verify_names", BENCH)
        with TemporaryDirectory() as directory:
            work = Path(directory)
            view = work / "view"
            view.mkdir()
            entry = view / "file-000000"
            entry.write_bytes(BENCH["SENTINEL"])
            (view / "sentinel").write_bytes(BENCH["SENTINEL"])
            BENCH["verify_names"](view, work / "tree.tar", {"file-000000", "sentinel"}, os.environ)
            with self.assertRaisesRegex(RuntimeError, "find did not list"):
                BENCH["verify_names"](view, work / "tree.tar", {"file-000001", "sentinel"}, os.environ)
            entry.write_bytes(b"wrong")
            with self.assertRaisesRegex(RuntimeError, "tar content"):
                BENCH["verify_names"](view, work / "tree.tar", {"file-000000", "sentinel"}, os.environ)

    def test_a_short_tar_fails_after_a_complete_find(self):
        """Refuse an archive that leaves out an expected regular file."""
        self.assertIn("verify_names", BENCH)
        with TemporaryDirectory() as directory:
            work = Path(directory)
            view = work / "view"
            view.mkdir()
            (view / "sentinel").write_bytes(BENCH["SENTINEL"])
            with patch.dict(GLOBALS, CAPTURE=lambda command, **kwargs:
                            (b".\x00./sentinel\x00./missing\x00" if command[0] == "find"
                             else BENCH["CAPTURE"](command, **kwargs))):
                with self.assertRaisesRegex(RuntimeError, "did not archive all"):
                    BENCH["verify_names"](view, work / "tree.tar", {"sentinel", "missing"}, os.environ)

    def test_low_descriptor_ceiling_prints_the_complete_retry(self):
        """Name the ceiling, size and repetition count in the Linux retry."""
        with (patch.object(sys, "platform", "linux"), redirect_stderr(io.StringIO()) as diagnostic,
              patch.object(BENCH["resource"], "getrlimit", return_value=(1024, 4096)),
              self.assertRaises(SystemExit) as refused):
            BENCH["main"](["kernel-names", "--size", "large", "--repetitions", "3"], private_mounts=True)
        self.assertEqual(refused.exception.code, 1)
        self.assertIn("needs RLIMIT_NOFILE of 50032 and the ceiling is 4096", diagnostic.getvalue())
        self.assertTrue(diagnostic.getvalue().rstrip().endswith(
            "sudo prlimit --nofile=50032:50032 -- python3 -I scripts/measure-memory.py "
            "kernel-names --size large --repetitions 3"))

    def test_incomplete_or_exited_driver_cannot_return_a_number(self):
        """Reject short work, a failed driver, and a mount that exits during traversal."""
        self.assertIn("measure_kernel_names", BENCH)
        for count, statuses, mount_exits, error in (
                (1, [None, None], False, "opened 1 of 2"),
                (2, [0], False, "exited with status 0"),
                (2, [None, 0], False, "exited with status 0"),
                (2, [None, None, 7], False, "exited with status 7"),
                (2, [None, None, 0], True, "mount lost during traversal")):
            with (self.subTest(error=error), TemporaryDirectory() as directory):
                work = Path(directory)
                child = Mock(pid=42, args=[sys.executable])
                child.poll.side_effect = statuses
                child.wait.return_value = statuses[-1]

                @contextmanager
                def process(command, log, env, **kwargs):
                    """Send a receipt and track the child context on a failed run."""
                    log.touch()
                    if statuses[0] is None:
                        (work / "names-ready.json").write_text(json.dumps({
                            "work_count": count, "open_seconds": 0.4, "p95_open_ms": 5,
                        }))
                    try:
                        yield child
                    finally:
                        log.unlink()

                observation = Mock()
                mount = Mock(pid=43, args=["gran"], **{"poll.return_value": 7})
                mount_log = work / "mount.log"
                mount_log.write_text("mount lost during traversal")
                children = [(mount, mount_log)] if mount_exits else []

                def wait(children, ready):
                    """Model readiness succeeding only when the driver signals it is holding files."""
                    if not ready():
                        raise RuntimeError("timed out before receipt")
                    return 1.0

                observation.wait.side_effect = wait
                with (patch.dict(BENCH["LAB"], process=process),
                      self.assertRaisesRegex(RuntimeError, error)):
                    BENCH["measure_kernel_names"](work, work / "view", 2, {}, observation, children)
                if mount_exits:
                    child.wait.assert_called_once_with(timeout=185)
                    mount.poll.assert_called_once()
                observation.result.assert_not_called()
                self.assertFalse((work / "names-driver.log").exists())

    def test_output_uses_verified_open_count_and_p95(self):
        """Run the real name driver on an ordinary directory and check the result fields."""
        self.assertIn("measure_kernel_names", BENCH)
        with TemporaryDirectory() as directory:
            work = Path(directory)
            view = work / "view"
            view.mkdir()
            (view / "sentinel").write_bytes(BENCH["SENTINEL"])
            (view / "file-000000").write_bytes(BENCH["SENTINEL"])
            with (patch.dict(GLOBALS, page_cache_sample=lambda groups: {}),
                  patch.dict(GLOBALS, READY_TIMEOUT=5)):
                observation = BENCH["Observation"]([])
                observation.peaks.record({42: {"VmHWM": 100, "VmRSS": 95}})
                wait_for_receipt = observation.wait

                def sample(children, ready):
                    """Check the driver's real receipt before substituting exact timings."""
                    end = wait_for_receipt(children, ready)
                    receipt = work / "names-ready.json"
                    info = json.loads(receipt.read_text())
                    self.assertEqual(info["work_count"], 2)
                    self.assertGreater(info["open_seconds"], 0)
                    self.assertGreater(info["p95_open_ms"], 0)
                    receipt.write_text(json.dumps(info | {"open_seconds": 0.25, "p95_open_ms": 7.5}))
                    return end

                with patch.object(observation, "wait", side_effect=sample):
                    details = BENCH["measure_kernel_names"](work, view, 2, os.environ, observation, [])
            self.assertEqual(details["work_count"], 2)
            self.assertEqual(details["throughput_unit"], "opens/s")
            self.assertEqual(details["throughput_per_s"], 8)
            self.assertEqual(details["waiting_ms"], 7.5)
            self.assertIsNone(details["first_limit"])

    def test_interrupted_traversal_kills_descendant_that_ignores_term(self):
        """Interrupt a real process group whose leader exits on TERM."""
        with TemporaryDirectory() as directory:
            work = Path(directory)
            ready = work / "descendant"
            start = subprocess.Popen
            kill_group = os.killpg
            leaders = []
            read_fd, write_fd = os.pipe()
            descendant = (
                "import os, pathlib, signal, sys, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
            )

            def launch(command, **kwargs):
                """Run a leader and a TERM-resistant descendant in the driver's session."""
                if command[0] != sys.executable:
                    return start(command, **kwargs)
                child = start([sys.executable, "-I", "-c",
                               "import subprocess, sys; "
                               "subprocess.Popen(sys.argv[2:], pass_fds=(int(sys.argv[1]),)).wait()",
                               str(write_fd), sys.executable, "-I", "-c", descendant, ready],
                              pass_fds=(write_fd,), **kwargs)
                leaders.append(child)
                os.close(write_fd)
                return child

            def group_rows(command, **kwargs):
                """Supply the group state from the inherited pipe even where ps is sandboxed."""
                self.assertEqual(command, ["ps", "-axo", "pgid=,stat="])
                return b"" if select.select([read_fd], [], [], 0)[0] else f"{leaders[0].pid} S\n".encode()

            capture_group = Mock(side_effect=group_rows)

            def signal_group(pgid, signum):
                """Send real signals and let the pipe stand in for the sandboxed existence probe."""
                if signum != 0:
                    kill_group(pgid, signum)

            def interrupt(children, predicate):
                """Interrupt only after the descendant installs its handler."""
                BENCH["LAB"]["wait_for"](leaders[0], lambda: ready.exists() and ready.stat().st_size,
                                         work / "names-driver.log")
                raise KeyboardInterrupt

            try:
                with (patch.object(subprocess, "Popen", side_effect=launch),
                      patch.object(os, "killpg", side_effect=signal_group),
                      patch.dict(BENCH["POSIX"]["wait_case_group"].__globals__, capture=capture_group),
                      self.assertRaises(KeyboardInterrupt)):
                    BENCH["measure_kernel_names"](work, work, 1, os.environ, Mock(wait=interrupt), [])
                capture_group.assert_called()
                self.assertTrue(select.select([read_fd], [], [], 0)[0], "descendant still live")
            finally:
                os.close(read_fd)
                if not leaders:
                    os.close(write_fd)
                for leader in leaders:
                    with suppress(ProcessLookupError, PermissionError):
                        os.killpg(leader.pid, signal.SIGKILL)


class ServerLoadTest(unittest.TestCase):
    def test_help_and_missing_bin_name_the_complete_build_command(self):
        """Show the codec build in help and in the missing-fixture refusal."""
        with redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as helped:
            BENCH["main"](["--help"])
        self.assertEqual(helped.exception.code, 0)
        with (patch.object(sys, "platform", "linux"),
              patch.object(os, "access", side_effect=lambda path, mode: path != BENCH["BIN_FIXTURE"]),
              redirect_stderr(io.StringIO()) as diagnostic, self.assertRaises(SystemExit) as refused):
            BENCH["main"](["slow-clients"])
        self.assertEqual(refused.exception.code, 1)
        self.assertTrue(diagnostic.getvalue().rstrip().endswith(BENCH["BUILD_BIN"]))
        self.assertIn(BENCH["BUILD_BIN"], " ".join(output.getvalue().split()))
        self.assertIn("need curl 8.3 or later with HTTP/2 support", output.getvalue())

    def test_planned_concurrency_and_venue(self):
        """Keep the two planned sizes and refuse both cases outside Linux."""
        for case, sizes in (("uploads", (1, 10)), ("slow-clients", (8, 80))):
            with self.subTest(case=case):
                self.assertEqual(BENCH["SIZES"].get(case), sizes)
                with (patch.object(sys, "platform", "darwin"),
                      redirect_stderr(io.StringIO()) as diagnostic,
                      self.assertRaises(SystemExit) as refused):
                    BENCH["main"]([case, "--size", "large"])
                self.assertEqual(refused.exception.code, 1)
                self.assertIn(f"run on Linux with python3 -I scripts/measure-memory.py {case} --size large",
                              diagnostic.getvalue())

    @contextmanager
    def http_main_fixture(self, capture, run_case):
        """Run the HTTP CLI with fixture program checks and capture its diagnostic."""
        with (patch.object(sys, "platform", "linux"), patch.dict(os.environ),
              patch.object(shutil, "which", return_value="tools/link/../bin/curl"),
              patch.object(os, "access", return_value=True), patch.object(os, "umask"),
              patch.object(signal, "signal"), patch.dict(BENCH["LAB"], file_hash=lambda path: "hash"),
              patch.dict(GLOBALS, CAPTURE=capture,
                         STATUS=lambda path: {"MemTotal": "8192 kB"}, memory_cgroups=lambda: (),
                         run_case=run_case), redirect_stderr(io.StringIO()) as diagnostic):
            yield diagnostic

    def test_failed_http_measurement_names_the_retry(self):
        """Preserve the user's case, size and repetition count in the retry."""
        args = ["slow-clients", "--size", "large", "--repetitions", "3"]
        failure = "could not sample RssAnon with the bin loaded and no readers"
        capture = Mock(return_value=b"curl 8.3.0 (test)\nFeatures: HTTP2\n")
        with (self.http_main_fixture(capture, Mock(side_effect=RuntimeError(failure)))
              as diagnostic, self.assertRaises(SystemExit) as refused):
            BENCH["main"](args)
        self.assertEqual(refused.exception.code, 1)
        self.assertIn(failure, diagnostic.getvalue())
        self.assertTrue(diagnostic.getvalue().rstrip().endswith(
            "python3 -I scripts/measure-memory.py slow-clients --size large --repetitions 3"))

    def test_http_cases_check_curl_once_before_repetitions(self):
        """Require a curl with HTTP/2 and the needed output for every HTTP case."""
        for case, size, version, features, works in (
                ("uploads", "large", "8.2.1", "HTTP2", False),
                ("uploads", "large", "8.3.0", "HTTPS-proxy", False),
                ("uploads", "large", "8.3.0", "HTTP2 HTTPS-proxy", True),
                ("uploads", "large", None, "", False),
                ("uploads", "small", "8.2.1", "HTTP2", False),
                ("slow-clients", "large", "8.2.1", "HTTP2", False),
                ("slow-clients", "large", "8.3.0", "HTTP2", True),
                ("slow-clients", "small", "8.3.0", "HTTPS-proxy", False),
                ("slow-clients", "small", "missing", "", False)):
            with self.subTest(case=case, size=size, version=version, features=features):
                def capture_version(command, **kwargs):
                    """Return the curl build information or simulate a missing curl."""
                    if command[-1] != "--version":
                        return b"commit"
                    if version is None:
                        raise FileNotFoundError("curl")
                    return f"curl {version} (test) libcurl/{version}\nFeatures: {features}\n".encode()

                capture = Mock(side_effect=capture_version)
                run = Mock()
                with self.http_main_fixture(capture, run) as diagnostic:
                    args = [case, "--size", size, "--repetitions", "3"]
                    if version == "missing":
                        shutil.which.return_value = None
                    if works:
                        BENCH["main"](args)
                        run.assert_called_once()
                    else:
                        with self.assertRaises(SystemExit) as refused:
                            BENCH["main"](args)
                        self.assertEqual(refused.exception.code, 1)
                        self.assertIn("need curl 8.3 or later with HTTP/2 support",
                                      diagnostic.getvalue())
                        self.assertNotIn("Retry with", diagnostic.getvalue())
                        self.assertTrue(diagnostic.getvalue().endswith(
                            f"Install such a curl, then run python3 -I scripts/measure-memory.py {shlex.join(args)}\n"))
                        run.assert_not_called()
                checks = [call.args[0] for call in capture.call_args_list if call.args[0][-1] == "--version"]
                expected = [] if version == "missing" else [[os.getcwd() + "/tools/link/../bin/curl", "--disable", "--version"]]
                self.assertEqual(checks, expected)

    def test_uploads_only_count_distinct_full_created_puts(self):
        """Require the upload count and all 64 MiB on every newly created object."""
        result = BENCH.get("http_load_result")
        self.assertIsNotNone(result, "missing server load result validation")
        good = dict(status=201, uploaded=64 << 20, downloaded=0, first_byte=0.1,
                    total=0.4, http_version="2", returncode=0)
        summary = result("uploads", [good], 1, None)
        self.assertEqual(summary["work_count"], 64)
        self.assertEqual(summary["waiting_ms"], 400)
        self.assertEqual(summary["overload_refusals"], 0)
        self.assertIsNone(summary["first_limit"])
        for changes in ({"uploaded": 1}, {"status": 200}, {"returncode": 28}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "completed 0 of 1"):
                result("uploads", [good | changes], 1, None)
        with self.assertRaisesRegex(RuntimeError, r"completed 1 of 2.*\[201, 503\]"):
            result("uploads", [good, good | {"status": 503}], 2, None)
        with self.assertRaisesRegex(RuntimeError, "completed 1 of 2"):
            result("uploads", [good], 2, None)

    def test_slow_clients_require_a_full_held_window_and_a_fast_probe(self):
        """Reject short, fast, malformed and early responses even if they answered 206."""
        result = BENCH.get("http_load_result")
        self.assertIsNotNone(result, "missing server load result validation")
        good = dict(status=206, uploaded=0, downloaded=62 * 16384, first_byte=0.1,
                    held_seconds=62, http_version="2", returncode=None, range_ok=True)
        probe = good | {"returncode": 0, "downloaded": 4096, "total": 0.3}
        summary = result("slow-clients", [good] * 8, 8, probe)
        self.assertEqual(summary["clients"], 8)
        self.assertEqual(summary["work_count"], 8 * good["downloaded"] / (1 << 20))
        self.assertEqual(summary["waiting_ms"], 100)
        self.assertEqual(summary["fast_probe_ms"], 300)
        self.assertEqual(summary["first_limit"], "60-second observation window")
        at_floor = good | {"held_seconds": 60, "downloaded": 884_736}
        self.assertEqual(result("slow-clients", [at_floor] * 80, 80, probe)["clients"], 80)
        for changes in ({"held_seconds": 59.9}, {"held_seconds": 61}, {"downloaded": 884_735}, {"downloaded": 8 << 20},
                        {"http_version": "1.1"}, {"returncode": 0}, {"range_ok": False}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "completed 0 of 1"):
                result("slow-clients", [at_floor | changes], 1, probe)
        with self.assertRaisesRegex(RuntimeError, "fast probe did not complete"):
            result("slow-clients", [good], 1, probe | {"returncode": 7})

    def test_server_load_emits_only_live_complete_cells_and_cleans_up(self):
        """Drive command dispatch, curl receipts, probing, sampling and scratch cleanup."""
        for case, failure, expected in (
                ("uploads", None, ""),
                ("uploads", "early-success", ""),
                ("uploads", "overlap", ""),
                ("uploads", "old-curl", ""),
                ("uploads", "tied-overlap", ""),
                ("uploads", "tied-serial", "overlap"),
                ("uploads", "serial", "overlap"),
                ("uploads", "midnight", ""),
                ("uploads", "no-put-header", "> PUT "),
                ("uploads", "no-upload-end", "upload completely sent off"),
                ("uploads", "no-transfer-id", "> PUT "),
                ("uploads", "missing-receipt", "completed 9 of 10 uploads"),
                ("uploads", "unreadable-receipt", "completed 9 of 10 uploads"),
                ("uploads", "failed-transfer", "completed 9 of 10 uploads"),
                ("uploads", "broken-and-overload", "1 overload refusal"),
                ("uploads", "broken-and-header-overload", "1 overload refusal"),
                ("slow-clients", None, ""),
                ("slow-clients", "seed-failure", "completed 0 of 1 uploads"),
                ("slow-clients", "staggered", "held window"),
                ("slow-clients", "staggered-success", ""),
                ("slow-clients", "slow-launch", ""),
                ("slow-clients", "no-first-answer", "< HTTP/"),
                ("slow-clients", "stalled", "completed 0 of 8"),
                ("slow-clients", "failed-probe", "fast probe did not complete"),
                ("slow-clients", "probe-overload", "1 overload refusal"),
                ("slow-clients", "missing-baseline", "could not sample RssAnon with the bin loaded and no readers"),
                ("uploads", "server", "server stopped unexpectedly"),
                ("uploads", "fixture", "did not produce the exact distinct"),
                ("slow-clients", "probe", "fast probe did not complete"),
                ("slow-clients", "wire", "could not verify TCP delivery")):
            with (self.subTest(case=case, failure=failure),
                  TemporaryDirectory() as directory, patch.dict(os.environ),
                  redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO())):
                scratch = Path(directory)
                tick = 0
                idle_sampled = False
                readers = []
                bodies = []
                pending_responses = []
                wire_times = []
                stopped = []
                server = Mock(pid=42, args=["granary-server"])
                server.poll.side_effect = (lambda: 7) if failure == "server" else lambda: None
                server.wait.return_value = 0

                @contextmanager
                def serve(program, log, env, cert, key):
                    """Stand in for the loopback server and expose its exit diagnostic."""
                    log.write_text("the server stopped unexpectedly")
                    yield server, "127.0.0.1:4444"

                def build(command, **kwargs):
                    """Supply CLI metadata and leave distinct, sparse fixture objects."""
                    if command[-1] == "--version":
                        checked_curl.append(command[0])
                        return b"curl 8.3.0 (test) libcurl/8.3.0\nFeatures: HTTP2\n"
                    if command[0] == "git":
                        return b"commit"
                    _, work, count = command
                    digests = [f"{index:064x}" for index in range(int(count))]
                    for digest in digests:
                        with (work / digest).open("wb") as stream:
                            stream.truncate(100 if failure == "fixture" else 64 << 20)
                    return "\n".join(digests).encode()

                @contextmanager
                def transfer(command, log, env, *, cwd=None):
                    """Write the curl wire evidence for creation, held responses and the probe."""
                    self.assertEqual(command[0], curl)
                    headers = Path(command[command.index("--dump-header") + 1])
                    outputs = {}
                    log.touch()
                    if "--upload-file" in command:
                        if "--parallel" in command:
                            self.assertNotIn("--trace-ascii", command)
                            self.assertIn("--verbose", command)
                            self.assertIn("--trace-ids", command)
                            self.assertIn("--trace-time", command)
                            lines = []
                            before, after = (("23:59:59", "00:00:00") if failure == "midnight"
                                             else ("12:00:00", "12:00:00"))
                            self.assertEqual(command.count("--next"), 9)
                            groups = [list(group) for separator, group in groupby(command, lambda arg: arg == "--next")
                                      if not separator]
                            self.assertEqual(len(groups), 10)
                            for index, options in enumerate(groups):
                                for option in ("--output", "--dump-header", "--write-out", "--upload-file"):
                                    self.assertEqual(options.count(option), 1)
                                urls = [value for value in options if str(value).startswith("https://")]
                                self.assertEqual(len(urls), 1)
                                self.assertTrue(urls[0].endswith(f"/{index:064x}"))
                                head = Path(options[options.index("--dump-header") + 1])
                                format_ = options[options.index("--write-out") + 1]
                                receipt = cwd / format_.split("}", 1)[0].removeprefix("%output{")
                                self.assertEqual(head, cwd / f"put-{index}.headers")
                                self.assertEqual(receipt, cwd / f"put-{index}.log")
                                status = 201
                                if failure == "broken-and-overload" and index == 0:
                                    status = 503
                                    outputs[receipt] = "\nreceipt 503 0 0 0.400000 2 0\n"
                                elif failure == "broken-and-header-overload" and index == 0:
                                    status = 429
                                elif failure == "failed-transfer" and index == 0:
                                    outputs[receipt] = "\nreceipt 201 67108864 0 0.400000 2 28\n"
                                elif index == 0 and failure in ("missing-receipt", "unreadable-receipt"):
                                    if failure == "unreadable-receipt":
                                        receipt.mkdir()
                                elif failure not in ("broken-and-overload", "broken-and-header-overload") or index != 1:
                                    outputs[receipt] = "\nreceipt 201 67108864 0 0.400000 2 0\n"
                                if failure != "broken-and-overload" or index != 0:
                                    outputs[head] = f"HTTP/2 {status}\r\n\r\n"
                                first, last = f"{before}.0{index}0000", f"{after}.300000"
                                if failure == "serial":
                                    first, last = f"{before}.2{index}0000", f"{after}.2{index}5000"
                                if failure in ("tied-overlap", "tied-serial"):
                                    if index == 9:
                                        first = f"{before}.200000"
                                    if index == 0:
                                        last = f"{after}.200000"
                                identity = "" if failure == "no-transfer-id" and index == 0 else f" [{index}-{index}]"
                                if failure != "no-put-header" or index != 0:
                                    lines.append(f"{first}{identity} > PUT /bin/{index:064x} HTTP/2\n")
                                if failure != "no-upload-end" or index != 0:
                                    completion = ("We are completely uploaded and fine" if failure == "old-curl"
                                                  else "upload completely sent off: 67108864 bytes")
                                    lines.append(f"{last}{identity} * {completion}\n")
                                lines.append(f"{after}.400000{identity} < HTTP/2 {status}\n")
                            lines.sort(key=lambda line: (line.startswith("00:"), line))
                            if failure == "tied-overlap":
                                tied = next(i for i, line in enumerate(lines) if line.startswith("12:00:00.200000"))
                                lines[tied], lines[tied + 1] = lines[tied + 1], lines[tied]
                            if failure in ("missing-receipt", "unreadable-receipt"):
                                lines.extend(["curl: earlier diagnostic\n"] * 200 + ["curl: final diagnostic\n"])
                            log.write_text("".join(lines))
                        elif failure == "seed-failure":
                            outputs[log] = "curl: earlier diagnostic\n" * 200 + "curl: seed diagnostic\n"
                        else:
                            outputs[headers] = "HTTP/2 201\r\n\r\n"
                            outputs[log] = "\nreceipt 201 67108864 0 0.400000 2 0\n"
                        code = {"failed-transfer": 28, "seed-failure": 35}.get(failure, 0)
                        done_at = int(case == "uploads" and failure != "early-success")
                    elif "--limit-rate" in command:
                        self.assertIn("16384", command)
                        self.assertIn("--verbose", command)
                        self.assertIn("--trace-time", command)
                        head = b"HTTP/2 206\r\ncontent-range: bytes 0-8388607/*\r\ncontent-length: 8388608\r\n\r\n"
                        readers.append(headers)
                        body = Path(command[command.index("--output") + 1])
                        if body != Path(os.devnull):
                            bodies.append(body)
                            with body.open("wb") as stream:
                                stream.truncate(512)
                        start = f"12:00:{len(readers):02d}.000000"
                        answer = f"12:00:{len(readers):02d}.100000"
                        if len(readers) == 1:
                            start, answer = "23:59:59.900000", "00:00:00.025000"
                        log.write_text(f"{start} *   Trying 127.0.0.1:4444...\n")
                        response_line = b"" if failure == "no-first-answer" else f"{answer} < HTTP/2 206\n".encode()
                        if failure in ("staggered", "staggered-success") and len(readers) > 1:
                            pending_responses.extend(((headers, head), (log, response_line)))
                        else:
                            headers.write_bytes(head)
                            with log.open("ab") as stream:
                                stream.write(response_line)
                        code, done_at = 28, 3 if failure == "staggered" else 6
                    else:
                        status = {"probe-overload": 503, "failed-probe": 0}.get(failure, 206)
                        exitcode = 7 if failure == "failed-probe" else 0
                        outputs[log] = f"\nreceipt {status:03d} 0 4096 0.300000 2 {exitcode}\n"
                        if status and failure != "probe":
                            outputs[headers] = (f"HTTP/2 {status}\r\ncontent-range: bytes 0-4095/*\r\n"
                                                "content-length: 4096\r\n\r\n")
                        code, done_at = exitcode, 6 if failure == "probe" else tick
                    child = SimpleNamespace(pid=100 + len(list(log.parent.glob("*.log"))),
                                            args=command)

                    def poll():
                        """Publish available receipts before reporting that curl has exited."""
                        if tick < done_at:
                            return None
                        for path, contents in outputs.items():
                            with path.open("ab") as stream:
                                stream.write(contents.encode())
                        outputs.clear()
                        return code

                    def wait(timeout):
                        """Reject waiting for a slow reader's timer after the cutoff."""
                        self.assertFalse("--limit-rate" in command, "waited for the slow reader's receipt")
                        return poll()

                    child.poll = poll
                    child.wait = wait
                    try:
                        yield child
                    finally:
                        if "--limit-rate" in command:
                            stopped.append(clock())

                def sample(child):
                    """Advance the fake clients as the real observation samples their server."""
                    nonlocal idle_sampled, tick
                    if case == "slow-clients" and not idle_sampled:
                        idle_sampled = True
                        return BENCH["sample_process"](child)
                    tick += 1
                    if failure != "stalled":
                        elapsed = clock() - (len(readers) if failure == "slow-launch" else 0)
                        for body in bodies:
                            with body.open("r+b") as stream:
                                stream.truncate(512 + elapsed * 16384)
                    for path, contents in pending_responses:
                        with path.open("ab") as stream:
                            stream.write(contents)
                    pending_responses.clear()
                    return {"VmRSS": 90, "VmHWM": 120, "RssAnon": 50 if tick == 2 else 30,
                            "RssFile": 60}

                def wire(*args):
                    """Record which sample had TCP evidence for every reader."""
                    wire_times.append(clock())
                    if failure == "wire" and len(wire_times) == 2:
                        raise RuntimeError("could not verify TCP delivery")
                    return 2000000

                def clock():
                    """Model staggered headers and a cohort that takes time to launch."""
                    delay = len(readers) if failure == "slow-launch" else 0
                    return delay + (0, 4, 60, 63, 64, 65, 66, 67)[tick]

                checked_curl = []
                curl = os.getcwd() + "/tools/link/../bin/curl"
                args = SimpleNamespace(case=case, size="large" if failure in
                                       ("overlap", "old-curl", "tied-overlap", "tied-serial",
                                        "serial", "midnight", "no-put-header", "no-upload-end", "no-transfer-id",
                                        "missing-receipt", "unreadable-receipt", "failed-transfer",
                                        "broken-and-overload", "broken-and-header-overload")
                                       else "small", repetitions=1, curl=curl)
                fails = bool(expected)
                with (patch.dict(BENCH["LAB"], writable_server_process=serve, process=transfer,
                                 tls_keys=lambda work: (None, None, "pin")),
                      patch.dict(GLOBALS, CAPTURE=build, STATUS=lambda path: (
                          {"VmHWM": "120 kB", "VmRSS": "90 kB", "RssFile": "60 kB", "RssShmem": "0 kB"}
                          | ({} if failure == "missing-baseline" else {"RssAnon": "14 kB"})),
                                 available_ram_bytes=lambda *args: 8 << 30,
                                 page_cache_sample=lambda groups: {}, sample_process=sample,
                                 slow_wire_bytes=wire, monotonic=clock,
                                 sleep=lambda seconds: None)):
                    if fails:
                        with self.assertRaisesRegex(RuntimeError, re.escape(expected)) as refused:
                            BENCH["run_case"](args, {}, (), scratch)
                        self.assertEqual(output.getvalue(), "")
                        if failure in ("missing-receipt", "unreadable-receipt"):
                            self.assertTrue(str(refused.exception).endswith("curl: final diagnostic"))
                            self.assertLessEqual(len(str(refused.exception).splitlines()), 11)
                        if failure == "seed-failure":
                            self.assertIn("exited with status 35", str(refused.exception))
                            self.assertTrue(str(refused.exception).endswith("curl: seed diagnostic"))
                            self.assertLessEqual(len(str(refused.exception).splitlines()), 11)
                        if failure == "staggered":
                            self.assertEqual(wire_times, [4])
                    else:
                        if failure == "overlap":
                            with (self.http_main_fixture(build, BENCH["run_case"]),
                                  patch.dict(GLOBALS, SCRATCH=scratch),
                                  patch.object(shutil, "which", return_value="tools/link/../bin/curl") as find):
                                BENCH["main"](["uploads", "--size", "large"])
                            find.assert_called_once_with("curl")
                            self.assertEqual(checked_curl, [curl])
                        else:
                            BENCH["run_case"](args, {}, (), scratch)
                        row = json.loads(output.getvalue())
                        self.assertEqual(row["case"], case)
                        self.assertEqual(row["throughput_unit"], "MiB/s")
                        self.assertEqual(row["process_kernel_peak_rss_kib"], 120)
                        if case == "slow-clients":
                            expected_wire = {"staggered-success": [4, 64], "slow-launch": [8, 68]}
                            self.assertEqual(wire_times, expected_wire.get(failure, [0, 60]))
                            self.assertEqual(row["max_tcp_received_bytes_at_60_seconds"], 2000000)
                            self.assertEqual(row["work_count"], 7.5)
                            self.assertEqual(row["throughput_per_s"], 0.125)
                            self.assertEqual(row["bin_loaded_idle_rss_anon_kib"], 14)
                            self.assertEqual(row["sampled_peak_rss_anon_kib"], 50)
                            self.assertEqual(row["sampled_rss_anon_delta_divided_by_readers_kib"], 4.5)
                            self.assertEqual(row["waiting_ms"], 125)
                        rss = row["processes"]["42"]["sampled_at_peak_rss_kib"]
                        self.assertEqual((rss["RssAnon"], rss["RssFile"]), (30, 60))
                if failure in (None, "probe-overload", "failed-probe", "stalled") and case == "slow-clients":
                    self.assertEqual(stopped, [63] * 8)
                self.assertEqual(list(scratch.iterdir()), [])

    def test_slow_wire_check_requires_each_client_and_an_incomplete_tcp_delivery(self):
        """Require a TCP counter from each exact curl PID and reject a fully delivered range."""
        check = BENCH.get("slow_wire_bytes")
        self.assertIsNotNone(check, "missing the TCP receive-counter check")
        socket_rows = (
            b'0 0 127.0.0.1:10000 127.0.0.1:12345 users:(("curl",pid=20,fd=5))'
            b' cubic bytes_received:1000000 segs_out:50\n'
            b'0 0 127.0.0.1:10001 127.0.0.1:12345 users:(("curl",pid=21,fd=5))'
            b' cubic bytes_received:2000000 segs_out:50\n'
        )
        with patch.dict(GLOBALS, CAPTURE=lambda *args, **kwargs: socket_rows):
            self.assertEqual(check("127.0.0.1:12345", {20, 21}, {}), 2000000)
            with self.assertRaisesRegex(RuntimeError, "could not verify the TCP counters"):
                check("127.0.0.1:12345", {20, 22}, {})
        with patch.dict(GLOBALS, CAPTURE=lambda *args, **kwargs:
                        socket_rows.replace(b"2000000", b"8388608")):
            with self.assertRaisesRegex(RuntimeError, "reached the full range size"):
                check("127.0.0.1:12345", {20, 21}, {})

    def test_curl_range_receipt_refuses_a_short_declared_body(self):
        """A matching Content-Range cannot make a shorter declared response count."""
        with TemporaryDirectory() as directory:
            work = Path(directory)
            headers, log = work / "headers", work / "curl.log"
            log.write_text("receipt 206 0 1015808 62.000000 2 28\n")
            child = SimpleNamespace(poll=lambda: 28)
            for size in (1 << 20, 8 << 20):
                with self.subTest(size=size):
                    headers.write_bytes(
                        f"HTTP/2 206\r\ncontent-range: bytes 0-8388607/*\r\n"
                        f"content-length: {size}\r\n\r\n".encode())
                    row = BENCH["curl_receipt"]((child, headers, log), 8 << 20)
                    self.assertEqual(row["range_ok"], size == 8 << 20)


class PublicationTest(unittest.TestCase):
    def test_shared_publication_helper_uses_the_chosen_route_and_saved_parent(self):
        with TemporaryDirectory() as directory:
            work = Path(directory)
            gran = work / "gran"
            WRITE_EXECUTABLE(gran, f"#!{sys.executable} -I\n" + """
import json
import sys

mode = sys.argv[sys.argv.index("--publish-mode") + 1]
parent = sys.argv[sys.argv.index("--expect-root") + 1]
assert mode == "authority"
assert parent in ("none", "blake3:" + "1" * 64)
seq = 1 if parent == "none" else 2
print(json.dumps({"schema_version": 1, "outcome": "landed",
                  "completion": {"id": "blake3:" + str(seq) * 64, "seq": seq}}))
""", 0o755)
            args = SimpleNamespace(gran=gran, results=work)
            publish = BENCH["LAB"]["publish"]
            self.assertEqual(publish(args, work, work, 1, [], mode="authority"),
                             "blake3:" + "1" * 64)
            self.assertEqual(publish(args, work, work, 2, [], mode="authority"),
                             "blake3:" + "2" * 64)


if __name__ == "__main__":
    unittest.main()
