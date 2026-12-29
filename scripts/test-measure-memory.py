#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check memory baseline accounting and fixture data without mounting."""

import io
import json
import os
import runpy
import signal
import subprocess
import sys
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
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
