#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Tests of the shield benchmark's checker, and the committed result against its guide."""

import datetime
import hashlib
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "shield_benchmark", Path(__file__).with_name("shield-benchmark.py"))
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)

REPOSITORY = Path(__file__).resolve().parent.parent
RESULT = REPOSITORY / "bench/results/origin-shield.jsonl"
GUIDE = REPOSITORY / "docs/origin-shield-benchmark.md"
FRAMES = 10


def good_records():
    """A complete result that the checker accepts."""
    release = {"volume": "v", "seq": 1, "root": "blake3:aa", "publisher": "ed25519:bb"}
    records = [{"record": "benchmark", "debug_build": False, "release": release,
                "sha256": {"granary-server": "cc"},
                "bin": {"frames": FRAMES, "frame_bytes": FRAMES * 200_000}}]
    for run in range(1, bench.RUNS + 1):
        for position, name in enumerate(bench.cell_order(run), 1):
            cell = bench.CELLS[name]
            records.append({
                "record": "cell", "run": run, "cell": name, "position": position,
                "delay_s": cell.delay_s, "server_sha256": "cc", "proxy_buffer_full": False,
                "shield": bench.shield_settings(cell, release)})
            counters = {"origin_reads": 0, "copied_out_bytes": 0}
            for pass_name in bench.PASSES:
                before = counters
                counters = {"origin_reads": before["origin_reads"] + 7,
                            "copied_out_bytes": before["copied_out_bytes"] + 3 * bench.MIB}
                records.append({
                    "record": "pass", "run": run, "cell": name, "pass": pass_name,
                    "get_objects": 7 if cell.mode else bench.CLIENTS * FRAMES,
                    "shield_before": before if cell.mode else None,
                    "shield_after": counters if cell.mode else None,
                    "server_cpu_s": 1.0, "server_peak_bytes": 80 * bench.MIB,
                    "load": {"clients": bench.CLIENTS, "completed_clients": bench.CLIENTS,
                             "successful_clients": bench.CLIENTS, "backend_delay_s": cell.delay_s,
                             "ok_206": bench.CLIENTS * FRAMES, "wrong_bodies": 0, "failed_reads": 0,
                             "short_reads": 0, "shed_503": 0, "other_errors": 0, "sender_errors": 0,
                             "timed_out_attempts": 0, "sender_limited": False, "timed_out": False,
                             "sender_cpu_s": 1.0, "sender_wall_s": 2.0,
                             "completion_s": {"p99": 2.0},
                             "service_s": {"p50": 0.1, "p99": 0.2}}})
    return records


def one(records, **fields):
    """The only record with these FIELDS."""
    record, = (r for r in records if all(r.get(name) == value for name, value in fields.items()))
    return record


class CheckerTest(unittest.TestCase):
    CELL = {"record": "cell", "run": 2, "cell": "retain, pin 4 MiB"}
    PASS = {"record": "pass", "run": 2, "cell": "retain, pin 4 MiB", "pass": "warm"}
    BARE = {"record": "cell", "run": 1, "cell": "no shield"}
    BARE_PASS = {"record": "pass", "run": 1, "cell": "no shield", "pass": "cold"}

    def test_a_complete_result_is_accepted(self):
        self.assertEqual(bench.problems(good_records()), [])

    def test_every_reason_to_refuse(self):
        reads = bench.CLIENTS * FRAMES
        cases = [
            ("wrong bytes", self.PASS, {"load": {"wrong_bodies": 1}}, "1 wrong_bodies"),
            ("failed read", self.PASS, {"load": {"failed_reads": 1}}, "1 failed_reads"),
            ("short read", self.PASS, {"load": {"short_reads": 1}}, "1 short_reads"),
            ("refused read", self.PASS, {"load": {"shed_503": 1}}, "1 shed_503"),
            ("other status", self.PASS, {"load": {"other_errors": 1}}, "1 other_errors"),
            ("expired read", self.PASS, {"load": {"timed_out_attempts": 1}}, "1 timed_out_attempts"),
            ("missing read", self.PASS, {"load": {"ok_206": reads - 1}},
             f"{reads - 1} correct reads instead of {reads}"),
            ("local error", self.PASS, {"load": {"sender_errors": 1}}, "1 sender_errors"),
            ("slow sender", self.PASS, {"load": {"sender_limited": True}},
             "the load generator had an error or did not start every client"),
            ("no client", self.PASS, {"load": {"clients": 0}}, "0 clients instead of 32"),
            ("unfinished client", self.PASS, {"load": {"completed_clients": 0}},
             "0 completed_clients instead of 32"),
            ("unsuccessful client", self.PASS, {"load": {"successful_clients": 31}},
             "31 successful_clients instead of 32"),
            ("other delay of a pass", self.PASS, {"load": {"backend_delay_s": 0}},
             "the load generator reports a delay of 0 s instead of 0.02 s"),
            ("position", self.CELL, {"position": 999}, "position 999 instead of 3"),
            ("no reads counted", self.BARE_PASS, {"get_objects": 0},
             f"MinIO counted 0 GetObject requests for {reads} correct reads"),
            ("one read not counted", self.BARE_PASS, {"get_objects": reads - 1},
             f"MinIO counted {reads - 1} GetObject requests for {reads} correct reads"),
            ("timeout", self.PASS, {"load": {"timed_out": True}}, "the pass timed out"),
            ("origin reads", self.PASS, {"get_objects": 8},
             "the shield counted 7 origin reads and MinIO 8 GetObject requests"),
            ("full proxy", self.CELL, {"proxy_buffer_full": True},
             "the buffer of the delay proxy was full"),
            ("other delay", self.CELL, {"delay_s": 0}, "a delay of 0 s instead of 0.02 s"),
            ("other program", self.CELL, {"server_sha256": "dd"}, "another granary-server program"),
            ("no shield", self.CELL, {"shield": None}, "the server started without a shield"),
            ("a shield", self.BARE, {"shield": {}}, "the server started with a shield"),
        ]
        cases += [(name, self.CELL, {"shield": {name: "x"}}, f"the server reports {name} x instead of")
                  for name in bench.shield_settings(bench.CELLS["retain"], good_records()[0]["release"])]
        for reason, place, change, message in cases:
            with self.subTest(reason=reason):
                records = good_records()
                record = one(records, **place)
                for name, value in change.items():
                    if isinstance(value, dict) and record[name]:
                        record[name] |= value
                    else:
                        record[name] = value
                found = bench.problems(records)
                self.assertEqual(len(found), 1, found)
                self.assertIn(message, found[0])
                self.assertTrue(found[0].startswith(f"run {place['run']}, {place['cell']}"), found)

    def test_debug_build_is_refused(self):
        records = good_records()
        records[0]["debug_build"] = True
        self.assertEqual(bench.problems(records), ["granary-server is a debug build"])

    def test_missing_repeated_and_unknown_records_are_refused(self):
        for place, kind in ((self.CELL, "cell"), (self.PASS, "pass")):
            name = tuple(value for field, value in place.items() if field != "record")
            records = good_records()
            record = one(records, **place)
            with self.subTest(kind=kind):
                self.assertEqual(bench.problems([r for r in records if r is not record]),
                                 [f"missing {kind} {name}"])
                self.assertEqual(bench.problems([*records, record]), [f"2 records of {kind} {name}"])
                self.assertEqual(bench.problems([*records, record | {"cell": "other"}]),
                                 [f"unknown {kind} {(name[0], 'other', *name[2:])}"])

    def test_the_first_line_must_describe_the_benchmark(self):
        for records in ([], good_records()[1:]):
            self.assertEqual(bench.problems(records),
                             ["the first line does not describe the benchmark"])

    def check(self, records):
        with (TemporaryDirectory() as scratch, redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
            path = Path(scratch) / "results.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
            statuses = {bench.main(["check", str(target)]) for target in (path, scratch)}
        return statuses, output.getvalue(), errors.getvalue()

    def test_check_prints_tables_only_for_an_accepted_result(self):
        records = good_records()
        statuses, output, errors = self.check(records)
        self.assertEqual((statuses, errors), ({0}, ""))
        self.assertIn("| retain, pin 1 MiB | 20 ms | 32 MiB | 16 MiB | 1 MiB | 5 |", output)
        one(records, **self.PASS)["load"]["wrong_bodies"] = 1
        statuses, output, errors = self.check(records)
        self.assertEqual((statuses, output), ({1}, ""))
        self.assertIn("refused: run 2, retain, pin 4 MiB, warm: 1 wrong_bodies\n", errors)
        del one(records, **self.PASS)["load"]
        statuses, output, errors = self.check(records)
        self.assertEqual((statuses, output), ({1}, ""))
        self.assertIn("refused: a record has no 'load'\n", errors)


class TableTest(unittest.TestCase):
    def test_lowest_and_highest_run_and_a_busy_sender(self):
        records = good_records()
        slow = one(records, **CheckerTest.PASS)
        slow["load"]["completion_s"]["p99"] = 3.25
        slow["load"]["sender_cpu_s"] = 1.8
        rows = bench.results_table(records).splitlines()
        self.assertEqual(rows[2], "| no shield, no delay | cold | 2.0 | 100 | 200 | 320 | - | 1.0 | 80 "
                                  "| 50 |")
        self.assertIn("| retain, pin 4 MiB | warm | 2.0 to 3.2 | 100 | 200 | 7 | 3 | 1.0 "
                      "| 80 | 50 to 90 (limit) |", rows)
        self.assertEqual(sum("(limit)" in row for row in rows), 1)


class RunnerTest(unittest.TestCase):
    def test_every_cell_is_once_in_each_third_of_the_order(self):
        orders = [bench.cell_order(run) for run in range(1, bench.RUNS + 1)]
        third = len(bench.CELLS) // bench.RUNS
        for name in bench.CELLS:
            self.assertEqual(sorted(order.index(name) // third for order in orders), [0, 1, 2])

    def test_shield_variables_name_only_what_the_cell_uses(self):
        release = good_records()[0]["release"]
        self.assertEqual(bench.shield_variables(bench.CELLS["no shield"], release), {})
        collapse = bench.shield_variables(bench.CELLS["collapse"], release)
        self.assertEqual(collapse, {
            "GRANARY_SHIELD": "collapse", "GRANARY_SHIELD_VOLUME": "v", "GRANARY_SHIELD_SEQ": "1",
            "GRANARY_SHIELD_PUBLISHER_KEYS": "ed25519:bb", "GRANARY_SHIELD_EXPECT_ROOT": "blake3:aa",
            "GRANARY_SHIELD_CEILING_BYTES": "33554432", "GRANARY_SHIELD_MAX_WORK": "100000"})
        self.assertEqual(
            bench.shield_variables(bench.CELLS["retain, pin 4 MiB"], release),
            collapse | {"GRANARY_SHIELD": "retain", "GRANARY_SHIELD_RETAIN_BYTES": "16777216",
                        "GRANARY_SHIELD_DELIVERY_PIN_CAP_BYTES": "4194304"})

    def bin(self, *frames, count=None, gap=0):
        offset = 14 + 45 * len(frames)
        index = b""
        for frame in frames:
            index += bytes(33) + offset.to_bytes(8, "big") + len(frame).to_bytes(4, "big")
            offset += len(frame) + gap
        count = len(frames) if count is None else count
        return b"GRANARY\0\x05\x01" + count.to_bytes(4, "big") + index + b"".join(frames)

    def test_frames_come_from_the_bin_index(self):
        self.assertEqual(bench.read_frames(self.bin(b"abc", b"de")),
                         [(104, 3, hashlib.sha256(b"abc").hexdigest()),
                          (107, 2, hashlib.sha256(b"de").hexdigest())])
        good = self.bin(b"abc", b"de")
        for bad in (b"X" + good[1:], self.bin(), self.bin(b"abc", count=9), good + b"x", good[:-1],
                    self.bin(b"abc", b"de", gap=1), self.bin(b"")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench.read_frames(bad)

    def test_only_get_object_requests_are_counted(self):
        metrics = ('# TYPE minio_api_requests_total counter\n'
                   'minio_api_requests_total{name="GetObject",server="a",type="s3"} 41\n'
                   'minio_api_requests_total{name="HeadObject",server="a",type="s3"} 5\n'
                   'minio_api_requests_errors_total{name="GetObject",server="a",type="s3"} 9\n')
        with patch.object(bench, "urlopen", return_value=io.BytesIO(metrics.encode())) as opened:
            self.assertEqual(bench.get_objects("http://127.0.0.1:1"), 41)
        self.assertEqual(opened.call_args[0][0], "http://127.0.0.1:1/minio/metrics/v3/api/requests")
        other = metrics.replace('requests_total{name="GetObject"', 'requests_total{name="Other"')
        with (patch.object(bench, "urlopen", return_value=io.BytesIO(other.encode())),
              self.assertRaisesRegex(RuntimeError, "GetObject")):
            bench.get_objects("http://127.0.0.1:1")

    def test_counters_must_be_newer_than_the_question(self):
        def event(seconds, message, **fields):
            moment = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=seconds)
            return json.dumps({"timestamp": moment.isoformat().replace("+00:00", "Z"),
                               "fields": {"message": message, **fields}}) + "\n"

        with TemporaryDirectory() as scratch:
            log = Path(scratch) / "log"
            old = event(-5, "origin shield stats", origin_reads=1)
            log.write_text(old + event(60, "served", path="origin shield stats"), encoding="utf-8")
            with patch.object(bench, "STATS_TIMEOUT_S", 0.3), self.assertRaises(RuntimeError):
                bench.next_stats(log)
            log.write_text(old + event(60, "origin shield stats", origin_reads=2), encoding="utf-8")
            self.assertEqual(bench.next_stats(log), {"origin_reads": 2})

    def test_debug_build_is_recognised(self):
        with TemporaryDirectory() as scratch:
            program = Path(scratch) / "program"
            for text, debug in ((b"release", False), (b"x" + bench.DEBUG_MARKER + b"y", True)):
                program.write_bytes(text)
                self.assertEqual(bench.is_debug_build(program), debug)

    def test_programs_are_given_together(self):
        for option in ("--gran=a", "--granary-server=a"):
            with (redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit),
                  patch.object(bench, "run_benchmark")):
                bench.main(["run", "--results=unused", option])
            self.assertIn("give both --gran and --granary-server", errors.getvalue())

    def test_old_openssl_is_refused_before_anything_starts(self):
        with (patch.object(Path, "mkdir", side_effect=AssertionError("started")),
              patch.object(bench.sys, "platform", "linux"),
              patch("ssl.OPENSSL_VERSION", "OpenSSL 3.0.13 30 Jan 2024"),
              self.assertRaisesRegex(SystemExit, "^shield-benchmark: this Python uses OpenSSL 3.0.13, "
                                                 ".*needs OpenSSL 3.5 or later$")):
            bench.main(["run", "--results", "/unused"])

    def test_a_directory_that_others_can_change_is_refused(self):
        with TemporaryDirectory() as scratch:
            shared = Path(scratch) / "shared"
            shared.mkdir()
            shared.chmod(0o777)
            args = ["run", "--results", str(shared / "new")]
            with (patch.object(bench.subprocess, "run", side_effect=AssertionError("started")),
                  patch.object(bench.sys, "platform", "linux"),
                  self.assertRaisesRegex(SystemExit, f"not below {shared.resolve()}\\.")):
                bench.main(args)
            self.assertFalse((shared / "new").exists())


class CommittedResultTest(unittest.TestCase):
    def test_the_guide_shows_the_tables_of_the_committed_result(self):
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(bench.main(["check", str(RESULT)]), 0, errors.getvalue())
        guide = GUIDE.read_text(encoding="utf-8")
        for table in output.getvalue().split("\n\n"):
            self.assertIn(table.strip(), guide)


if __name__ == "__main__":
    unittest.main()
