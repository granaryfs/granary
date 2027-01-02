#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check how measure-version-pickup.py counts and summarizes, without a server or a mount."""

import io
import json
import runpy
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

SCRIPT = runpy.run_path(str(Path(__file__).with_name("measure-version-pickup.py")))
MINIO = """\
minio_api_requests_total{name="GetObject",server="a",type="s3"} 7
minio_api_requests_total{name="ListObjectsV2",server="a",type="s3"} 4
minio_api_requests_total{name="ListObjectsV2",server="b",type="s3"} 1
minio_api_requests_4xx_errors_total{name="ListObjectsV2",server="a",type="s3"} 9
"""
CLIENT = """\
granary_client_head_requests_total{route="hint"} 0
granary_client_head_requests_total{route="root"} 2
granary_client_head_requests_total{route="max_seq"} 1
"""


def step(repetition, **fields):
    """One record of a mount, which started on the version before this repetition's own."""
    return {"record": "step", "step": "normal, new cache", "versions": 9 + repetition,
            "repetition": repetition, "requests": {"max_seq": 1, "get_root": repetition, "get_meta": 4},
            "listing_pages": 1, "first_bytes_ms": 10.0 * repetition} | fields


class Folder:
    """A folder with the owner and the mode that a test needs, also without root."""

    def __init__(self, uid=0, mode=0o40755):
        self.uid, self.mode = uid, mode

    def stat(self):
        return SimpleNamespace(st_uid=self.uid, st_mode=self.mode)


class Parents(unittest.TestCase):
    def without_links(self, *above):
        """Ask for a path whose links lead below the folders ABOVE."""
        target = SimpleNamespace(parents=above)
        typed = SimpleNamespace(resolve=lambda: target, parents=(Folder(),))
        self.assertIs(SCRIPT["without_links"](typed), target)

    def test_every_folder_above_the_results_belongs_to_root_alone(self):
        self.without_links(Folder(), Folder())
        # The last one is like /tmp, where everybody may write.
        for unsafe in (Folder(uid=1000), Folder(mode=0o40775), Folder(mode=0o40757), Folder(mode=0o41777)):
            with self.assertRaises(RuntimeError):
                self.without_links(Folder(), unsafe)
            with self.assertRaises(RuntimeError):
                self.without_links(unsafe, Folder())


class Counts(unittest.TestCase):
    def test_listing_pages_add_up_every_server_and_nothing_else(self):
        self.assertEqual(SCRIPT["listing_pages"](MINIO), 5)
        # MinIO has no series for a request that it never got.
        self.assertEqual(SCRIPT["listing_pages"](""), 0)

    def test_head_calls_need_every_route(self):
        self.assertEqual(SCRIPT["head_calls"](CLIENT), {"hint": 0, "root": 2, "max_seq": 1})
        with self.assertRaises(ValueError):
            SCRIPT["head_calls"](CLIENT.replace('route="hint"', 'route="other"'))

    def test_a_mount_has_exactly_one_startup_report(self):
        report = json.dumps({"event": "client.mount.startup_counters", "preamble_us": 8})
        other = json.dumps({"event": "client.mount.read_counters"})
        found = SCRIPT["startup_event"](f"gran mount: pinned\n{other}\n{report}\n")
        self.assertEqual(found["preamble_us"], 8)
        for log in (other, f"{report}\n{report}"):
            with self.assertRaises(ValueError):
                SCRIPT["startup_event"](log)

    def test_requests_keep_misses_and_unknown_paths_apart(self):
        events = [(None, {"operation": "get_root", "status": 200}),
                  (None, {"operation": "get_root", "status": 404}),
                  (None, {"operation": "read_hint", "status": 304}), (None, {"status": 404}),
                  (None, {"operation": "get_root", "status": 400})]
        self.assertEqual(SCRIPT["requests_by_operation"](events), {
            "get_root": 1, "get_root 400": 1, "get_root 404": 1, "read_hint": 1,
            "unknown path 404": 1})


class Summary(unittest.TestCase):
    def table(self, *records):
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            path = Path(folder) / "results.jsonl"
            path.write_text("".join(json.dumps(record) + "\n" for record in records))
            self.assertEqual(SCRIPT["main"](["table", str(path)]), 0)
        return output.getvalue()

    def test_repetitions_share_a_row_with_their_median_and_range(self):
        self.assertIn("| 10 | normal, new cache | 3 |  | 20 (10 to 30) |  |  | get_root: 1 to 3, max_seq: 1 | 1 |",
                      self.table(*(step(number) for number in (1, 2, 3))))

    def test_a_request_that_only_some_repetitions_made_counts_as_none_in_the_others(self):
        self.assertIn("| get_root: 1, read_hint: 0 to 1 |", self.table(
            step(1, requests={"get_root": 1, "read_hint": 1}), step(2, requests={"get_root": 1})))

    def test_another_history_gets_its_own_row(self):
        table = self.table(step(1), step(1, versions=1010))
        self.assertIn("| 10 | normal, new cache | 1 |", table)
        self.assertIn("| 1,010 | normal, new cache | 1 |", table)

    def test_a_step_without_head_requests_says_so(self):
        self.assertIn("| none | 0 |", self.table(step(1, requests={"get_meta": 1}, listing_pages=0)))

    def test_a_probe_names_its_store_and_the_missing_directive(self):
        probe = {"record": "probe", "versions": 3015, "question": "root, next", "store_delay_s": 0.02,
                 "times_ms": [21.0, 22.0, 24.0], "listing_pages": 0.0, "cache_control": None}
        self.assertIn("| 3,015 | 20 ms | root, next | 22.0 (21.0 to 24.0) | 0 | none |", self.table(probe))


if __name__ == "__main__":
    unittest.main()
