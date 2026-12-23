# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the container smoke's mount-table probes without a container."""

import os
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import unittest


SMOKE = runpy.run_path(str(Path(__file__).with_name("test-container-image.py")))
FUZZ = Path(__file__).resolve().parents[1] / "crates/granary-fuse/fuzz"
VIEW = "/tmp/granary-smoke/view"
# READ_MOUNT's own shutdown check, everything after its trap is cleared, run
# as written so a change at that call site reaches these tests. A mount that
# is gone prints "unmounted".
SHUTDOWN_CHECK = SMOKE["READ_MOUNT"].split("trap - EXIT\n", 1)[1] + "echo unmounted\n"


def mount_line(view, options):
    return f"36 35 0:42 / {view} {options} - fuse granary rw,user_id=0\n"


class MountProbe(unittest.TestCase):
    def probe(self, table, script, tools=None, view=VIEW):
        """Run SCRIPT after the probes; TOOLS maps a command name to a
        shell script that replaces it on PATH."""
        with TemporaryDirectory() as temp:
            mountinfo = Path(temp) / "mountinfo"
            if table is not None:
                mountinfo.write_bytes(table if isinstance(table, bytes) else table.encode())
            path = "/usr/bin:/bin"
            if tools:
                bin_dir = Path(temp) / "bin"
                bin_dir.mkdir()
                for name, body in tools.items():
                    tool = bin_dir / name
                    tool.write_text("#!/bin/sh\n" + body)
                    tool.chmod(0o755)
                path = f"{bin_dir}:{path}"
            return subprocess.run(
                ["sh", "-ec", "mountinfo=$1\nview=$2\nscratch=${view%/view}\n" + SMOKE["MOUNT_PROBE"] + script,
                 "sh", str(mountinfo), view],
                capture_output=True,
                text=True,
                check=False,
                env={"PATH": path, "LC_ALL": "C"},
            )

    def assert_stops(self, result, message, case):
        self.assertEqual(result.returncode, 1, case)
        self.assertEqual(result.stdout, "", case)
        self.assertIn(message, result.stderr, case)

    def test_a_listed_view_is_mounted_and_its_options_are_read(self):
        other = mount_line("/elsewhere", "ro")
        for options, read_only in (("rw,nosuid", 1), ("ro,nosuid", 0), ("ro", 0)):
            table = other + mount_line(VIEW, options)
            # A failed scan exits 1 too, but says why on stderr.
            for script, status in (('mounted "$view"', 0), ('mounted_read_only "$view"', read_only)):
                result = self.probe(table, script)
                self.assertEqual((result.returncode, result.stderr), (status, ""), options)

    def test_the_shutdown_check_is_read_mounts_own(self):
        self.assertEqual(SMOKE["READ_MOUNT"].count("trap - EXIT\n"), 1)
        self.assertIn('mounted "$scratch/view"', SHUTDOWN_CHECK)

    def test_a_listed_view_stops_the_shutdown_check(self):
        for options in ("ro", "rw,nosuid"):
            result = self.probe(mount_line(VIEW, options), SHUTDOWN_CHECK)
            self.assert_stops(result, "still mounted after shutdown", options)

    def test_every_parser_seed_gets_the_parsers_answer(self):
        # crates/granary-fuse/tests/fuzz_corpus_replay.rs holds mountinfo_rows_at
        # to the same outcomes.
        outcomes = {}
        for line in (FUZZ / "mountinfo-body-outcomes.tsv").read_text().splitlines():
            if not line.startswith("#"):
                name, *outcome = line.split("\t")
                self.assertNotIn(name, outcomes, "a seed has two outcomes")
                outcomes[name] = outcome
        seeds = {seed.name: seed for seed in (FUZZ / "corpus/mountinfo_body").iterdir()}
        self.assertEqual(outcomes.keys(), seeds.keys())
        self.assertIn(["refused"], outcomes.values())
        for name, outcome in outcomes.items():
            view, table = seeds[name].read_bytes().split(b"\0", 1)
            result = self.probe(table, 'if mounted "$view"; then echo mounted; else echo absent; fi',
                                view=os.fsdecode(view))
            with self.subTest(seed=name):
                if outcome == ["refused"]:
                    self.assert_stops(result, "the mount table", name)
                else:
                    _, fuse = map(int, outcome)
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (0, "mounted\n" if fuse else "absent\n", ""))

    def test_a_probe_without_a_view_stops(self):
        for script in ('mounted ""', 'mounted_read_only ""'):
            result = self.probe(mount_line(VIEW, "ro"), script)
            self.assert_stops(result, "scan_mounts needs a view", script)

    def test_complete_rows_with_optional_fields_and_escapes_parse(self):
        table = (
            "36 35 0:42 / /else\\040where ro,nosuid shared:1 master:2 - fuse granary rw\n"
            "4294967295 1 259:3 / /data rw - ext4 /dev/sda1 rw,relatime\n"
        )
        result = self.probe(table, SHUTDOWN_CHECK)
        self.assertEqual((result.returncode, result.stdout), (0, "unmounted\n"), result.stderr)

    def test_an_absent_view_reads_as_unmounted(self):
        result = self.probe(mount_line("/elsewhere", "ro"), SHUTDOWN_CHECK)
        self.assertEqual((result.returncode, result.stdout), (0, "unmounted\n"), result.stderr)

    def test_an_unreadable_or_empty_table_stops_the_shutdown_check(self):
        for name, table in (("missing", None), ("empty", "")):
            result = self.probe(table, SHUTDOWN_CHECK)
            self.assert_stops(result, "Could not read the mount table", name)

    def test_a_failed_read_with_partial_output_stops_the_shutdown_check(self):
        # cat prints one unrelated row, then fails.
        cat = f"printf '%s' '{mount_line('/elsewhere', 'ro').strip()}'\nexit 1\n"
        result = self.probe(None, SHUTDOWN_CHECK, {"cat": cat})
        self.assert_stops(result, "Could not read the mount table", "partial read")

    def test_an_unparseable_table_stops_the_shutdown_check(self):
        for name, table in (
            ("garbage", "garbage\n"),
            ("no separator", "36 35 0:42 / /elsewhere ro shared:1\n"),
            ("garbage after a row", mount_line("/elsewhere", "ro") + "garbage\n"),
            ("no super options", "36 35 0:42 / /elsewhere ro - fuse granary\n"),
            ("cut at the separator", "36 35 0:42 / /elsewhere ro -\n"),
            ("separator too early", "36 35 0:42 / /elsewhere - fuse granary rw\n"),
            ("nonnumeric mount id", "x6 35 0:42 / /elsewhere ro - fuse granary rw\n"),
            ("nonnumeric parent id", "36 3x 0:42 / /elsewhere ro - fuse granary rw\n"),
            ("mount id past u32", "4294967296 35 0:42 / /elsewhere ro - fuse granary rw\n"),
            ("device without minor", "36 35 0: / /elsewhere ro - fuse granary rw\n"),
            ("device not major:minor", "36 35 0-42 / /elsewhere ro - fuse granary rw\n"),
            ("device with three parts", "36 35 0:42:1 / /elsewhere ro - fuse granary rw\n"),
            ("relative mount point", "36 35 0:42 / elsewhere ro - fuse granary rw\n"),
            ("broken escape", "36 35 0:42 / /else\\9where ro - fuse granary rw\n"),
        ):
            result = self.probe(table, SHUTDOWN_CHECK)
            self.assert_stops(result, "Could not scan the mount table", name)

    def test_a_failed_scan_stops_the_shutdown_check(self):
        # awk fails with or without reading its input, or exits 0 without the
        # report of every row that a completed scan prints.
        for awk, message in (
            ("cat > /dev/null\nexit 2\n", "awk exited 2"),
            ("cat > /dev/null\nexit 1\n", "awk exited 1"),
            ("exit 1\n", "awk exited 1"),
            ("cat > /dev/null\n", "awk exited 0"),
            ("cat > /dev/null\necho scanned 0 0\n", "awk exited 0"),
        ):
            for script in (SHUTDOWN_CHECK, 'mounted_read_only "$view" || :\necho unmounted\n'):
                result = self.probe(mount_line("/elsewhere", "ro"), script, {"awk": awk})
                self.assert_stops(result, message, (awk, script))

    def test_read_mount_probes_the_process_mount_table(self):
        self.assertTrue(
            SMOKE["READ_MOUNT"].startswith(
                "mountinfo=/proc/self/mountinfo\n" + SMOKE["MOUNT_PROBE"]
            )
        )


if __name__ == "__main__":
    unittest.main()
