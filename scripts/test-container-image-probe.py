# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the container smoke's mount-table probes without a container."""

from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import unittest


SMOKE = runpy.run_path(str(Path(__file__).with_name("test-container-image.py")))
VIEW = "/tmp/granary-smoke/view"
# The shutdown check from READ_MOUNT: a mount that is gone prints "unmounted".
SHUTDOWN_CHECK = r'''
if mounted "$view"; then
    echo "still mounted"
    exit 1
fi
echo unmounted
'''


def mount_line(view, options):
    return f"36 35 0:42 / {view} {options} - fuse granary rw,user_id=0\n"


class MountProbe(unittest.TestCase):
    def probe(self, table, script, tools=None):
        """Run SCRIPT after the probes; TOOLS maps a command name to a
        shell script that replaces it on PATH."""
        with TemporaryDirectory() as temp:
            mountinfo = Path(temp) / "mountinfo"
            if table is not None:
                mountinfo.write_text(table)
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
                ["sh", "-ec", "mountinfo=$1\nview=$2\n" + SMOKE["MOUNT_PROBE"] + script,
                 "sh", str(mountinfo), VIEW],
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
            self.assertEqual(self.probe(table, 'mounted "$view"').returncode, 0, options)
            self.assertEqual(
                self.probe(table, 'mounted_read_only "$view"').returncode, read_only, options
            )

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
        ):
            result = self.probe(table, SHUTDOWN_CHECK)
            self.assert_stops(result, "Could not scan the mount table", name)

    def test_a_failed_scan_stops_the_shutdown_check(self):
        # awk reads its input and exits 2, as on a scan error.
        awk = "cat > /dev/null\nexit 2\n"
        for script in (SHUTDOWN_CHECK, 'mounted_read_only "$view" || :\necho unmounted\n'):
            result = self.probe(mount_line("/elsewhere", "ro"), script, {"awk": awk})
            self.assert_stops(result, "awk exited 2", script)

    def test_read_mount_probes_the_process_mount_table(self):
        self.assertTrue(
            SMOKE["READ_MOUNT"].startswith(
                "mountinfo=/proc/self/mountinfo\n" + SMOKE["MOUNT_PROBE"]
            )
        )


if __name__ == "__main__":
    unittest.main()
