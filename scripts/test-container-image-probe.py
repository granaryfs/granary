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
    def probe(self, table, script):
        with TemporaryDirectory() as temp:
            mountinfo = Path(temp) / "mountinfo"
            if table is not None:
                mountinfo.write_text(table)
            return subprocess.run(
                ["sh", "-ec", "mountinfo=$1\nview=$2\n" + SMOKE["MOUNT_PROBE"] + script,
                 "sh", str(mountinfo), VIEW],
                capture_output=True,
                text=True,
                check=False,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )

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
            self.assertEqual(result.returncode, 1, name)
            self.assertEqual(result.stdout, "", name)
            self.assertIn("Could not read the mount table", result.stderr, name)

    def test_read_mount_probes_the_process_mount_table(self):
        self.assertTrue(
            SMOKE["READ_MOUNT"].startswith(
                "mountinfo=/proc/self/mountinfo\n" + SMOKE["MOUNT_PROBE"]
            )
        )


if __name__ == "__main__":
    unittest.main()
