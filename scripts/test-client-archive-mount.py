#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Exercise the archive and fixture lifecycle without a FUSE device."""

from contextlib import nullcontext, suppress
import os
from pathlib import Path
from runpy import run_path
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SMOKE = ROOT / "scripts/client-archive-mount.py"
ARCHIVE_TESTS = run_path(str(ROOT / "packaging/test-client-archive.py"))
add_entry = run_path(str(ROOT / "scripts/gen-determinism-fixture.py"))["add"]
checksum_line = run_path(str(ROOT / "packaging/assemble-release.py"))["checksum_line"]
write_executable = run_path(str(ROOT / "scripts/executable-test-support.py"))["write_executable"]


class ArchiveMountTest(unittest.TestCase):
    def test_refuses_wrong_machine_inner_program(self):
        """A correctly named and checksummed archive can carry the wrong ELF."""
        self.check_archive_error(machine=183, corrupt=False, diagnostic="not an x86-64 program")

    def test_refuses_wrong_checksum(self):
        """Never unpack bytes that differ from the sidecar."""
        self.check_archive_error(machine=62, corrupt=True, diagnostic="does not match the archive")

    def test_refuses_an_extra_entry(self):
        """A correct checksum does not admit a file that the archive must not hold."""
        self.check_archive_error(machine=62, corrupt=False, diagnostic="unexpected archive entries", extra=("extra",))

    def check_archive_error(self, *, machine, corrupt, diagnostic, extra=()):
        """Build a synthetic archive and check refusal before unpacking."""
        unpack = run_path(str(SMOKE))["unpack_client"]
        with TemporaryDirectory() as directory:
            work = Path(directory)
            top = "granary-client-0.0.1-linux-x86_64"
            archive = work / f"{top}.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                add_entry(bundle, top, isdir=True)
                files = {**ARCHIVE_TESTS["CHECKER"]["FILES"], **dict.fromkeys(extra, (0o644, None))}
                for name, (mode, _) in sorted(files.items()):
                    data = ARCHIVE_TESTS["elf_program"](machine) if name == "gran" else b"fixture"
                    add_entry(bundle, f"{top}/{name}", data=data, mode=mode)
            record = checksum_line(archive)
            archive.with_suffix(".gz.sha256").write_text("0" * 64 + record[64:] if corrupt else record)
            # macOS has no GNU readelf. The archive, checksum and ELF checker
            # are real. Supply the header report for the synthetic ELF.
            report = "  Class: ELF64\n  Type: DYN\n  Entry point address: 0x1000\n  LOAD fixture\n  Machine: AArch64\n"
            readelf = (nullcontext() if shutil.which("readelf") else
                       patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, report, "")))
            with readelf as stub:
                with self.assertRaisesRegex(ValueError, diagnostic):
                    unpack(archive, work, "x86_64")
                if stub is not None:
                    self.assertEqual(stub.call_count, 0 if corrupt or extra else 1)
            self.assertFalse((work / top).exists())

    def test_failure_reaps_child_and_removes_work(self):
        """A failure after process creation must reap the child and remove its files."""
        self.check_cleanup(signal_number=None)

    def test_signal_reaps_child_and_removes_work(self):
        """TERM follows the same cleanup path as a failing proof step."""
        for step in (lambda smoke, child: smoke["run"](["true"], env=os.environ),
                     lambda smoke, child: smoke["wait_ready"](child, lambda: True)):
            with self.subTest():
                self.check_cleanup(signal_number=signal.SIGTERM, next_step=step)

    def test_helper_that_outlives_the_child_is_ended(self):
        """A helper that ignores TERM must not survive the child that started it."""
        smoke = run_path(str(SMOKE))
        helper = "trap '' TERM; echo ready; while :; do sleep 0.1; done"
        with TemporaryDirectory() as directory:
            log = Path(directory) / "child.log"
            with self.assertRaisesRegex(ValueError, "injected failure"):
                with smoke["running"](["bash", "-c", 'bash -c "$1" & wait', "child", helper], log, os.environ) as child:
                    smoke["wait_ready"](child, lambda: log.read_text() == "ready\n")
                    raise ValueError("injected failure")
            deadline = time.monotonic() + 5
            with self.assertRaises(ProcessLookupError):
                while time.monotonic() < deadline:
                    # macOS answers EPERM for a group whose last member awaits reaping.
                    with suppress(PermissionError):
                        os.killpg(child.pid, 0)
                    time.sleep(0.05)

    @unittest.skipUnless(sys.platform == "linux", "the mount table check needs Linux")
    def test_closed_output_does_not_keep_the_work_directory(self):
        """The final mount check must not fail because of a closed output or the caller's locale."""
        with TemporaryDirectory(prefix="granary\N{EM SPACE}") as directory:
            reader, writer = os.pipe()
            os.close(reader)
            try:
                result = subprocess.run(
                    [sys.executable, "-I", "-c", "import sys; from pathlib import Path; from runpy import run_path\n"
                     "with run_path(sys.argv[1])['workspace'](Path(sys.argv[2])) as work: (work / 'view').mkdir()",
                     str(SMOKE), directory], stdout=writer, stderr=subprocess.PIPE, text=True, timeout=30,
                    env={**os.environ, "LC_ALL": "C.UTF-8"})
            finally:
                os.close(writer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.listdir(directory), [])

    def test_a_stalled_step_ends_with_its_helpers(self):
        """The limit of a step must also end the processes that it started, such as gran in the publish step."""
        smoke = run_path(str(SMOKE))
        with (TemporaryDirectory() as directory,
              patch.dict(smoke["bounded"].__globals__, STEP_SECONDS=2)):
            pid = Path(directory, "pid")
            gran = Path(directory, "gran")
            write_executable(gran, "#!/bin/sh\ntrap '' TERM\n"
                             f"echo $$ > {shlex.quote(str(pid))}\nexec sleep 60\n", 0o755)
            publish = [*smoke["DEMO"], "publish_demo_tree", directory, gran, "https://localhost", "pin"]
            for command in (["bash", "-c", '"$1" & wait', "stall", gran], publish):
                with self.subTest(command=command):
                    started = time.monotonic()
                    with self.assertRaises(subprocess.TimeoutExpired):
                        smoke["bounded"](command)
                    self.assertLess(time.monotonic() - started, 30, "the step ran on until its own end")
                    with self.assertRaises(ProcessLookupError):
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline:
                            os.kill(int(pid.read_text()), 0)
                            time.sleep(0.05)
                    pid.unlink()

    def test_output_that_is_no_text_keeps_its_own_error(self):
        """A command that has ended must not turn into a failed signal."""
        with self.assertRaises(UnicodeDecodeError):
            run_path(str(SMOKE))["bounded"](["printf", r"\377"], stdout=subprocess.PIPE, encoding="utf-8")

    def test_work_directory_stays_while_something_is_mounted_there(self):
        """Nothing may be deleted through a mount that the last check still finds."""
        workspace = run_path(str(SMOKE))["workspace"]
        with TemporaryDirectory() as directory:
            finder = Path(directory, "ci-mounts.sh")
            write_executable(finder, '#!/bin/sh\nprintf "%s\\n" "$@" > "$0.arguments"\nexit 1\n', 0o755)
            with patch.dict(workspace.__wrapped__.__globals__, SCRIPTS=Path(directory)):
                with self.assertRaises(subprocess.CalledProcessError):
                    with workspace(directory) as work:
                        (work / "view").mkdir()
            self.assertTrue((work / "view").is_dir())
            self.assertEqual(Path(f"{finder}.arguments").read_text(), f"check\n--under\n{work}\n")

    def test_refused_work_directory_shows_the_reason(self):
        """The mount helper's own message must reach the person who runs the script."""
        result = subprocess.run(
            [sys.executable, "-I", "-c", "import os, sys; from pathlib import Path; from runpy import run_path\n"
             "run_path(sys.argv[1])['mount_row'](Path('/with space/view'), os.environ)", str(SMOKE)],
            capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--under must not contain whitespace", result.stderr)

    def check_cleanup(self, *, signal_number, next_step=None):
        """Inject a failure with a real live child inside the smoke lifecycle."""
        smoke = run_path(str(SMOKE))
        with TemporaryDirectory() as directory:
            original = signal.getsignal(signal.SIGTERM)
            diagnostic = "injected failure" if signal_number is None else "signal SIGTERM"
            with self.assertRaisesRegex(ValueError, diagnostic):
                with smoke["workspace"](Path(directory)) as work:
                    with smoke["running"]([sys.executable, "-c", "import time; time.sleep(60)"],
                                          work / "child.log", os.environ) as child:
                        self.assertIsNone(child.poll())
                        if signal_number is not None:
                            os.kill(os.getpid(), signal_number)
                            next_step(smoke, child)
                        raise ValueError("injected failure")
            self.assertEqual(signal.getsignal(signal.SIGTERM), original)
            self.assertIsNotNone(child.returncode)
            self.assertFalse(work.exists())


if __name__ == "__main__":
    unittest.main()
