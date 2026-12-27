# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Run the venue's checkout commands in a local stand-in for the shipped tree."""

from pathlib import Path
import runpy
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


SCRIPTS = Path(__file__).resolve().parent
write_executable = runpy.run_path(str(SCRIPTS / "executable-test-support.py"))["write_executable"]
BUILD_BANNER = '\nbanner "build (release and debug are SEPARATE invocations)"\n'
PROBE_BANNER = '\nbanner "execution probes"\n'
MINIO_BANNER = '\nbanner "minio"\n'
MODERN_VERSION = "printf 'gran 1.2.3-alpha.1+001\\n'"
LEGACY_VERSION = "echo 'usage: gran version' >&2; exit 2"
REMOTE_SECTIONS = {
    "check": ('\nif [ "$MODE" = "check" ]; then\n', '\nfi\n\nbanner "packages"'),
    "source": ('\nbanner "source"\n', BUILD_BANNER),
    "build": (BUILD_BANNER, PROBE_BANNER),
    "probes": (PROBE_BANNER, MINIO_BANNER),
    "minio": (MINIO_BANNER, None),
}


class VenueExecutionProbes(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.login = Path(directory)
        self.cargo_bin = self.login / ".cargo/bin"
        self.venue = self.login / "checkout"
        for profile in ("release", "debug"):
            target = self.venue / "target" / profile
            target.mkdir(parents=True)
            self.executable(target / "gran", MODERN_VERSION)
            self.executable(target / "granary-server", "echo 'startup failed: GRANARY_LISTEN:' >&2; exit 1")
        (self.venue / "scripts").mkdir()

    @staticmethod
    def executable(path, script):
        write_executable(path, '#!/bin/sh\n: > "$0.executed"\n' + script + "\n", 0o700)

    def run_remote(self, remote_dir, *, section="probes", remote_cwd=None, cdpath="", remote_shell="bash",
                   local_cwd=None, script_path=SCRIPTS / "m10-venue.sh"):
        # Replay the local shell setup and the selected checkout commands without SSH.
        source = (SCRIPTS / "m10-venue.sh").read_text()
        options, _ = source.split('\nPACKAGES=', 1)
        after_transport = source.split('on_venue() {', 1)[1].split('\n', 1)[1]
        setup, _ = after_transport.split('\nbanner "target ', 1)
        start, end = REMOTE_SECTIONS[section]
        command = source.split(start, 1)[1]
        if end is not None:
            command = command.split(end, 1)[0]
        fixture = """\
REMOTE_DIR=$1
REMOTE_SHELL=$2
REMOTE_CWD=$3
FROM_HEAD=0
SOURCE_LABEL=fixture
DIGEST=fixture
on_venue() { (cd "$REMOTE_CWD" && "$REMOTE_SHELL" -c "$@"); }
"""
        return subprocess.run(
            ["bash", "-c", options + "\n" + fixture + setup + command,
             str(script_path), str(remote_dir), remote_shell, str(remote_cwd or self.venue)],
            cwd=local_cwd or self.login,
            env={"PATH": f"{self.cargo_bin}:/usr/bin:/bin", "HOME": str(self.login),
                 "LC_ALL": "C", "CDPATH": cdpath, "TMPDIR": str(self.login)},
            capture_output=True, text=True, timeout=10,
        )

    def test_missing_checkout_refuses_even_with_valid_binaries_in_login_directory(self):
        missing = self.venue / "missing"
        result = self.run_remote(missing)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(missing), result.stderr)

    def test_both_profiles_accept_modern_and_legacy_versions(self):
        target = self.venue / "target"
        for legacy_profile in ("debug", "release"):
            with self.subTest(legacy_profile=legacy_profile):
                for marker in target.glob("*/*.executed"):
                    marker.unlink()
                for profile in ("release", "debug"):
                    version = LEGACY_VERSION if profile == legacy_profile else MODERN_VERSION
                    self.executable(target / profile / "gran", version)
                result = self.run_remote(self.venue)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertSetEqual(
                    {marker.relative_to(target).as_posix() for marker in target.glob("*/*.executed")},
                    {
                        "release/gran.executed",
                        "release/granary-server.executed",
                        "debug/gran.executed",
                        "debug/granary-server.executed",
                    },
                )

    def test_relative_checkout_uses_the_shipped_tree_with_cdpath_set(self):
        self.cargo_bin.mkdir(parents=True)
        self.executable(self.cargo_bin / "cargo", ': > cargo.executed')
        self.executable(self.cargo_bin / "stat", 'size=$(wc -c < "$3"); printf "%s\\n" "$((size))"')
        self.executable(self.cargo_bin / "ldd", "echo 'ldd (fixture) 2.34'")
        self.executable(self.venue / "scripts/minio-harness.sh", ":")

        elsewhere = self.login / "elsewhere"
        competing = elsewhere / self.venue.name
        shutil.copytree(self.venue, competing)
        binary = Path("target/release/granary-server")
        with (competing / binary).open("a") as copy:
            copy.write("# competing checkout\n")

        with self.subTest(section="check"):
            result = self.run_remote(self.venue.name, section="check", remote_cwd=self.login, cdpath=str(elsewhere))
            self.assertEqual(result.returncode, 0, result.stderr)
            size = (self.venue / binary).stat().st_size
            self.assertIn(f"present {binary} ({size} bytes)", result.stdout.splitlines())

        for section, marker in (("build", "cargo.executed"),
                                ("probes", "target/release/gran.executed"),
                                ("minio", "scripts/minio-harness.sh.executed")):
            with self.subTest(section=section):
                result = self.run_remote(self.venue.name, section=section, remote_cwd=self.login, cdpath=str(elsewhere))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((self.venue / marker).is_file(), f"missing {marker}\n{result.stdout}")
        self.assertEqual(list(competing.rglob("*.executed")), [])

    def test_relative_script_ships_the_intended_local_checkout_with_cdpath_set(self):
        script = Path("scripts/m10-venue.sh")
        local = self.login / "source"
        competing = self.login / "elsewhere" / local.name
        marker = "archive-source"
        for checkout, content in ((local, "intended"), (competing, "competing")):
            (checkout / script.parent).mkdir(parents=True)
            shutil.copyfile(SCRIPTS / script.name, checkout / script)
            (checkout / marker).write_text(content)
            git = {"cwd": checkout, "env": {"HOME": str(self.login), "PATH": "/usr/bin:/bin"}, "check": True}
            subprocess.run(["git", "init", "--quiet", "--template="], **git)
            subprocess.run(["git", "add", "--", marker], **git)

        for cwd, script_path, cdpath in ((local, script, competing),
                                         (self.login, Path(local.name) / script, competing.parent)):
            with self.subTest(script_path=script_path):
                result = self.run_remote("shipped", section="source", cdpath=str(cdpath),
                                         local_cwd=cwd, script_path=script_path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((self.venue / "shipped" / marker).read_text(), "intended")

    def test_successful_minio_provisioning_works_with_bash_and_dash(self):
        self.executable(self.venue / "scripts/minio-harness.sh", "echo 'MinIO fixture ready'")
        for remote_shell in ("bash", "dash"):
            with self.subTest(remote_shell=remote_shell):
                result = self.run_remote(self.venue, section="minio", remote_shell=remote_shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("MinIO fixture ready", result.stdout)
                self.assertIn("PROVISIONED", result.stdout)

    def test_failed_minio_provisioning_preserves_status_and_suppresses_success(self):
        self.executable(self.venue / "scripts/minio-harness.sh", "echo 'MinIO fixture failed' >&2; exit 47")
        for remote_shell in ("bash", "dash"):
            with self.subTest(remote_shell=remote_shell):
                result = self.run_remote(self.venue, section="minio", remote_shell=remote_shell)
                self.assertIn("MinIO fixture failed", result.stdout)
                self.assertNotIn("PROVISIONED", result.stdout)
                self.assertEqual(result.returncode, 47, result.stderr)

    def test_debug_probe_preserves_version_and_server_refusals(self):
        target = self.venue / "target/debug"
        for output in ("gran 1.2.3\\n\\n", "gran 1.2.3\\000\\n", "gran 1.2.3-01\\n", "gran 1.2.3"):
            with self.subTest(output=output):
                self.executable(target / "gran", f"printf '{output}'")
                result = self.run_remote(self.venue)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("target/debug/gran did not report its version or legacy usage", result.stderr)
        self.executable(target / "gran", "echo 'gran 1.2.3'")
        self.executable(target / "granary-server", "exit 1")
        result = self.run_remote(self.venue)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("target/debug/granary-server did not print its GRANARY_LISTEN startup refusal", result.stderr)


if __name__ == "__main__":
    unittest.main()
