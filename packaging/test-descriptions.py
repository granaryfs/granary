#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check the Debian package build and the systemd packaging descriptions."""

import io
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest


PACKAGING = Path(__file__).resolve().parent
SYSTEMD = PACKAGING / "artifact-distribution" / "systemd"
SYSTEMD_WHITESPACE = " \t\n\r"


def debian_descriptions(control):
    return re.findall(r"^Description: ([^\n]*(?:\n[ \t][^\n]*)*)", control, re.MULTILINE)


def unit_descriptions(unit):
    descriptions = []
    section = ""
    continuation = ""
    # Systemd separates unit lines only at newlines.
    for line in unit.split("\n"):
        line = line.strip(SYSTEMD_WHITESPACE)
        # Comment lines leave a pending continuation open (systemd.syntax(7)).
        if not line or line.startswith(("#", ";")):
            continue
        line = continuation + line
        trailing_backslashes = len(line) - len(line.rstrip("\\"))
        if trailing_backslashes % 2:
            continuation = line[:-1] + " "
            continue
        continuation = ""

        if line.startswith("[") and line.endswith("]"):
            section = line
        elif section == "[Unit]":
            key, separator, value = line.partition("=")
            if separator and key.strip(SYSTEMD_WHITESPACE) == "Description":
                descriptions.append(value.strip(SYSTEMD_WHITESPACE))
    return descriptions


DPKG_DEB = shutil.which("dpkg-deb", path=os.defpath)
SUMMARY = "GranaryFS filesystem client and server"


def build_with_fake_toolchain(scratch, environment=None, binaries=None):
    """Run the real build-deb.sh with stand-ins for cargo, rustc and dpkg.

    Returns the finished process and the path of the package it wrote.
    """
    tools = scratch / "bin"
    tools.mkdir()
    target = scratch / "target"
    release = target / "aarch64-unknown-linux-gnu" / "release"
    release.mkdir(parents=True)
    for binary in ("gran", "granary-server"):
        (release / binary).write_bytes((binaries or {}).get(binary, b""))

    # Supply the build inputs while running the real package staging script.
    commands = {
        "dpkg": """case "$1" in
            --validate-version) test "$2" = 0.0.1 ;;
            --print-architecture) echo arm64 ;;
            *) exit 2 ;;
        esac""",
        "rustc": """case "$*" in
            -vV) printf 'host: aarch64-unknown-linux-gnu\\ncommit-hash: 0123abcd\\n' ;;
            '--print sysroot') echo /toolchain ;;
            *) exit 2 ;;
        esac""",
        # Record the compiler flags the build passes to cargo.
        "cargo": 'test "$1" = build && printf %s "$CARGO_ENCODED_RUSTFLAGS" > "$TMPDIR/rustflags"',
        "dpkg-shlibdeps": (
            'test "$(grep \'^Description:\' debian/control)" = '
            f"{shlex.quote(f'Description: {SUMMARY}')} || {{\n"
            "    echo 'unexpected Description in staged debian/control' >&2\n"
            "    exit 1\n"
            "}\n"
            "echo 'shlibs:Depends=libc6'"
        ),
        "mv": 'test "$1" = -fT && exec /bin/mv -f "$3" "$4"',
    }
    if DPKG_DEB is None:
        # Capture the control file at the archiver boundary on hosts
        # without dpkg-deb.
        commands["dpkg-deb"] = (
            'test "$1 $2" = "--root-owner-group --build" && cp "$3/DEBIAN/control" "$4"'
        )
    for name, command in commands.items():
        script = tools / name
        script.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
        script.chmod(0o755)

    env = {
        "PATH": f"{tools}:{os.defpath}",
        "TMPDIR": str(scratch),
        "CARGO_TARGET_DIR": str(target),
        "CARGO_HOME": str(scratch / "cargo-home"),
    }
    env.update(environment or {})
    result = subprocess.run(
        ["/bin/sh", str(PACKAGING / "build-deb.sh"), "0.0.1"],
        cwd=scratch,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, scratch / "granary.deb"


def tar_entries(stream):
    """Return (name, mode, uid, gid, owner, group, mtime) for each entry of a tar stream."""
    with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
        return [
            (member.name, member.mode, member.uid, member.gid, member.uname, member.gname, member.mtime)
            for member in archive.getmembers()
        ]


def ar_member_dates(deb):
    """Return the date field of each member of an ar(5) archive."""
    data = deb.read_bytes()
    assert data.startswith(b"!<arch>\n")
    offset = 8
    dates = []
    while offset < len(data):
        header = data[offset:offset + 60]
        dates.append(int(header[16:28]))
        size = int(header[48:58])
        offset += 60 + size + size % 2
    return dates


class PackageDescriptionTests(unittest.TestCase):
    def test_debian_package_description(self):
        with tempfile.TemporaryDirectory() as directory:
            result, archive = build_with_fake_toolchain(Path(directory))
            self.assertEqual(result.returncode, 0, result.stderr)
            if DPKG_DEB is None:
                control = archive.read_text(encoding="utf-8")
            else:
                control = subprocess.check_output([DPKG_DEB, "--field", archive], text=True, timeout=30)
            self.assertEqual(
                debian_descriptions(control),
                [f"{SUMMARY}\n"
                 " Command-line client and server for publishing and reading GranaryFS volumes."],
            )

    def test_debian_description_includes_tab_indented_continuation(self):
        description = (
            "GranaryFS package\n"
            " Software distribution tools.\n"
            "\tLegacy Granary branding."
        )
        control = f"Description: {description}\nSection: utils\n"
        self.assertEqual(debian_descriptions(control), [description])

    def test_shipped_systemd_unit_descriptions(self):
        for path, description in (
            (PACKAGING / "gran-mount@.service", "GranaryFS read-only mount %i"),
            (SYSTEMD / "granary-artifact-gateway.service", "GranaryFS artifact authorization gateway"),
            (SYSTEMD / "granary-artifact-view@.service", "Verified GranaryFS artifact release %i"),
        ):
            with self.subTest(unit=path.name):
                unit = path.read_text(encoding="utf-8")
                self.assertEqual(unit_descriptions(unit), [description])

    def test_systemd_description_in_wrong_section_is_ignored(self):
        for line in ("", "# Comment\u2028[Unit]\n", "\u00a0[Unit]\n"):
            with self.subTest(line=line):
                unit = (
                    "[Unit]\n"
                    "After=network-online.target\n"
                    "\n"
                    "[Service]\n"
                    f"{line}"
                    "Description=GranaryFS artifact authorization gateway\n"
                )
                self.assertEqual(unit_descriptions(unit), [])

    def test_systemd_description_detects_spaced_override(self):
        unit = (
            "[Unit]\n"
            "Description=GranaryFS artifact authorization gateway\n"
            "Description = Granary artifact authorization gateway (mode=read) \n"
        )
        self.assertEqual(
            unit_descriptions(unit),
            [
                "GranaryFS artifact authorization gateway",
                "Granary artifact authorization gateway (mode=read)",
            ],
        )

    def test_systemd_continued_line_is_not_a_section_header(self):
        for comments in ("", "# Finish the command below.\n; This is also a comment.\n"):
            with self.subTest(comments=comments):
                unit = (
                    "[Service]\n"
                    "ExecStartPost=/bin/echo \\\n"
                    f"{comments}[Unit]\n"
                    "Description=Service description\n"
                )
                self.assertEqual(unit_descriptions(unit), [])

    def test_systemd_description_spans_continued_lines(self):
        unit = (
            "[Unit]\n"
            "Description=Continued\\\n"
            "unit\\\n"
            "description\n"
        )
        self.assertEqual(unit_descriptions(unit), ["Continued unit description"])

    def test_addon_sysusers_description(self):
        config = (SYSTEMD / "granary-artifact.conf").read_text(encoding="utf-8")
        records = (shlex.split(line, comments=True) for line in config.splitlines())
        self.assertEqual(
            [fields[3] for fields in records if fields[:2] == ["u", "granary-artifact"]],
            ["GranaryFS artifact serving identity"],
        )


@unittest.skipIf(DPKG_DEB is None, "dpkg-deb is required to inspect the package")
class DebianPackageReproducibilityTests(unittest.TestCase):
    def build(self, environment=None, binaries=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        result, archive = build_with_fake_toolchain(Path(directory.name), environment, binaries)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Path(directory.name), archive

    def test_rebuild_gives_identical_bytes(self):
        _, first = self.build()
        # Let the clock move on so that any build-time date shows up.
        time.sleep(1.1)
        _, second = self.build()
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_package_is_dated_and_owned_reproducibly(self):
        commit_time = int(subprocess.check_output(
            ["git", "-C", str(PACKAGING.parent), "log", "-1", "--format=%ct"], text=True, timeout=30))
        for environment, epoch in (({}, commit_time), ({"SOURCE_DATE_EPOCH": "1700000000"}, 1700000000)):
            with self.subTest(environment=environment):
                _, archive = self.build(environment)
                self.assertEqual(ar_member_dates(archive), [epoch] * 3)
                for option in ("--ctrl-tarfile", "--fsys-tarfile"):
                    stream = subprocess.check_output([DPKG_DEB, option, archive], timeout=30)
                    for name, mode, uid, gid, owner, group, mtime in tar_entries(stream):
                        self.assertEqual((name, uid, gid, owner, group, mtime), (name, 0, 0, "root", "root", epoch))
                        if name.endswith("/") or name == ".":
                            self.assertEqual((name, mode), (name, 0o755))

    def test_malformed_epoch_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            result, archive = build_with_fake_toolchain(Path(directory), {"SOURCE_DATE_EPOCH": "1700000000.5"})
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(archive.exists())

    def test_installed_size_counts_file_sizes_not_blocks(self):
        _, archive = self.build(binaries={"gran": b"x", "granary-server": b"x" * 1025})
        stream = subprocess.check_output([DPKG_DEB, "--fsys-tarfile", archive], timeout=30)
        expected = 0
        with tarfile.open(fileobj=io.BytesIO(stream)) as data:
            for member in data.getmembers():
                if member.name.startswith("./usr"):
                    expected += -(-member.size // 1024) if member.isfile() else 1
        control = subprocess.check_output([DPKG_DEB, "--field", archive, "Installed-Size"], text=True, timeout=30)
        self.assertEqual(int(control), expected)

    def test_compiler_flags_map_build_paths(self):
        scratch, _ = self.build()
        flags = (scratch / "rustflags").read_text(encoding="utf-8").split("\x1f")
        self.assertEqual(flags, [
            "--remap-path-prefix=/toolchain/lib/rustlib/src/rust=/rustc/0123abcd",
            f"--remap-path-prefix={scratch / 'cargo-home'}=/cargo",
            f"--remap-path-prefix={PACKAGING.parent}=/granary",
            f"--remap-path-prefix={scratch / 'target'}=/target",
        ])

    def test_caller_compiler_flags_are_refused(self):
        for variable in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as directory:
                result, archive = build_with_fake_toolchain(Path(directory), {variable: "-Ctarget-cpu=native"})
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(archive.exists())


if __name__ == "__main__":
    unittest.main()
