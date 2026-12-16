#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check descriptions in the Debian and systemd packaging."""

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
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


class PackageDescriptionTests(unittest.TestCase):
    def test_debian_package_description(self):
        summary = "GranaryFS filesystem client and server"
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            tools = scratch / "bin"
            tools.mkdir()
            target = scratch / "target"
            release = target / "aarch64-unknown-linux-gnu" / "release"
            release.mkdir(parents=True)
            for binary in ("gran", "granary-server"):
                (release / binary).touch()

            # Supply the build inputs while running the real package staging script.
            dpkg_deb = shutil.which("dpkg-deb", path=os.defpath)
            commands = {
                "dpkg": """case "$1" in
                    --validate-version) test "$2" = 0.0.1 ;;
                    --print-architecture) echo arm64 ;;
                    *) exit 2 ;;
                esac""",
                "rustc": "echo 'host: aarch64-unknown-linux-gnu'",
                "cargo": "test \"$1\" = build",
                "dpkg-shlibdeps": (
                    'test "$(grep \'^Description:\' debian/control)" = '
                    f"{shlex.quote(f'Description: {summary}')} || {{\n"
                    "    echo 'unexpected Description in staged debian/control' >&2\n"
                    "    exit 1\n"
                    "}\n"
                    "echo 'shlibs:Depends=libc6'"
                ),
                "mv": 'test "$1" = -fT && exec /bin/mv -f "$3" "$4"',
            }
            if dpkg_deb is None:
                # Capture the control file at the archiver boundary on hosts
                # without dpkg-deb.
                commands["dpkg-deb"] = (
                    'test "$1 $2" = "--root-owner-group --build" && cp "$3/DEBIAN/control" "$4"'
                )
            for name, command in commands.items():
                script = tools / name
                script.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
                script.chmod(0o755)

            result = subprocess.run(
                ["/bin/sh", str(PACKAGING / "build-deb.sh"), "0.0.1"],
                cwd=scratch,
                env={"PATH": f"{tools}:{os.defpath}", "TMPDIR": directory, "CARGO_TARGET_DIR": str(target)},
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            archive = scratch / "granary.deb"
            if dpkg_deb is None:
                control = archive.read_text(encoding="utf-8")
            else:
                control = subprocess.check_output([dpkg_deb, "--field", archive], text=True, timeout=30)
            self.assertEqual(
                debian_descriptions(control),
                [f"{summary}\n"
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


if __name__ == "__main__":
    unittest.main()
