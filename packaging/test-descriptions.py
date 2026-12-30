#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check packaging descriptions and shared reproducible-build inputs."""

import io
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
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


# Where a sysroot holds the standard library sources, if they are installed.
RUST_SRC = "lib/rustlib/src/rust"


def is_gnu(tool):
    """Return whether the named tool on the default path is the GNU one."""
    path = shutil.which(tool, path=os.defpath)
    if path is None:
        return False
    result = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30)
    return result.returncode == 0 and "GNU" in result.stdout


def commit_all(directory):
    """Commit every file of a directory to a new repository in it."""
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]
    for command in (["init", "-q"], ["add", "."], [*identity, "commit", "-q", "-m", "Package inputs"]):
        subprocess.run(["git", "-C", str(directory), *command], check=True, timeout=30)


def rustc_stand_in(sysroot, commit_line="commit-hash: 0123abcd"):
    """Return a stand-in for rustc with the given sysroot and commit line."""
    return f"""case "$*" in
        -vV) printf '%s\\n' 'host: aarch64-unknown-linux-gnu' {shlex.quote(commit_line)} ;;
        '--print sysroot') echo {shlex.quote(str(sysroot))} ;;
        *) exit 2 ;;
    esac"""


def prepare_build(scratch, environment=None, source=None, commands=None):
    """Run the shared build setup with local stand-ins for rustc and selected tools."""
    tools = scratch / "bin"
    tools.mkdir()
    sysroot = scratch / "toolchain"
    (sysroot / RUST_SRC).mkdir(parents=True)
    for name, command in {"rustc": rustc_stand_in(sysroot), **(commands or {})}.items():
        tool = tools / name
        tool.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
        tool.chmod(0o755)
    env = {
        "PATH": f"{tools}:{os.defpath}", "TMPDIR": str(scratch),
        "CARGO_TARGET_DIR": str(scratch / "target"), "CARGO_HOME": str(scratch / "cargo-home"),
        "SOURCE_DATE_EPOCH": "1700000000",
    }
    env.update(environment or {})
    return subprocess.run(
        ["/bin/sh", "-ec", """
. "$1"
rustc_version=$(rustc -vV)
prepare_reproducible_build "$(pwd -P)" "$rustc_version"
printf '%s' "$CARGO_ENCODED_RUSTFLAGS" > "$TMPDIR/rustflags"
printf '%s' "$CARGO_HOME" > "$TMPDIR/seen-cargo-home"
printf '%s' "$build_dir" > "$TMPDIR/seen-target-dir"
""", "prepare-build", PACKAGING / "reproducible.sh"],
        cwd=source or PACKAGING.parent, env=env, capture_output=True, text=True, timeout=30,
    )


def tar_entries(stream):
    """Return (name, is_dir, mode, uid, gid, owner, group, mtime) for each entry of a tar stream."""
    with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
        return [
            (member.name, member.isdir(), member.mode, member.uid, member.gid,
             member.uname, member.gname, member.mtime)
            for member in archive.getmembers()
        ]


def remap(path, flags):
    """Map a path as rustc does with --remap-path-prefix flags: the last matching prefix wins."""
    mapped = str(path)
    for flag in flags:
        prefix, _, replacement = flag.removeprefix("--remap-path-prefix=").rpartition("=")
        if str(path) == prefix or str(path).startswith(prefix + "/"):
            mapped = replacement + str(path)[len(prefix):]
    return mapped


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
            (PACKAGING / "gran-boot@.service", "GranaryFS volume %I"),
            (PACKAGING / "gran-mount@.service", "GranaryFS read-only mount %i"),
            (PACKAGING / "granary-server.service", "GranaryFS server"),
            (SYSTEMD / "granary-artifact-gateway.service", "GranaryFS artifact authorization gateway"),
            (SYSTEMD / "granary-artifact-view@.service", "Verified GranaryFS artifact release %i"),
        ):
            with self.subTest(unit=path.name):
                unit = path.read_text(encoding="utf-8")
                self.assertEqual(unit_descriptions(unit), [description])

    def test_boot_unit_waits_in_its_main_process(self):
        unit = (PACKAGING / "gran-boot@.service").read_text().splitlines()
        self.assertIn("Type=simple", unit)
        self.assertIn("Restart=no", unit)
        self.assertFalse(any(line.startswith("Timeout") for line in unit))
        [start] = [line for line in unit if line.startswith("ExecStart=")]
        self.assertIn("--wait-for-server", start.split())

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


class ReproducibleBuildSetupTests(unittest.TestCase):
    def test_addon_builder_keeps_the_callers_relative_tmpdir(self):
        with tempfile.TemporaryDirectory() as directory:
            caller = Path(directory).resolve()
            temp = caller / "tmp"
            temp.mkdir()
            tools = caller / "bin"
            tools.mkdir()
            for name, command in (("rustc", rustc_stand_in(caller / "toolchain")),
                                  ("cargo", 'cd "$TMPDIR" && pwd -P\nexit 7')):
                tool = tools / name
                tool.write_text(f"#!/bin/sh\n{command}\n")
                tool.chmod(0o755)
            result = subprocess.run(
                ["bash", PACKAGING / "artifact-distribution/package.sh", "addon.tar.gz"], cwd=caller,
                env={"PATH": f"{tools}:{os.defpath}", "TMPDIR": "tmp"}, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual((result.returncode, result.stdout), (7, f"{temp}\n"), result.stderr)

    def test_invalid_build_inputs_are_refused_before_creating_directories(self):
        for variable, value in (("SOURCE_DATE_EPOCH", "1700000000.5"), ("RUSTFLAGS", "-Ctarget-cpu=native"),
                                ("CARGO_ENCODED_RUSTFLAGS", "-Ctarget-cpu=native")):
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                result = prepare_build(scratch, {variable: value, "CARGO_TARGET_DIR": str(scratch / "new-target")})
                self.assertEqual(result.returncode, 2, result.stderr)
                for name in ("rustflags", "new-target", "cargo-home"):
                    self.assertFalse((scratch / name).exists())

    def read_flags(self, scratch):
        """Return the compiler flags that the build passed to cargo."""
        return (scratch / "rustflags").read_text(encoding="utf-8").split("\x1f")

    def assert_paths_mapped(self, scratch, source, cargo_home, target):
        """Check that cargo gets the physical directories and the flags map each one."""
        self.assertEqual((scratch / "seen-cargo-home").read_text(encoding="utf-8"), str(cargo_home))
        self.assertEqual((scratch / "seen-target-dir").read_text(encoding="utf-8"), str(target))
        flags = self.read_flags(scratch)
        self.assertEqual(len(flags), 4, flags)
        for path, expected in (
            (scratch / "toolchain" / RUST_SRC / "library/core/src/lib.rs", "/rustc/0123abcd/library/core/src/lib.rs"),
            (source / "crates/cli/src/main.rs", "/granary/crates/cli/src/main.rs"),
            (cargo_home / "registry/src/serde/lib.rs", "/cargo/registry/src/serde/lib.rs"),
            (target / "release/build/out.rs", "/target/release/build/out.rs"),
        ):
            with self.subTest(path=str(path)):
                self.assertEqual(remap(path, flags), expected)

    def test_compiler_flags_map_build_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory).resolve()
            result = prepare_build(scratch)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_paths_mapped(scratch, PACKAGING.parent, scratch / "cargo-home", scratch / "target")

    def test_compiler_flags_map_nested_and_relative_paths(self):
        for case, environment, cargo_home, target in (
            ("Cargo home inside the source tree", {"CARGO_HOME": "{source}/.ci-cache/cargo"},
             "{source}/.ci-cache/cargo", "{scratch}/target"),
            ("relative Cargo home", {"CARGO_HOME": ".ci-cache/cargo"},
             "{source}/.ci-cache/cargo", "{scratch}/target"),
            ("target directory with ..", {"CARGO_TARGET_DIR": "{scratch}/elsewhere/../target"},
             "{scratch}/cargo-home", "{scratch}/target"),
            ("Cargo home inside the target directory", {"CARGO_HOME": "{scratch}/target/cargo"},
             "{scratch}/target/cargo", "{scratch}/target"),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory).resolve()
                source = scratch / "granary"
                source.mkdir()
                (scratch / "elsewhere").mkdir()
                places = {"scratch": scratch, "source": source}
                environment = {name: value.format(**places) for name, value in environment.items()}
                environment["SOURCE_DATE_EPOCH"] = "1700000000"
                result = prepare_build(scratch, environment, source=source)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_paths_mapped(
                    scratch, source, Path(cargo_home.format(**places)), Path(target.format(**places)))

    def test_failed_flag_sort_stops_the_build(self):
        with tempfile.TemporaryDirectory() as directory:
            result = prepare_build(Path(directory), commands={"sort": "exit 1"})
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Could not build the compiler flag", result.stderr)
            self.assertFalse((Path(directory) / "rustflags").exists())

    def test_damaged_flag_stops_the_build(self):
        sort = shlex.quote(shutil.which("sort", path=os.defpath))
        for damage, edit in (("dropped", "/=.cargo$/d"), ("shortened", "s/=.cargo$/=/")):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as directory:
                result = prepare_build(
                    Path(directory), commands={"sort": f"{sort} \"$@\" | sed '{edit}'"})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("cargo-home=/cargo.", result.stderr)
                self.assertFalse((Path(directory) / "rustflags").exists())

    def test_toolchain_commit_is_needed_only_with_rust_src(self):
        for commit_line in ("commit-hash: unknown", "commit-date: unknown"):
            with self.subTest(commit_line=commit_line), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                stand_in = rustc_stand_in(scratch / "toolchain", commit_line)
                result = prepare_build(
                    scratch, {"CARGO_TARGET_DIR": str(scratch / "new-target")}, commands={"rustc": stand_in})
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Could not read the Rust toolchain commit", result.stderr)
                self.assertFalse((scratch / "rustflags").exists())
                self.assertFalse((scratch / "new-target").exists())
            with self.subTest(commit_line=commit_line, rust_src=False), \
                    tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                stand_in = rustc_stand_in(scratch / "no-rust-src", commit_line)
                result = prepare_build(scratch, commands={"rustc": stand_in})
                self.assertEqual(result.returncode, 0, result.stderr)
                flags = self.read_flags(scratch)
                self.assertEqual(len(flags), 3, flags)
                self.assertFalse([flag for flag in flags if "=/rustc/" in flag], flags)

    def test_toolchain_is_read_once(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            stand_in = f'echo "$*" >> "$TMPDIR/rustc-calls"\n{rustc_stand_in(scratch / "toolchain")}'
            result = prepare_build(scratch, commands={"rustc": stand_in})
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = (scratch / "rustc-calls").read_text(encoding="utf-8").splitlines()
            self.assertEqual(sorted(calls), ["--print sysroot", "-vV"])


if __name__ == "__main__":
    unittest.main()
