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
# Where a sysroot holds the standard library sources, if they are installed.
RUST_SRC = "lib/rustlib/src/rust"


def is_gnu(tool):
    """Return whether the named tool on the default path is the GNU one."""
    path = shutil.which(tool, path=os.defpath)
    if path is None:
        return False
    result = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30)
    return result.returncode == 0 and "GNU" in result.stdout


# The package build runs on Debian and calls find -printf and touch -d @SECONDS.
GNU_TOOLS = is_gnu("find") and is_gnu("touch")
NEEDS_GNU_TOOLS = "build-deb.sh needs GNU find and touch, which this host does not have"


def copy_source_tree(destination):
    """Copy the package scripts and the files they read to another source tree."""
    for name in ("LICENSE-APACHE", "LICENSE-AGPL", "LICENSING.md",
                 "packaging/build-deb.sh", "packaging/check-reproducible-deb.sh", "packaging/reproducible.sh",
                 "packaging/debian-copyright", "packaging/debian-postinst", "packaging/debian-postrm",
                 "packaging/gran-boot@.service"):
        (destination / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PACKAGING.parent / name, destination / name)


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


def build_with_fake_toolchain(scratch, environment=None, binaries=None, source=None, commands=None,
                              script="build-deb.sh"):
    """Run the real build-deb.sh with stand-ins for cargo, rustc and dpkg.

    The build runs from the checkout, or from the source tree given. Commands
    replace or add stand-ins. Another packaging script that takes a version
    can run instead. Returns the finished process and the path of the package
    that build-deb.sh writes.
    """
    tools = scratch / "bin"
    tools.mkdir()
    target = scratch / "target"
    release = target / "aarch64-unknown-linux-gnu" / "release"
    release.mkdir(parents=True)
    for binary in ("gran", "granary-server"):
        (release / binary).write_bytes((binaries or {}).get(binary, b""))
    sysroot = scratch / "toolchain"
    (sysroot / RUST_SRC).mkdir(parents=True)

    # Supply the build inputs while running the real package staging script.
    stand_ins = {
        "dpkg": """case "$1" in
            --validate-version) test "$2" = 0.0.1 ;;
            --print-architecture) echo arm64 ;;
            *) exit 2 ;;
        esac""",
        "rustc": rustc_stand_in(sysroot),
        # Record the compiler flags, Cargo home and target directory the
        # build passes to cargo.
        "cargo": """test "$1" = build || exit 2
        printf %s "$CARGO_ENCODED_RUSTFLAGS" > "$TMPDIR/rustflags"
        printf %s "$CARGO_HOME" > "$TMPDIR/seen-cargo-home"
        while [ "$#" -gt 0 ]; do
            if [ "$1" = --target-dir ]; then printf %s "$2" > "$TMPDIR/seen-target-dir"; fi
            shift
        done""",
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
        stand_ins["dpkg-deb"] = (
            'test "$1 $2" = "--root-owner-group --build" && cp "$3/DEBIAN/control" "$4"'
        )
    stand_ins.update(commands or {})
    for name, command in stand_ins.items():
        tool = tools / name
        tool.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
        tool.chmod(0o755)

    env = {
        "PATH": f"{tools}:{os.defpath}",
        "TMPDIR": str(scratch),
        "CARGO_TARGET_DIR": str(target),
        "CARGO_HOME": str(scratch / "cargo-home"),
    }
    env.update(environment or {})
    result = subprocess.run(
        ["/bin/sh", str((source or PACKAGING.parent) / "packaging" / script), "0.0.1"],
        cwd=scratch,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, scratch / "granary.deb"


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
    @unittest.skipUnless(GNU_TOOLS, NEEDS_GNU_TOOLS)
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
            (PACKAGING / "gran-boot@.service", "GranaryFS volume %I"),
            (PACKAGING / "gran-mount@.service", "GranaryFS read-only mount %i"),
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


@unittest.skipIf(DPKG_DEB is None, "dpkg-deb is required to inspect the package")
@unittest.skipUnless(GNU_TOOLS, NEEDS_GNU_TOOLS)
class DebianPackageReproducibilityTests(unittest.TestCase):
    def build(self, environment=None, binaries=None, scratch=None):
        if scratch is None:
            directory = tempfile.TemporaryDirectory()
            self.addCleanup(directory.cleanup)
            scratch = Path(directory.name)
        result, archive = build_with_fake_toolchain(scratch, environment, binaries)
        self.assertEqual(result.returncode, 0, result.stderr)
        return scratch, archive

    def assert_exact_modes(self, archive):
        """Check that every directory is 0755 and the control file 0644."""
        directories = set()
        for option in ("--ctrl-tarfile", "--fsys-tarfile"):
            stream = subprocess.check_output([DPKG_DEB, option, archive], timeout=30)
            for name, is_dir, mode, *_ in tar_entries(stream):
                if is_dir:
                    directories.add((option, name))
                    self.assertEqual((name, oct(mode)), (name, oct(0o755)))
                elif option == "--ctrl-tarfile" and name == "./control":
                    self.assertEqual((name, oct(mode)), (name, oct(0o644)))
        self.assertLessEqual(
            {("--ctrl-tarfile", "."), ("--fsys-tarfile", "."), ("--fsys-tarfile", "./usr/bin"),
             ("--fsys-tarfile", "./usr/share/doc/granary")},
            directories,
        )

    def test_rebuild_gives_identical_bytes(self):
        _, first = self.build()
        # Let the clock move on so that any build-time date shows up.
        time.sleep(1.1)
        _, second = self.build()
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_package_is_dated_and_owned_reproducibly(self):
        commit_time = int(subprocess.check_output(
            ["git", "-C", str(PACKAGING.parent), "log", "-1", "--format=%ct"], text=True, timeout=30))
        # dpkg-deb lowers later dates to SOURCE_DATE_EPOCH by itself, so also use
        # a future one, which only a build that sets every date can give.
        for environment, epoch in (
            ({}, commit_time),
            ({"SOURCE_DATE_EPOCH": "1700000000"}, 1700000000),
            ({"SOURCE_DATE_EPOCH": "4000000000"}, 4000000000),
        ):
            with self.subTest(environment=environment):
                _, archive = self.build(environment)
                self.assertEqual(ar_member_dates(archive), [epoch] * 3)
                for option in ("--ctrl-tarfile", "--fsys-tarfile"):
                    stream = subprocess.check_output([DPKG_DEB, option, archive], timeout=30)
                    for name, _, _, uid, gid, owner, group, mtime in tar_entries(stream):
                        self.assertEqual((name, uid, gid, owner, group, mtime), (name, 0, 0, "root", "root", epoch))
                self.assert_exact_modes(archive)

    def test_package_holds_the_boot_unit_and_its_scripts(self):
        _, archive = self.build()
        for option, name, mode, source in (
            ("--fsys-tarfile", "./usr/lib/systemd/system/gran-boot@.service", 0o644, "gran-boot@.service"),
            ("--ctrl-tarfile", "./postinst", 0o755, "debian-postinst"),
            ("--ctrl-tarfile", "./postrm", 0o755, "debian-postrm"),
        ):
            with self.subTest(name=name):
                stream = subprocess.check_output([DPKG_DEB, option, archive], timeout=30)
                with tarfile.open(fileobj=io.BytesIO(stream)) as data:
                    member = data.getmember(name)
                    self.assertEqual(oct(member.mode), oct(mode))
                    self.assertEqual(data.extractfile(member).read(), (PACKAGING / source).read_bytes())

    def test_directory_modes_ignore_an_inherited_setgid_bit(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        scratch = Path(directory.name)
        # Directories made in the staging area inherit the setgid bit.
        scratch.chmod(0o2700)
        self.assertTrue(scratch.stat().st_mode & 0o2000)
        _, archive = self.build(scratch=scratch)
        self.assert_exact_modes(archive)

    def test_malformed_epoch_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            result, archive = build_with_fake_toolchain(
                scratch, {"SOURCE_DATE_EPOCH": "1700000000.5", "CARGO_TARGET_DIR": str(scratch / "new-target")})
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(archive.exists())
            # A refused build creates neither the target directory nor Cargo home.
            self.assertFalse((scratch / "new-target").exists())
            self.assertFalse((scratch / "cargo-home").exists())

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
        scratch, _ = self.build()
        scratch = scratch.resolve()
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
                copy_source_tree(source)
                (scratch / "elsewhere").mkdir()
                places = {"scratch": scratch, "source": source}
                environment = {name: value.format(**places) for name, value in environment.items()}
                environment["SOURCE_DATE_EPOCH"] = "1700000000"
                result, _ = build_with_fake_toolchain(scratch, environment, source=source)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_paths_mapped(
                    scratch, source, Path(cargo_home.format(**places)), Path(target.format(**places)))

    def test_failed_size_listing_stops_the_build(self):
        find = shlex.quote(shutil.which("find", path=os.defpath))
        # Print the listing, then fail, as find does when it cannot read a directory.
        stand_in = f'case "$*" in *-printf*) {find} "$@"; exit 1 ;; esac\nexec {find} "$@"'
        with tempfile.TemporaryDirectory() as directory:
            result, archive = build_with_fake_toolchain(Path(directory), commands={"find": stand_in})
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertFalse(archive.exists())

    def test_caller_compiler_flags_are_refused(self):
        for variable in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                result, archive = build_with_fake_toolchain(
                    scratch, {variable: "-Ctarget-cpu=native", "CARGO_TARGET_DIR": str(scratch / "new-target")})
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(archive.exists())
                self.assertFalse((scratch / "new-target").exists())
                self.assertFalse((scratch / "cargo-home").exists())

    def test_failed_flag_sort_stops_the_build(self):
        with tempfile.TemporaryDirectory() as directory:
            result, archive = build_with_fake_toolchain(Path(directory), commands={"sort": "exit 1"})
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Could not build the compiler flag", result.stderr)
            self.assertFalse(archive.exists())
            self.assertFalse((Path(directory) / "rustflags").exists())

    def test_damaged_flag_stops_the_build(self):
        sort = shlex.quote(shutil.which("sort", path=os.defpath))
        for damage, edit in (("dropped", "/=.cargo$/d"), ("shortened", "s/=.cargo$/=/")):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as directory:
                result, archive = build_with_fake_toolchain(
                    Path(directory), commands={"sort": f"{sort} \"$@\" | sed '{edit}'"})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("cargo-home=/cargo.", result.stderr)
                self.assertFalse(archive.exists())
                self.assertFalse((Path(directory) / "rustflags").exists())

    def test_toolchain_commit_is_needed_only_with_rust_src(self):
        for commit_line in ("commit-hash: unknown", "commit-date: unknown"):
            with self.subTest(commit_line=commit_line), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                stand_in = rustc_stand_in(scratch / "toolchain", commit_line)
                result, archive = build_with_fake_toolchain(
                    scratch, {"CARGO_TARGET_DIR": str(scratch / "new-target")}, commands={"rustc": stand_in})
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Could not read the Rust toolchain commit", result.stderr)
                self.assertFalse(archive.exists())
                self.assertFalse((scratch / "new-target").exists())
            with self.subTest(commit_line=commit_line, rust_src=False), \
                    tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory)
                stand_in = rustc_stand_in(scratch / "no-rust-src", commit_line)
                result, archive = build_with_fake_toolchain(scratch, commands={"rustc": stand_in})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(archive.exists())
                flags = self.read_flags(scratch)
                self.assertEqual(len(flags), 3, flags)
                self.assertFalse([flag for flag in flags if "=/rustc/" in flag], flags)

    def test_toolchain_is_read_once(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            stand_in = f'echo "$*" >> "$TMPDIR/rustc-calls"\n{rustc_stand_in(scratch / "toolchain")}'
            result, _ = build_with_fake_toolchain(scratch, commands={"rustc": stand_in})
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = (scratch / "rustc-calls").read_text(encoding="utf-8").splitlines()
            self.assertEqual(sorted(calls), ["--print sysroot", "-vV"])

    def check_reproducible(self, scratch, environment, leak):
        """Run the checker on a committed source tree whose binaries hold the given shell word."""
        source = scratch / "granary"
        copy_source_tree(source)
        commit_all(source)
        # The real cargo writes the binaries under the target directory it is given.
        cargo = f"""while [ "$1" != --target-dir ]; do shift; done
        target=$2
        release=$target/aarch64-unknown-linux-gnu/release
        mkdir -p "$release"
        for binary in gran granary-server; do printf '%s\\n' {leak} > "$release/$binary"; done"""
        result, _ = build_with_fake_toolchain(
            scratch, environment, source=source, commands={"cargo": cargo}, script="check-reproducible-deb.sh")
        worktrees = subprocess.check_output(["git", "-C", str(source), "worktree", "list"], text=True, timeout=30)
        self.assertEqual(len(worktrees.splitlines()), 1, worktrees)
        return result

    @unittest.skipIf(shutil.which("strings", path=os.defpath) is None, "the checker needs strings")
    def test_checker_finds_paths_under_symlinked_directories(self):
        # Each leak is the same in both builds, so only the search can find it.
        for variable, leak in (
            ("TMPDIR", '"${target%/*/target}/file.rs"'),
            ("CARGO_HOME", '"$CARGO_HOME/file.rs"'),
            ("RUSTUP_HOME", '"$(cd "$RUSTUP_HOME" && pwd -P)/file.rs"'),
            (None, "no-path"),
        ):
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as directory:
                scratch = Path(directory).resolve()
                environment = {}
                for name in ("TMPDIR", "CARGO_HOME", "RUSTUP_HOME"):
                    (scratch / f"real-{name}").mkdir()
                    (scratch / name).symlink_to(scratch / f"real-{name}")
                    environment[name] = str(scratch / name)
                result = self.check_reproducible(scratch, environment, leak)
                self.assertIn("are byte-identical", result.stdout, result.stderr)
                if variable is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("names 1 build-machine paths", result.stderr)
                    self.assertIn(f"/real-{variable}/", result.stderr)

    @unittest.skipIf(shutil.which("strings", path=os.defpath) is None, "the checker needs strings")
    def test_checker_names_the_installed_files_that_differ(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory).resolve()
            result = self.check_reproducible(
                scratch, {"RUSTUP_HOME": str(scratch / "rustup-home")}, '"$(date +%N)"')
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertRegex(result.stderr, r"the two builds of [0-9a-f]{40} differ")
            for name in ("gran", "granary-server"):
                self.assertRegex(result.stderr, rf"(?m)^-[0-9a-f]{{64}}  \./usr/bin/{name}$")
                self.assertRegex(result.stderr, rf"(?m)^\+[0-9a-f]{{64}}  \./usr/bin/{name}$")
            # The control file is listed by its fields, not among the installed files.
            self.assertNotIn("./DEBIAN", result.stderr)

    @unittest.skipIf(shutil.which("strings", path=os.defpath) is None, "the checker needs strings")
    def test_checker_accepts_a_relative_temporary_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory).resolve()
            (scratch / "tmp").mkdir()
            environment = {"TMPDIR": "tmp", "RUSTUP_HOME": str(scratch / "rustup-home")}
            result = self.check_reproducible(scratch, environment, "no-path")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list((scratch / "tmp").iterdir()), [])
            self.assertFalse((scratch / "granary" / "tmp").exists())


if __name__ == "__main__":
    unittest.main()
