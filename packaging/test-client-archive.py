#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check the static client archive build, its checker and its third-party notices."""

from contextlib import redirect_stderr
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from runpy import run_path
from unittest import mock

PACKAGING = Path(__file__).resolve().parent
CHECKER = run_path(str(PACKAGING / "check-client-archive.py"))
NOTICES = CHECKER["NOTICES"]
SIGNATURES = run_path(str(PACKAGING / "check-signature-code.py"))
DEBIAN = run_path(str(PACKAGING / "test-descriptions.py"))
TARGET = NOTICES["TARGET"]
TOP = "granary-client-0.0.1-alpha.1-linux-x86_64"
ARCHIVE = f"{TOP}.tar.gz"
ARM_TARGET = "aarch64-unknown-linux-musl"
ARM_HOST = "aarch64-unknown-linux-gnu"
ARM_TOP = "granary-client-0.0.1-alpha.1-linux-aarch64"
HASH = "0123456789abcdef"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
EPOCH = 1700000000
GNU_TOOLS = all(DEBIAN["is_gnu"](tool) for tool in ("tar", "mv"))
NEEDS_GNU_TOOLS = "build-client-archive.sh needs GNU mv and tar, which this host does not have"


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


def elf_program(machine=62, interpreter=False, library=False):
    """Return a minimal ELF64 file, for x86-64 unless another machine is given."""
    count = 1 + interpreter + library
    start = 64 + 56 * count
    names = b"\0/lib/ld.so\0libc.so.6\0"
    # The strings, then DT_STRTAB, DT_STRSZ, DT_NEEDED and DT_NULL.
    data = names.ljust(32, b"\0") + struct.pack("<8Q", 5, start, 10, len(names), 1, names.index(b"libc"), 0, 0)
    segments = [(1, 0, start + len(data))]
    if interpreter:
        segments.append((3, start + 1, len(b"/lib/ld.so\0")))
    if library:
        segments.append((2, start + 32, 64))
    header = b"\x7fELF\x02\x01\x01".ljust(16, b"\0") + struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, start, 64, 0, 0, 64, 56, count, 64, 0, 0)
    table = b"".join(struct.pack("<IIQQQQQQ", kind, 5, offset, offset, offset, size, size, 1)
                     for kind, offset, size in segments)
    return header + table + data


class Build:
    """A stand-in toolchain, crate sources and the output of a build that links gran."""

    def __init__(self, scratch, target=TARGET):
        """Set up the target's Cargo artifacts and toolchain license sources."""
        self.scratch = scratch
        self.deps = scratch / "target" / target / "release/deps"
        self.sysroot = scratch / "toolchain"
        self.rustlib = self.sysroot / "lib/rustlib"
        self.gran = self.deps.parent / "gran"
        self.client_package_id = "path+file:///granary/crates/granary-cli#0.0.1-alpha.1"
        self.client_manifest = "/granary/Cargo.toml"
        self.server = self.deps.parent / "granary-server"
        self.server_package_id = "path+file:///granary/crates/granary-server#2.3.4-beta.1"
        self.server_manifest = "/granary/crates/granary-server/Cargo.toml"
        library = self.rustlib / "src/rust/library"
        write(library / "backtrace/LICENSE-MIT", "Rust MIT text\n")
        write(library / "vendor/unlinked-1.0.0/LICENSE", "unlinked library text\n")
        self.add_sources(library / "vendor/rustc-demangle-0.1.27", "rustc-demangle", "0.1.27", "demangle text\n")
        write(self.rustlib / "src/rust/src/llvm-project/libunwind/LICENSE.TXT", "libunwind text\n")
        write(self.sysroot / "share/doc/rust/licenses/Unicode-3.0.txt", "Unicode text\n")
        write(self.rustlib / target / "lib/self-contained/libc.a", b"musl 1.2.5\0")
        write(self.rustlib / target / "lib/self-contained/libunwind.a", b"!<arch>\n")
        write(self.sysroot / "bin/rustc", "#!/bin/sh\necho 'rustc 1.97.1 (stand-in)'\n").chmod(0o755)
        self.artifacts = []
        self.build_scripts = []
        self.linked = [self.rustlib / target / f"lib/lib{name}-{HASH}.rlib" for name in ("std", "core", "rustc_demangle")]
        self.native = ["-lunwind", "-lc"]
        self.add_crate("demo-crate", "1.2.3", "demo text\r\n")
        self.add_crate("unused", "4.0.0", "unused text\n", linked=False)
        # Cargo names a package from its command line without the hash.
        self.artifacts[0]["filenames"] = [str(self.deps.parent / "libdemo_crate.rlib")]

    def add_sources(self, directory, name, version, text):
        write(directory / "Cargo.toml", f'[package]\nname = "{name}"\nversion = "{version}"\nlicense = "MIT"\n')
        if text is not None:
            write(directory / "LICENSE", text)

    def add_artifact(self, name, package_id, manifest, filename):
        self.artifacts.append({
            "reason": "compiler-artifact", "package_id": package_id, "manifest_path": str(manifest),
            "target": {"name": name}, "filenames": [str(filename)], "executable": None,
        })

    def add_crate(self, name, version, text, linked=True):
        directory = self.scratch / "cargo-home/registry/src/index" / f"{name}-{version}"
        self.add_sources(directory, name, version, text)
        crate = self.deps / f"lib{name.replace('-', '_')}-{HASH}.rlib"
        self.add_artifact(name.replace("-", "_"), f"{CRATES_IO}#{name}@{version}", directory / "Cargo.toml", crate)
        if linked:
            self.linked.append(crate)

    def link_command(self, program, crates):
        return shlex.join(["PATH=/bin", "cc", *map(str, crates), *self.native, "-o", str(self.deps / f"{program}-{HASH}")])

    def add_musl_linker_inputs(self, target):
        """Name the toolchain's target-specific startup object and search directories."""
        toolchain = self.rustlib / target / "lib"
        startup = "rcrt1.o" if target == TARGET else "crt1.o"
        self.native += ["-L", str(toolchain / "self-contained"), "-L", str(toolchain),
                        str(toolchain / "self-contained" / startup)]

    def output(self):
        """Return what cargo prints: its messages, and a linker command for each program."""
        gran = {"reason": "compiler-artifact", "package_id": self.client_package_id,
                "manifest_path": str(self.client_manifest), "target": {"name": "gran", "kind": ["bin"]},
                "filenames": [str(self.gran)],
                "executable": str(self.gran), "fresh": False}
        client_only = self.deps / f"libdemo_crate-{HASH}.rlib"
        server_crates = [crate for crate in self.linked if crate != client_only]
        server_crates.append(self.deps / f"libunused-{HASH}.rlib")
        return "\n".join([
            *map(json.dumps, self.artifacts),
            *map(json.dumps, self.build_scripts),
            self.link_command("granary_server", server_crates),
            self.link_command("gran", self.linked),
            json.dumps(gran), json.dumps({
                "reason": "compiler-artifact", "package_id": self.server_package_id,
                "manifest_path": str(self.server_manifest),
                "target": {"name": "granary-server", "kind": ["bin"]}, "filenames": [str(self.server)],
                "executable": str(self.server), "fresh": False,
            }),
            json.dumps({"reason": "build-finished", "success": True}), "",
        ])

    def write_output(self):
        return write(self.scratch / "build-output", self.output())


class ScratchTest(unittest.TestCase):
    def scratch(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name).resolve()


class ArchiveUsageTests(ScratchTest):
    def test_check_program_requires_the_program_argument(self):
        result = subprocess.run(
            [sys.executable, "-I", PACKAGING / "check-client-archive.py", "--check-program", "x86_64"],
            cwd=self.scratch(), env={**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)},
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
        self.assertIn("Usage:", result.stderr)


@unittest.skipUnless(shutil.which("readelf"), "readelf unavailable for the arm64 ELF check")
class ClientProgramTests(ScratchTest):
    def test_package_checker_requires_a_static_arm64_program(self):
        gran = self.scratch() / "gran"
        for program, reason in (
            (elf_program(machine=183), None),
            (elf_program(), "gran is not an AArch64 program"),
            (elf_program(machine=183, interpreter=True), "gran needs a dynamic loader"),
            (elf_program(machine=183, library=True), "gran needs shared libraries"),
        ):
            with self.subTest(reason=reason):
                gran.write_bytes(program)
                result = subprocess.run(
                    [sys.executable, "-I", PACKAGING / "check-client-archive.py", "--check-program", "aarch64", gran],
                    capture_output=True, text=True, timeout=30,
                )
                if reason is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(reason, result.stderr)


class ThirdPartyNoticesTests(ScratchTest):
    def packages(self, build):
        return {(package.name, package.version) for package in NOTICES["linked_packages"](build.write_output())}

    def records(self, build, lock_rows, binary="gran"):
        """Read records with a fixture lock file beside the fixture workspace manifest."""
        write(build.scratch / "Cargo.lock", 'version = 4\n' + ''.join(
            '\n[[package]]\n' + ''.join(f'{key} = {json.dumps(value)}\n' for key, value in row.items())
            for row in lock_rows))
        records = NOTICES["linked_records"]
        with mock.patch.dict(records.__globals__, REPOSITORY=build.scratch):
            output = NOTICES["read_build_output"](build.write_output(), binary)
            packages, _, _ = NOTICES["linked_parts"](*output, TARGET, binary)
            return records(packages)

    def test_records_keep_each_origin_and_both_demangle_crates(self):
        build = Build(self.scratch())
        build.add_crate("rustc-demangle", "0.1.27", "demangle text\n")
        write(build.scratch / "Cargo.toml",
              '[workspace.package]\nversion = "0.0.1"\nlicense = "Apache-2.0"\n')
        for name, version, fields in (
            ("granary-client", "0.0.1", "version.workspace = true\nlicense.workspace = true\n"),
            ("granary-core", "1.0.0", 'version = "1.0.0"\nlicense.workspace = true\n'),
            ("granary-server", "2.3.4-beta.1", 'version = "2.3.4-beta.1"\nlicense = "AGPL-3.0-or-later"\n'),
        ):
            directory = build.scratch / "our crates" / name
            manifest = write(directory / "Cargo.toml", f'[package]\nname = "{name}"\n' + fields)
            crate = build.deps / f"lib{name.replace('-', '_')}-{HASH}.rlib"
            fragment = version if name != "granary-server" else f"{name}@{version}"
            build.add_artifact(name, f"path+{directory.as_uri()}#{fragment}", manifest, crate)
            build.linked.append(crate)
        rows = [
            {"name": "unused", "version": "4.0.0", "source": CRATES_IO, "checksum": "a" * 64},
            {"name": "rustc-demangle", "version": "0.1.26", "source": CRATES_IO, "checksum": "b" * 64},
            {"name": "rustc-demangle", "version": "0.1.27", "source": "registry+https://other.invalid/index",
             "checksum": "c" * 64},
            {"name": "rustc-demangle", "version": "0.1.27", "source": CRATES_IO, "checksum": "d" * 64},
            {"name": "other", "version": "0.1.27", "source": CRATES_IO, "checksum": "e" * 64},
        ]
        records = self.records(build, rows, binary="granary-server")
        self.assertEqual([vars(part) for part in records], [
            dict(name=name, version=version, license=license, origin=origin, checksum=checksum)
            for name, version, license, origin, checksum in (
                ("LLVM libunwind", "(from Rust 1.97.1)", "Apache-2.0 WITH LLVM-exception", "toolchain-native", None),
                ("Rust standard library", "1.97.1", "(Apache-2.0 OR MIT) AND Unicode-3.0", "rust-stdlib", None),
                ("granary-client", "0.0.1", "Apache-2.0", "repository", None),
                ("granary-core", "1.0.0", "Apache-2.0", "repository", None),
                ("granary-server", "2.3.4-beta.1", "AGPL-3.0-or-later", "repository", None),
                ("musl", "1.2.5", "MIT", "toolchain-native", None),
                ("rustc-demangle", "0.1.27", "MIT", "crates.io", "d" * 64),
                ("rustc-demangle", "0.1.27", "MIT", "rust-vendored", None),
                ("unused", "4.0.0", "MIT", "crates.io", "a" * 64),
            )
        ])
        with mock.patch.dict(NOTICES["linked_packages"].__globals__, REPOSITORY=build.scratch):
            packages = NOTICES["linked_packages"](build.write_output(), binary="granary-server")
        self.assertEqual([(part.name, part.version) for part in packages], [
            ("LLVM libunwind", "(from Rust 1.97.1)"), ("Rust standard library", "1.97.1"),
            ("musl", "1.2.5"), ("rustc-demangle", "0.1.27"), ("unused", "4.0.0"),
        ])

    def test_records_refuse_missing_or_ambiguous_checksums(self):
        identity = {"name": "demo-crate", "version": "1.2.3", "source": CRATES_IO}
        checked = {**identity, "checksum": "a" * 64}
        for label, rows, reason in (
            ("missing entry", [{**checked, "version": "1.2.4"}], "found 0"),
            ("missing checksum", [identity], "no valid SHA-256 checksum"),
            ("short checksum", [{**identity, "checksum": "abc"}], "no valid SHA-256 checksum"),
            ("uppercase checksum", [{**identity, "checksum": "A" * 64}], "no valid SHA-256 checksum"),
            ("duplicate entries", [checked, checked], "found 2"),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, f"demo-crate 1.2.3.*{reason}"):
                self.records(Build(self.scratch()), rows)

    def test_notices_refuse_unrecognized_cargo_sources(self):
        for source in (
            "git+https://example.invalid/demo",
            "registry+https://other.invalid/index",
            "external path",
        ):
            with self.subTest(source=source):
                build = Build(self.scratch())
                artifact = build.artifacts[0]
                prefix = f'path+{Path(artifact["manifest_path"]).parent.as_uri()}' if source == "external path" else source
                artifact["package_id"] = f"{prefix}#1.2.3"
                with (mock.patch.dict(NOTICES["linked_packages"].__globals__, REPOSITORY=build.scratch / "repository"),
                      self.assertRaisesRegex(ValueError, re.escape(
                          f"{prefix}#1.2.3 has an unsupported Cargo source, so inspect it with "
                          f"cargo tree --offline --locked -i ") + ".*#1\\.2\\.3")):
                    self.packages(build)

    def test_notices_refuse_paths_that_are_not_the_crate_in_the_repository(self):
        for label in ("another directory", "link out of the repository"):
            with self.subTest(label=label):
                build = Build(self.scratch())
                artifact = build.artifacts[0]
                repository = build.scratch / "repository"
                repository.mkdir()
                sources = Path(artifact["manifest_path"]).parent
                crate = repository / "demo-crate"
                if label == "another directory":
                    sources.rename(crate)
                    source = repository / "other"
                else:
                    crate.symlink_to(sources)
                    source = crate
                artifact["manifest_path"] = str(crate / "Cargo.toml")
                artifact["package_id"] = f"path+{source.as_uri()}#demo-crate@1.2.3"
                with (mock.patch.dict(NOTICES["linked_packages"].__globals__, REPOSITORY=repository),
                      self.assertRaisesRegex(ValueError, "unsupported Cargo source")):
                    self.packages(build)

    def test_notices_refuse_a_package_id_that_disagrees_with_its_manifest(self):
        for fragment in ("other-crate@1.2.3", "demo-crate@1.2.4", "1.2.3"):
            with self.subTest(fragment=fragment):
                build = Build(self.scratch())
                build.artifacts[0]["package_id"] = f"{CRATES_IO}#{fragment}"
                with self.assertRaisesRegex(ValueError, "demo-crate has a Cargo package ID that disagrees"):
                    self.packages(build)

    def test_notices_cli_accepts_arm64_musl_and_refuses_gnu(self):
        arm64 = "aarch64-unknown-linux-musl"
        build_output = Build(self.scratch(), arm64).write_output()
        for target, status in ((arm64, 0), ("aarch64-unknown-linux-gnu", 2)):
            with self.subTest(target=target):
                result = subprocess.run(
                    [sys.executable, "-I", PACKAGING / "third-party-notices.py", "--target", target, build_output],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                if status == 0:
                    self.assertIn("demo-crate 1.2.3\n", result.stdout)
                    self.assertIn("musl 1.2.5\n", result.stdout)
                else:
                    self.assertEqual(result.stdout, "")
                    self.assertIn(f"invalid choice: '{target}'", result.stderr)

    def test_notices_list_exactly_what_the_linker_command_for_gran_names(self):
        self.assertEqual(self.packages(Build(self.scratch())), {
            ("LLVM libunwind", "(from Rust 1.97.1)"), ("Rust standard library", "1.97.1"), ("demo-crate", "1.2.3"),
            ("musl", "1.2.5"), ("rustc-demangle", "0.1.27"),
        })

    def test_each_text_appears_once_under_its_number(self):
        build = Build(self.scratch())
        build.add_crate("second", "2.0.0", "demo text\n")
        notices = NOTICES["format_notices"](NOTICES["linked_packages"](build.write_output()))
        self.assertEqual(notices.count("demo text"), 1)
        number = notices.split("demo-crate 1.2.3\n  License: MIT\n  Texts: ")[1].split("\n")[0]
        self.assertIn(f"second 2.0.0\n  License: MIT\n  Texts: {number}\n", notices)
        self.assertIn(f"Text {number}\n{'=' * 72}\n\ndemo text\n", notices)
        self.assertNotIn("\r", notices)

    def test_nested_texts_are_included_and_the_unused_zstd_text_is_not(self):
        build = Build(self.scratch())
        build.add_crate("zstd-sys", "2.1.2", "binding text\n")
        sources = build.scratch / "cargo-home/registry/src/index/zstd-sys-2.1.2/zstd"
        write(sources / "LICENSE", "zstd BSD text\n")
        write(sources / "COPYING", "zstd GPL text\n")
        notices = NOTICES["format_notices"](NOTICES["linked_packages"](build.write_output()))
        self.assertIn("zstd BSD text", notices)
        self.assertNotIn("zstd GPL text", notices)

    def test_inputs_without_a_known_notice_are_refused(self):
        def no_text(build):
            build.add_crate("bare", "1.0.0", None)

        def only_source_files(build):
            build.add_crate("bare", "1.0.0", None)
            sources = build.scratch / "cargo-home/registry/src/index/bare-1.0.0"
            write(sources / "src/license.rs", "fn main() {}\n")
            write(sources / "license.html", "<p>\n")

        def empty_text(build):
            build.add_crate("hollow", "1.0.0", "\r\n \n")

        def empty_unicode_text(build):
            write(build.rustlib.parents[1] / "share/doc/rust/licenses/Unicode-3.0.txt", "\n")

        def unreported_crate(build):
            build.linked.append(build.deps / f"libstranger-{HASH}.rlib")

        def unknown_library_crate(build):
            build.linked.append(build.rustlib / TARGET / f"lib/libstranger-{HASH}.rlib")

        def crate_without_a_hash(build):
            build.linked.append(build.deps / "libstranger.rlib")

        def no_library_crates(build):
            build.linked = [crate for crate in build.linked if not crate.is_relative_to(build.rustlib)]

        def native_library(build):
            build.native.append("-lfuse3")

        def static_library(build):
            build.native.append("/usr/lib/libfuse3.a")

        def other_musl(build):
            write(build.rustlib / TARGET / "lib/self-contained/libc.a", b"musl 1.2.6\0")

        for change, reason in (
            (no_text, "bare: no license text"),
            (only_source_files, "bare: no license text"),
            (empty_text, "hollow: the license text LICENSE is empty"),
            (empty_unicode_text, "Rust standard library: the license text Unicode-3.0.txt is empty"),
            (unreported_crate, "cargo reported no package"),
            (unknown_library_crate, "stranger: found 0 sources"),
            (crate_without_a_hash, "libstranger.rlib: unreadable crate file name"),
            (no_library_crates, "names no crate of the standard library"),
            (native_library, "native library fuse3"),
            (static_library, "libfuse3.a, which has no notice"),
            (other_musl, "is not musl 1.2.5"),
        ):
            with self.subTest(change=change.__name__):
                build = Build(self.scratch())
                change(build)
                with self.assertRaisesRegex(ValueError, reason):
                    self.packages(build)

    def test_an_unknown_target_is_refused(self):
        output = Build(self.scratch()).write_output()
        with self.assertRaisesRegex(ValueError, "unsupported Linux musl target: riscv64gc-unknown-linux-musl"):
            NOTICES["linked_packages"](output, "riscv64gc-unknown-linux-musl")

    def test_an_empty_musl_text_is_refused(self):
        build = Build(self.scratch())
        write(build.scratch / "LICENSE-musl-1.2.5", "\n")
        with (mock.patch.dict(NOTICES["read_native_library"].__globals__, PACKAGING=build.scratch),
              self.assertRaisesRegex(ValueError, "musl: the license text LICENSE-musl-1.2.5 is empty")):
            self.packages(build)

    def test_a_build_that_did_not_link_gran_once_is_refused(self):
        build = Build(self.scratch())
        lines = build.output().splitlines()
        command = next(line for line in lines if f"/gran-{HASH}" in line)
        for count in (0, 2):
            output = write(build.scratch / "build-output",
                           "\n".join([line for line in lines if line != command] + [command] * count))
            with self.subTest(count=count), self.assertRaisesRegex(
                    ValueError, f"found {count} linker commands for gran, expected one, so use the output of one build by"):
                NOTICES["linked_packages"](output)


class StaticClientBuildTest(ScratchTest):
    """Run a packaging script against a shell stand-in for the static build."""

    def build(self, environment=None, gran=None, source=None, script="build-client-archive.sh", prepare=None,
              program=None, host="x86_64-unknown-linux-gnu", scratch=None, target=TARGET,
              server=None, arguments=(), stdout=subprocess.PIPE):
        """Run a real packaging script with stand-ins for cargo and rustc."""
        build = Build(scratch or self.scratch(), target)
        if prepare:
            prepare(build)
        # The program names a registry crate and a standard library crate.
        base = write(build.scratch / "gran-base", program or elf_program())
        gran = gran or ("printf '%s\\n' /cargo/registry/src/index/demo-crate-1.2.3/src/lib.rs "
                        "/rust/deps/rustc-demangle-0.1.27/src/lib.rs")
        write(build.scratch / "cargo-output", build.output())
        server_input = write(build.scratch / "server-base", server or b"")
        # A checker run builds in directories of its own, so the stand-in for
        # cargo points the output at the target directory and checkout it was given.
        cargo = f"""test "$1" = build || exit 0
        test -d "$TMPDIR" || {{ echo "Build temporary directory does not exist: $TMPDIR" >&2; exit 7; }}
        printf %s "$CARGO_ENCODED_RUSTFLAGS" > {shlex.quote(str(build.scratch / "rustflags"))}
        printf '%s ' "$@" >> {shlex.quote(str(build.scratch / "cargo-arguments"))}
        while [ "$1" != --target-dir ]; do shift; done
        target=$2
        mkdir -p "$target/{target}/release"
        {{ cat {shlex.quote(str(base))}; {gran}; }} > "$target/{target}/release/gran"
        chmod 0755 "$target/{target}/release/gran"
        rm -f "$target/{target}/release/granary-server"
        cp {shlex.quote(str(server_input))} "$target/{target}/release/granary-server"
        chmod 0755 "$target/{target}/release/granary-server"
        sed -e "s|{build.scratch}/target/|$target/|g" -e "s|/granary-fixture/|$PWD/|g" \
            {shlex.quote(str(build.scratch / "cargo-output"))}"""
        tools = build.scratch / "bin"
        for name, command in (("cargo", cargo),
                              ("rustc", DEBIAN["rustc_stand_in"](build.sysroot).replace("aarch64-unknown-linux-gnu", host))):
            write(tools / name, f"#!/bin/sh\n{command}\n").chmod(0o755)
        # The stand-in programs hold no Rust code, and SignatureCodeTests covers this script.
        write(tools / "python3", f"""#!/bin/sh
case "$2" in
    packaging/check-signature-code.py)
        printf '%s\\n' "$CARGO_ENCODED_RUSTFLAGS" "$@" > {shlex.quote(str(build.scratch / "signature-code"))}
        exit "${{SIGNATURE_CODE_STATUS:-0}}" ;;
    *) exec {shlex.quote(sys.executable)} "$@" ;;
esac
""").chmod(0o755)
        work = build.scratch / "work"
        work.mkdir(exist_ok=True)
        env = {
            "PATH": f"{tools}:{os.defpath}", "TMPDIR": str(build.scratch), "SOURCE_DATE_EPOCH": str(EPOCH),
            "CARGO_TARGET_DIR": str(build.scratch / "target"), "CARGO_HOME": str(build.scratch / "cargo-home"),
            "RUSTUP_HOME": str(build.scratch / "no-rustup-home"),
        }
        env.update(environment or {})
        result = subprocess.run(["/bin/sh", str((source or PACKAGING.parent) / "packaging" / script), *arguments], cwd=work, env=env,
                                stdout=stdout, stderr=subprocess.PIPE, text=True, timeout=60)
        return build, work / ARCHIVE, result


# Small crates with the names and layers of the real ones, which link in a second.
AWS_LC_RS = """#![no_std]
pub mod ed25519 {
    pub struct EdDSAParameters;
    impl EdDSAParameters {
        #[inline(never)] pub fn verify_sig(&self, key: &[u8]) -> bool { core::hint::black_box(key).len() == 32 }
    }
}
pub mod rsa {
    #[inline(never)] pub fn sign(data: &[u8]) -> u8 { core::hint::black_box(data)[0] ^ 1 }
    #[inline(never)] pub fn sign_with<const SIZE: u8>(data: &[u8]) -> u8 { core::hint::black_box(data)[0] ^ SIZE }
}
pub mod ptr {
    pub struct ManagedPointer;
    impl ManagedPointer {
        #[inline(never)] pub fn sign(&self, data: &[u8]) -> u8 { core::hint::black_box(data)[0] ^ 3 }
        #[inline(always)] pub fn verify(&self, data: &[u8]) -> u8 { aws_lc_0_1_0_EVP_DigestVerify(data[0]) }
    }
    #[unsafe(no_mangle)] #[inline(never)]
    pub extern "C" fn aws_lc_0_1_0_EVP_DigestVerify(data: u8) -> u8 { core::hint::black_box(data) ^ 5 }
}
pub mod ec {
    #[inline(never)] pub fn sign(data: &[u8]) -> u8 { core::hint::black_box(data)[0] ^ 64 }
}
pub mod pqdsa {
    #[inline(never)] pub fn sign(data: &[u8]) -> u8 { core::hint::black_box(data)[0] ^ 96 }
}
pub mod signature {
    pub struct UnparsedPublicKey<'a>(pub &'a [u8]);
    impl UnparsedPublicKey<'_> {
        #[inline(always)] pub fn verify(&self) -> bool { crate::ed25519::EdDSAParameters.verify_sig(self.0) }
    }
    pub struct KeyPair;
    impl KeyPair {
        #[inline(always)] pub fn sign(&self, data: &[u8]) -> u8 { crate::ptr::ManagedPointer.sign(data) }
        #[inline(always)] pub fn verify(&self, data: &[u8]) -> u8 { crate::ptr::ManagedPointer.verify(data) }
    }
}
"""
OBJECT_STORE = """#![no_std]
#[inline(never)] pub fn fetch(data: &[u8]) -> u8 { aws_lc_rs::rsa::sign(core::hint::black_box(data)) ^ 4 }
pub trait Signer { fn sign(&self, data: &[u8]) -> u8; }
pub struct Rsa;
impl Signer for Rsa { fn sign(&self, data: &[u8]) -> u8 { aws_lc_rs::rsa::sign(data) ^ 16 } }
"""
RUSTLS = """#![no_std]
#[inline(never)] pub fn handshake(data: &[u8]) -> u8 {
    let data = core::hint::black_box(data);
    aws_lc_rs::ec::sign(data) ^ aws_lc_rs::pqdsa::sign(data)
}
#[inline(never)] pub fn old_handshake(data: &[u8]) -> u8 {
    let data = core::hint::black_box(data);
    aws_lc_rs::rsa::sign(data) ^ u8::from(aws_lc_rs::ed25519::EdDSAParameters.verify_sig(data))
}
pub trait Key { fn sign(&self, data: &[u8]) -> u8; }
pub struct Boxed<T>(pub T);
impl<T: Key> Key for Boxed<T> { #[inline(never)] fn sign(&self, data: &[u8]) -> u8 { self.0.sign(data) ^ 2 } }
#[inline(never)] pub fn use_key<T: Key>(key: &T, data: &[u8]) -> u8 { key.sign(core::hint::black_box(data)) ^ 6 }
"""
GRAN = """
use std::hint::black_box;
mod card {
    #[inline(never)] pub fn check(key: &[u8]) -> bool { aws_lc_rs::signature::UnparsedPublicKey(key).verify() }
}
mod store {
    #[inline(never)] pub fn load(key: &[u8]) -> u8 { object_store::fetch(std::hint::black_box(key)) ^ 8 }
}
fn main() {
    let key = black_box(b"key".as_slice());
    black_box((card::check(key), store::load(key)));
"""
VERIFY = "<aws_lc_rs::ed25519::EdDSAParameters>::verify_sig"
RSA_SIGN = "aws_lc_rs::rsa::sign"
RSA_SIGN_WITH = "aws_lc_rs::rsa::sign_with"
EC_SIGN = "aws_lc_rs::ec::sign"
DIGEST_VERIFY = "aws_lc_0_1_0_EVP_DigestVerify"
# One function that verifies through the wrapper that leaves only DIGEST_VERIFY.
PIN_VERIFY = "mod pin { #[inline(never)] pub fn verify(key: &[u8]) -> u8 { aws_lc_rs::signature::KeyPair.verify(key) ^ 64 } }"


@unittest.skipUnless(sys.platform == "linux", "check-signature-code.py reads ELF programs linked by GNU ld")
class SignatureCodeTests(ScratchTest):
    """Check programs made from crates that have the names of the real ones."""

    def check(self, calls="", items="", *, program=GRAN, library=OBJECT_STORE, second="{build}", readelf="",
              allowed=(("gran::store::", "object_store", (RSA_SIGN,)),), known=(("gran::card::check", VERIFY),)):
        """Link gran from the template with more calls and items, then check it against the lists.

        With readelf, change the output of that tool with an awk program.
        """
        scratch = self.scratch()
        if readelf:
            write(scratch / "bin/readelf", f"#!/bin/sh\n{shutil.which('readelf')} \"$@\" | awk {shlex.quote(readelf)}\n").chmod(0o755)
        # The linker options must also work with a comma in the path.
        gran = scratch / "release,1/gran"
        gran.parent.mkdir()
        rustc = "rustc --edition 2024 -O -C link-arg=-fuse-ld=bfd -C codegen-units=1 -C symbol-mangling-version=v0 -L ."
        uses = "--extern aws_lc_rs --extern object_store --extern rustls"
        build = f"{rustc} --crate-name gran {uses} -o release,1/gran gran.rs"
        for name, source, command in (
            ("aws_lc_rs", AWS_LC_RS, f"{rustc} --crate-type rlib aws_lc_rs.rs"),
            ("object_store", library, f"{rustc} --crate-type rlib --extern aws_lc_rs object_store.rs"),
            ("rustls", RUSTLS, f"{rustc} --crate-type rlib --extern aws_lc_rs rustls.rs"),
            ("gran", f"{program}{calls}}}\n{items}", build),
        ):
            write(scratch / f"{name}.rs", source)
            result = subprocess.run(shlex.split(command), cwd=scratch, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
        released = gran.read_bytes()
        lists = {"ALLOWED": {"gran": allowed}, "KNOWN": {"gran": dict.fromkeys(known, "#1")}}
        result = subprocess.run(
            [sys.executable, "-I", "-c", """
from ast import literal_eval
from runpy import run_path
import sys
script = run_path(sys.argv[1])
script["main"].__globals__.update(literal_eval(sys.argv[2]))
sys.exit(script["main"](sys.argv[3:]))
""", PACKAGING / "check-signature-code.py", repr(lists), gran, "--", "sh", "-c", second.format(build=build)],
            env={**os.environ, "PATH": f"{scratch / 'bin'}:{os.environ['PATH']}"}, cwd=scratch, capture_output=True, text=True, timeout=60)
        # The released program stays as it was, and nothing else stays beside it.
        self.assertEqual(gran.read_bytes(), released)
        self.assertEqual(list(gran.parent.iterdir()), [gran])
        return result

    def assert_refused(self, result, *problems):
        """Expect a failed check with exactly these lines."""
        self.assertEqual(result.stderr.splitlines(), [f"gran: {problem}" for problem in problems])
        self.assertEqual(result.returncode, 1)

    @staticmethod
    def new_use(caller, function):
        """Return the line for a caller without an entry."""
        return f"{caller} reaches {function}, which GranaryFS code must not use"

    def test_a_program_with_only_listed_callers_passes(self):
        result = self.check()
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, "Signature code in gran: 1 allowed uses, 1 to remove\n")

    def test_an_inlined_wrapper_is_noticed_by_the_function_below_it(self):
        self.assert_refused(self.check(known=()), self.new_use("gran::card::check", VERIFY))

    def test_a_second_caller_of_a_listed_function_is_refused(self):
        result = self.check("black_box(pin::check(key));", "mod pin { #[inline(never)] pub fn check(key: &[u8]) -> bool "
                            "{ !aws_lc_rs::signature::UnparsedPublicKey(key).verify() } }")
        self.assert_refused(result, self.new_use("gran::pin::check", VERIFY))

    def test_a_path_through_only_a_trait_object_is_refused(self):
        # main names only the table of the trait object, which names the function that signs.
        result = self.check("black_box(&object_store::Rsa as &dyn object_store::Signer).sign(key);")
        self.assert_refused(result, self.new_use("gran::main", RSA_SIGN))

    def test_a_new_caller_of_an_allowed_library_is_refused(self):
        result = self.check("black_box(config::open(key));", "mod config { #[inline(never)] "
                            "pub fn open(key: &[u8]) -> u8 { object_store::fetch(key) ^ 32 } }")
        self.assert_refused(result, self.new_use("gran::config::open", RSA_SIGN))

    def test_an_allowed_caller_may_not_go_around_its_library(self):
        result = self.check(program=GRAN.replace("object_store::fetch(", "aws_lc_rs::rsa::sign("))
        self.assert_refused(result, self.new_use("gran::store::load", RSA_SIGN),
                            "nothing matches the allowed caller gran::store::, so remove it from ALLOWED, "
                            "or correct it if a name changed")

    def test_ecdsa_and_ml_dsa_are_allowed_only_through_the_tls_crates(self):
        result = self.check("black_box(rustls::handshake(key));")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        for function in (EC_SIGN, "aws_lc_rs::pqdsa::sign"):
            with self.subTest(function=function):
                result = self.check("black_box((rustls::handshake(key), pin::sign(key)));", "mod pin { #[inline(never)] "
                                    f"pub fn sign(key: &[u8]) -> u8 {{ {function}(key) ^ 32 }} }}")
                self.assert_refused(result, self.new_use("gran::pin::sign", function))

    def test_ed25519_and_rsa_through_the_tls_crates_are_refused(self):
        result = self.check("black_box(rustls::old_handshake(key));")
        self.assert_refused(result, self.new_use("gran::main", VERIFY), self.new_use("gran::main", RSA_SIGN))

    def test_a_granaryfs_type_inside_library_code_is_refused(self):
        # The library calls the first method through a trait object, so no other GranaryFS function is on the path.
        # The second is inlined into a generic function of the library, so its caller counts.
        for call, caller in (("black_box(&rustls::Boxed(pin::Key) as &dyn rustls::Key).sign(key)",
                              "<rustls::Boxed<gran::pin::Key> as rustls::Key>::sign"),
                             ("rustls::use_key(&pin::Key, key)", "gran::main")):
            with self.subTest(call=call):
                result = self.check(f"black_box({call});", """
mod pin {
    pub struct Key;
    impl rustls::Key for Key { #[inline(always)] fn sign(&self, data: &[u8]) -> u8 { aws_lc_rs::ec::sign(data) ^ 32 } }
}
""")
                self.assert_refused(result, self.new_use(caller, EC_SIGN))

    def test_a_projected_type_keeps_its_crate(self):
        name = SIGNATURES["plain_name"]("<<rustls[1a]::A<u8> as core[2b]::ops::Deref>::Target>::method::<<u8 as core[2b]::ops::Add>::Output>")
        self.assertEqual(name, "<<rustls::A as core::ops::Deref>::Target>::method")
        self.assertIn("rustls", SIGNATURES["crates_of"](name))

    def test_the_shared_functions_are_signature_code(self):
        # These are the names in the real programs, with their versions and hashes.
        pointer = "<aws_lc_rs[eb3d]::ptr::ManagedPointer<*mut aws_lc_sys[8b3a]::universal_crypto::evp_pkey_st>>::"
        for symbol in (f"{pointer}sign::<aws_lc_rs[eb3d]::rsa::signature::configure_rsa_pkcs1_pss_padding>",
                       f"{pointer}sign_digest::<<aws_lc_rs[eb3d]::rsa::key::KeyPair>::sign_digest::{{closure#0}}>",
                       f"{pointer}verify::<aws_lc_rs[eb3d]::rsa::signature::configure_rsa_pkcs1_pss_padding>",
                       f"{pointer}verify_digest_sig::<aws_lc_rs[eb3d]::rsa::signature::verify_rsa_digest_signature::{{closure#0}}>",
                       "aws_lc_0_44_0_EVP_DigestSign", "aws_lc_0_44_0_EVP_DigestVerify",
                       "aws_lc_0_44_0_EVP_PKEY_sign", "aws_lc_0_44_0_EVP_PKEY_verify"):
            with self.subTest(symbol=symbol):
                name = SIGNATURES["plain_name"](symbol)
                self.assertTrue(SIGNATURES["SIGNATURE_CODE"].match(name))
                self.assertTrue(SIGNATURES["SHARED_CODE"].match(name))

    def test_inlined_use_of_an_existing_key_is_refused(self):
        # The compiler leaves only the code that all algorithms share, or the C function below it.
        result = self.check("black_box((pin::sign(key), pin::verify(key)));", """
mod pin {
    use aws_lc_rs::signature::KeyPair;
    #[inline(never)] pub fn sign(key: &[u8]) -> u8 { KeyPair.sign(key) ^ 32 }
    #[inline(never)] pub fn verify(key: &[u8]) -> u8 { KeyPair.verify(key) ^ 64 }
}
""")
        self.assert_refused(result, self.new_use("gran::pin::sign", "<aws_lc_rs::ptr::ManagedPointer>::sign"),
                            self.new_use("gran::pin::verify", "aws_lc_0_1_0_EVP_DigestVerify"))

    def test_a_direct_path_counts_beside_one_through_the_library(self):
        # Both signature functions have the same plain name. The one from the library comes last in the program.
        library = f"""{OBJECT_STORE}
#[inline(never)] pub fn put(data: &[u8]) -> u8 {{ aws_lc_rs::rsa::sign_with::<1>(core::hint::black_box(data)) ^ 4 }}
"""
        allowed = (("gran::store::", "object_store", (RSA_SIGN_WITH,)),)
        result = self.check(library=library, allowed=allowed, program=GRAN.replace(
            "object_store::fetch(std::hint::black_box(key))", "(object_store::put(key) ^ aws_lc_rs::rsa::sign_with::<2>(key))"))
        self.assert_refused(result, self.new_use("gran::store::load", RSA_SIGN_WITH),
                            "nothing matches the allowed caller gran::store::, so remove it from ALLOWED, "
                            "or correct it if a name changed")

    def test_a_second_link_without_references_is_refused(self):
        for part, sections in (("code", "'.rela.text*'"), ("data", "'.rela.*data*' --remove-section='.rela.*array'")):
            with self.subTest(part=part):
                result = self.check(second=f"{{build}} && objcopy --remove-section={sections} release,1/gran")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, f"Could not check the signature code: gran has no references from {part}, "
                                 "so link it with a linker that keeps them\n")

    def test_a_reference_that_the_script_cannot_read_is_refused(self):
        result = self.check(readelf='/verify_sig/ { sub(/ R_/, " X_") } 1')
        self.assertEqual(result.returncode, 2)
        self.assertIn("gran has a reference that this script cannot read", result.stderr)

    def test_a_symbol_that_the_script_cannot_read_is_refused(self):
        result = self.check("black_box(pin::verify(key));", PIN_VERIFY,
                            readelf=f'/{DIGEST_VERIFY}$/ {{ sub(/ FUNC /, " <unknown>: 7 ") }} 1')
        self.assertEqual(result.returncode, 2)
        self.assertIn("gran has a symbol that this script cannot read", result.stderr)

    def test_an_indirect_function_with_tags_keeps_its_name(self):
        # readelf prints tags after the visibility, and the last one has a space.
        result = self.check("black_box(pin::verify(key));", PIN_VERIFY, readelf=f"""/{DIGEST_VERIFY}$/ {{
            sub(/ FUNC /, " IFUNC "); sub(/ DEFAULT /, " DEFAULT [VARIANT_PCS] [<other>: 80] ") }} 1""")
        self.assert_refused(result, self.new_use("gran::pin::verify", DIGEST_VERIFY))

    def test_overlapping_sections_are_refused(self):
        # The first section of code gets a size that reaches into the next ones.
        result = self.check(second="{build} && sed -i -E '0,/^( \\.text +0x0*[1-9a-f][0-9a-f]* +0x)[1-9a-f]/s//\\1ffff/' "
                            '"$SIGNATURE_CODE_MAPS/gran.map"')
        self.assertEqual(result.returncode, 2)
        self.assertIn("gran.map has two sections at 0x", result.stderr)

    def test_a_second_path_from_init_is_refused(self):
        # The allowed path names hook. The one from .init has only the place in the section, as a jump table does.
        library = f"""{OBJECT_STORE}
core::arch::global_asm!(".pushsection .text.hook,\\"ax\\"", ".globl hook", "hook: .long {{sign}} - .", "9: .skip 8", ".popsection",
    ".pushsection .init,\\"ax\\"", ".long 9b - .", ".popsection", sign = sym aws_lc_rs::rsa::sign);
unsafe extern "C" {{ fn hook(); }}
#[inline(never)] pub fn put() -> bool {{ core::hint::black_box(hook as *const ()).is_null() }}
"""
        result = self.check(library=library, program=GRAN.replace("object_store::fetch(", "u8::from(object_store::put()) ^ object_store::fetch("))
        self.assert_refused(result, self.new_use("no GranaryFS function", RSA_SIGN))

    def test_a_table_of_functions_counts_and_a_jump_table_does_not(self):
        # An entry holds the distance from the start of its table or from itself. A table of functions names the
        # start of hook, and a jump table names places inside it. By chance, the last entry of the last table would
        # also name the start if it counted from itself. The place 8 is data without a name that points to hook.
        for entries, callers in (("other - table, here - table", ["gran::main"]), ("other - ., here - .", ["gran::main"]),
                                 ("here + 6 - table, 8b - table", ["gran::main"]),
                                 ("here + 6 - table, here + 4 - table", []), ("here + 6 - table, here - .", [])):
            with self.subTest(entries=entries):
                library = f"""{OBJECT_STORE}
core::arch::global_asm!(".pushsection .text.hook,\\"ax\\"", ".globl hook", "hook: here: .long {{sign}} - .", ".skip 8", ".popsection",
    ".pushsection .text.other,\\"ax\\"", "other: .skip 8", ".popsection",
    ".pushsection .data.rel.ro.pointer,\\"aw\\"", ".balign 8", "8: .quad hook", ".popsection",
    ".pushsection .rodata.table,\\"a\\"", ".globl table", "table: .long {entries}", ".popsection", sign = sym aws_lc_rs::rsa::sign);
unsafe extern "C" {{ fn hook(); static table: u8; }}
#[inline(never)] pub fn put() -> bool {{ core::hint::black_box(hook as *const ()).is_null() }}
#[inline(never)] pub fn pick() -> bool {{ core::hint::black_box(&raw const table).is_null() }}
"""
                result = self.check("black_box(object_store::pick());", library=library, program=GRAN.replace(
                    "object_store::fetch(", "u8::from(object_store::put()) ^ object_store::fetch("))
                self.assertEqual(result.stderr.splitlines(), [f"gran: {self.new_use(caller, RSA_SIGN)}" for caller in callers])
                self.assertEqual(result.returncode, int(bool(callers)))

    def test_an_arm64_table_of_functions_counts(self):
        # LLVM writes such a table with this type. The second entry also holds its own place, which is four.
        references = object.__new__(SIGNATURES["References"])
        references.sections = [(0x1000, 0x1004), (0x1010, 0x1014), (0x2000, 0x2008)]
        references.starts, references.named = [0x1000, 0x1010, 0x2000], {0x1000, 0x1010}
        lines = """Relocation section '.rela.rodata' at offset 0x40 contains 2 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
0000000000002000  000000010000013a R_AARCH64_PLT32        0000000000001000 .text + 0
0000000000002004  000000010000013a R_AARCH64_PLT32        0000000000001000 .text + 14

Relocation section '.rela.text' at offset 0x70 contains 1 entry:
0000000000001000  000000010000011b R_AARCH64_CALL26       0000000000001000 .text + 10
"""
        with mock.patch.dict(references.read_references.__globals__, run_tool=lambda *_: lines):
            self.assertEqual(references.read_references(Path("gran")), {0: {2}, 1: {0, 2}})

    def test_a_function_outside_the_known_sections_is_refused(self):
        # The linker's map lists a section without a dot in another form.
        for name, call, item in (
            ("gran::pin::check", "pin::check(key)", 'mod pin { #[unsafe(link_section = "signing")] #[inline(never)] '
             "pub fn check(key: &[u8]) -> bool { !aws_lc_rs::signature::UnparsedPublicKey(key).verify() } }"),
            ("aws_lc_rs::ed25519::verify", "sign as *const ()", """unsafe extern "C" { #[link_name = "_RNvNtCs1_9aws_lc_rs7ed255196verify"] fn sign(); }
std::arch::global_asm!(".pushsection signing,\\"ax\\"", ".globl _RNvNtCs1_9aws_lc_rs7ed255196verify",
    "_RNvNtCs1_9aws_lc_rs7ed255196verify: .skip 8", ".popsection");"""),
        ):
            with self.subTest(name=name):
                result = self.check(f"black_box({call});", item)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, f"Could not check the signature code: the map of gran has no section for {name}\n")

    def test_a_cancelled_check_puts_the_program_back(self):
        # The parent of the build's shell is the check, which starts with this test's action for HUP.
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))
        for name, action, status in (("TERM", signal.SIG_DFL, -signal.SIGINT), ("HUP", signal.SIG_DFL, -signal.SIGINT),
                                     ("HUP", signal.SIG_IGN, 0)):
            with self.subTest(name=name, action=action):
                signal.signal(signal.SIGHUP, action)
                result = self.check(second=f"{{build}} && kill -{name} $PPID && exec sleep 1")
                self.assertEqual(result.returncode, status)

    def test_an_allowed_caller_may_not_reach_other_signature_code(self):
        # The second name only starts like the allowed one.
        for function, call in ((VERIFY, "u8::from(aws_lc_rs::ed25519::EdDSAParameters.verify_sig(data))"),
                               (RSA_SIGN_WITH, "aws_lc_rs::rsa::sign_with::<1>(data)")):
            with self.subTest(function=function):
                library = f"{OBJECT_STORE}\n#[inline(never)] pub fn put(data: &[u8]) -> u8 {{ {call} ^ 4 }}\n"
                result = self.check(library=library, program=GRAN.replace(
                    "object_store::fetch(std::hint::black_box(key))", "(object_store::fetch(key) ^ object_store::put(key))"))
                self.assert_refused(result, self.new_use("gran::store::load", function))

    def test_no_allowed_caller_admits_another_way_to_get_a_key(self):
        for program, rows in SIGNATURES["ALLOWED"].items():
            for caller, crate, _ in rows:
                for function in ("<aws_lc_rs::ed25519::Ed25519KeyPair>::generate", "<aws_lc_rs::rsa::key::KeyPair>::generate",
                                 "<aws_lc_rs::pqdsa::key_pair::PqdsaKeyPair>::from_pkcs8"):
                    with self.subTest(program=program, caller=caller, function=function):
                        problems = SIGNATURES["find_problems"](program, {(caller, function): {crate}}, rows, {})
                        self.assertIn(f"{program}: {self.new_use(caller, function)}", problems)

    def test_shared_code_through_a_tls_crate_does_not_hide_the_allowed_library(self):
        library = f"{OBJECT_STORE}\n#[inline(never)] pub fn put(data: &[u8]) -> u8 {{ aws_lc_rs::ec::sign(data) ^ 4 }}\n"
        result = self.check(library=library, allowed=(("gran::store::", "object_store", (EC_SIGN,)),), program=GRAN.replace(
            "object_store::fetch(std::hint::black_box(key))", "(object_store::put(key) ^ rustls::handshake(key))"))
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_missing_arguments_print_the_usage(self):
        for arguments in ([], ["gran"], ["gran", "--"], ["--", "build"], ["--", "gran", "--", "build"]):
            with self.subTest(arguments=arguments), redirect_stderr(io.StringIO()) as error:
                self.assertEqual(SIGNATURES["main"](arguments), 2)
                self.assertIn("Usage: ", error.getvalue())

    def test_signature_code_without_a_granaryfs_caller_is_refused(self):
        # The C library calls every function of .init_array before main.
        library = f"""{OBJECT_STORE}
extern "C" fn start() {{ core::hint::black_box(aws_lc_rs::ed25519::EdDSAParameters.verify_sig(&[1])); }}
#[used] #[unsafe(link_section = ".init_array")] static START: extern "C" fn() = start;
"""
        # It counts alone and beside the listed caller of the same function.
        alone = GRAN.replace("aws_lc_rs::signature::UnparsedPublicKey(key).verify()", "key.len() == 32")
        for program, known in ((alone, ()), (GRAN, (("gran::card::check", VERIFY),))):
            with self.subTest(known=known):
                self.assert_refused(self.check(library=library, program=program, known=known),
                                    self.new_use("no GranaryFS function", VERIFY))

    def test_every_name_of_one_address_counts(self):
        # The linker may give functions with equal code one address.
        result = self.check("black_box(sums::add(key));", """
mod sums { #[inline(never)] pub fn add(key: &[u8]) -> usize { std::hint::black_box(key).len() } }
std::arch::global_asm!(
    ".globl _RNvNtCs1_4gran3pin5check", ".set _RNvNtCs1_4gran3pin5check, {check}",
    ".globl _RNvNtCs1_9aws_lc_rs7ed255196verify", ".set _RNvNtCs1_9aws_lc_rs7ed255196verify, {add}",
    check = sym card::check, add = sym sums::add);
""")
        self.assert_refused(result, self.new_use("gran::main", "aws_lc_rs::ed25519::verify"),
                            self.new_use("gran::pin::check", VERIFY))

    def test_arm64_mapping_symbols_are_not_names(self):
        # On arm64 the assembler marks the code of each section with a symbol such as $x.
        result = self.check(library=OBJECT_STORE + """
core::arch::global_asm!(".set \\"$x.1\\", {fetch}", fetch = sym fetch);
""")
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_an_entry_without_a_use_is_refused(self):
        listed = ("gran::card::check", VERIFY)
        result = self.check(known=(listed, ("gran::pin::check", VERIFY)),
                            allowed=(("gran::store::", "object_store", (RSA_SIGN,)), ("gran::config::open", "", (VERIFY,))))
        self.assert_refused(result, f"gran::pin::check no longer reaches {VERIFY}, so remove this entry of #1 from KNOWN, "
                            "or correct it if a name changed",
                            "nothing matches the allowed caller gran::config::open, so remove it from ALLOWED, "
                            "or correct it if a name changed")

    def test_an_allowed_caller_need_not_reach_every_function_of_its_entry(self):
        # The compiler can inline one of them on one machine and not on another.
        result = self.check(allowed=(("gran::store::", "object_store", (RSA_SIGN, RSA_SIGN_WITH)),))
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_a_second_link_with_other_code_or_data_is_refused(self):
        changed = 'option_env!("CHANGED").is_some()'
        for part, call in (("code", f"if {changed} {{ black_box(card::check(key)); }}"),
                           ("data", f"static TABLE: u64 = if {changed} {{ 1 }} else {{ 2 }}; black_box(&TABLE);")):
            with self.subTest(part=part):
                result = self.check(call, second="CHANGED=1 {build}")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, "Could not check the signature code: the second link of gran "
                                 "has other code or data than the program\n")


class ArchiveBuildInputTests(StaticClientBuildTest):
    def test_arm64_build_stages_the_native_archive(self):
        """Inspect the archive staging inputs at the GNU tar boundary."""
        def inspect_staging(build):
            """Save the staged payload before the builder cleans up its scratch directory."""
            write(build.scratch / "bin/tar", '#!/bin/sh\n'
                  'for last do :; done\nprintf "%s\\n" "$last"\n'
                  f'cp -R "$2/$last" {shlex.quote(str(build.scratch / "staged"))}\nexit 7\n').chmod(0o755)

        program = elf_program(machine=183)
        build, _, result = self.build(host=ARM_HOST, target=ARM_TARGET, program=program, prepare=inspect_staging)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(result.stdout, f"{ARM_TOP}\n")
        self.assertIn(f"--target {ARM_TARGET} ", (build.scratch / "cargo-arguments").read_text())
        staged = build.scratch / "staged"
        self.assertTrue((staged / "gran").read_bytes().startswith(program))
        notices = NOTICES["format_notices"](NOTICES["linked_packages"](build.write_output(), ARM_TARGET))
        self.assertEqual((staged / "THIRD-PARTY-NOTICES").read_text(), notices)

    def test_unknown_host_is_refused_before_the_archive_build(self):
        """An unrelated Rust host never reaches Cargo or publishes an archive."""
        build, archive, result = self.build(host="riscv64gc-unknown-linux-gnu")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Found riscv64gc-unknown-linux-gnu", result.stderr)
        self.assertFalse((build.scratch / "cargo-arguments").exists())
        self.assertEqual(list(archive.parent.iterdir()), [])

    def test_archive_name_folder_program_and_notices_agree(self):
        """Check both target names and reject internally consistent fixtures with one wrong input."""
        for target, top, machine, label, other in (
            (ARM_TARGET, ARM_TOP, 183, "AArch64", 62),
            (TARGET, TOP, 62, "x86-64", 183),
        ):
            for case in ("match", "program", "folder", "notices", "name"):
                with self.subTest(target=target, case=case):
                    other_target, other_top = (TARGET, TOP) if target == ARM_TARGET else (ARM_TARGET, ARM_TOP)
                    build = Build(self.scratch(), target)
                    notices_build = build if case != "notices" else Build(self.scratch(), other_target)
                    if case == "notices":
                        # Keep the gran artifact path valid and change the target in the linker inputs only.
                        build.linked = notices_build.linked[:3] + build.linked[3:]
                    program = write(build.gran, elf_program(other if case == "program" else machine)
                                    + b"/cargo/registry/src/index/demo-crate-1.2.3/src/lib.rs").read_bytes()
                    output = build.write_output()
                    notices = NOTICES["format_notices"](NOTICES["linked_packages"](notices_build.write_output(),
                                                                                    other_target if case == "notices" else target))
                    archive = build.scratch / f"{other_top if case == 'name' else top}.tar.gz"
                    folder = other_top if case == "folder" else top
                    buffer = io.BytesIO()
                    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as stream:
                        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as packed:
                            entry = tarfile.TarInfo(folder)
                            entry.type, entry.mode, entry.mtime = tarfile.DIRTYPE, 0o755, EPOCH
                            entry.uname = entry.gname = "root"
                            packed.addfile(entry)
                            for name, (mode, source) in sorted(CHECKER["FILES"].items()):
                                data = (PACKAGING.parent / source).read_bytes() if source else (
                                    program if name == "gran" else notices.encode())
                                entry = tarfile.TarInfo(f"{folder}/{name}")
                                entry.mode, entry.mtime, entry.size = mode, EPOCH, len(data)
                                entry.uname = entry.gname = "root"
                                packed.addfile(entry, io.BytesIO(data))
                    archive.write_bytes(buffer.getvalue())
                    write(archive.with_name(f"{archive.name}.sha256"),
                          f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
                    tools = build.scratch / "bin"
                    if readelf := shutil.which("readelf"):
                        tools.mkdir()
                        (tools / "readelf").symlink_to(readelf)
                    else:
                        # Supply readelf's output for the two synthetic ELF fixtures on macOS.
                        write(tools / "readelf", f"""#!{sys.executable}
import sys
from pathlib import Path
data = Path(sys.argv[-1]).read_bytes()
machines = {{bytes.fromhex({elf_program().hex()!r}): 'Advanced Micro Devices X86-64',
            bytes.fromhex({elf_program(machine=183).hex()!r}): 'AArch64'}}
machine = machines[data[:{len(elf_program())}]]
print(f'  Class: ELF64\\n  Type: DYN\\n  Machine: {{machine}}\\n  Entry point address: 0x1000\\n  LOAD fixture')
""").chmod(0o755)
                    result = subprocess.run(
                        [sys.executable, "-I", PACKAGING / "check-client-archive.py", archive, output],
                        env={**os.environ, "PATH": f"{tools}:{os.defpath}", "SOURCE_DATE_EPOCH": str(EPOCH)},
                        capture_output=True, text=True, timeout=30,
                    )
                    if case == "match":
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn({"program": f"gran is not an {label} program",
                                       "folder": f"expected {top}: directory",
                                       "notices": "names no crate of the standard library",
                                       "name": f"archive name must be {top}.tar.gz"}[case], result.stderr)

    def test_archive_builder_and_checker_accept_a_caller_relative_tmpdir(self):
        def stop_at_tar(build):
            """Report tar's temporary directory and archive root before stopping the build."""
            write(build.scratch / "bin/tar", '#!/bin/sh\ncd "$TMPDIR" && pwd -P\n'
                  'for last do :; done\nprintf "%s\\n" "$last"\nexit 7\n').chmod(0o755)

        source = self.scratch()
        shutil.copytree(PACKAGING, source / "packaging", ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("LICENSE-APACHE", "docs/operating-a-mount.md"):
            write(source / name, (PACKAGING.parent / name).read_bytes())
        DEBIAN["commit_all"](source)
        for script, checker in (("build-client-archive.sh", False), ("check-reproducible-client-archive.sh", True)):
            with self.subTest(script=script):
                scratch = self.scratch()
                temp = scratch / "tmp"
                temp.mkdir()
                _, _, result = self.build(source=source, script=script, scratch=scratch,
                                          environment={"TMPDIR": "../tmp"}, prepare=stop_at_tar)
                self.assertEqual(result.returncode, 7, result.stderr)
                self.assertEqual(result.stderr, "")
                temp_dir, folder = result.stdout.splitlines()
                self.assertEqual(folder, TOP)
                if checker:
                    self.assertRegex(temp_dir, rf"^{re.escape(str(temp))}/granary-reproducible\.[^/\n]+/first$")
                else:
                    self.assertEqual(temp_dir, str(temp))
                self.assertFalse(list(temp.glob("granary-reproducible.*")))

    def test_archive_folder_must_agree_with_the_filename(self):
        build = Build(self.scratch())
        write(build.gran, b"/cargo/registry/src/index/demo-crate-1.2.3/src/lib.rs")
        archive = build.scratch / ARCHIVE
        old_top = "granary-client-x86_64-linux"
        with archive.open("wb") as file, gzip.GzipFile("", "w", fileobj=file, mtime=0) as stream, \
                tarfile.open(fileobj=stream, mode="w") as target:
            entry = tarfile.TarInfo(old_top)
            entry.type, entry.mode, entry.mtime = tarfile.DIRTYPE, 0o755, EPOCH
            entry.uname = entry.gname = "root"
            target.addfile(entry)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        write(archive.with_name(f"{ARCHIVE}.sha256"), f"{digest}  {ARCHIVE}\n")
        found = CHECKER["problems"](archive, build.write_output(), EPOCH)
        self.assertTrue(any(f"expected {TOP}: directory" in line for line in found), found)
        other = archive.rename(archive.with_name(ARCHIVE.replace("0.0.1", "0.0.2")))
        self.assertEqual(CHECKER["problems"](other, build.write_output(), EPOCH), [f"archive name must be {ARCHIVE}"])

    def test_archive_checker_keeps_the_archive_and_checksum(self):
        """Exercise archive discovery and publication with a stand-in archive build."""
        scratch = self.scratch()
        source = scratch / "granary"
        for name in ("check-reproducible-client-archive.sh", "reproducible.sh", "build-static-client.sh"):
            write(source / "packaging" / name, (PACKAGING / name).read_bytes())
        payload = write(scratch / "payload", "verified archive payload\n")
        archive = scratch / ARCHIVE
        subprocess.run(["tar", "-czf", archive, "-C", scratch, payload.name], check=True, timeout=30)
        checksum = write(archive.with_name(f"{ARCHIVE}.sha256"),
                         f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {ARCHIVE}\n")
        builder = source / "packaging/build-client-archive.sh"
        build_command = f"cp {shlex.quote(str(archive))} {shlex.quote(str(checksum))} ."
        alternate = ARCHIVE.replace("0.0.1", "0.0.2")
        write(builder, build_command + '\neval "${AFTER_BUILD:-}"\n')
        rename_second = f'case "$PWD" in */second) mv {ARCHIVE} {alternate} ;; esac'
        one_archive = "The first build must write exactly one client archive."
        DEBIAN["commit_all"](source)
        write(builder, "exit 7\n")
        worktrees = ["git", "-C", source, "worktree", "list", "--porcelain"]
        registered = subprocess.check_output(worktrees, timeout=30)
        def hang_up(build):
            """Signal the checker during extraction, when both worktrees exist."""
            write(build.scratch / "bin/tar", '#!/bin/sh\nkill -HUP "$PPID"\n').chmod(0o755)

        def hang_up_in_cleanup(build):
            """Signal the checker while it removes a worktree."""
            write(build.scratch / "bin/git", '#!/bin/sh\n'
                  'case " $* " in *" worktree remove "*) kill -HUP "$PPID" ;; esac\n'
                  f'exec {shlex.quote(shutil.which("git"))} "$@"\n').chmod(0o755)

        # A shell started with HUP ignored cannot install a trap for it.
        self.addCleanup(signal.signal, signal.SIGHUP, signal.signal(signal.SIGHUP, signal.SIG_DFL))
        for arguments, prepare, after_build, status, message in (
            ((), None, "", 0, ""),
            (("--keep", "release files"), None, "", 0, ""),
            ((), hang_up, "", 129, ""),
            ((), hang_up_in_cleanup, "", 0, ""),
            ((), None, rename_second, 1, f"differ ({ARCHIVE} and {alternate})."),
            ((), None, f"mv {ARCHIVE} granary-client-x86_64-linux.tar.gz", 1, one_archive),
            ((), None, f"cp {ARCHIVE} {alternate}", 1, one_archive),
            ((), None, f"mv {ARCHIVE} 'granary-client-1 2-linux-x86_64.tar.gz'", 1, "Unexpected client archive name: "),
        ):
            with self.subTest(arguments=arguments, status=status, after_build=after_build):
                build, _, result = self.build(source=source, script="check-reproducible-client-archive.sh",
                                              arguments=arguments, prepare=prepare,
                                              environment={"AFTER_BUILD": after_build})
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                work = build.scratch / "work"
                self.assertFalse(list(build.scratch.glob("granary-reproducible.*")))
                self.assertEqual(subprocess.check_output(worktrees, timeout=30), registered)
                if arguments:
                    release = work / arguments[-1]
                    self.assertEqual(result.stdout.splitlines()[-1], f"Kept verified files in {release}")
                    self.assertEqual(list(work.iterdir()), [release])
                    self.assertEqual(stat.S_IMODE(release.stat().st_mode), 0o755)
                    self.assertCountEqual(release.iterdir(), [release / archive.name, release / checksum.name])
                    for expected in (archive, checksum):
                        kept = release / expected.name
                        self.assertEqual(kept.read_bytes(), expected.read_bytes())
                        self.assertEqual(stat.S_IMODE(kept.stat().st_mode), 0o644)
                else:
                    self.assertEqual(list(work.iterdir()), [])

        with self.subTest("closed output"):
            reader, writer = os.pipe()
            os.close(reader)
            self.addCleanup(os.close, writer)
            build, _, result = self.build(source=source, script="check-reproducible-client-archive.sh",
                                          arguments=("--keep", "release files"), stdout=writer)
            self.assertEqual(result.returncode, 141, result.stderr)
            self.assertFalse(list(build.scratch.glob("granary-reproducible.*")))
            self.assertEqual(subprocess.check_output(worktrees, timeout=30), registered)
            self.assertEqual(list((build.scratch / "work").iterdir()), [])

        arm_archive = f"{ARM_TOP}.tar.gz"
        arm_checksum = write(scratch / f"{arm_archive}.sha256",
                             f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {arm_archive}\n")
        rename_to_arm = (f"mv {ARCHIVE} {arm_archive}; rm {ARCHIVE}.sha256; "
                         f"cp {shlex.quote(str(arm_checksum))} .")
        for host, after_build, message in (
            (ARM_HOST, rename_to_arm, ""),
            (ARM_HOST, "", "this host needs a linux-aarch64 archive"),
            (ARM_HOST, f"cp {ARCHIVE} {arm_archive}; cp {shlex.quote(str(arm_checksum))} .", one_archive),
            ("x86_64-unknown-linux-gnu", rename_to_arm, "this host needs a linux-x86_64 archive"),
            ("x86_64-unknown-linux-gnu", f"cp {ARCHIVE} {arm_archive}", one_archive),
            (ARM_HOST, f"{rename_to_arm}; cp {arm_archive} extra.tar.gz", one_archive),
        ):
            for arguments in ((), ("--keep", "release")):
                with self.subTest(host=host, after_build=after_build, arguments=arguments):
                    build, _, result = self.build(source=source, script="check-reproducible-client-archive.sh",
                                                  host=host, arguments=arguments,
                                                  environment={"AFTER_BUILD": after_build})
                    release = build.scratch / "work/release"
                    self.assertEqual(result.returncode, int(bool(message)), result.stdout + result.stderr)
                    self.assertIn(message, result.stderr)
                    if arguments and not message:
                        self.assertCountEqual((file.name for file in release.iterdir()),
                                              [arm_archive, f"{arm_archive}.sha256"])
                        self.assertEqual((release / arm_archive).read_bytes(), archive.read_bytes())
                        self.assertEqual((release / arm_checksum.name).read_bytes(), arm_checksum.read_bytes())
                    else:
                        self.assertFalse(release.exists())

    def test_two_checksum_files_must_match(self):
        sha256sum = shutil.which("sha256sum")
        if sha256sum is None:
            self.skipTest("the checker needs sha256sum")
        path = os.pathsep.join((os.defpath, str(Path(sha256sum).parent)))
        source = self.scratch()
        write(source / "packaging/reproducible.sh", (PACKAGING / "reproducible.sh").read_bytes())
        write(source / "packaging/build.sh", "echo same > package\n[ $# -eq 0 ] || \"$@\" > package.sha256\n")
        DEBIAN["commit_all"](source)
        # Without a command, both builds write no checksum file.
        for command, status in ((["echo", "same"], 0), (["pwd"], 1), ([], 1)):
            with self.subTest(command=command):
                script = """set -eu
                . "$1/packaging/reproducible.sh"
                built_file_names() { echo 'package package.sha256'; }
                extract_package() { mkdir "$2"; }
                list_package() { mkdir "$2"; }
                release_names() { printf '%s\n' "$2"; }
                source_dir=$1; shift
                check_two_builds "$source_dir" build.sh "$@" """
                result = subprocess.run(["/bin/sh", "-c", script, "sh", str(source), *command], capture_output=True, text=True,
                                        env={"PATH": path, "HOME": str(source), "TMPDIR": str(self.scratch())}, timeout=60)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual("The second build wrote no package.sha256." in result.stderr, not command, result.stderr)


@unittest.skipUnless(GNU_TOOLS, NEEDS_GNU_TOOLS)
class ClientArchiveTests(StaticClientBuildTest):
    def built(self, **options):
        build, archive, result = self.build(**options)
        self.assertEqual(result.returncode, 0, result.stderr)
        return build, archive

    def test_arm64_archive_and_checksum_are_published(self):
        """Check the final filenames and bytes after the real archive checker runs."""
        _, x86_path = self.built(host=ARM_HOST, target=ARM_TARGET, program=elf_program(machine=183))
        archive = x86_path.with_name(f"{ARM_TOP}.tar.gz")
        checksum = archive.with_name(f"{archive.name}.sha256")
        self.assertCountEqual(archive.parent.iterdir(), [archive, checksum])
        self.assertEqual(checksum.read_text(), f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
        with tarfile.open(archive) as packed:
            self.assertEqual(packed.getnames()[0], ARM_TOP)
            self.assertTrue(packed.extractfile(f"{ARM_TOP}/gran").read().startswith(elf_program(machine=183)))

    def test_archive_holds_exactly_the_client_files(self):
        # A new file is added to this list too.
        expected = [
            (TOP, True, 0o755),
            (f"{TOP}/LICENSE-APACHE", False, 0o644),
            (f"{TOP}/THIRD-PARTY-NOTICES", False, 0o644),
            (f"{TOP}/gran", False, 0o755),
            (f"{TOP}/gran-boot@.service", False, 0o644),
            (f"{TOP}/gran-mount-systemd-219.conf", False, 0o644),
            (f"{TOP}/gran-mount@.service", False, 0o644),
            (f"{TOP}/operating-a-mount.md", False, 0o644),
        ]

        def setgid(build):
            build.scratch.chmod(0o2700)

        # A directory made below a setgid directory inherits the bit.
        for environment, prepare, epoch in (
            ({}, None, EPOCH),
            ({"SOURCE_DATE_EPOCH": "4000000000"}, setgid, 4000000000),
            ({"TAR_OPTIONS": "--mode=0777"}, None, EPOCH),
        ):
            with self.subTest(environment=environment):
                _, archive = self.built(environment=environment, prepare=prepare)
                entries = DEBIAN["tar_entries"](gzip.decompress(archive.read_bytes()))
                self.assertEqual(entries, [(*entry, 0, 0, "root", "root", epoch) for entry in expected])
                subprocess.run(["sha256sum", "--check", "--quiet", f"{ARCHIVE}.sha256"], cwd=archive.parent, check=True,
                               timeout=30)
                self.assertEqual(sorted(path.name for path in archive.parent.iterdir()), [ARCHIVE, f"{ARCHIVE}.sha256"])

    def test_archive_is_named_after_the_built_client(self):
        def newer_client(build):
            build.client_package_id = build.client_package_id.replace("0.0.1-alpha.1", "0.2.0")

        build, _, result = self.build(prepare=newer_client)
        self.assertEqual(result.returncode, 0, result.stderr)
        top = "granary-client-0.2.0-linux-x86_64"
        archive = build.scratch / "work" / f"{top}.tar.gz"
        self.assertCountEqual(archive.parent.iterdir(), [archive, archive.with_name(f"{archive.name}.sha256")])
        with tarfile.open(archive) as packed:
            self.assertEqual(packed.getnames()[0], top)

    def test_archive_is_dated_at_the_commit_without_an_epoch(self):
        commit_time = int(subprocess.check_output(
            ["git", "-C", str(PACKAGING.parent), "log", "-1", "--format=%ct"], text=True, timeout=30))
        _, archive = self.built(environment={"SOURCE_DATE_EPOCH": ""})
        self.assertEqual({entry[-1] for entry in DEBIAN["tar_entries"](gzip.decompress(archive.read_bytes()))},
                         {commit_time})

    def test_gzip_options_of_the_caller_do_not_change_the_archive(self):
        _, first = self.built()
        # gzip takes a level or --rsyncable from GZIP. The script's -9 overrides a level.
        _, second = self.built(environment={"GZIP": "--rsyncable"})
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_rebuild_gives_identical_bytes(self):
        _, first = self.built()
        # Let the clock move on so that any build-time date shows up.
        time.sleep(1.1)
        _, second = self.built()
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_gran_of_an_earlier_build_is_linked_again(self):
        # Cargo prints no linker command for a program that is up to date.
        def earlier_build(build):
            write(build.deps / f"gran-{HASH}", b"")
            write(build.deps / f"libdemo_crate-{HASH}.rlib", b"")

        build, _ = self.built(prepare=earlier_build)
        self.assertEqual([path.name for path in build.deps.iterdir()], [f"libdemo_crate-{HASH}.rlib"])

    def test_cargo_gets_the_static_flag_and_the_ci_packages(self):
        build, _ = self.built()
        flags = (build.scratch / "rustflags").read_text(encoding="utf-8").split("\x1f")
        self.assertEqual(flags[-2:], ["-Ctarget-feature=+crt-static", "--print=link-args"])
        self.assertEqual(len([flag for flag in flags if flag.startswith("--remap-path-prefix=")]), 4, flags)
        arguments = (build.scratch / "cargo-arguments").read_text(encoding="utf-8")
        self.assertIn("-p granary-cli -p granary-client -p granary-server", arguments)
        self.assertIn(f"--locked --release --target {TARGET} ", arguments)
        # The signature check gets both programs and repeats the same build.
        flags, *check = (build.scratch / "signature-code").read_text(encoding="utf-8").splitlines()
        self.assertEqual(flags, (build.scratch / "rustflags").read_text(encoding="utf-8"))
        separator = check.index("--")
        self.assertEqual([Path(path).name for path in check[2:separator]], ["gran", "granary-server"])
        self.assertEqual(check[separator + 1:], ["cargo", *arguments.split()])

    def test_a_failed_signature_check_leaves_no_archive(self):
        _, archive, result = self.build(environment={"SIGNATURE_CODE_STATUS": "1"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(list(archive.parent.iterdir()), [])

    def test_other_hosts_and_caller_flags_are_refused(self):
        for options, reason in (({"host": "riscv64gc-unknown-linux-gnu"}, "Found riscv64gc-unknown-linux-gnu"),
                                ({"environment": {"RUSTFLAGS": "-Ctarget-cpu=native"}}, "Unset RUSTFLAGS")):
            with self.subTest(options=options):
                _, archive, result = self.build(**options)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(reason, result.stderr)
                self.assertEqual(list(archive.parent.iterdir()), [])

    def test_a_failed_check_leaves_no_archive(self):
        gran = "printf '%s\\n' /cargo/registry/src/index/stranger-9.0.0/src/lib.rs"
        _, archive, result = self.build(gran=gran)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("gran contains stranger 9.0.0, which has no notice", result.stderr)
        self.assertEqual(list(archive.parent.iterdir()), [])

    def repack(self, archive, change):
        """Rewrite an archive and its checksum after a change to its list of (entry, bytes)."""
        with tarfile.open(archive, "r:gz") as source:
            members = [(member, source.extractfile(member).read() if member.isfile() else None) for member in source]
        change(members)
        with archive.open("wb") as file, gzip.GzipFile("", "w", fileobj=file, mtime=0) as stream, \
                tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as target:
            for member, data in members:
                target.addfile(member, None if data is None else io.BytesIO(data))
        self.write_checksum(archive)

    def write_checksum(self, archive):
        """Write the checksum file that fits the archive."""
        digest = subprocess.check_output(["sha256sum", ARCHIVE], cwd=archive.parent, timeout=30)
        write(archive.with_name(f"{ARCHIVE}.sha256"), digest)

    def test_checker_refuses_every_difference(self):
        def find(members, name):
            return next(index for index, (member, _) in enumerate(members) if member.name == f"{TOP}/{name}")

        def attribute(name, field, value):
            return lambda members: setattr(members[find(members, name)][0], field, value)

        def content(name):
            def change(members):
                member, data = members[find(members, name)]
                members[find(members, name)] = (member, data[:-1] + b"X")
            return change

        def extra(members):
            member = tarfile.TarInfo(f"{TOP}/granary-server")
            member.mode, member.uname, member.gname, member.mtime = 0o755, "root", "root", EPOCH
            members.append((member, b""))

        def link(members):
            member, _ = members[find(members, "gran")]
            member.type, member.linkname, member.size = tarfile.SYMTYPE, "/bin/true", 0
            members[find(members, "gran")] = (member, None)

        cases = {
            "nothing": (lambda members: None, None),
            "missing": (lambda members: members.pop(find(members, "gran-mount@.service")),
                        "missing or different: expected .*gran-mount@.service"),
            "extra": (extra, "extra or different: found .*granary-server"),
            "repeated": (lambda members: members.append(members[-1]), "wrong order or repeated"),
            "server": (lambda members: setattr(members[find(members, "gran")][0], "name", f"{TOP}/granary-server"),
                       "extra or different: found .*granary-server"),
            "order": (lambda members: members.reverse(), "wrong order or repeated"),
            "mode": (attribute("gran", "mode", 0o775), "gran: file, mode 0775"),
            "owner": (attribute("gran", "uid", 1000), r"\(1000:0\)"),
            "group name": (attribute("gran", "gname", "wheel"), "owner root:wheel"),
            "time": (attribute("gran", "mtime", EPOCH + 1), f"time {EPOCH + 1}"),
            "directory mode": (lambda members: setattr(members[0][0], "mode", 0o700), "directory, mode 0700"),
            "link": (link, "gran: special"),
            "other file type": (attribute("gran", "type", tarfile.CONTTYPE), "gran: special"),
        }
        cases.update({f"bytes of {name}": (content(name), f"{name}: its bytes differ") for name in CHECKER["FILES"]})
        build, archive = self.built()
        good = archive.read_bytes()
        for case, (change, reason) in cases.items():
            with self.subTest(case=case):
                archive.write_bytes(good)
                self.repack(archive, change)
                found = CHECKER["problems"](archive, build.write_output(), EPOCH)
                if reason is None:
                    self.assertEqual(found, [])
                else:
                    self.assertRegex("\n".join(found), reason)

    def test_packed_gran_must_be_a_static_x86_64_program(self):
        for program, reason in (
            (elf_program(interpreter=True), "gran needs a dynamic loader"),
            (elf_program(library=True), "gran needs shared libraries"),
            (elf_program(machine=183), "gran is not an x86-64 program"),
            # A program header count of zero.
            (elf_program()[:56] + bytes(2) + elf_program()[58:], "gran has no program to load"),
            (b"#!/bin/sh\n", "gran is not a readable 64-bit ELF program"),
        ):
            with self.subTest(reason=reason):
                _, archive, result = self.build(program=program)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(reason, result.stderr)
                self.assertEqual(list(archive.parent.iterdir()), [])

    def test_checker_refuses_a_gzip_header_with_a_time(self):
        build, archive = self.built()
        tar = gzip.decompress(archive.read_bytes())
        archive.write_bytes(gzip.compress(tar, mtime=EPOCH))
        self.write_checksum(archive)
        self.assertEqual(CHECKER["problems"](archive, build.write_output(), EPOCH),
                         ["the gzip header stores a name or a time"])

    def test_checker_refuses_an_archive_without_its_last_bytes(self):
        build, archive = self.built()
        # The tar data is complete. Only the end of the gzip data is missing.
        archive.write_bytes(archive.read_bytes()[:-4])
        self.write_checksum(archive)
        self.assertRegex("\n".join(CHECKER["problems"](archive, build.write_output(), EPOCH)), "^the gzip data is damaged: ")

    def test_crate_paths_do_not_run_into_other_bytes(self):
        program = (b"/cargo/registry/src/index.crates.io-0123/zstd-sys-2.1.2+zstd.1.5.7/src/lib.rs\0"
                   b"/cargo/registry/src/\0index/stranger-1.0.0/"
                   b"/rust/deps/gimli-0.32.3 (deleted)/"
                   b"/rust/deps/rustc-demangle-0.1.27/src/lib.rs")
        self.assertEqual(CHECKER["CRATE_PATH"].findall(program), [(b"zstd-sys", b"2.1.2+zstd.1.5.7"), (b"rustc-demangle", b"0.1.27")])

    def test_checker_refuses_a_wrong_checksum(self):
        build, archive = self.built()
        write(archive.with_name(f"{ARCHIVE}.sha256"), f"{'0' * 64}  {ARCHIVE}\n")
        self.assertEqual(CHECKER["problems"](archive, build.write_output(), EPOCH),
                         [f"{ARCHIVE}.sha256 does not match the archive"])

    def test_checker_refuses_notices_of_another_build(self):
        build, archive = self.built()
        build.add_crate("later", "3.0.0", "later text\n")
        self.assertEqual(CHECKER["problems"](archive, build.write_output(), EPOCH),
                         ["THIRD-PARTY-NOTICES: its bytes differ from its source"])

    @unittest.skipIf(shutil.which("strings", path=os.defpath) is None, "the checker needs strings")
    def test_two_builds_must_match_and_name_no_build_path(self):
        crates = "echo /cargo/registry/src/index/demo-crate-1.2.3/src/lib.rs"
        keep_checksum = 'mv -fT -- "$staging/$name.tar.gz.sha256" "$output_dir/$name.tar.gz.sha256"'
        self.assertIn(keep_checksum, (PACKAGING / "build-client-archive.sh").read_text(encoding="utf-8"))
        for case, gran, dropped, status, reason in (
            ("same", crates, None, 0, "are byte-identical"),
            ("different", f"{crates}; date +%N", None, 1, r"differ\."),
            # Both builds name the same path, so only the search can find it.
            ("path", f'{crates}; echo "$CARGO_HOME/file.rs"', None, 1, r"build-machine paths in\s+1 different lines"),
            ("no checksum files", crates, keep_checksum, 1, f"The second build wrote no {ARCHIVE}.sha256."),
        ):
            with self.subTest(case=case):
                scratch = self.scratch()
                source = scratch / "granary"
                for name in ("LICENSE-APACHE", "docs/operating-a-mount.md", "packaging/gran-boot@.service",
                             "packaging/gran-mount@.service", "packaging/gran-mount-systemd-219.conf", "packaging/LICENSE-musl-1.2.5",
                             "packaging/build-client-archive.sh", "packaging/build-static-client.sh",
                             "packaging/check-client-archive.py", "packaging/check-reproducible-client-archive.sh",
                             "packaging/reproducible.sh", "packaging/third-party-notices.py"):
                    write(source / name, (PACKAGING.parent / name).read_bytes())
                if dropped:
                    script = source / "packaging/build-client-archive.sh"
                    script.write_text(script.read_text(encoding="utf-8").replace(dropped, ":"), encoding="utf-8")
                DEBIAN["commit_all"](source)
                _, _, result = self.build(gran=gran, source=source, scratch=scratch,
                                          script="check-reproducible-client-archive.sh")
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertRegex(result.stdout + result.stderr, reason)

if __name__ == "__main__":
    unittest.main()
