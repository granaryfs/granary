#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Build real client and server packages with nFPM and a stand-in for the Rust build."""

from configparser import ConfigParser
from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import io
from itertools import product
import json
import os
from pathlib import Path
import platform
from runpy import run_path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

PACKAGING = Path(__file__).resolve().parent
ARCHIVE = run_path(str(PACKAGING / "test-client-archive.py"))
EPOCH = ARCHIVE["EPOCH"]
write = ARCHIVE["write"]
DEB = "granary-client.deb"
RPM = "granary-client.rpm"
EL7 = "granary-client-rhel7.rpm"
CLIENT_SBOM = "granary-client.cdx.json"
SERVER_SBOM = "granary-server.cdx.json"
DOCS = "usr/share/doc/granary-client"
UNITS = "usr/lib/systemd/system"
DROPIN = f"{UNITS}/gran-mount@.service.d"
MOUNT_HELPER = "usr/sbin/mount.gran"
SHADOWING_PATHS = (
    "/usr/local/bin/gran", "/etc/systemd/system/gran-mount@.service", "/etc/systemd/system/gran-boot@.service",
    "/etc/systemd/system/gran-mount@.service.d/10-systemd-219.conf",
)
ENABLED_INSTANCE = "/etc/systemd/system/multi-user.target.wants/gran-mount@tools.service"
VERSIONS = (
    "0.0.1~trial.1", "0.1.0~alpha.1", "0.1.0~alpha.2", "0.1.0~alpha.10",
    "0.1.0~beta.1", "0.1.0~rc.1", "0.1.0",
)
DEB_CONFIGURE_ARGS = ("configure", "configure 0.1.0~alpha.1-1")
DEB_OTHER_POSTINST_ARGS = ("triggered", "abort-upgrade 1.2.4-1", "abort-remove", "abort-deconfigure")
DEB_POSTRM_ARGS = ("upgrade 1.2.4-1", "remove", "purge", "failed-upgrade 0.1.0~alpha.1-1",
                   "abort-install", "abort-install 0.1.0~alpha.1-1",
                   "abort-upgrade 0.1.0~alpha.1-1", "disappear granary 1.2.4-1")
PROGRAM = b"""#!/bin/sh
case "$*" in
    --version) echo 'gran 1.2.3-trial.2' ;;
    'completion bash') echo 'bash completion for gran' ;;
    'completion zsh') echo 'zsh completion for gran' ;;
    'completion fish') echo 'fish completion for gran' ;;
    *) exit 2 ;;
esac
# /cargo/registry/src/index/demo-crate-1.2.3/src/lib.rs
# /rust/deps/rustc-demangle-0.1.27/src/lib.rs
"""


def read_member(package, member):
    """Read a named ar member, preserving the compressed tar bytes."""
    return subprocess.check_output(["ar", "p", package, member], timeout=30)


def read_rpm(package, *arguments):
    """Query the RPM without using the host package database."""
    return subprocess.check_output(
        ["rpm", "--dbpath", package.parent / ".rpmdb", "-qp", *arguments, package],
        text=True, timeout=30, env={**os.environ, "LC_ALL": "C"},
    )


def snapshot_tree(root):
    """Record every entry's kind, mode, ownership and contents without following symlinks."""
    entries = {}
    pending = [root]
    while pending:
        path = pending.pop()
        info = path.lstat()
        kind = stat.S_IFMT(info.st_mode)
        content = None
        if kind == stat.S_IFDIR:
            pending.extend(path.iterdir())
        elif kind == stat.S_IFLNK:
            content = os.readlink(path)
        elif kind == stat.S_IFREG:
            content = path.read_bytes()
        entries[str(path.relative_to(root))] = (kind, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, content)
    return entries


def package_contents(description):
    """Read the fields used by the tests from the package description's contents list."""
    _, contents = description.read_text().split("\ncontents:\n", 1)
    for entry in contents.split("  - ")[1:]:
        fields = dict(re.findall(r"^ *(src|dst|type|packager): (\S+)$", entry, re.MULTILINE))
        yield fields["dst"], fields


class PackageNoticeTests(ARCHIVE["ScratchTest"]):
    def test_notices_keep_their_bytes_for_both_binaries_and_targets(self):
        # SHA-256 of the complete notices for the fixture below, with equal and with different texts of one crate.
        for binary, identical, different in (
            ("gran", "2b799d40da5349e947f70b5ee89f87f5f84f8b2754ecb4a179cb748322a54f2a",
             "b1878b096b634076c9d45620661333548729cdbc9595add00f3900ccfd91596f"),
            ("granary-server", "15bd39a7e749ed3f17c8cac9f1042fb50d96e00e3c29525a26b6fb3e4c734730",
             "243fd2c65f3b8f17fda7d9ca0c55b5ae20f379d24d995d3af7aa94dbcb48341a"),
        ):
            for processor in ("x86_64", "aarch64"):
                for text, expected in (("demangle text\n", identical), ("registry demangle text\n", different)):
                    with self.subTest(binary=binary, processor=processor, text=text):
                        target = f"{processor}-unknown-linux-musl"
                        build = ARCHIVE["Build"](self.scratch(), target)
                        build.add_crate("rustc-demangle", "0.1.27", text)
                        result = subprocess.run(
                            [sys.executable, "-I", PACKAGING / "third-party-notices.py",
                             "--target", target, "--binary", binary, build.write_output()],
                            capture_output=True, timeout=30, check=True,
                        )
                        self.assertEqual(hashlib.sha256(result.stdout).hexdigest(), expected)


class PackageVersionTests(ARCHIVE["ScratchTest"]):
    def test_server_version_usage_requires_two_arguments(self):
        script = PACKAGING / "server-package-version.py"
        for arguments in ((), ("granary-server",), ("granary-server", "build-output", "extra")):
            with self.subTest(arguments=arguments):
                result = subprocess.run([sys.executable, "-I", script, *arguments],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
                self.assertEqual(result.stderr,
                                 "Usage: python3 -I server-package-version.py EXECUTABLE BUILD_OUTPUT\n")

    def test_server_version_comes_from_the_exact_executable(self):
        main = run_path(str(PACKAGING / "server-package-version.py"))["main"]
        build = ARCHIVE["Build"](self.scratch())
        build.server_package_id = "path+file:///granary/crates/granary-server#2.3.4"
        build_output = build.write_output()
        for executable, status, printed, diagnostic in (
            (str(build.server), 0, "2.3.4\n", ""),
            ("/other/granary-server", 1, "", "expected one compiler artifact for /other/granary-server, found 0"),
        ):
            with (self.subTest(executable=executable), redirect_stdout(io.StringIO()) as output,
                  redirect_stderr(io.StringIO()) as errors):
                self.assertEqual(main(executable, build_output), status)
                self.assertEqual(output.getvalue(), printed)
                self.assertIn(diagnostic, errors.getvalue())

    @unittest.skipUnless(shutil.which("dpkg"), "dpkg unavailable for Debian version comparisons")
    def test_dpkg_version_order(self):
        for older, newer in (*zip(VERSIONS, VERSIONS[1:]),
                             ("0.0.1~trial.1", "0.1.0~"), ("0.0.1", "0.1.0~"),
                             ("0.1.0~", "0.1.0~alpha.1")):
            with self.subTest(older=older, newer=newer):
                subprocess.run(["dpkg", "--compare-versions", older, "lt", newer], check=True, timeout=10)

    @unittest.skipUnless(shutil.which("rpm"), "rpm unavailable for RPM version comparisons")
    def test_rpm_version_order(self):
        for older, newer in (*zip(VERSIONS, VERSIONS[1:]), ("0.el7", "1")):
            with self.subTest(older=older, newer=newer):
                lua = f'%{{lua:print(rpm.vercmp("{older}", "{newer}"))}}'
                order = subprocess.check_output(["rpm", "--eval", lua], text=True, timeout=10)
                self.assertEqual(order.strip(), "-1")


class PackageGuideTests(unittest.TestCase):
    def test_guide_matches_package_and_archive_paths(self):
        """Check the client guide's package and archive instructions."""
        guide = (PACKAGING.parent / "docs/operating-a-mount.md").read_text()
        package_guide = guide.split("## Install the static client archive", 1)[0]
        self.assertIn(f"`/{MOUNT_HELPER}`", package_guide)
        self.assertIn("`/sbin/mount.gran` is the same file", package_guide)
        self.assertIn(f"`/{DOCS}/operating-a-mount.md`", package_guide)
        for label, target in (("build instructions", "packaging/README.md#build-the-client-and-server-packages"),
                              ("server guide", "docs/operating-the-server.md#install-the-server-package")):
            with self.subTest(link=label):
                link, = re.findall(rf"\[{label}\]\(([^)]+)\)", package_guide)
                self.assertEqual(link, f"https://github.com/granaryfs/granary/blob/main/{target}")
        removal = guide.split("### Remove\n", 1)[1].split("\n##", 1)[0]
        self.assertIn("sudo rm /usr/share/doc/granary/operating-a-mount.md "
                      "/usr/share/doc/granary/LICENSE-APACHE /usr/share/doc/granary/THIRD-PARTY-NOTICES", removal)
        self.assertIn("sudo rmdir /usr/share/doc/granary\n", removal)

    def test_installed_guide_links_resolve(self):
        """Check every link's target, and that the install sections link only to what the package holds."""
        repository = PACKAGING.parent
        online = "https://github.com/granaryfs/granary/blob/main/"
        for description in (PACKAGING / "granary-client.yaml", PACKAGING / "granary-server.yaml"):
            guides = {Path(dst): repository / "docs" / Path(fields["src"]).name
                      for dst, fields in package_contents(description) if dst.endswith(".md")}
            self.assertTrue(guides, description.name)
            for installed, guide in guides.items():
                markdown = guide.read_text()
                install = "".join(re.findall(r"^## Install the (?:client|server) package\n.*?(?=^## |\Z)", markdown,
                                             re.MULTILINE | re.DOTALL))
                self.assertEqual(bool(install), guide.name != "operating-the-authority-lifecycle.md")
                links = re.findall(r"\]\(([^)\s]+)\)|^\[([^\]\n]+)\]:[ \t]+(\S+)", markdown, re.MULTILINE)
                for inline, label, reference in links:
                    link = inline or reference
                    path, _, anchor = link.partition("#")
                    with self.subTest(guide=guide.name, link=link):
                        if path.startswith(online):
                            target = repository / path.removeprefix(online)
                        elif "://" in path or path.startswith("mailto:"):
                            continue
                        elif path:
                            target = guides.get(installed.parent / path)
                            if target is None:
                                use = rf"(?i)\[{re.escape(label)}\]" if label else rf"\]\({re.escape(link)}\)"
                                self.assertNotRegex(install, use,
                                                    "link target is missing from the package")
                                target = guide.parent / path
                        else:
                            target = guide
                        self.assertTrue(target.is_file(), target)
                        if anchor and target.suffix == ".md":
                            text = target.read_text()
                            headings = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
                            anchors = {re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")
                                       for heading in headings}
                            anchors.update(re.findall(r'<a id="([^"]+)">', text))
                            self.assertIn(anchor, anchors)


class BootCheckPreflightTests(ARCHIVE["ScratchTest"]):
    def test_supplied_package_refuses_existing_payload_paths(self):
        """Run the preflight alone, with a dangling link at each package path."""
        root = self.scratch()
        script = (PACKAGING.parent / "scripts/boot-check.sh").read_text()
        preflight, marker, _ = script.partition("\n# shellcheck source=unit-lint.sh")
        self.assertTrue(marker)
        # Expand the unit globs inside the scratch root too.
        preflight = preflight.replace("/{usr/lib,lib,etc,run}/", '"$FIXTURE_ROOT"/{usr/lib,lib,etc,run}/')
        fixture = write(root / "fixture", """id() { echo 0; }
readlink() { printf '%s\\n' "$3"; }
dpkg-deb() { echo granary-client; }
rpm() { echo granary-client; }
command() { return 0; }
function [ {
    case "$1" in
        -d|-x) return 0 ;;
        -e|-L) case "$2" in "$FIXTURE_ROOT"/*) ;; *) set -- "$1" "$FIXTURE_ROOT$2" ']' ;; esac ;;
    esac
    builtin [ "$@"
}
""")
        contents = list(package_contents(PACKAGING / "granary-client.yaml"))
        self.assertTrue(contents)
        self.assertLessEqual({fields.get("packager") for _, fields in contents}, {None, "deb", "rpm"})
        for suffix in ("deb", "rpm"):
            package = write(root / f"granary-client.{suffix}", "")
            paths = {path for path, fields in contents if fields.get("packager", suffix) == suffix}
            paths.add(f"/{DOCS}")
            if suffix == "rpm":
                # The RHEL 7 tree shares the systemd directory with other packages.
                self.assertIn((f"/{UNITS}", "${GRANARY_PACKAGE_STAGE}/legacy"),
                              {(path, fields.get("src")) for path, fields in contents
                               if fields.get("type") == "tree" and fields.get("packager") == "rpm"})
                paths.remove(f"/{UNITS}")
                paths.add(f"/{DROPIN}/10-systemd-219.conf")
            for path in ("", *sorted(paths)):
                with self.subTest(suffix=suffix, path=path):
                    fixture_root = self.scratch()
                    if path:
                        link = fixture_root / path.lstrip("/")
                        link.parent.mkdir(parents=True, exist_ok=True)
                        link.symlink_to(fixture_root / "missing")
                    result = subprocess.run(
                        ["/bin/bash", "-c", preflight + "\nexit 0", "boot-check.sh", "gran", "granary-server", package],
                        env={**os.environ, "BASH_ENV": str(fixture), "FIXTURE_ROOT": str(fixture_root)},
                        capture_output=True, text=True, timeout=10,
                    )
                    checked = path
                    for parent in (f"/{DOCS}", f"/{DROPIN}"):
                        if path.startswith(parent + "/"):
                            checked = parent
                    expected = (2, f"boot-check: {checked} is there already\n") if path else (0, "")
                    self.assertEqual((result.returncode, result.stderr.replace(str(fixture_root), "")), expected)


class PackageBuildTest(ARCHIVE["StaticClientBuildTest"]):
    nfpm_environment = {"GRANARY_NFPM_OFFLINE": "1"}

    def build_packages(self, processor="x86_64", *, scratch=None, source=None, script="build-client-packages.sh",
                       prepare=None, program=PROGRAM, headers="  LOAD fixture", environment=None,
                       elf_type="DYN",
                       arguments=(), server=None):
        """Run the packaging command with a stand-in for the compiler and its ELF output."""
        machine = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}[processor]
        target = f"{processor}-unknown-linux-musl"
        if source is None and not script.startswith("check-"):
            source = self.scratch()
            self.copy_package_inputs(source)

        def prepare_build(build):
            """Supply ELF evidence and Cargo artifacts that the real SBOM writer can read."""
            # Version and completions come from a script, so supply readelf's evidence separately.
            write(build.scratch / "bin/readelf", "#!/bin/sh\nprintf '%s\\n' "
                  f"'  Class: ELF64' '  Machine: {machine}' '  Type: {elf_type}' "
                  f"'  Entry point address: 0x1000' {shlex.quote(headers)}\n").chmod(0o755)
            if prepare:
                prepare(build)
            client_version = "1.2.3" if b"'gran 1.2.3'" in program else "1.2.3-trial.2"
            server_version = build.server_package_id.rpartition("#")[2]
            for binary, crate, version in (("client", "granary-cli", client_version),
                                           ("server", "granary-server", server_version)):
                # The Cargo stand-in replaces this prefix with the build's checkout.
                directory = f"/granary-fixture/crates/{crate}/{version}"
                setattr(build, f"{binary}_package_id", f"path+file://{directory}#{version}")
                setattr(build, f"{binary}_manifest", f"{directory}/Cargo.toml")
            build.add_musl_linker_inputs(target)

        return self.build(environment={**self.nfpm_environment, **(environment or {})}, program=program,
                          gran=":", source=source, scratch=scratch, script=script, prepare=prepare_build,
                          host=f"{processor}-unknown-linux-gnu", target=target,
                          arguments=arguments, server=server)

    def copy_package_inputs(self, source):
        """Copy package source files into a scratch tree that tests can change."""
        for path in (*PACKAGING.glob("*.*"), PACKAGING / "client-postinst", PACKAGING / "systemd-postrm",
                     PACKAGING / "server-postinst", PACKAGING / "server-copyright",
                     PACKAGING.parent / "LICENSE-AGPL", PACKAGING.parent / "docs/operating-the-server.md",
                     PACKAGING.parent / "docs/operating-the-authority-lifecycle.md",
                     PACKAGING / "client-copyright", PACKAGING.parent / "LICENSE-APACHE",
                     PACKAGING.parent / "docs/operating-a-mount.md"):
            if path.is_file():
                write(source / path.relative_to(PACKAGING.parent), path.read_bytes())
        shutil.copytree(PACKAGING / "cyclonedx", source / "packaging/cyclonedx")
        for crate, license_id, versions in (
            ("granary-cli", "Apache-2.0", ("1.2.3-trial.2", "1.2.3")),
            ("granary-server", "AGPL-3.0-or-later", ("2.3.4-beta.1", "2.3.4", "1.2.3-trial.2")),
        ):
            for version in versions:
                write(source / f"crates/{crate}/{version}/Cargo.toml",
                      f'[package]\nname = "{crate}"\nversion = "{version}"\nlicense = "{license_id}"\n')
        write(source / "Cargo.lock", "\n".join(
            f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{ARCHIVE["CRATES_IO"]}"\n'
            f'checksum = "{index:064x}"\n'
            for index, (name, version) in enumerate((("demo-crate", "1.2.3"), ("unused", "4.0.0")), start=1)
        ))


class PackageArtifactTest(PackageBuildTest):
    @classmethod
    def setUpClass(cls):
        """Use a supplied pinned tool or fetch its release archive once for this suite."""
        keys = ("GRANARY_NFPM_ARCHIVE", "GRANARY_NFPM_BINARY", "GRANARY_NFPM_OFFLINE")
        cls.nfpm_environment = {key: os.environ[key] for key in keys if os.environ.get(key)}
        for key in keys[:2]:
            if key in cls.nfpm_environment:
                cls.nfpm_environment[key] = str(Path(cls.nfpm_environment[key]).absolute())
        if not any(key in cls.nfpm_environment for key in keys[:2]):
            cache = tempfile.TemporaryDirectory()
            cls.addClassCleanup(cache.cleanup)
            subprocess.run(["sh", PACKAGING / "nfpm.sh", "--version"], check=True, timeout=150,
                           env={**os.environ, "CARGO_TARGET_DIR": cache.name})
            archive, = (Path(cache.name) / "nfpm").glob("nfpm_*.tar.gz")
            cls.nfpm_environment["GRANARY_NFPM_ARCHIVE"] = str(archive)

    def install_query_tools(self, build):
        """Supply the tools needed by the two-build checker's isolated path."""
        for tool in ("sha256sum", "bsdtar"):
            path = shutil.which(tool)
            self.assertIsNotNone(path, f"{tool} is required")
            (build.scratch / "bin" / tool).symlink_to(path)
        rpm = shutil.which("rpm")
        self.assertIsNotNone(rpm, "rpm is required")
        # Model an RPM database that records its absolute path on each query.
        write(build.scratch / "bin/rpm", '#!/bin/sh\ntest "$1" = --dbpath || exit 2\n'
              'mkdir -p "$2"\nprintf "%s\\n" "$2" > "$2/path"\n'
              f'exec {shlex.quote(rpm)} "$@"\n').chmod(0o755)

    def read_deb_control(self, package, epoch=EPOCH):
        """Return Debian's control fields and the two shipped maintainer scripts."""
        with tarfile.open(fileobj=io.BytesIO(read_member(package, "control.tar.gz"))) as control:
            entries = control.getmembers()
            self.assertCountEqual([entry.name for entry in entries],
                                  ["./control", "./md5sums", "./postinst", "./postrm"])
            for entry in entries:
                mode = 0o755 if entry.name in ("./postinst", "./postrm") else 0o644
                self.assertEqual((entry.mode, entry.uid, entry.gid, entry.uname, entry.gname, entry.mtime),
                                 (mode, 0, 0, "", "", epoch))
            return tuple(control.extractfile(f"./{name}").read().decode() for name in ("control", "postinst", "postrm"))


class ClientPackageTests(PackageArtifactTest):
    def built_packages(self, processor="x86_64"):
        """Return the toolchain fixture and directory of a successful package build."""
        build, archive, result = self.build_packages(processor)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        names = {DEB, RPM, CLIENT_SBOM}
        if processor == "x86_64":
            names.add(EL7)
        self.assertEqual({path.name for path in archive.parent.iterdir()}, names)
        calls = (build.scratch / "cargo-arguments").read_text().split()
        self.assertEqual(calls.count("build"), 1)
        self.assertEqual(calls[calls.index("--target") + 1], f"{processor}-unknown-linux-musl")
        flags = (build.scratch / "rustflags").read_text().split("\x1f")
        self.assertIn("-Ctarget-feature=+crt-static", flags)
        return build, archive.parent

    def check_payload(self, package, notices):
        """Compare every installed path, its metadata, and every payload file with its source."""
        files = {
            "usr/bin/gran": (0o755, PROGRAM),
            f"{UNITS}/gran-boot@.service": (0o644, (PACKAGING / "gran-boot@.service").read_bytes()),
            f"{UNITS}/gran-mount@.service": (
                0o644, (PACKAGING / "gran-mount@.service").read_bytes()
                .replace(b"/usr/local/bin", b"/usr/bin")
                .replace(b"/usr/share/doc/granary/", b"/usr/share/doc/granary-client/")),
            f"{DOCS}/operating-a-mount.md": (0o644, (PACKAGING.parent / "docs/operating-a-mount.md").read_bytes()),
            f"{DOCS}/LICENSE-APACHE": (0o644, (PACKAGING.parent / "LICENSE-APACHE").read_bytes()),
            f"{DOCS}/THIRD-PARTY-NOTICES": (0o644, notices),
            "usr/share/bash-completion/completions/gran": (0o644, b"bash completion for gran\n"),
            "usr/share/fish/vendor_completions.d/gran.fish": (0o644, b"fish completion for gran\n"),
        }
        if package.name == DEB:
            files["usr/share/zsh/vendor-completions/_gran"] = (0o644, b"zsh completion for gran\n")
            files[f"{DOCS}/copyright"] = (0o644, (PACKAGING / "client-copyright").read_bytes())
            directories = {str(parent) for name in (*files, MOUNT_HELPER)
                           for parent in Path(name).parents if parent != Path(".")}
            data = read_member(package, "data.tar.gz")
        else:
            files["usr/share/zsh/site-functions/_gran"] = (0o644, b"zsh completion for gran\n")
            directories = {DOCS}
            if package.name == EL7:
                directories.add(DROPIN)
                files[f"{DROPIN}/10-systemd-219.conf"] = (0o644, (PACKAGING / "gran-mount-systemd-219.conf").read_bytes())
            data = subprocess.check_output(["bsdtar", "-cf", "-", f"@{package}"], timeout=30)

        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            entries = archive.getmembers()
            names = [entry.name.removeprefix("./") for entry in entries]
            self.assertCountEqual(names, [*files, *directories, MOUNT_HELPER])
            for entry, name in zip(entries, names):
                with self.subTest(package=package.name, path=name):
                    self.assertEqual((entry.uid, entry.gid, entry.mtime), (0, 0, EPOCH))
                    if package.name == DEB:
                        self.assertEqual((entry.uname, entry.gname), ("root", "root"))
                    if name in directories:
                        self.assertTrue(entry.isdir())
                        self.assertEqual(entry.mode, 0o755)
                    elif name == MOUNT_HELPER:
                        self.assertTrue(entry.issym())
                        # nFPM's RPM writer stores only the symlink type bits.
                        self.assertEqual((entry.mode, entry.linkname),
                                         (0o777 if package.name == DEB else 0, "/usr/bin/gran"))
                    else:
                        mode, expected = files[name]
                        self.assertTrue(entry.isfile())
                        self.assertEqual(entry.mode, mode)
                        self.assertEqual(archive.extractfile(entry).read(), expected)

        if package.suffix == ".rpm":
            rows = read_rpm(package, "--qf", "[%{FILENAMES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\n]").splitlines()
            self.assertCountEqual(rows, [f"/{name}\troot\troot" for name in names])

    def test_native_package_payloads_and_metadata(self):
        for processor, deb_arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
            with self.subTest(processor=processor):
                build, output = self.built_packages(processor)
                writer = ARCHIVE["NOTICES"]
                notices = writer["format_notices"](
                    writer["linked_packages"](build.write_output(), f"{processor}-unknown-linux-musl")).encode()
                for package in sorted(path for path in output.iterdir() if path.name != CLIENT_SBOM):
                    with self.subTest(package=package.name):
                        self.check_payload(package, notices)
                deb = output / DEB
                self.assertEqual(ARCHIVE["DEBIAN"]["ar_member_dates"](deb), [EPOCH] * 3)
                control, _, _ = self.read_deb_control(deb)
                fields = dict(line.split(": ", 1) for line in control.splitlines() if line and not line[0].isspace())
                for key, value in {"Package": "granary-client", "Version": "1.2.3~trial.2-1",
                                   "Architecture": deb_arch, "Recommends": "fuse3",
                                   "Breaks": "granary (<< 0.1.0~)", "Replaces": "granary (<< 0.1.0~)"}.items():
                    with self.subTest(field=key):
                        self.assertEqual(fields.get(key), value)
                self.assertNotIn("Depends", fields)
                self.assertNotIn("Pre-Depends", fields)

                for name, release, conflict in ((RPM, "1", "systemd < 235\n"), (EL7, "0.el7", "")):
                    package = output / name
                    if name == EL7 and processor == "aarch64":
                        continue
                    with self.subTest(package=name, field="header"):
                        self.assertEqual(
                            read_rpm(package, "--qf",
                                     "%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{BUILDTIME} %{BUILDHOST} %{PAYLOADCOMPRESSOR}\n"),
                            f"granary-client 1.2.3~trial.2 {release} {processor} {EPOCH} localhost gzip\n")
                    self.assertEqual(read_rpm(package, "--qf", "[%{RECOMMENDNAME}\n]"),
                                     "" if name == EL7 else "fuse3\n")
                    self.assertEqual(read_rpm(package, "--obsoletes"), "")
                    with self.subTest(package=name, field="conflicts"):
                        self.assertEqual(read_rpm(package, "--conflicts"), conflict)
                    requirements = read_rpm(package, "--requires").splitlines()
                    self.assertTrue(all(line.startswith("rpmlib(") or line == "/bin/sh" for line in requirements),
                                    requirements)

    def test_two_builds_are_identical_and_name_no_builder_directory(self):
        first, first_output = self.built_packages()
        time.sleep(1.1)
        second, second_output = self.built_packages()
        for name in (DEB, RPM, EL7):
            with self.subTest(package=name):
                a, b = first_output / name, second_output / name
                self.assertEqual(a.read_bytes(), b.read_bytes())
                if name == DEB:
                    unpacked = b"".join(gzip.decompress(read_member(a, member))
                                        for member in ("control.tar.gz", "data.tar.gz"))
                else:
                    unpacked = subprocess.check_output(["bsdtar", "-cf", "-", f"@{a}"], timeout=30)
                    unpacked += read_rpm(a, "--scripts").encode()
                for directory in (first.scratch, second.scratch, PACKAGING.parent):
                    self.assertNotIn(os.fsencode(directory), unpacked)

    def test_two_build_checker_refuses_a_path_in_the_rhel7_package_only(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        builder = source / "packaging/build-packages.sh"
        original = builder.read_text()
        needle = '        run_nfpm granary-client rpm granary-client-rhel7.rpm'
        self.assertIn(needle, original)
        builder.write_text(original.replace(
            needle, '        printf "%s\\n" "$CARGO_HOME" >> "$dropin_dir/10-systemd-219.conf"\n'
            '        touch -r "$dropin_dir" "$dropin_dir/10-systemd-219.conf"\n' + needle))
        ARCHIVE["DEBIAN"]["commit_all"](source)


        _, _, result = self.build_packages(source=source, script="check-reproducible-client-packages.sh",
                                          prepare=self.install_query_tools)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertRegex(result.stderr, r"build-machine paths in\s+1 different lines")
        self.assertIn("are byte-identical", result.stdout)

    def test_final_release_version_has_no_suffix(self):
        """Check that a version without a prerelease part reaches all three packages unchanged."""
        _, archive, result = self.build_packages(program=PROGRAM.replace(b"1.2.3-trial.2", b"1.2.3"))
        self.assertEqual(result.returncode, 0, result.stderr)
        output = archive.parent
        self.assertIn("\nVersion: 1.2.3-1\n", self.read_deb_control(output / DEB)[0])
        for name, release in ((RPM, "1"), (EL7, "0.el7")):
            self.assertEqual(read_rpm(output / name, "--qf", "%{VERSION}-%{RELEASE}"), f"1.2.3-{release}")

    def test_shipped_install_scripts_are_passive(self):
        """Check that each shipped script preserves local state for every package-manager action."""
        _, output = self.built_packages()
        _, postinst, postrm = self.read_deb_control(output / DEB)
        scripts = [
            (DEB, "postinst", postinst, DEB_CONFIGURE_ARGS, True),
            (DEB, "postinst", postinst, DEB_OTHER_POSTINST_ARGS, False),
            (DEB, "postrm", postrm, DEB_POSTRM_ARGS, False),
        ]
        for name in (RPM, EL7):
            rpm = output / name
            self.assertEqual(read_rpm(rpm, "--qf", "%{PREIN} %{PREUN}"), "(none) (none)")
            scripts += [(name, "postinstall", read_rpm(rpm, "--qf", "%{POSTIN}"), ("1", "2"), True),
                        (name, "postremove", read_rpm(rpm, "--qf", "%{POSTUN}"), ("0", "1", "2"), False)]
        for name, phase, script, arguments, creates in scripts:
            self.assertEqual(script.partition("\n")[0], "#!/bin/sh", f"{name} {phase}")
            commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
            self.assertNotRegex(commands, r"\b(?:stop|disable|restart|try-restart|reload-or-restart|umount)\b")
            self.assertEqual(re.findall(r"\bsystemctl[^\n]*", commands), ["systemctl daemon-reload || :"])
            # Only mkdir may access either base folder. The other expansion reports its error.
            self.assertEqual([line.strip() for line in commands.splitlines()
                              if re.search(r"\$\{?base\b|/gran\b|/var/cache/granary\b", line)], [
                "for base in /gran /var/cache/granary; do",
                'error=$(LC_ALL=C mkdir -m 0755 -- "$base" 2>&1) || case "$error" in',
                "*) printf '%s\\n' \"$error\" \"granary: $base was not made\" >&2 ;;",
            ] if phase in ("postinst", "postinstall") else [], f"{name} {phase}")
            for argument in arguments:
                for systemd in ("absent", "directory", "file"):
                    for state in ("absent", "empty", "dangling", "populated", "missing-cache-parent"):
                        with self.subTest(package=name, phase=phase, argument=argument, systemd=systemd, state=state):
                            self.check_install_script(script, argument, creates, systemd, state)

    def test_install_script_refuses_unredirected_paths_before_running(self):
        """Check that even a quoted path or a redirection is rejected before shell execution."""
        for command, path in (
            ('rm -rf /etc/granary', "/etc/granary"),
            ("rm -rf '/etc/granary'", "/etc/granary"),
            ('echo blocked >/etc/granary', "/etc/granary"),
            ('rm -rf /gran-other', "/gran-other"),
        ):
            with self.subTest(command=command), mock.patch.object(
                subprocess, "run", side_effect=AssertionError("shell was invoked")
            ) as run:
                with self.assertRaisesRegex(AssertionError, f"outside the scratch root: {re.escape(path)}"):
                    self.check_install_script(command, "0", False, "absent", "absent")
                run.assert_not_called()

    def check_install_script(self, script, argument, creates, systemd, state):
        """Run a redirected maintainer script and compare its entire scratch tree."""
        root = self.scratch()
        if state != "missing-cache-parent":
            (root / "var/cache").mkdir(parents=True)
        if systemd == "directory":
            (root / "run/systemd/system").mkdir(parents=True)
        elif systemd == "file":
            write(root / "run/systemd/system", b"not a directory\n")
        folders = ("gran", "var/cache/granary")
        if state == "empty":
            for folder in folders:
                (root / folder).mkdir()
        if state == "dangling":
            for folder in folders:
                (root / folder).symlink_to("missing")
        if state == "populated":
            for name, content in (
                ("gran/tools/README", b"mounted tools\n"),
                ("var/cache/granary/tools/chunk", b"tools cache\0"),
                ("var/cache/granary/sdk/chunk", b"sdk cache\0"),
                ("etc/granary/volumes/example.com/tools.card", b"tools card\n"),
                ("etc/granary/mounts/tools.env", b"GRAN_MOUNTPOINT=/gran/tools\n"),
                ("var/lib/granary/tools/data", b"store data\0"),
                *((path.lstrip("/"), b"a local file\n") for path in SHADOWING_PATHS),
                (f"{UNITS}/gran-mount@.service", b"[Service]\nType=exec\n"),
            ):
                write(root / name, content).chmod(0o640)
            for folder in (*folders, "var/cache/granary/tools", "var/cache/granary/sdk", "var/lib/granary/tools"):
                (root / folder).chmod(0o750)
            enabled = root / ENABLED_INSTANCE.lstrip("/")
            enabled.parent.mkdir(parents=True)
            enabled.symlink_to(os.path.relpath(root / UNITS / "gran-mount@.service", enabled.parent))

        # Redirect complete path words, including quoted paths and attached redirections.
        command = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
        paths = ("/gran", "/var/cache/granary", "/run/systemd/system")
        redirected = {path: str(root) + path for path in paths}
        discard = root / "discarded-output"
        redirected["/dev/null"] = str(discard)
        for path, scratch_path in redirected.items():
            literal = re.escape(path)
            command = re.sub(rf"(?<![^\s;|&<>()])(?:{literal}|'{literal}'|\"{literal}\")(?=$|[\s;|&<>()])",
                             lambda _: shlex.quote(scratch_path), command)
        lexer = shlex.shlex(command.replace("\\\n", ""), posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        for word in lexer:
            # Refuse embedded paths and traversal as well as standalone absolute paths.
            if "/" in word or word == ".." or word.startswith("~"):
                self.assertTrue(word in redirected.values() and Path(word).resolve().is_relative_to(root),
                                f"outside the scratch root: {word}")

        log = root / "systemctl.log"
        write(root / "bin/systemctl",
              f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {shlex.quote(str(log))}\nexit 1\n").chmod(0o755)
        before = snapshot_tree(root)
        result = subprocess.run(["/bin/sh", "-c", command, "script", *argument.split()], cwd=root, check=True, timeout=10, umask=0o077,
                                env={"PATH": f"{root / 'bin'}:{os.defpath}"}, capture_output=True, text=True)
        if creates and state == "missing-cache-parent":
            # mkdir also reports the missing parent, with wording that varies by host.
            messages = [line for line in result.stderr.splitlines() if line.startswith("granary: ")]
            self.assertEqual(messages, [f"granary: {root}/var/cache/granary was not made"])
        else:
            self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout, "")

        after = snapshot_tree(root)
        after.pop(discard.name, None)
        if systemd == "directory":
            log_kind, _, _, _, log_bytes = after.pop(log.name, (None,) * 5)
            self.assertEqual((log_kind, log_bytes), (stat.S_IFREG, b"daemon-reload\n"))
        for folder in folders:
            if creates and folder not in before and str(Path(folder).parent) in before:
                kind, mode, _, _, _ = after.pop(folder, (None,) * 5)
                self.assertEqual((kind, mode), (stat.S_IFDIR, 0o755), folder)
        self.assertEqual(after, before)


SERVER_PROGRAM = b"/cargo/registry/src/index/unused-4.0.0/src/lib.rs\n"
SERVER_DOCS = "usr/share/doc/granary-server"
SERVER_UNIT = f"{UNITS}/granary-server.service"
SERVER_FILES = {
    "usr/bin/granary-server": 0o755,
    SERVER_UNIT: 0o644,
    **{f"{SERVER_DOCS}/{name}": 0o644 for name in (
        "operating-the-server.md", "operating-the-authority-lifecycle.md",
        "LICENSE-AGPL", "LICENSE-APACHE", "THIRD-PARTY-NOTICES", "server.env.example",
    )},
}


class ServerUnitTests(unittest.TestCase):
    def test_service_lifecycle_and_access(self):
        unit = ConfigParser(interpolation=None, delimiters=("=",))
        unit.optionxform = str
        self.assertEqual(len(unit.read(PACKAGING / "granary-server.service")), 1)
        for section, key, value in (
            ("Unit", "Description", "GranaryFS server"),
            ("Unit", "Documentation", "file:///usr/share/doc/granary-server/operating-the-server.md"),
            ("Unit", "Wants", "network-online.target"),
            ("Unit", "After", "network-online.target"),
            ("Unit", "StartLimitIntervalSec", "0"),
            ("Service", "Type", "simple"),
            ("Service", "ExecStart", "/usr/bin/granary-server"),
            ("Service", "EnvironmentFile", "/etc/granary/server.env"),
            ("Service", "User", "granary"),
            ("Service", "Group", "granary"),
            ("Service", "StateDirectory", "granary/authority"),
            ("Service", "StateDirectoryMode", "0700"),
            ("Service", "KillSignal", "SIGTERM"),
            ("Service", "TimeoutStopSec", "15s"),
            ("Service", "Restart", "on-failure"),
            ("Service", "RestartSec", "30s"),
            ("Service", "RestartPreventExitStatus", "4"),
            ("Service", "NoNewPrivileges", "yes"),
            ("Service", "UMask", "0077"),
            ("Install", "WantedBy", "multi-user.target"),
        ):
            with self.subTest(directive=key):
                self.assertEqual(unit.get(section, key, fallback=None), value)
        for key in ("ReadWritePaths", "ExecStartPre", "ExecStop", "SuccessExitStatus"):
            with self.subTest(forbidden=key):
                self.assertNotIn(key, unit["Service"])


class ServerPackageTests(PackageArtifactTest):
    def build_server(self, processor="x86_64", *, selection=("server",), **options):
        """Build server packages and return the captured build and output directory."""
        build, archive, result = self.build_packages(
            processor, script="build-packages.sh", arguments=selection, server=SERVER_PROGRAM, **options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return build, archive.parent

    def test_server_payload_metadata_and_disjoint_paths(self):
        for processor, deb_arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
            with self.subTest(processor=processor):
                build, output = self.build_server(processor, selection=())
                self.assertEqual({path.name for path in output.iterdir()},
                                 {DEB, RPM, CLIENT_SBOM, "granary-server.deb", "granary-server.rpm", SERVER_SBOM} |
                                 ({EL7} if processor == "x86_64" else set()))
                calls = (build.scratch / "cargo-arguments").read_text().split()
                self.assertEqual(calls.count("build"), 1, calls)
                for suffix in ("deb", "rpm"):
                    with self.subTest(format=suffix):
                        self.check_server_package(output, suffix, deb_arch, processor)

    def test_server_is_staged_before_client_packaging(self):
        """Keep the built server even if its build output changes during client packaging."""
        program = PROGRAM.replace(
            b"echo 'bash completion for gran'",
            b'echo changed >> "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/granary-server"; '
            b"echo 'bash completion for gran'",
        )
        build, output = self.build_server(selection=(), program=program)
        self.assertEqual(build.server.read_bytes(), SERVER_PROGRAM + b"changed\n")
        component = json.loads((output / SERVER_SBOM).read_bytes())["metadata"]["component"]
        self.assertEqual(component["hashes"], [{"alg": "SHA-256", "content": hashlib.sha256(SERVER_PROGRAM).hexdigest()}])
        with tarfile.open(fileobj=io.BytesIO(read_member(output / "granary-server.deb", "data.tar.gz"))) as payload:
            self.assertEqual(payload.extractfile("./usr/bin/granary-server").read(), SERVER_PROGRAM)

    def test_each_selection_writes_only_its_own_sboms_and_packages(self):
        for selection, names in (
            (("client",), {DEB, RPM, EL7, CLIENT_SBOM}),
            (("server",), {"granary-server.deb", "granary-server.rpm", SERVER_SBOM}),
            ((), {DEB, RPM, EL7, CLIENT_SBOM, "granary-server.deb", "granary-server.rpm", SERVER_SBOM}),
        ):
            with self.subTest(selection=selection):
                _, output = self.build_server(selection=selection)
                self.assertEqual({path.name for path in output.iterdir()}, names)
                for name, binary, program, version in (
                    (CLIENT_SBOM, "gran", PROGRAM, "1.2.3-trial.2"),
                    (SERVER_SBOM, "granary-server", SERVER_PROGRAM, "2.3.4-beta.1"),
                ):
                    if name in names:
                        component = json.loads((output / name).read_bytes())["metadata"]["component"]
                        self.assertEqual((component["name"], component["version"]), (binary, version))
                        self.assertIn({"name": "granaryfs:target", "value": "x86_64-unknown-linux-musl"},
                                      component["properties"])
                        self.assertEqual(component["hashes"],
                                         [{"alg": "SHA-256", "content": hashlib.sha256(program).hexdigest()}])

    def test_failed_sbom_writer_leaves_output_unchanged(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        writer = source / "packaging/sbom.py"
        writer.write_text('import sys\nif "granary-server" in sys.argv: sys.exit("writer failed")\n' +
                          writer.read_text(encoding="utf-8"))
        scratch = self.scratch()
        output = scratch / "work"
        write(output / DEB, b"existing package")
        write(output / SERVER_SBOM, b"existing SBOM")
        before = snapshot_tree(output)
        _, _, result = self.build_packages(source=source, scratch=scratch, script="build-packages.sh",
                                          server=SERVER_PROGRAM)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("writer failed", result.stderr)
        self.assertEqual(snapshot_tree(output), before)

    def test_executable_replaced_while_it_is_staged_is_refused(self):
        for binary in ("gran", "granary-server"):
            with self.subTest(binary=binary):
                source = self.scratch()
                self.copy_package_inputs(source)
                writer = source / "packaging/sbom.py"
                writer.write_text(f'import sys\nif "{binary}" in sys.argv:\n    open(sys.argv[-2], "a").write("# replaced\\n")\n' +
                                  writer.read_text(encoding="utf-8"))
                build, _, result = self.build_packages(source=source, script="build-packages.sh", server=SERVER_PROGRAM)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertRegex(result.stderr, rf"cmp: EOF on .*/{binary}\b|/{binary} .*/{binary} differ")
                self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def check_server_package(self, output, suffix, deb_arch, processor, epoch=EPOCH):
        """Read each format and compare server contents and metadata independently."""
        package = output / f"granary-server.{suffix}"
        client = output / f"granary-client.{suffix}"
        files = dict(SERVER_FILES)
        if suffix == "deb":
            files[f"{SERVER_DOCS}/copyright"] = 0o644
            directories = {str(parent) for name in files for parent in Path(name).parents if parent != Path(".")}
            data = read_member(package, "data.tar.gz")
            client_data = read_member(client, "data.tar.gz")
            self.assertEqual(ARCHIVE["DEBIAN"]["ar_member_dates"](package), [epoch] * 3)
            control, _, _ = self.read_deb_control(package, epoch)
            fields = dict(line.split(": ", 1) for line in control.splitlines() if line and not line[0].isspace())
            for key, value in {
                "Package": "granary-server", "Version": "2.3.4~beta.1-1", "Architecture": deb_arch,
                "Description": "GranaryFS server", "Conflicts": "systemd (<< 235)", "Depends": "passwd",
                "Breaks": "granary (<< 0.1.0~)", "Replaces": "granary (<< 0.1.0~)",
            }.items():
                with self.subTest(field=key):
                    self.assertEqual(fields.get(key), value)
            self.assertEqual(ARCHIVE["DEBIAN"]["debian_descriptions"](control),
                             ["GranaryFS server\n Serves GranaryFS volumes and can run their publication authority."])
            self.assertNotIn("Pre-Depends", fields)
            self.assertEqual(fields.get("Recommends"), "granary-client")
        else:
            directories = {SERVER_DOCS}
            data = subprocess.check_output(["bsdtar", "-cf", "-", f"@{package}"], timeout=30)
            client_data = subprocess.check_output(["bsdtar", "-cf", "-", f"@{client}"], timeout=30)
            self.assertEqual(read_rpm(package, "--qf", "%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{LICENSE} "
                                      "%{BUILDTIME} %{BUILDHOST} %{PAYLOADCOMPRESSOR}\n"),
                             f"granary-server 2.3.4~beta.1 1 {processor} AGPL-3.0-or-later {epoch} localhost gzip\n")
            self.assertEqual(read_rpm(package, "--conflicts"), "systemd < 235\n")
            self.assertEqual(read_rpm(package, "--obsoletes"), "")
            self.assertEqual(read_rpm(package, "--recommends"), "granary-client\n")
            requirements = {line for line in read_rpm(package, "--requires").splitlines()
                            if not line.startswith("rpmlib(")}
            self.assertEqual(requirements - {"/bin/sh"},
                             {"/usr/bin/getent", "/usr/sbin/groupadd", "/usr/sbin/useradd"})
            self.assertEqual(read_rpm(package, "--qf", "%{PREIN} %{PREUN}"), "(none) (none)")
            self.assertCountEqual(
                read_rpm(package, "--qf", "[%{FILENAMES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\n]").splitlines(),
                [f"/{name}\troot\troot" for name in (*files, *directories)],
            )
        with tarfile.open(fileobj=io.BytesIO(client_data)) as client_tar:
            # Debian includes shared parent directories in both data archives.
            client_paths = {entry.name.removeprefix("./") for entry in client_tar
                            if suffix == "rpm" or not entry.isdir()}
        self.assertFalse(client_paths & (set(files) | ({SERVER_DOCS} if suffix == "rpm" else set())))
        with tarfile.open(fileobj=io.BytesIO(data)) as payload:
            entries = {entry.name.removeprefix("./"): entry for entry in payload}
            self.assertCountEqual([entry.name.removeprefix("./") for entry in payload], [*files, *directories])
            for name, entry in entries.items():
                with self.subTest(path=name):
                    self.assertEqual((entry.uid, entry.gid, entry.mtime), (0, 0, epoch))
                    self.assertEqual(entry.isdir(), name in directories)
                    self.assertEqual(entry.mode, files.get(name, 0o755))
                    if suffix == "deb":
                        self.assertEqual((entry.uname, entry.gname), ("root", "root"))
                    if name in files:
                        self.assertTrue(entry.isfile())
            self.assertEqual(payload.extractfile(entries["usr/bin/granary-server"]).read(), SERVER_PROGRAM)
            for name, source in {
                SERVER_UNIT: PACKAGING / "granary-server.service",
                f"{SERVER_DOCS}/LICENSE-APACHE": PACKAGING.parent / "LICENSE-APACHE",
                f"{SERVER_DOCS}/LICENSE-AGPL": PACKAGING.parent / "LICENSE-AGPL",
                f"{SERVER_DOCS}/server.env.example": PACKAGING / "server.env.example",
                f"{SERVER_DOCS}/operating-the-server.md": PACKAGING.parent / "docs/operating-the-server.md",
                f"{SERVER_DOCS}/operating-the-authority-lifecycle.md":
                    PACKAGING.parent / "docs/operating-the-authority-lifecycle.md",
                **({f"{SERVER_DOCS}/copyright": PACKAGING / "server-copyright"} if suffix == "deb" else {}),
            }.items():
                with self.subTest(source=name):
                    self.assertEqual(payload.extractfile(entries[name]).read(), source.read_bytes())
            if suffix == "deb":
                installed_size = int(fields["Installed-Size"])
                sizes = [entry.size for entry in entries.values() if entry.isfile()]
                self.assertLessEqual(sum(sizes) // 1024, installed_size)
                self.assertLessEqual(installed_size, sum((size + 4095) // 4096 for size in sizes) * 4)
            notices = payload.extractfile(entries[f"{SERVER_DOCS}/THIRD-PARTY-NOTICES"]).read()
            self.assertEqual(notices.split(b"\n\n", 2)[:2], [
                b"Third-party notices for the static granary-server",
                b"The packages below are named in the linker command of granary-server.\n"
                b"See LICENSE-AGPL for the server and LICENSE-APACHE for shared GranaryFS crates.",
            ])
            self.assertIn(b"unused 4.0.0", notices)
            self.assertNotIn(b"demo-crate 1.2.3", notices)
            with tarfile.open(fileobj=io.BytesIO(client_data)) as client_tar:
                client_notices = next(entry for entry in client_tar if entry.name.endswith("/THIRD-PARTY-NOTICES"))
                self.assertNotIn(b"unused 4.0.0", client_tar.extractfile(client_notices).read())

    def test_server_builds_twice_under_distinct_paths_and_modes(self):
        first, first_output = self.build_server()
        time.sleep(1.1)
        scratch = self.scratch()
        scratch.chmod(0o2700)
        second, second_output = self.build_server(scratch=scratch)
        for suffix in ("deb", "rpm"):
            with self.subTest(format=suffix):
                a = first_output / f"granary-server.{suffix}"
                b = second_output / a.name
                self.assertEqual(a.read_bytes(), b.read_bytes())
                unpacked = (b"".join(gzip.decompress(read_member(a, member))
                                     for member in ("control.tar.gz", "data.tar.gz")) if suffix == "deb" else
                            subprocess.check_output(["bsdtar", "-cf", "-", f"@{a}"], timeout=30) +
                            read_rpm(a, "--scripts").encode())
                for directory in (first.scratch, second.scratch, PACKAGING.parent):
                    self.assertNotIn(os.fsencode(directory), unpacked)

    def test_server_dates_follow_commit_and_explicit_epoch(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)
        commit_epoch = int(subprocess.check_output(
            ["git", "-C", source, "log", "-1", "--format=%ct"], text=True, timeout=30))
        for value, epoch in (("", commit_epoch), ("4000000000", 4000000000)):
            with self.subTest(epoch=epoch):
                scratch = self.scratch()
                scratch.chmod(0o2700)
                _, output = self.build_server("aarch64", selection=(), scratch=scratch, source=source,
                                              environment={"SOURCE_DATE_EPOCH": value})
                self.assertEqual({stat.S_IMODE(path.stat().st_mode) for path in output.iterdir()}, {0o644})
                for suffix in ("deb", "rpm"):
                    self.check_server_package(output, suffix, "arm64", "aarch64", epoch)

    @unittest.skipUnless(platform.system() == "Linux" and shutil.which("setfacl"), "needs Linux default ACLs")
    def test_default_staging_acl_leaves_package_modes_unchanged(self):
        scratch = self.scratch()
        subprocess.run(["setfacl", "-m", "d:u::rwx,d:g::rwx,d:o::rwx", scratch], check=True, timeout=10)
        probe = scratch / "probe"
        probe.mkdir()
        self.assertEqual(stat.S_IMODE(probe.stat().st_mode), 0o777)
        _, output = self.build_server("aarch64", selection=(), scratch=scratch)
        for suffix in ("deb", "rpm"):
            self.check_server_package(output, suffix, "arm64", "aarch64")
        # Reading the RPM above can leave its database directory here.
        modes = {path.name: stat.S_IMODE(path.stat().st_mode) for path in output.iterdir() if path.name != ".rpmdb"}
        self.assertEqual(set(modes.values()), {0o644}, modes)

    def test_server_forces_a_relink_without_removing_its_library(self):
        def earlier_build(build):
            """Populate the two binaries and the server library as a warm Cargo target would."""
            name = ARCHIVE["HASH"]
            for filename in (f"gran-{name}", f"granary_server-{name}", f"libgranary_server-{name}.rlib"):
                write(build.deps / filename, b"")

        build, _ = self.build_server(prepare=earlier_build)
        self.assertEqual({path.name for path in build.deps.iterdir()},
                         {f'libgranary_server-{ARCHIVE["HASH"]}.rlib'})

    def test_server_checker_accepts_a_caller_relative_tmpdir(self):
        """Exercise each package builder and checker with TMPDIR relative to its caller."""
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)
        for script, arguments, checker in (
            ("build-client-packages.sh", (), False),
            ("build-packages.sh", (), False),
            ("check-reproducible-client-packages.sh", (), True),
            ("check-reproducible-packages.sh", ("server",), True),
        ):
            with self.subTest(script=script):
                scratch = self.scratch()
                temp = scratch / "tmp"
                temp.mkdir()
                _, _, result = self.build_packages(
                    scratch=scratch, source=source, script=script, arguments=arguments,
                    prepare=self.install_query_tools if checker else None,
                    server=SERVER_PROGRAM, environment={"TMPDIR": "../tmp"},
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("are byte-identical" if checker else "Built ", result.stdout)
                for prefix in ("granary-reproducible", "granary-nfpm"):
                    self.assertFalse(list(temp.glob(f"{prefix}.*")))
                if checker:
                    self.assertEqual(list((scratch / "work").iterdir()), [])

    def test_checker_keeps_selected_packages_under_release_names(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)
        write(source / "packaging/build-packages.sh", "exit 7\n")
        client = "granary-client-1.2.3-trial.2"
        server = "granary-server-1.2.3-trial.2"

        def matching_server(build):
            """Match the fixture versions and give the copied files a mode to correct."""
            self.install_query_tools(build)
            build.server_package_id = "path+file:///granary/crates/granary-server#1.2.3-trial.2"
            write(build.scratch / "bin/cp", '#!/bin/sh\n/bin/cp "$@" || exit\n'
                  'for last do :; done\n'
                  'case "$last" in */.granary-keep.*/*) chmod 0755 "$last" ;; esac\n').chmod(0o755)
            moves = shlex.quote(str(build.scratch / "moves"))
            write(build.scratch / "bin/mv", '#!/bin/sh\n'
                  f'case "$2" in */.granary-keep.*) echo $(ls "$2" | wc -l) "$3" >> {moves} ;; esac\n'
                  'exec /bin/mv "$@"\n').chmod(0o755)

        for processor, deb in (("x86_64", "amd64"), ("aarch64", "arm64")):
            for selection in ("client", "server", "both"):
                with self.subTest(processor=processor, selection=selection):
                    options = () if selection == "both" else (selection,)
                    script = "check-reproducible-packages.sh"
                    if selection == "client":
                        script, options = "check-reproducible-client-packages.sh", ()
                    build, _, result = self.build_packages(
                        processor, source=source, script=script, arguments=(*options, "--keep", "release files/"),
                        prepare=matching_server, server=SERVER_PROGRAM,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    work = build.scratch / "work"
                    release = work / "release files"
                    self.assertEqual(result.stdout.splitlines()[-1], f"Kept verified files in {release}")
                    self.assertEqual(list(work.iterdir()), [release])
                    self.assertEqual(stat.S_IMODE(release.stat().st_mode), 0o755)
                    self.assertFalse(list(build.scratch.glob("granary-reproducible.*")))
                    names = {}
                    if selection != "server":
                        names.update({DEB: f"{client}-linux-{deb}.deb", RPM: f"{client}-linux-{processor}.rpm",
                                      CLIENT_SBOM: f"{client}-linux-{processor}.cdx.json"})
                        if processor == "x86_64":
                            names[EL7] = f"{client}-el7-x86_64.rpm"
                    if selection != "client":
                        names.update({"granary-server.deb": f"{server}-linux-{deb}.deb",
                                      "granary-server.rpm": f"{server}-linux-{processor}.rpm",
                                      SERVER_SBOM: f"{server}-linux-{processor}.cdx.json"})
                    expected, _, built = self.build_packages(
                        processor, script="build-packages.sh", arguments=() if selection == "both" else (selection,),
                        prepare=matching_server, server=SERVER_PROGRAM,
                    )
                    self.assertEqual(built.returncode, 0, built.stderr)
                    self.assertCountEqual((file.name for file in release.iterdir()), names.values())
                    # One rename made the whole set visible.
                    self.assertEqual((build.scratch / "moves").read_text(encoding="utf-8"), f"{len(names)} {release}\n")
                    for fixed, kept in names.items():
                        path = release / kept
                        self.assertEqual(path.read_bytes(), (expected.scratch / "work" / fixed).read_bytes())
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_checker_refuses_missing_different_or_path_leaking_sboms(self):
        add_path = """from pathlib import Path
import json, sys
path = Path(sys.argv[1])
document = json.loads(path.read_bytes())
document["metadata"]["component"]["properties"].append({"name": "fixture", "value": sys.argv[2]})
path.write_text(json.dumps(document, indent=2))"""
        for name, (mutation, diagnostic) in product((CLIENT_SBOM, SERVER_SBOM), (
            ('rm -f -- "$output_dir/{name}"', "The first build wrote no"),
            ('case "$output_dir" in */second) echo " " >> "$output_dir/{name}" ;; esac', "the two builds"),
            (f'python3 -I -c {shlex.quote(add_path)} "$output_dir/{{name}}" "$CARGO_HOME"', "build-machine paths"),
        )):
            with self.subTest(name=name, diagnostic=diagnostic):
                source = self.scratch()
                self.copy_package_inputs(source)
                with (source / "packaging/build-packages.sh").open("a") as builder:
                    builder.write("\n" + mutation.replace("{name}", name) + "\n")
                ARCHIVE["DEBIAN"]["commit_all"](source)

                build, _, result = self.build_packages(
                    source=source, script="check-reproducible-packages.sh", server=SERVER_PROGRAM,
                    arguments=("--keep", "release"), prepare=self.install_query_tools)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(diagnostic, result.stderr)
                self.assertIn(name if diagnostic != "build-machine paths" else str(build.scratch / "cargo-home"),
                              result.stderr)
                self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def test_checker_compares_the_installed_binary_of_every_package_to_its_sbom(self):
        def matching_server(build):
            """Give the server the client's version, as the reproducibility check of both products requires."""
            self.install_query_tools(build)
            build.server_package_id = "path+file:///granary/crates/granary-server#1.2.3-trial.2"

        for name, binary in ((DEB, "gran"), (RPM, "gran"), (EL7, "gran"),
                             ("granary-server.deb", "granary-server"), ("granary-server.rpm", "granary-server")):
            with self.subTest(package=name):
                source = self.scratch()
                self.copy_package_inputs(source)
                builder = source / "packaging/build-packages.sh"
                call = f"run_nfpm granary-client rpm {EL7}" if name == EL7 else 'run_nfpm "$1" "$format" "$1.$format"'
                condition = "true" if name == EL7 else f'[ "$1.$format" = {name} ]'
                original = builder.read_text()
                self.assertIn(call, original)
                before = f'if {condition}; then cp {binary} original; echo changed >> {binary}; fi'
                after = f'if {condition}; then mv original {binary}; fi'
                write(builder, original.replace(call, f"{before}; {call}; {after}"))
                ARCHIVE["DEBIAN"]["commit_all"](source)
                build, _, result = self.build_packages(
                    source=source, script="check-reproducible-packages.sh",
                    prepare=matching_server, server=SERVER_PROGRAM)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"SHA-256 of {binary} in {name} differs", result.stderr)
                self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def test_checker_requires_the_sbom_application_version_name_and_target(self):
        for old, new, diagnostic in (
            ("1.2.3-trial.2", "1.2.4", "expected application version 1.2.3-trial.2"),
            ('"gran"', '"granary-server"', "expected application name gran"),
            ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
             "expected application target x86_64-unknown-linux-musl"),
        ):
            with self.subTest(field=diagnostic):
                source = self.scratch()
                self.copy_package_inputs(source)
                with (source / "packaging/build-packages.sh").open("a") as builder:
                    builder.write(f'\nsed {shlex.quote(f"s/{old}/{new}/g")} "$output_dir/{CLIENT_SBOM}" > "$scratch/changed"\n'
                                  f'mv "$scratch/changed" "$output_dir/{CLIENT_SBOM}"\n')
                ARCHIVE["DEBIAN"]["commit_all"](source)
                _, _, result = self.build_packages(
                    source=source, script="check-reproducible-client-packages.sh", prepare=self.install_query_tools)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(diagnostic, result.stderr)

    def test_checker_refuses_existing_keep_directory_before_building(self):
        for dangling in (False, True):
            with self.subTest(dangling=dangling):
                scratch = self.scratch()
                destination = scratch / "work/release files"
                destination.parent.mkdir()
                if dangling:
                    destination.symlink_to("missing")
                else:
                    write(destination / "original", "untouched")
                _, _, result = self.build_packages(scratch=scratch, script="check-reproducible-packages.sh",
                                                    arguments=("--keep", "release files"))
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(len(result.stderr.splitlines()), 1)
                self.assertEqual(result.stderr, f"{destination} already exists. Choose a new directory for --keep.\n")
                self.assertTrue(destination.is_symlink() if dangling else (destination / "original").is_file())
                self.assertFalse((scratch / "cargo-arguments").exists())

    def test_checker_requires_a_keep_parent_directory_before_building(self):
        for kind in ("missing", "file", "read-only", "not searchable"):
            with self.subTest(kind=kind):
                if kind in ("read-only", "not searchable") and os.geteuid() == 0:
                    self.skipTest("root can use every directory")
                scratch = self.scratch()
                parent = scratch / "work/parent"
                if kind == "file":
                    write(parent, "untouched")
                elif kind != "missing":
                    parent.mkdir(parents=True)
                    parent.chmod(0o555 if kind == "read-only" else 0o600)
                _, _, result = self.build_packages(scratch=scratch, script="check-reproducible-packages.sh",
                                                  arguments=("--keep", "parent/release"))
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(result.stderr, f"{parent} is not a writable directory. "
                                               "Choose another parent for --keep.\n")
                self.assertFalse((scratch / "cargo-arguments").exists())

    def test_client_checker_names_itself_when_the_keep_directory_is_empty(self):
        _, _, result = self.build_packages(script="check-reproducible-client-packages.sh", arguments=("--keep", ""))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertRegex(result.stderr, r"^Usage: .*check-reproducible-client-packages\.sh \[--keep DIRECTORY\]\n$")

    def test_checker_refuses_different_client_and_server_versions(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)
        build, _, result = self.build_packages(
            source=source, script="check-reproducible-packages.sh", arguments=("--keep", "release"),
            prepare=self.install_query_tools, server=SERVER_PROGRAM,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "granary-server.deb has version 2.3.4-beta.1 and "
                                       "granary-client.deb has version 1.2.3-trial.2.\n")
        self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def test_checker_reads_the_version_of_each_rpm(self):
        any_format = '        run_nfpm "$1" "$format" "$1.$format"\n'
        only = "        if [ \"$1.$format\" = {} ]; then GRANARY_PACKAGE_VERSION=1.2.4; fi\n"
        for name, selection, needle, change in (
            (RPM, "client", any_format, only.format(RPM)),
            (EL7, "client", f"        run_nfpm granary-client rpm {EL7}\n", "        GRANARY_PACKAGE_VERSION=1.2.4\n"),
            ("granary-server.rpm", "server", any_format, only.format("granary-server.rpm")),
        ):
            with self.subTest(name=name):
                source = self.scratch()
                self.copy_package_inputs(source)
                builder = source / "packaging/build-packages.sh"
                text = builder.read_text(encoding="utf-8")
                self.assertIn(needle, text)
                write(builder, text.replace(needle, change + needle))
                ARCHIVE["DEBIAN"]["commit_all"](source)
                build, _, result = self.build_packages(
                    source=source, script="check-reproducible-packages.sh", server=SERVER_PROGRAM,
                    arguments=(selection, "--keep", "release"), prepare=self.install_query_tools,
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertRegex(result.stderr, rf"^{re.escape(name)} has version 1\.2\.4 and "
                                                rf"granary-{selection}\.deb has version \S+\.\n$")
                self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def test_checker_refuses_a_verified_file_that_changes_before_the_copy(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)

        def prepare(build):
            """Damage each verified file just before the checker copies it."""
            self.install_query_tools(build)
            write(build.scratch / "bin/cp", '#!/bin/sh\nfor last do :; done\n'
                  'case "$last" in */.granary-keep.*/*) echo damaged > "$2" ;; esac\n'
                  'exec /bin/cp "$@"\n').chmod(0o755)

        build, _, result = self.build_packages(
            source=source, script="check-reproducible-client-packages.sh", arguments=("--keep", "release"),
            prepare=prepare,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "The copy of granary-client.deb differs from the verified file. "
                                       "Rerun the check.\n")
        self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def test_checker_refuses_an_unexpected_package_version(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        builder = source / "packaging/build-packages.sh"
        builder.write_text(builder.read_text().replace("    package_formats granary-client",
                                                       "    GRANARY_PACKAGE_VERSION=1.2.3-unexpected\n"
                                                       "    package_formats granary-client"))
        ARCHIVE["DEBIAN"]["commit_all"](source)
        build, _, result = self.build_packages(
            source=source, script="check-reproducible-client-packages.sh", arguments=("--keep", "release"),
            prepare=self.install_query_tools,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "granary-client.deb has unexpected version '1.2.3~unexpected'.\n")
        self.assertEqual(list((build.scratch / "work").iterdir()), [])

    def test_checker_cleans_up_if_copy_fails_or_is_interrupted(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)
        for action, status in (("exit 7", 7), ('kill -TERM "$PPID"', 143),
                               ('echo changed >> "${last%/*}/granary-client-1.2.3-trial.2-linux-amd64.deb"', 1),
                               ('mkdir "${last%/*}/../release"', 1)):
            with self.subTest(action=action):
                def prepare(build):
                    """Inject a fault after the second staged copy."""
                    self.install_query_tools(build)
                    write(build.scratch / "bin/cp", '#!/bin/sh\n/bin/cp "$@" || exit\n'
                          'for last do :; done\n'
                          'case "$last" in */.granary-keep.*/*linux-*.rpm) '
                          f'{action} ;; esac\n').chmod(0o755)

                build, _, result = self.build_packages(
                    source=source, script="check-reproducible-client-packages.sh",
                    arguments=("--keep", "release"), prepare=prepare,
                )
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                expected = ["release"] if action.startswith("mkdir") else []
                self.assertEqual([entry.name for entry in (build.scratch / "work").iterdir()], expected)
                if expected:
                    self.assertEqual(list((build.scratch / "work/release").iterdir()), [])
                self.assertFalse(list(build.scratch.glob("granary-reproducible.*")))

    def test_checker_reads_the_server_rpm_and_its_program(self):
        """Check that the two-build verifier reports faults in the server RPM or its payload."""
        for change, message, path_variable in (
            ('printf "%s\\n" "$CARGO_HOME" >> granary-server', "build-machine paths", "CARGO_HOME"),
            ('printf "%s\\n" "$(cd "$RUSTUP_HOME" && pwd -P)" >> granary-server', "build-machine paths", "RUSTUP_HOME"),
            ('printf "%s\\n" "$TMPDIR" >> granary-server', "build-machine paths", "TMPDIR"),
            ('printf "dynamic\\n" >> granary-server', "granary-server needs a dynamic loader", None),
            (None, "The first build wrote no granary-server.rpm.", None),
            ('printf "%s\\n" "$PWD" >> server.env.example', "the two builds", None),
        ):
            with self.subTest(change=change):
                source = self.scratch()
                self.copy_package_inputs(source)
                builder = source / "packaging/build-packages.sh"
                if change is None:
                    # Let the builder complete before simulating a missing published artifact.
                    with builder.open("a") as script:
                        script.write('\nrm -- "$output_dir/granary-server.rpm"\n')
                else:
                    needle = '        run_nfpm "$1" "$format" "$1.$format"'
                    original = builder.read_text()
                    self.assertIn(needle, original)
                    builder.write_text(original.replace(
                        needle, f'        if [ "$1.$format" = granary-server.rpm ]; then {change}; fi\n' + needle))
                ARCHIVE["DEBIAN"]["commit_all"](source)

                def prepare(build):
                    """Make the readelf stand-in distinguish the altered RPM executable."""
                    self.install_query_tools(build)
                    readelf = build.scratch / "bin/readelf"
                    with readelf.open("a") as tool:
                        tool.write('for file do :; done\n'
                                   'if grep -q dynamic "$file"; then echo "  INTERP detected"; fi\n')

                environment = {}
                if path_variable:
                    paths = self.scratch()
                    (paths / "physical").mkdir()
                    link = paths / "link"
                    link.symlink_to("physical")
                    environment[path_variable] = str(link)
                build, _, result = self.build_packages(source=source, script="check-reproducible-packages.sh",
                                                      arguments=("server", "--keep", "release"), prepare=prepare,
                                                      server=SERVER_PROGRAM, environment=environment)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(list((build.scratch / "work").iterdir()), [])
                if path_variable:
                    self.assertIn(str(paths / "physical"), result.stderr)
                if message == "the two builds":
                    self.assertIn("./granary-server.rpm/usr/share/doc/granary-server/server.env.example", result.stderr)

    def test_server_refuses_bad_elf_and_version_evidence(self):
        for identity, headers, elf_type, diagnostic in (
            ("path+file:///granary/crates/granary-server#bad", "  LOAD fixture", "DYN", "unsupported package ID"),
            ("path+file:///granary/crates/granary-server#2.3.4", "  LOAD fixture\n  INTERP fixture", "DYN",
             "granary-server needs a dynamic loader"),
            ("path+file:///granary/crates/granary-server#2.3.4", "  LOAD fixture", "CORE",
             "granary-server is not an executable ELF program"),
        ):
            with self.subTest(identity=identity, headers=headers, elf_type=elf_type):
                def prepare(build):
                    """Override the artifact ID that identifies the built binary."""
                    build.server_package_id = identity

                _, archive, result = self.build_packages(script="build-packages.sh", arguments=("server",),
                                                         prepare=prepare, server=SERVER_PROGRAM, headers=headers,
                                                         elf_type=elf_type)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(list(archive.parent.iterdir()))

    def test_server_install_scripts_leave_the_service_and_data_alone(self):
        _, output = self.build_server()
        _, postinst, postrm = self.read_deb_control(output / "granary-server.deb")
        rpm = output / "granary-server.rpm"
        for phase, script, install_args, other_args in (
            ("DEB postinst", postinst, DEB_CONFIGURE_ARGS, DEB_OTHER_POSTINST_ARGS),
            ("RPM postinstall", read_rpm(rpm, "--qf", "%{POSTIN}"), ("1", "2"), ()),
            ("DEB postrm", postrm, (), DEB_POSTRM_ARGS),
            ("RPM postremove", read_rpm(rpm, "--qf", "%{POSTUN}"), (), ("0", "1", "2")),
        ):
            self.assertEqual(script.partition("\n")[0], "#!/bin/sh", phase)
            for argument in (*install_args, *other_args):
                for account in ("present", "absent", "no-group", "no-user", "no-useradd", "no-groupadd",
                                "groupadd-fails", "useradd-fails", "no-getent", "group-lookup-fails",
                                "user-lookup-fails", "container"):
                    with self.subTest(phase=phase, argument=argument, account=account):
                        self.check_server_script(script, argument, account, argument in install_args)

    def check_server_script(self, script, argument, account, creates):
        """Exercise a shipped script with an isolated command path and scratch data."""
        root = self.scratch()
        log = root / "commands"
        live_systemd = root / "run/systemd/system"
        if account != "container":
            live_systemd.mkdir(parents=True)
        script = script.replace(" /run/systemd/system ", f" {shlex.quote(str(live_systemd))} ")
        folders = (root / "gran", root / "var/cache/granary")
        for folder in folders:
            folder.mkdir(parents=True)
        for path in ("var/lib/granary/authority/state", "etc/granary/server.env", "etc/granary/volumes/v.card"):
            write(root / path, path)
            script = script.replace(f" /{path}", f" {shlex.quote(str(root / path))}")
        for tool in ("systemctl", "getent", "groupadd", "useradd", "chown", "chmod", "rm", "mkdir", "rmdir"):
            if account == f"no-{tool}":
                continue
            if tool == "getent":
                command = f'test "$2" = granary || exit 7\ncase "$1:{account}" in\n'
                command += ('passwd:present|group:present|passwd:no-group|group:no-user|group:user-lookup-fails) exit 0 ;;\n'
                            'group:group-lookup-fails|passwd:user-lookup-fails) exit 3 ;;\n*) exit 2 ;;\nesac')
            elif tool == "rmdir":
                command = 'case "$1" in /gran|/var/cache/granary) exec /bin/rmdir "$PWD$1" ;; *) exit 2 ;; esac'
            else:
                command = f'printf "%s %s\n" {tool} "$*" >> {shlex.quote(str(log))}\n'
                command += f'exit {int(account == tool + "-fails")}'
            write(root / f"bin/{tool}", "#!/bin/sh\n" + command + "\n").chmod(0o755)
        result = subprocess.run(["/bin/sh", "-c", script, "script", *argument.split()], cwd=root,
                                env={"PATH": str(root / "bin")}, capture_output=True, text=True, timeout=10)
        expected = []
        failure = creates and account in ("no-useradd", "no-groupadd", "groupadd-fails", "useradd-fails",
                                          "no-getent", "group-lookup-fails", "user-lookup-fails")
        if creates and account in ("absent", "no-group", "no-useradd", "groupadd-fails", "useradd-fails", "container"):
            expected.append("groupadd -r granary")
        if creates and account in ("absent", "no-user", "useradd-fails", "container"):
            expected.append("useradd -r -g granary -d /var/lib/granary -M -s /bin/false granary")
        if not failure and account != "container":
            expected.append("systemctl daemon-reload")
        self.assertEqual(log.read_text().splitlines() if log.exists() else [], expected)
        self.assertEqual(result.returncode, int(failure), result.stderr)
        if failure:
            if account == "no-getent":
                self.assertIn("could not look up the granary group because getent is missing", result.stderr)
            elif account in ("no-groupadd", "groupadd-fails", "group-lookup-fails"):
                self.assertIn("could not create the granary group", result.stderr)
            else:
                self.assertIn("could not create the granary user", result.stderr)
        for name in ("var/lib/granary/authority/state", "etc/granary/server.env", "etc/granary/volumes/v.card"):
            self.assertEqual((root / name).read_text(), name)
        for folder in folders:
            self.assertTrue(folder.is_dir(), f"{folder.relative_to(root)} was removed")


class PackageInputTests(PackageBuildTest):
    def test_wrong_nfpm_checksum_leaves_no_usable_tool(self):
        for variable in ("GRANARY_NFPM_ARCHIVE", "GRANARY_NFPM_BINARY"):
            with self.subTest(variable=variable):
                scratch = self.scratch()
                bad = write(scratch / "bad", b"#!/bin/sh\necho 'wrong program ran'\n")
                bad.chmod(0o755)
                result = subprocess.run(["sh", PACKAGING / "nfpm.sh", "--version"], cwd=scratch,
                                        env={**os.environ, "TMPDIR": str(scratch), variable: str(bad),
                                             "GRANARY_NFPM_BINARY" if variable.endswith("ARCHIVE")
                                             else "GRANARY_NFPM_ARCHIVE": "", "GRANARY_NFPM_OFFLINE": "1",
                                             "CARGO_TARGET_DIR": str(scratch / "target")},
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
                self.assertIn("does not match the pinned SHA-256", result.stderr)
                self.assertIn(str(bad), result.stderr)
                self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                self.assertFalse(any(path.is_file() for path in (scratch / "target").rglob("*")))
                self.assertCountEqual([path.name for path in scratch.iterdir()], ["bad", "target"]
                                      if (scratch / "target").exists() else ["bad"])

    def test_changed_mount_unit_stops_the_build(self):
        """Refuse missing, duplicate, misplaced or changed package directives and archive paths."""
        for old, new in (
            ("ExecStart=/usr/local/bin/gran ", "ExecStart=/somewhere/gran "),
            ("Documentation=file:///usr/share/doc/granary/operating-a-mount.md\n", ""),
            ("Documentation=file:///usr/share/doc/granary/", "Documentation=file:///somewhere/"),
            ("Documentation=", None),
            ("ExecStart=", None),
            ("ExecStart=/usr/local/bin/gran mount", "ExecStart=/usr/local/bin/gran status"),
            ("ExecStart=/usr/local/bin/gran mount", "# gran mount"),
            ("[Install]", "ExecStart=/bin/true\n[Install]"),
            ("[Service]", "[Install]"),
            ("[Unit]", "[Install]"),
            ("[Install]", "ExecStartPre=/usr/local/bin/check-gran\n[Install]"),
            ("[Install]", "# See /usr/share/doc/granary/operating-a-mount.md\n[Install]"),
            ("[Install]", "# Call /usr/local/bin/check-gran first\n[Install]"),
        ):
            with self.subTest(old=old, new=new):
                source = self.scratch()
                self.copy_package_inputs(source)
                template = source / "packaging/gran-mount@.service"
                original = template.read_text()
                if new is None:
                    line, = (line for line in original.splitlines(keepends=True) if line.startswith(old))
                    old, new = line, line * 2
                self.assertIn(old, original)
                template.write_text(original.replace(old, new))
                _, archive, result = self.build_packages(source=source)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("gran-mount@.service template", result.stderr)
                self.assertIn(str(template), result.stderr)
                self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
                self.assertEqual(list(archive.parent.iterdir()), [])

    def test_malformed_version_stops_the_build(self):
        """Refuse malformed versions and valid-looking output from a failed command."""
        for version, status in (("other 1.2.3", 0), ("", 0), ("gran 1.2.3+build", 0),
                                ("gran 1.2.3-trial-extra.2", 0), ("gran 1.2.3\ngran 1.2.3", 0), ("gran 1.2.3", 7)):
            with self.subTest(version=version, status=status):
                program = PROGRAM.replace(b"echo 'gran 1.2.3-trial.2'",
                                          f"printf '%s\\n' {shlex.quote(version)}; exit {status}".encode())
                _, archive, result = self.build_packages(program=program)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"found {version!r}", result.stderr)
                self.assertEqual(list(archive.parent.iterdir()), [])

    def test_unshippable_program_stops_the_build(self):
        for program, headers, message in (
            (PROGRAM, "  LOAD fixture\n  INTERP fixture", "gran needs a dynamic loader"),
            (PROGRAM.replace(b"demo-crate-1.2.3", b"unknown-crate-1.2.3"),
             "  LOAD fixture", "gran contains unknown-crate 1.2.3, which has no notice"),
        ):
            with self.subTest(message=message):
                _, archive, result = self.build_packages(program=program, headers=headers)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(list(archive.parent.iterdir()), [])

    def test_nonzero_offline_setting_prevents_a_download(self):
        for setting in ("1", "yes", "2", "0", ""):
            with self.subTest(setting=setting):
                scratch = self.scratch()
                curl = write(scratch / "bin/curl", "#!/bin/sh\necho 'curl called' >&2\nexit 7\n")
                curl.chmod(0o755)
                result = subprocess.run(
                    ["sh", PACKAGING / "nfpm.sh", "--version"], cwd=scratch,
                    env={**os.environ, "PATH": f"{curl.parent}:{os.defpath}", "TMPDIR": str(scratch),
                         "CARGO_TARGET_DIR": str(scratch / "target"), "GRANARY_NFPM_BINARY": "",
                         "GRANARY_NFPM_ARCHIVE": "", "GRANARY_NFPM_OFFLINE": setting},
                    capture_output=True, text=True, timeout=30)
                if setting in ("0", ""):
                    self.assertEqual((result.returncode, result.stderr), (7, "curl called\n"))
                else:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("Place the pinned nFPM archive", result.stderr)
                    self.assertNotIn("curl called", result.stderr)

    def test_nfpm_extraction_ignores_caller_tar_and_gzip_options(self):
        """Check that caller tar and gzip options cannot affect the pinned extraction."""
        self.check_nfpm_extraction(binary_matches=True)

    def test_nfpm_rejects_wrong_extracted_binary_checksum(self):
        """Check that a valid archive cannot run a program that fails the binary pin."""
        self.check_nfpm_extraction(binary_matches=False)

    def test_nfpm_refuses_a_directory_at_the_archive_cache_path(self):
        self.check_nfpm_extraction(binary_matches=True, cache_is_directory=True)

    def check_nfpm_extraction(self, *, binary_matches, cache_is_directory=False):
        """Exercise the wrapper with a synthetic archive and an independently pinned binary."""
        scratch = self.scratch()
        binary = b"#!/bin/sh\necho fixture extracted\n"
        archive = scratch / "nfpm-fixture.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            entry = tarfile.TarInfo("nfpm")
            entry.size = len(binary)
            tar.addfile(entry, io.BytesIO(binary))
        script = (PACKAGING / "nfpm.sh").read_text()
        # Pin the synthetic archive and program only in this scratch copy.
        for name, contents in (("archive", archive.read_bytes()), ("binary", binary if binary_matches else b"wrong")):
            script = re.sub(rf"{name}_sha=[0-9a-f]+", f"{name}_sha={hashlib.sha256(contents).hexdigest()}", script)
        script_path = write(scratch / "packaging/nfpm.sh", script)
        tar = shutil.which("tar", path=os.defpath)
        write(scratch / "bin/tar", '#!/bin/sh\ntest -z "${TAR_OPTIONS+x}${GZIP+x}" || exit 7\n'
              f'exec {shlex.quote(tar)} "$@"\n').chmod(0o755)
        write(scratch / "bin/uname", '#!/bin/sh\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; esac\n').chmod(0o755)
        (scratch / "bin/python3").symlink_to(sys.executable)
        cached_archive = scratch / "target/nfpm/nfpm_2.49.2_Linux_x86_64.tar.gz"
        (scratch / "tmp").mkdir()
        if cache_is_directory:
            cached_archive.mkdir(parents=True)
            write(scratch / "bin/curl", '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\n'
                  f'cp {shlex.quote(str(archive))} "$2"\n').chmod(0o755)
        result = subprocess.run(
            ["sh", script_path, "--version"], cwd=scratch,
            env={**os.environ, "PATH": f"{scratch / 'bin'}:{os.defpath}", "TMPDIR": "tmp",
                 "CARGO_TARGET_DIR": str(scratch / "target"), "GRANARY_NFPM_BINARY": "",
                 "GRANARY_NFPM_ARCHIVE": "" if cache_is_directory else str(archive),
                 "GRANARY_NFPM_OFFLINE": "0" if cache_is_directory else "1",
                 "TAR_OPTIONS": "--strip-components=1", "GZIP": "--quiet"},
            capture_output=True, text=True, timeout=30)
        if cache_is_directory:
            self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
            self.assertIn(str(cached_archive), result.stderr)
            self.assertFalse(list(cached_archive.iterdir()))
        elif binary_matches:
            self.assertEqual((result.returncode, result.stdout), (0, "fixture extracted\n"), result.stderr)
        else:
            self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)
            self.assertEqual(result.stderr.count("\n"), 1, result.stderr)
            self.assertIn("does not match the pinned SHA-256", result.stderr)
            self.assertIn(str(archive), result.stderr)

    def test_rhel7_dropin_clears_setgid_and_uses_the_build_epoch(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        # Inspect the staged tree at the nFPM boundary without needing nFPM.
        write(source / "packaging/nfpm.sh", f'''for output do :; done
if [ "$output" = {EL7} ]; then
    python3 -I -c 'from pathlib import Path
import stat
directory = Path("legacy/gran-mount@.service.d")
info = directory.stat()
print(stat.S_IMODE(info.st_mode), int(info.st_mtime), int((directory / "10-systemd-219.conf").stat().st_mtime))' > "$output"
else
    : > "$output"
fi
''')

        def setgid(build):
            """Inherit setgid on Linux and record the requested mode on both hosts."""
            build.scratch.chmod(0o2700)
            write(build.scratch / "bin/chmod", '#!/bin/sh\n'
                  'case "$2" in legacy/gran-mount@.service.d) printf "%s\\n" "$1" > "$TMPDIR/dropin-mode" ;; esac\n'
                  f'exec {shlex.quote(shutil.which("chmod", path=os.defpath))} "$@"\n').chmod(0o755)

        build, archive, result = self.build_packages(source=source, prepare=setgid)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((build.scratch / "dropin-mode").read_text(), "00755\n")
        self.assertEqual((archive.parent / EL7).read_text(), f"{0o755} {EPOCH} {EPOCH}\n")

        def install_portability_guards(build):
            """Reject OS dispatch and external timestamp or publication commands."""
            for tool in ("uname", "touch", "mv"):
                write(build.scratch / "bin" / tool, f"#!/bin/sh\necho 'unexpected {tool}' >&2\nexit 7\n").chmod(0o755)

        _, archive, result = self.build_packages(source=source, prepare=install_portability_guards)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((archive.parent / EL7).read_text(), f"{0o755} {EPOCH} {EPOCH}\n")

    def check_relative_tool_inputs(self, script, source=None):
        """Check that each caller-relative nFPM input reaches checksum validation."""
        def supply_bad_input(build):
            """Place a bad tool input beside the caller's future work folder."""
            write(build.scratch / "bad input", b"test input\n")

        for variable in ("GRANARY_NFPM_ARCHIVE", "GRANARY_NFPM_BINARY"):
            with self.subTest(variable=variable):
                # The checksum error identifies the file reached through the relative path.
                _, archive, result = self.build_packages(
                    source=source, script=script, prepare=supply_bad_input, environment={variable: "../bad input"})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("does not match the pinned SHA-256", result.stderr)
                self.assertIn(str(archive.parent / "../bad input"), result.stderr)

    def test_package_builder_resolves_tool_inputs_from_the_callers_folder(self):
        self.check_relative_tool_inputs("build-client-packages.sh")

    def test_two_build_checker_resolves_tool_inputs_from_the_callers_folder(self):
        source = self.scratch()
        self.copy_package_inputs(source)
        ARCHIVE["DEBIAN"]["commit_all"](source)
        self.check_relative_tool_inputs("check-reproducible-client-packages.sh", source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
