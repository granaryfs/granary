#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Build real client packages with nFPM and a stand-in for the Rust build."""

import gzip
import hashlib
import io
import os
from pathlib import Path
from runpy import run_path
import re
import shlex
import shutil
import stat
import subprocess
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


class PackageVersionTests(unittest.TestCase):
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
        guide = (PACKAGING.parent / "docs/operating-a-mount.md").read_text()
        package_guide = guide.split("## Install the static client archive", 1)[0]
        self.assertIn(f"`/{MOUNT_HELPER}`", package_guide)
        self.assertIn("`/sbin/mount.gran` is the same file", package_guide)
        self.assertIn(f"`/{DOCS}/operating-a-mount.md`", package_guide)
        removal = guide.split("### Remove\n", 1)[1].split("\n##", 1)[0]
        self.assertIn("sudo rm /usr/share/doc/granary/operating-a-mount.md "
                      "/usr/share/doc/granary/LICENSE-APACHE /usr/share/doc/granary/THIRD-PARTY-NOTICES", removal)
        self.assertIn("sudo rmdir /usr/share/doc/granary\n", removal)


class PackageBuildTest(ARCHIVE["StaticClientBuildTest"]):
    nfpm_environment = {"GRANARY_NFPM_OFFLINE": "1"}

    def build_packages(self, processor="x86_64", *, scratch=None, source=None, script="build-client-packages.sh",
                       prepare=None, program=PROGRAM, headers="  LOAD fixture", environment=None):
        """Run the packaging command with a stand-in for the compiler and its ELF output."""
        machine = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}[processor]

        def prepare_build(build):
            # Version and completions come from a script, so supply readelf's evidence separately.
            write(build.scratch / "bin/readelf", "#!/bin/sh\nprintf '%s\\n' "
                  f"'  Class: ELF64' '  Machine: {machine}' {shlex.quote(headers)}\n").chmod(0o755)
            if prepare:
                prepare(build)

        return self.build(environment={**self.nfpm_environment, **(environment or {})}, program=program,
                          gran=":", source=source, scratch=scratch, script=script, prepare=prepare_build,
                          host=f"{processor}-unknown-linux-gnu", target=f"{processor}-unknown-linux-musl")

    def copy_package_inputs(self, source):
        """Copy package source files into a scratch tree that tests can change."""
        for path in (*PACKAGING.glob("*.*"), PACKAGING / "debian-postinst", PACKAGING / "debian-postrm",
                     PACKAGING / "client-copyright", PACKAGING.parent / "LICENSE-APACHE",
                     PACKAGING.parent / "docs/operating-a-mount.md"):
            if path.is_file():
                write(source / path.relative_to(PACKAGING.parent), path.read_bytes())


class ClientPackageTests(PackageBuildTest):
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

    def built_packages(self, processor="x86_64"):
        """Return the toolchain fixture and directory of a successful package build."""
        build, archive, result = self.build_packages(processor)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        names = {DEB, RPM, EL7} if processor == "x86_64" else {DEB, RPM}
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

    def read_deb_control(self, package):
        """Return Debian's control fields and the two shipped maintainer scripts."""
        with tarfile.open(fileobj=io.BytesIO(read_member(package, "control.tar.gz"))) as control:
            entries = control.getmembers()
            self.assertCountEqual([entry.name for entry in entries],
                                  ["./control", "./md5sums", "./postinst", "./postrm"])
            for entry in entries:
                mode = 0o755 if entry.name in ("./postinst", "./postrm") else 0o644
                self.assertEqual((entry.mode, entry.uid, entry.gid, entry.uname, entry.gname, entry.mtime),
                                 (mode, 0, 0, "", "", EPOCH))
            return tuple(control.extractfile(f"./{name}").read().decode() for name in ("control", "postinst", "postrm"))

    def test_native_package_payloads_and_metadata(self):
        for processor, deb_arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
            with self.subTest(processor=processor):
                build, output = self.built_packages(processor)
                writer = ARCHIVE["NOTICES"]
                notices = writer["format_notices"](
                    writer["linked_packages"](build.write_output(), f"{processor}-unknown-linux-musl")).encode()
                for package in sorted(output.iterdir()):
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
        builder = source / "packaging/build-client-packages.sh"
        with builder.open("a", encoding="utf-8") as file:
            file.write(
                '\nprintf "%s\\n" "$CARGO_HOME" >> "$dropin_dir/10-systemd-219.conf"\n'
                'touch -r "$dropin_dir" "$dropin_dir/10-systemd-219.conf"\n'
                'sh "$source_dir/packaging/nfpm.sh" package -f "$source_dir/packaging/granary-client.yaml" '
                '-p rpm -t "$output_dir/granary-client-rhel7.rpm"\n')
        ARCHIVE["DEBIAN"]["commit_all"](source)

        def install_query_tools(build):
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

        _, _, result = self.build_packages(source=source, script="check-reproducible-client-packages.sh",
                                          prepare=install_query_tools)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertRegex(result.stderr, r"names\s+1 build-machine paths")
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
            (DEB, "postinst", postinst, ("configure", "configure 0.1.0~alpha.1-1"), True),
            (DEB, "postinst", postinst, ("triggered", "abort-upgrade 1.2.4-1", "abort-remove", "abort-deconfigure"),
             False),
            (DEB, "postrm", postrm, ("upgrade 1.2.4-1", "remove", "purge", "failed-upgrade 0.1.0~alpha.1-1",
                                     "abort-install", "abort-install 0.1.0~alpha.1-1",
                                     "abort-upgrade 0.1.0~alpha.1-1", "disappear granary 1.2.4-1"), False),
        ]
        for name in (RPM, EL7):
            rpm = output / name
            self.assertEqual(read_rpm(rpm, "--qf", "%{PREIN} %{PREUN}"), "(none) (none)")
            scripts += [(name, "postinstall", read_rpm(rpm, "--qf", "%{POSTIN}"), ("1", "2"), True),
                        (name, "postremove", read_rpm(rpm, "--qf", "%{POSTUN}"), ("0", "1", "2"), False)]
        for name, phase, script, arguments, creates in scripts:
            commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
            self.assertNotRegex(commands, r"\b(?:stop|disable|restart|try-restart|reload-or-restart|umount)\b")
            self.assertEqual(re.findall(r"\bsystemctl[^\n]*", commands), ["systemctl daemon-reload || :"])
            # Any other question about a path can wait for a mount that does not answer.
            self.assertEqual(re.findall(r"\[[^\n]*|\b(?:test|stat|ls|readlink|find)\s[^\n]*", commands),
                             ["[ -d /run/systemd/system ]; then"])
            for argument in arguments:
                for systemd in ("absent", "directory", "file"):
                    for state in ("empty", "dangling", "populated", "missing-cache-parent"):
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
                    self.check_install_script(command, "0", False, "absent", "empty")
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
        if systemd == "directory":
            log_kind, _, _, _, log_bytes = after.pop(log.name, (None,) * 5)
            self.assertEqual((log_kind, log_bytes), (stat.S_IFREG, b"daemon-reload\n"))
        for folder in folders:
            if creates and folder not in before and str(Path(folder).parent) in before:
                kind, mode, _, _, _ = after.pop(folder, (None,) * 5)
                self.assertEqual((kind, mode), (stat.S_IFDIR, 0o755), folder)
        self.assertEqual(after, before)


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

    def check_nfpm_extraction(self, *, binary_matches):
        """Exercise extraction from a pinned synthetic archive with independent binary pins."""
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
        result = subprocess.run(
            ["sh", script_path, "--version"], cwd=scratch,
            env={**os.environ, "PATH": f"{scratch / 'bin'}:{os.defpath}", "TMPDIR": str(scratch),
                 "GRANARY_NFPM_ARCHIVE": str(archive), "GRANARY_NFPM_BINARY": "", "GRANARY_NFPM_OFFLINE": "1",
                 "TAR_OPTIONS": "--strip-components=1", "GZIP": "--quiet"},
            capture_output=True, text=True, timeout=30)
        if binary_matches:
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
