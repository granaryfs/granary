#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check a static client archive or a standalone client or server executable.

  SOURCE_DATE_EPOCH=SECONDS python3 -I packaging/check-client-archive.py ARCHIVE BUILD_OUTPUT
  python3 -I packaging/check-client-archive.py --check-program x86_64|aarch64 PROGRAM [BUILD_OUTPUT]

The archive must hold exactly the entries in FILES, in name order, with fixed
owner, mode and time, and with the bytes of the build and of this checkout. The
gran in it must be static and match the archive's processor.
BUILD_OUTPUT is the output that third-party-notices.py reads. It names the
built gran and what that gran links. The checksum file is read next to the
archive. Any difference fails the check. A wrong archive name or damaged gzip
data ends it at once; otherwise every difference is reported.

--check-program checks a standalone gran or granary-server for the named
processor. If given BUILD_OUTPUT, it also checks that the notices cover the
crates named in the executable.
"""

import gzip
import hashlib
import io
import os
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys
import tarfile
import tempfile
import zlib

PACKAGING = Path(__file__).resolve().parent
NOTICES = run_path(str(PACKAGING / "third-party-notices.py"))
# Each file in the archive: its mode, and its source in this checkout. The
# build supplies the two without one. build-client-archive.sh stages the files.
FILES = {
    "LICENSE-APACHE": (0o644, "LICENSE-APACHE"),
    "THIRD-PARTY-NOTICES": (0o644, None),
    "gran": (0o755, None),
    "gran-boot@.service": (0o644, "packaging/gran-boot@.service"),
    "gran-mount-systemd-219.conf": (0o644, "packaging/gran-mount-systemd-219.conf"),
    "gran-mount@.service": (0o644, "packaging/gran-mount@.service"),
    "operating-a-mount.md": (0o644, "docs/operating-a-mount.md"),
}
# The names that build-client-archive.sh and the Rust toolchain give the
# sources of registry and standard library crates in panic messages.
CRATE_PATH = re.compile(
    rb"/(?:cargo/registry/src/[A-Za-z0-9._-]+|rust/deps)/([A-Za-z0-9_-]+?)-([0-9]+\.[0-9]+\.[A-Za-z0-9.+-]+)/")


def built_gran(build_output):
    """Return the path of the gran that the build reports."""
    _, artifacts = NOTICES["read_build_output"](build_output)
    paths = [message["executable"] for message in artifacts if message["target"]["name"] == "gran" and message["executable"]]
    if len(paths) != 1:
        raise ValueError(f"{build_output}: found {len(paths)} built gran programs, expected one")
    return Path(paths[0])


def archive_stem(executable, build_output, processor):
    """Return the archive and folder stem for the built gran and its processor."""
    version = NOTICES["executable_version"](executable, build_output, "gran", "granary-cli")
    return f"granary-client-{version}-linux-{processor}"


def expected_entries(contents, epoch, top):
    """Return the metadata of every entry the archive must hold, in order."""
    entries = [(top, "directory", 0o755, 0, 0, "root", "root", epoch)]
    entries.extend((f"{top}/{name}", "file", FILES[name][0], 0, 0, "root", "root", epoch) for name in sorted(contents))
    return entries


def read_archive(tar, top):
    """Return the metadata of every entry of the uncompressed archive, in order, and the bytes of its files."""
    entries, contents = [], {}
    with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as archive:
        for member in archive:
            # isfile() would also accept AREGTYPE and CONTTYPE.
            kind = {tarfile.DIRTYPE: "directory", tarfile.REGTYPE: "file"}.get(member.type, "special")
            entries.append((member.name, kind, member.mode, member.uid, member.gid, member.uname, member.gname,
                            member.mtime))
            if kind == "file":
                contents[member.name.removeprefix(f"{top}/")] = archive.extractfile(member).read()
    return entries, contents


def program_problems(program, processor="x86_64", binary="gran"):
    """Return the reasons why the program is not a static ELF64 for the given processor."""
    machine, label = {"x86_64": ("Advanced Micro Devices X86-64", "x86-64"),
                      "aarch64": ("AArch64", "AArch64")}[processor]
    with tempfile.NamedTemporaryFile() as file:
        file.write(program)
        file.flush()
        result = subprocess.run(["readelf", "--wide", "--file-header", "--program-headers", "--dynamic", file.name],
                                capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    # readelf can exit with 0 after an error, so look for each fact it prints.
    found = []
    if result.returncode != 0 or not re.search(r"^  Class: +ELF64$", result.stdout, re.MULTILINE):
        return [f"{binary} is not a readable 64-bit ELF program: {result.stderr.strip()}"]
    if (not re.search(r"^  Type: +(EXEC|DYN)\b", result.stdout, re.MULTILINE)
            or not re.search(r"^  Entry point address: +0x0*[1-9a-fA-F][0-9a-fA-F]*$", result.stdout, re.MULTILINE)):
        found.append(f"{binary} is not an executable ELF program")
    if not re.search(rf"^  Machine: +{machine}$", result.stdout, re.MULTILINE):
        found.append(f"{binary} is not an {label} program")
    if not re.search(r"^  LOAD ", result.stdout, re.MULTILINE):
        found.append(f"{binary} has no program to load")
    if re.search(r"^  INTERP ", result.stdout, re.MULTILINE):
        found.append(f"{binary} needs a dynamic loader")
    if "(NEEDED)" in result.stdout:
        found.append(f"{binary} needs shared libraries")
    return found


def describe(entry):
    name, kind, mode, uid, gid, owner, group, mtime = entry
    return f"{name}: {kind}, mode {mode:04o}, owner {owner}:{group} ({uid}:{gid}), time {mtime}"


def notice_problems(program, packages, binary="gran"):
    """Compare the crate names in the program's source paths with the packages in its notices."""
    # The names in panic paths and the linker's inputs are independent evidence.
    listed = {(package.name, package.version) for package in packages}
    named = {(name.decode(), version.decode()) for name, version in CRATE_PATH.findall(program)}
    if not named:
        return [f"{binary} names no crate, so its notices could not be compared with it"]
    return [f"{binary} contains {name} {version}, which has no notice" for name, version in sorted(named - listed)]


def archive_checksum_matches(archive, packed):
    """Check that the sidecar names this archive and matches the supplied bytes."""
    checksum = archive.with_name(archive.name + ".sha256").read_text(encoding="utf-8")
    return checksum == f"{hashlib.sha256(packed).hexdigest()}  {archive.name}\n"


def problems(archive, build_output, epoch):
    """Return a line for each way the archive differs from what its build must give."""
    gran = built_gran(build_output)
    # Cargo places the program in TARGET/release. Check the linker inputs for
    # that target and the packed ELF for its processor before accepting the name.
    target = gran.parent.parent.name
    packages = NOTICES["linked_packages"](build_output, target)
    processor = target.split("-", 1)[0]
    top = archive_stem(gran, build_output, processor)
    if archive.name != f"{top}.tar.gz":
        return [f"archive name must be {top}.tar.gz"]
    expected = {name: (PACKAGING.parent / source).read_bytes() for name, (_, source) in FILES.items() if source}
    expected["gran"] = gran.read_bytes()
    expected["THIRD-PARTY-NOTICES"] = NOTICES["format_notices"](packages).encode()
    wanted = expected_entries(expected, epoch, top)

    packed = archive.read_bytes()
    try:
        # This reads the gzip data to its end, with its checksum and length.
        # tarfile alone would stop at the end mark of the tar data.
        tar = gzip.decompress(packed)
    except (EOFError, OSError, zlib.error) as error:
        return [f"the gzip data is damaged: {error}"]
    entries, contents = read_archive(tar, top)

    found = [f"missing or different: expected {describe(entry)}" for entry in wanted if entry not in entries]
    found.extend(f"extra or different: found {describe(entry)}" for entry in entries if entry not in wanted)
    if not found and entries != wanted:
        found.append(f"wrong order or repeated entries: {', '.join(entry[0] for entry in entries)}")
    found.extend(f"{name}: its bytes differ from its source" for name in sorted(expected.keys() & contents.keys())
                 if contents[name] != expected[name])

    found.extend(notice_problems(contents.get("gran", b""), packages))

    if "gran" in contents:
        found.extend(program_problems(contents["gran"], processor))

    # Bytes 3 to 7 of a gzip file are its flags, such as a stored name, and its time.
    if packed[3:8] != bytes(5):
        found.append("the gzip header stores a name or a time")
    if not archive_checksum_matches(archive, packed):
        found.append(f"{archive.name}.sha256 does not match the archive")
    return found


def main(arguments):
    """Check a client archive or a standalone ELF program and any build output supplied with it."""
    if len(arguments) in (3, 4) and arguments[0] == "--check-program" and arguments[1] in ("x86_64", "aarch64"):
        _, processor, program, *build_outputs = arguments
        try:
            contents = Path(program).read_bytes()
            binary = "granary-server" if Path(program).name == "granary-server" else "gran"
            found = program_problems(contents, processor, binary)
            if build_outputs:
                packages = NOTICES["linked_packages"](Path(build_outputs[0]), f"{processor}-unknown-linux-musl", binary)
                found.extend(notice_problems(contents, packages, binary))
        except (OSError, ValueError, KeyError) as error:
            found = [f"could not finish: {error}"]
        for problem in found:
            print(f"{program}: {problem}", file=sys.stderr)
        return int(bool(found))
    if (len(arguments) != 2 or arguments[0] == "--check-program"
            or not re.fullmatch(r"[0-9]+", os.environ.get("SOURCE_DATE_EPOCH", ""))):
        print(f"Usage: SOURCE_DATE_EPOCH=SECONDS python3 -I {Path(__file__).name} ARCHIVE BUILD_OUTPUT", file=sys.stderr)
        print(f"       python3 -I {Path(__file__).name} --check-program x86_64|aarch64 PROGRAM [BUILD_OUTPUT]", file=sys.stderr)
        return 2
    archive, build_output = map(Path, arguments)
    try:
        found = problems(archive, build_output, int(os.environ["SOURCE_DATE_EPOCH"]))
    except (OSError, ValueError, KeyError, tarfile.TarError) as error:
        found = [f"could not finish: {error}"]
    for problem in found:
        print(f"{archive.name}: {problem}", file=sys.stderr)
    if found:
        return 1
    print(f"Checked {archive.name}: {len(FILES)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
