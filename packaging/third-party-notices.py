#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Write the third-party notices for one static binary.

  python3 -I packaging/third-party-notices.py [--target TARGET] [--binary gran|granary-server] BUILD_OUTPUT > THIRD-PARTY-NOTICES

TARGET is x86_64-unknown-linux-musl by default, or aarch64-unknown-linux-musl
for an arm64 build.

BUILD_OUTPUT is what `cargo build --message-format=json-render-diagnostics`
printed on standard output with the compiler flag --print=link-args. It holds
a linker command for each binary. The notices list the packages named in that command
and not what the manifests declare: a declared crate that no code uses is
absent, and a feature that another package in the same build turns on is
included.

The license texts come from the sources of each package: the Cargo registry,
and the rust-src component of the toolchain for the Rust standard library and
LLVM's libunwind. The toolchain has no license text for the musl C library it
links, so packaging/ holds one. An input without a known text is refused.

The startup objects in the linker command need no notice: musl's license
exempts its own, and those from GCC carry the GCC Runtime Library Exception.
"""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tomllib
from urllib.parse import unquote

PACKAGING = Path(__file__).resolve().parent
REPOSITORY = PACKAGING.parent
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
TARGET = "x86_64-unknown-linux-musl"
TARGETS = (TARGET, "aarch64-unknown-linux-musl")
REBUILD = "use the output of one build by build_static_client in packaging/build-static-client.sh, which always links"
# The musl release that the pinned toolchain links.
MUSL_VERSION = "1.2.5"
# A license name without an extension or with a text ending. The two names with
# other dots in them are those that linked crates use.
LICENSE_FILE = re.compile(
    r"((un)?licen[cs]e|copying|copyright|notice)([-_][a-z0-9_-]+|-apache-2\.0_with_llvm-exception|\.bsd-3-clause)?"
    r"(\.(txt|md))?", re.IGNORECASE)
# zstd is offered under the BSD license or GPL-2.0. GranaryFS uses it under the
# BSD license, so the archive does not carry the GPL text.
UNUSED_TEXTS = {("zstd-sys", "zstd/COPYING")}
# Crates built from the Rust repository itself. They share its license texts.
RUST_CRATES = {
    "alloc", "compiler_builtins", "core", "panic_abort", "panic_unwind", "std", "std_detect", "unwind",
    "rustc_std_workspace_alloc", "rustc_std_workspace_core", "rustc_std_workspace_std",
}


@dataclass(frozen=True, order=True)
class Package:
    """A linked package with its license expression and any texts used in notices."""

    name: str
    version: str
    license: str
    texts: tuple[str, ...]


@dataclass(frozen=True, order=True)
class LinkedRecord:
    """Metadata for a linked part, independent of the checkout and toolchain paths.

    The rust-stdlib and toolchain-native license expressions are maintained here.
    The crates.io, repository and rust-vendored expressions come from manifests.
    Only crates.io records have a Cargo.lock checksum.
    """

    name: str
    version: str
    license: str
    origin: str
    checksum: str | None = None


def read_text(directory, file, name):
    """Read a license text of the named package, with Unix line endings and without blank lines at its ends.

    The file is a path below the directory. Refuses an empty text.
    """
    text = "\n".join((directory / file).read_text(encoding="utf-8").splitlines()).strip("\n")
    if not text.strip():
        raise ValueError(f"{name}: the license text {file} is empty")
    return text


def find_texts(directory, name, skip=()):
    """Return the license texts below a package's directory, in path order.

    Entries of skip are directories to leave out. Refuses a package without a text.
    """
    texts = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if (LICENSE_FILE.fullmatch(path.name) and path.is_file() and relative.parts[0] not in skip
                and (name, relative.as_posix()) not in UNUSED_TEXTS):
            texts.append(read_text(directory, relative, name))
    if not texts:
        raise ValueError(f"{name}: no license text in {directory}")
    return tuple(dict.fromkeys(texts))


def read_package(manifest, *, repository=False):
    """Read a package manifest and collect texts for third-party notices."""
    package = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]
    name = package["name"]
    if "license" not in package:
        raise ValueError(f"{name}: its manifest names no license")
    if not repository:
        return Package(name, package["version"], package["license"], find_texts(manifest.parent, name))
    inherited = [field for field in ("version", "license") if package[field] == {"workspace": True}]
    if inherited:
        workspace = tomllib.loads((REPOSITORY / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]
        for field in inherited:
            package[field] = workspace[field]
    return Package(name, package["version"], package["license"], ())


def read_cargo_package(message):
    """Read the package and identify its origin using the Cargo artifact ID."""
    source, _, identity = message["package_id"].partition("#")
    manifest = Path(message["manifest_path"])
    if source == CRATES_IO:
        origin = "crates.io"
    elif (source.startswith("path+file:///")
          and Path(unquote(source.removeprefix("path+file://"))) == manifest.parent
          and manifest.resolve().is_relative_to(REPOSITORY)):
        origin = "repository"
    else:
        # A package ID may hold only the version, and a library can be named differently from its package.
        raise ValueError(f"{message['package_id']} has an unsupported Cargo source, so inspect it with "
                         f"cargo tree --offline --locked -i {shlex.quote(message['package_id'])}")
    package = read_package(manifest, repository=origin == "repository")
    expected = f"{package.name}@{package.version}"
    if identity != expected and not (origin == "repository" and identity == package.version):
        raise ValueError(f"{package.name} has a Cargo package ID that disagrees with its manifest, so inspect it with "
                         f"cat {shlex.quote(str(manifest))}")
    return origin, package


def read_build_output(path, binary="gran"):
    """Return the link command arguments and compiler artifact messages."""
    arguments, artifacts, _ = read_build_messages(path, binary)
    return arguments, artifacts


def read_build_messages(path, binary):
    """Read a binary's link command and the build's artifact and build-script messages."""
    output_name = re.escape(binary.replace("-", "_")) + r"-[0-9a-f]{16}"
    commands, artifacts, build_scripts = [], [], {}
    for line in path.read_text(encoding="utf-8").splitlines():
        # Cargo starts each of its messages with a brace. The compiler prints
        # the linker commands between them.
        if line.startswith("{"):
            message = json.loads(line)
            if message["reason"] == "compiler-artifact":
                artifacts.append(message)
            elif message["reason"] == "build-script-executed":
                build_scripts.setdefault(message["package_id"], []).append(message)
            continue
        arguments = shlex.split(line)
        if "-o" in arguments and re.fullmatch(output_name, Path(arguments[arguments.index("-o") + 1]).name):
            commands.append(arguments)
    if len(commands) != 1:
        raise ValueError(f"{path}: found {len(commands)} linker commands for {binary}, expected one, so {REBUILD}")
    return commands[0], artifacts, build_scripts


def read_native_library(name, rustlib, target, binary="gran"):
    """Read the package behind a system library that the toolchain supplies for the target."""
    if name == "unwind":
        directory = rustlib / "src/rust/src/llvm-project/libunwind"
        return Package("LLVM libunwind", f"(from Rust {rust_version(rustlib)})", "Apache-2.0 WITH LLVM-exception",
                       find_texts(directory, "LLVM libunwind"))
    if name == "c":
        library = rustlib / target / "lib/self-contained/libc.a"
        if MUSL_VERSION.encode() + b"\0" not in library.read_bytes():
            raise ValueError(f"{library} is not musl {MUSL_VERSION}: update MUSL_VERSION and packaging/LICENSE-musl-*")
        return Package("musl", MUSL_VERSION, "MIT", (read_text(PACKAGING, f"LICENSE-musl-{MUSL_VERSION}", "musl"),))
    raise ValueError(f"{binary} links the native library {name}, which has no notice")


def executable_version(executable, build_output, binary, package):
    """Return the Cargo version of the compiler artifact for the exact executable."""
    _, artifacts = read_build_output(build_output, binary)
    artifact = find_executable_artifact(artifacts, executable, binary)
    return artifact_version(artifact, package)


def find_executable_artifact(artifacts, executable, binary):
    """Find the one compiler artifact for the named binary at this path."""
    matches = [row for row in artifacts
               if row["executable"] == str(executable) and row["target"]["name"] == binary
               and row["target"]["kind"] == ["bin"]]
    if len(matches) != 1:
        raise ValueError(f"expected one compiler artifact for {executable}, found {len(matches)}")
    return matches[0]


def artifact_version(artifact, package):
    """Read the supported release version from the binary artifact's package ID."""
    identity = artifact["package_id"]
    match = re.fullmatch(rf"path\+file://[^#]+#(?:{re.escape(package)}@)?"
                         r"([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+\.[0-9]+)?)", identity)
    if match is None:
        raise ValueError(f"unsupported package ID {identity!r}")
    return match[1]


def rust_version(rustlib):
    """Return the version of the toolchain that owns a lib/rustlib directory."""
    output = subprocess.run([rustlib.parents[1] / "bin/rustc", "--version"], check=True, capture_output=True, text=True)
    return output.stdout.split()[1]


def read_library_crate(name, rustlib):
    """Read a toolchain crate's origin and package from the standard library sources."""
    library = rustlib / "src/rust/library"
    if name in RUST_CRATES:
        # The Unicode tables in core have their own license, which rust-src lacks.
        package = "Rust standard library"
        unicode = read_text(rustlib.parents[1] / "share/doc/rust/licenses", "Unicode-3.0.txt", package)
        return "rust-stdlib", Package(package, rust_version(rustlib), "(Apache-2.0 OR MIT) AND Unicode-3.0",
                                      (*find_texts(library, package, skip=("vendor",)), unicode))
    found = [path for path in (library / "vendor").iterdir()
             if re.fullmatch(re.escape(name).replace("_", "[-_]") + r"-[0-9].*", path.name)]
    if len(found) != 1:
        raise ValueError(f"{name}: found {len(found)} sources in {library / 'vendor'}, expected one")
    return "rust-vendored", read_package(found[0] / "Cargo.toml")


def linked_parts(arguments, artifacts, target, binary):
    """Collect the linked packages, their Cargo artifacts and the toolchain's rustlib path."""
    if target not in TARGETS:
        raise ValueError(f"unsupported Linux musl target: {target}")
    built = {filename: message for message in artifacts for filename in message["filenames"]}
    crates = [Path(argument) for argument in arguments if argument.endswith(".rlib")]
    toolchain = [crate for crate in crates if crate.parent.parts[-4:] == ("lib", "rustlib", target, "lib")]
    if not toolchain:
        raise ValueError(f"the linker command for {binary} names no crate of the standard library")
    rustlib = toolchain[0].parents[2]
    packages = set()
    linked_artifacts = []
    for crate in crates:
        name = re.fullmatch(r"lib(.+)-[0-9a-f]{16}\.rlib", crate.name)
        if name is None:
            raise ValueError(f"{crate}: unreadable crate file name")
        if crate in toolchain:
            packages.add(read_library_crate(name[1], rustlib))
            continue
        # Cargo reports a package named on its command line by the copy
        # without a hash that it puts above deps/.
        message = built.get(str(crate)) or built.get(str(crate.parents[1] / f"lib{name[1]}.rlib"))
        if message is None:
            raise ValueError(f"{crate}: cargo reported no package for this crate")
        origin, package = read_cargo_package(message)
        packages.add((origin, package))
        linked_artifacts.append((origin, package, message))
    for argument in arguments:
        if argument.startswith("-l"):
            packages.add(("toolchain-native", read_native_library(argument.removeprefix("-l"), rustlib, target, binary)))
        elif argument.endswith((".a", ".so")):
            raise ValueError(f"{binary} links {argument}, which has no notice")
    return packages, linked_artifacts, rustlib


def linked_packages(build_output, target=TARGET, binary="gran"):
    """Return sorted third-party notice entries, deduplicated by package and texts."""
    packages, _, _ = linked_parts(*read_build_output(build_output, binary), target, binary)
    return sorted({package for origin, package in packages if origin != "repository"})


def find_lock_checksum(package, lock_packages):
    """Return the SHA-256 checksum from the unique crates.io lock entry for a package."""
    matches = [row for row in lock_packages
               if (row.get("name"), row.get("version"), row.get("source")) == (package.name, package.version, CRATES_IO)]
    if len(matches) != 1:
        raise ValueError(f"{package.name} {package.version}: found {len(matches)} crates.io entries in Cargo.lock, "
                         "expected one")
    checksum = matches[0].get("checksum")
    if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
        raise ValueError(f"{package.name} {package.version}: no valid SHA-256 checksum in Cargo.lock")
    return checksum


def linked_records(packages):
    """Return sorted metadata without local paths for the origin and package pairs of linked_parts()."""
    lock_packages = []
    if any(origin == "crates.io" for origin, _ in packages):
        lock_packages = tomllib.loads((REPOSITORY / "Cargo.lock").read_text(encoding="utf-8")).get("package", [])
    return sorted({
        LinkedRecord(package.name, package.version, package.license, origin,
                     find_lock_checksum(package, lock_packages) if origin == "crates.io" else None)
        for origin, package in sorted(packages)
    })


def format_notices(packages, binary="gran"):
    """Format the package list and each distinct license text once."""
    numbers = {}
    listing = []
    for package in packages:
        used = [str(numbers.setdefault(text, len(numbers) + 1)) for text in package.texts]
        listing.append(f"{package.name} {package.version}\n  License: {package.license}\n  Texts: {', '.join(used)}\n")
    if binary == "granary-server":
        header = (
            "Third-party notices for the static granary-server\n\n"
            "The packages below are named in the linker command of granary-server.\n"
            "See LICENSE-AGPL for the server and LICENSE-APACHE for shared GranaryFS crates.\n"
        )
    else:
        header = (
            "Third-party notices for the static gran client\n\n"
            "The packages below are the packages named in the linker command of gran,\n"
            "except those of GranaryFS itself, which is under the Apache License 2.0, in\n"
            "LICENSE-APACHE. Each entry gives the package's license and the numbers of\n"
            "the license texts that its sources carry. The texts follow the list.\n"
        )
    parts = [header, *listing]
    parts.extend(f"{'=' * 72}\nText {number}\n{'=' * 72}\n\n{text}\n" for text, number in numbers.items())
    return "\n".join(parts)


def main(arguments):
    """Write notices for one binary from the Linux musl build log."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--target", choices=sorted(TARGETS), default=TARGET)
    parser.add_argument("--binary", choices=("gran", "granary-server"), default="gran")
    parser.add_argument("build_output", type=Path)
    options = parser.parse_args(arguments)
    try:
        notices = format_notices(linked_packages(options.build_output, options.target, options.binary), options.binary)
    except (OSError, ValueError, KeyError) as error:
        print(f"Could not write the third-party notices: {error}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(notices.encode())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
