#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check release inputs and assemble the files and notes for publication."""

import argparse
from hashlib import file_digest, sha256
import os
from pathlib import Path
import re
from runpy import run_path
from shutil import copyfile
import sys
import tarfile
import tomllib
from urllib.parse import urljoin
import zlib

ROOT = Path(__file__).absolute().parent.parent
REPOSITORY = "https://github.com/granaryfs/granary"
# The package and archive builders accept X.Y.Z and X.Y.Z-word.N.
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+\.[0-9]+)?")
SECTION = re.compile(r"^## (\S+).*$", re.MULTILINE)
REFERENCE = re.compile(r"^\[([^\]\n]+)\]: \S+$", re.MULTILINE)
# A link target after "](" or "[label]: ". Inline code is matched first and stays as it is.
LINK = re.compile(r"(?P<code>`[^`]+`)|(?P<prefix>\]\(|^\[[^\]\n]+\]: )(?P<target>[^\s)]+)", re.MULTILINE)
# The release notes are read line by line, so shapes that could hide or add a
# heading or a link target are refused instead of interpreted.
INLINE_CODE = re.compile(r"`[^`\n]+`")
UNSUPPORTED = {
    "HTML or an HTML entity outside inline code": re.compile(r"<[A-Za-z/!?]|&#?\w+;"),
    "a code block, or inline code that does not end on its line": re.compile(
        r"`|^ *~~~|^(?: {4}| {0,3}\t)[ \t]*\S", re.MULTILINE),
    "a heading that does not start with ## and one space": re.compile(
        r"^[ \t]+#|^##(?!#| \S)|^ *(?:-+|=+)[ \t]*$", re.MULTILINE),
    "a heading or a link definition in a list or a quote": re.compile(
        r"^(?:[ \t]*(?:[-+*>]|[0-9]+[.)]))+[ \t]*(?:#+(?:[ \t]|$)|\[[^\]\n]+\]:)", re.MULTILINE),
    "a link target that starts with /, < or a space": re.compile(r"\]\([\s</]"),
    "a link definition that is not written as [label]: target": re.compile(
        r"^[ \t]+\[[^\]\n]+\]:|^\[[^\]\n]+\]:(?! [^\s</]\S*$)|^[^\[\n]*\]:", re.MULTILINE),
    "a link definition next to other text": re.compile(
        r"^\[[^\]\n]+\]:.*\n(?!\n|\[[^\]\n]+\]:|\Z)|^(?!\[[^\]\n]+\]:).+\n\[[^\]\n]+\]:", re.MULTILINE),
}
ARCHITECTURES = {
    # uname -m: Debian and container name, RPM name, Rust target
    "x86_64": ("amd64", "x86_64", "x86_64-unknown-linux-musl"),
    "aarch64": ("arm64", "aarch64", "aarch64-unknown-linux-musl"),
}
PACKAGE_SYSTEMS = {
    "client-{version}-linux-{deb}.deb": "client for Debian and Ubuntu",
    "server-{version}-linux-{deb}.deb": "server for Debian and Ubuntu",
    "client-{version}-linux-{rpm}.rpm": "client for Rocky Linux, Fedora, Amazon Linux and openSUSE",
    "server-{version}-linux-{rpm}.rpm": "server for Rocky Linux, Fedora, Amazon Linux and openSUSE",
}
SBOM_DOWNLOAD = "granary-{product}-{version}-linux-{rpm}.cdx.json"
SBOM_BINARIES = {"client": "gran", "server": "granary-server"}


def release_version():
    """Read the common package version of the client and server manifests."""
    versions = []
    for crate in ("granary-cli", "granary-server"):
        manifest = ROOT / "crates" / crate / "Cargo.toml"
        with manifest.open("rb") as source:
            version = tomllib.load(source)["package"]["version"]
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            raise ValueError(f"{crate} has an unsupported package version {version!r}")
        versions.append(version)
    client, server = versions
    if client != server:
        raise ValueError(f"Client and server versions differ ({client} and {server})")
    return client


def check_directory(directory, names, *, directories=False):
    """Require exactly the named regular files or directories without symlinks."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"{directory} must be a directory")
    entries = {entry.name: entry for entry in directory.iterdir()}
    expected = set(names)
    missing = sorted(expected - entries.keys())
    extra = sorted(entries.keys() - expected)
    if missing or extra:
        raise ValueError(f"{directory} has missing entries {missing!r} and unexpected entries {extra!r}")
    for entry in entries.values():
        if entry.is_symlink() or not (entry.is_dir() if directories else entry.is_file()):
            raise ValueError(f"{entry} must be a regular {'directory' if directories else 'file'}")


def checksum_line(path, *, relative_to=None):
    """Format the SHA-256 of one file as a sha256sum record."""
    name = path.relative_to(relative_to) if relative_to is not None else path.name
    with path.open("rb") as source:
        return f"{file_digest(source, 'sha256').hexdigest()}  {name}\n"


def package_downloads(version, processor):
    """Return the packages in install order, followed by the SBOMs."""
    deb, rpm, _ = ARCHITECTURES[processor]
    downloads = {f"granary-{name.format(version=version, deb=deb, rpm=rpm)}": system
                 for name, system in PACKAGE_SYSTEMS.items()}
    if processor == "x86_64":
        downloads[f"granary-client-{version}-el7-{rpm}.rpm"] = "client for CentOS 7 and RHEL 7"
    downloads.update({SBOM_DOWNLOAD.format(product=product, version=version, rpm=rpm):
                      f"CycloneDX SBOM for the {product} binary" for product in SBOM_BINARIES})
    return downloads


def archive_name(version, processor):
    """Return the download filename for the architecture's static client archive."""
    _, rpm, _ = ARCHITECTURES[processor]
    return f"granary-client-{version}-linux-{rpm}.tar.gz"


def build_files(bundle, packages, archive):
    """Return the build paths in checksum order after checking the directory layout."""
    check_directory(bundle, ("release-packages", "release-archive"), directories=True)
    package_dir = bundle / "release-packages"
    archive_dir = bundle / "release-archive"
    check_directory(package_dir, packages)
    check_directory(archive_dir, (archive, f"{archive}.sha256"))
    return sorted((*package_dir.iterdir(), *archive_dir.iterdir()))


def verify_archive_program(path, expected):
    """Check the SHA-256 of the one regular gran member at the expected tar path."""
    name = f"{path.name.removesuffix('.tar.gz')}/gran"
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = [member for member in archive if member.name == name]
            if len(members) != 1:
                raise ValueError(f"{path.name} must hold exactly one {name}")
            member = members[0]
            if not member.isfile():
                raise ValueError(f"{name} in {path.name} must be a regular file")
            with archive.extractfile(member) as program:
                actual = file_digest(program, "sha256").hexdigest()
    except (OSError, EOFError, tarfile.TarError, zlib.error):
        raise ValueError(f"could not read {path.name}") from None
    if actual != expected:
        raise ValueError(f"SHA-256 of gran in {path.name} differs from the client SBOM")


def release_notes(version):
    """Render the version's notes, or the Unreleased section for a rehearsal."""
    # The licence comments stand above the title.
    _, title, markdown = (ROOT / "docs/release-notes.md").read_text(encoding="utf-8").partition("# Release notes\n")
    if not title:
        raise ValueError("docs/release-notes.md needs the title # Release notes")
    # Letters stand in for inline code, so that each line keeps its number.
    plain = INLINE_CODE.sub(lambda code: "x" * len(code[0]), markdown)
    for shape, pattern in UNSUPPORTED.items():
        if found := pattern.search(plain):
            line = markdown.count("\n", 0, found.start()) + 1
            raise ValueError(f"docs/release-notes.md has {shape}, {line} lines below the title; write it another way")
    headings = list(SECTION.finditer(markdown))
    ends = [heading.start() for heading in headings[1:]] + [len(markdown)]
    sections = {}
    for heading, end in zip(headings, ends):
        if heading[1] in sections:
            raise ValueError(f"docs/release-notes.md has more than one section for {heading[1]}")
        sections[heading[1]] = markdown[heading.end():end].strip()
    versioned = version in sections
    name = version if versioned else "Unreleased"
    if name not in sections:
        raise ValueError(f"docs/release-notes.md needs a ## {version} or ## Unreleased section")
    text = REFERENCE.sub("", sections[name]).rstrip()
    # Headings and link targets are no text.
    if not re.search(r"[^\W\d_]", re.sub(r"^#.*$|(?<=\])\([^)]*\)", "", text, flags=re.MULTILINE)):
        raise ValueError(f"docs/release-notes.md section for {name} has no text")
    # A link can be defined in another section. An unused definition is not shown.
    definitions = [match[0] for match in REFERENCE.finditer(markdown)]
    notes_url = f"{REPOSITORY}/blob/v{version}/docs/release-notes.md"
    body = LINK.sub(lambda link: link["code"] or link["prefix"] + urljoin(notes_url, link["target"]),
                    "\n".join([text, "", *definitions]).strip())

    early = "This is an early version of GranaryFS.\n\n" if "-" in version else ""
    downloads = []
    for processor, (deb, _, _) in ARCHITECTURES.items():
        label = processor if processor == "x86_64" else f"{deb} ({processor})"
        archive = archive_name(version, processor)
        downloads.append(f"### Downloads for {label} Linux\n\n")
        downloads.extend(f"- `{name}` – {system}.\n" for name, system in package_downloads(version, processor).items())
        downloads.append(f"- `{archive}` – static client archive.\n"
                         f"- `{archive}.sha256` – checksum for the static client archive.\n\n")
    return (early + "".join(downloads) +
            "### Verify downloads\n\n"
            "- `SHA256SUMS` – checksums for all the downloads above.\n\n"
            "Run `sha256sum --check --ignore-missing SHA256SUMS` to check that your downloads "
            "match the release checksums. Run `gh attestation verify FILE --repo granaryfs/granary` "
            "with the downloaded filename to verify its build provenance from this repository.\n\n"
            "For a GranaryFS package or static client archive, run "
            "`gh attestation verify FILE --repo granaryfs/granary --predicate-type https://cyclonedx.org/bom` "
            "with the downloaded filename. A successful check shows that this repository's workflow bound "
            "the SBOM to that file.\n\n"
            f"{body}\n"), versioned


def verify_build_descriptions(files, checksums, version, processor, read_application):
    """Check one build's archive checksum, SBOM targets and client program digest."""
    archive = archive_name(version, processor)
    sidecar = f"{archive}.sha256"
    if (files / sidecar).read_bytes() != checksums[archive].encode("ascii"):
        raise ValueError(f"{sidecar} does not match the archive")
    _, rpm, target = ARCHITECTURES[processor]
    hashes = {}
    for product, binary in SBOM_BINARIES.items():
        sbom = files / SBOM_DOWNLOAD.format(product=product, version=version, rpm=rpm)
        hashes[binary] = read_application(sbom, name=binary, version=version, target=target)
    verify_archive_program(files / archive, hashes["gran"])


def assemble_release(bundle, output, version):
    """Verify both builds and write the publication bundle and job outputs."""
    check_directory(bundle, ARCHITECTURES, directories=True)
    sources = [path for processor in ARCHITECTURES
               for path in build_files(bundle / processor, package_downloads(version, processor),
                                       archive_name(version, processor))]
    notes, versioned = release_notes(version)
    files = output / "files"
    output.mkdir()
    files.mkdir()
    for source in sources:
        copy = files / source.name
        copyfile(source, copy)
        if checksum_line(copy) != checksum_line(source):
            raise ValueError(f"the copy of {source.name} differs from the built file")
    checksums = {path.name: checksum_line(path) for path in sorted(files.iterdir(), key=lambda p: os.fsencode(p.name))}
    read_application = run_path(str(Path(__file__).resolve().with_name("sbom.py")))["read_application"]
    for processor in ARCHITECTURES:
        verify_build_descriptions(files, checksums, version, processor, read_application)
    sums = "".join(checksums.values()).encode("ascii")
    notes = notes.encode("utf-8")
    (files / "SHA256SUMS").write_bytes(sums)
    (output / "release-notes.md").write_bytes(notes)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as page:
            if versioned:
                print(f"Create and push the signed tag for this build.\n\n"
                      f"```sh\ngit tag -s -m \"GranaryFS {version}\" v{version} {os.environ['GITHUB_SHA']}\n"
                      f"git push origin refs/tags/v{version}\n```", file=page)
            else:
                print(f"This run can rehearse the release. Publication requires a ## {version} section "
                      "in docs/release-notes.md.", file=page)
    if github_output := os.environ.get("GITHUB_OUTPUT"):
        with open(github_output, "a", encoding="utf-8") as settings:
            print(f"version={version}\nhas-release-notes={str(versioned).lower()}", file=settings)
            print(f"sums<<END_SUMS\n{sums.decode('ascii')}END_SUMS", file=settings)
            print(f"sums-digest={sha256(sums).hexdigest()}", file=settings)
            print(f"notes-digest={sha256(notes).hexdigest()}", file=settings)


def main():
    """Validate, checksum or assemble release files."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    assemble = commands.add_parser("assemble", help="prepare a release from the build bundle")
    assemble.add_argument("bundle", type=Path)
    assemble.add_argument("output", type=Path)
    check = commands.add_parser("check-packages", help="validate the package folder for the install test")
    check.add_argument("directory", type=Path)
    check.add_argument("architecture", choices=ARCHITECTURES)
    for command, help_text in (
        ("build-sums", "write the SHA-256 records of the kept build files"),
        ("verify-build", "verify downloaded build files against BUILD_SUMS"),
    ):
        commands.add_parser(command, help=help_text).add_argument("bundle", type=Path)
    args = parser.parse_args()
    try:
        version = release_version()
        if args.command == "check-packages":
            packages = package_downloads(version, args.architecture)
            check_directory(args.directory, packages)
            deb, _, _ = ARCHITECTURES[args.architecture]
            print(version, deb, *(f"/packages/{name}" for name in packages if not name.endswith(".cdx.json")))
        elif args.command == "assemble":
            assemble_release(args.bundle, args.output, version)
        else:
            # The assemble runner verifies both builds, so the host cannot select their architectures.
            archives = {processor: archive_name(version, processor) for processor in ARCHITECTURES}
            found = [processor for processor, name in archives.items()
                     if (args.bundle / "release-archive" / name).is_file()]
            if len(found) != 1:
                raise ValueError(f"{args.bundle} must contain one of {', '.join(archives.values())} in release-archive")
            processor, = found
            files = build_files(args.bundle, package_downloads(version, processor), archives[processor])
            if args.command == "build-sums":
                sys.stdout.writelines(checksum_line(path, relative_to=args.bundle) for path in files)
            else:
                expected = os.environ.get("BUILD_SUMS", "").removesuffix("\n").split("\n")
                if len(expected) != len(files):
                    raise ValueError(f"expected SHA-256 records for all {len(files)} build files")
                for path, record in zip(files, expected):
                    if checksum_line(path, relative_to=args.bundle).removesuffix("\n") != record:
                        raise ValueError(f"checksum differs for {path.relative_to(args.bundle)}")
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"Release files: {error}")


if __name__ == "__main__":
    main()
