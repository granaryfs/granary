#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Offline controls for assembling, installing and publishing release files."""

import csv
import hashlib
import io
from itertools import chain, takewhile
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import shutil
import tarfile
import tomllib
import unittest
from unittest.mock import patch

PACKAGING = Path(__file__).resolve().parent
ROOT = PACKAGING.parent
WORKFLOW = ROOT / ".github/workflows/release.yml"
GUARD = runpy.run_path(str(ROOT / "scripts/check-fork-guard.py"))
ARCHIVE_TEST = runpy.run_path(str(PACKAGING / "test-client-archive.py"))
ScratchTest = ARCHIVE_TEST["ScratchTest"]
SUPPORT = runpy.run_path(str(ROOT / "scripts/workflow-test-support.py"))
WRITE_EXECUTABLE = runpy.run_path(str(ROOT / "scripts/executable-test-support.py"))["write_executable"]
RELEASE = runpy.run_path(str(PACKAGING / "assemble-release.py"))
VERSION = "0.1.0-alpha.1"
DEBS = ("granary-client-0.1.0-alpha.1-linux-amd64.deb", "granary-server-0.1.0-alpha.1-linux-amd64.deb")
RPMS = ("granary-client-0.1.0-alpha.1-linux-x86_64.rpm", "granary-server-0.1.0-alpha.1-linux-x86_64.rpm")
EL7 = "granary-client-0.1.0-alpha.1-el7-x86_64.rpm"
ARCHIVE = "granary-client-0.1.0-alpha.1-linux-x86_64.tar.gz"
ARM_DEBS = tuple(name.replace("amd64", "arm64") for name in DEBS)
ARM_RPMS = tuple(name.replace("x86_64", "aarch64") for name in RPMS)
ARM_ARCHIVE = ARCHIVE.replace("x86_64", "aarch64")
ARM_TARGET = "aarch64-unknown-linux-musl"
# A stand-in that only notes how it was called.
LOG_CALL = """\
import json, os, sys
with open(os.environ["LOG"], "a") as log:
    print(json.dumps(sys.argv[1:]), file=log)
"""
SBOMS = ("granary-client-0.1.0-alpha.1-linux-x86_64.cdx.json",
         "granary-server-0.1.0-alpha.1-linux-x86_64.cdx.json")
ARM_SBOMS = tuple(name.replace("x86_64", "aarch64") for name in SBOMS)
DOWNLOADS = (EL7, *DEBS, *RPMS, *SBOMS, ARCHIVE, f"{ARCHIVE}.sha256",
             *ARM_DEBS, *ARM_RPMS, *ARM_SBOMS, ARM_ARCHIVE, f"{ARM_ARCHIVE}.sha256")
SBOM_VERIFY = "gh attestation verify FILE --repo granaryfs/granary --predicate-type https://cyclonedx.org/bom"
ATTEST_ACTION = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
GRAN = ARCHIVE_TEST["elf_program"]()
ARM_GRAN = ARCHIVE_TEST["elf_program"](machine=183)
GRAN_DIGEST = hashlib.sha256(GRAN).hexdigest()
GRAN_MEMBER = f"{ARCHIVE.removesuffix('.tar.gz')}/gran"
APPLICATION_SBOM = runpy.run_path(str(PACKAGING / "test-sbom.py"))["application_sbom"]
IMAGES = (
    "docker.io/library/debian:12", "docker.io/library/debian:13", "docker.io/library/ubuntu:22.04",
    "docker.io/library/ubuntu:24.04", "docker.io/library/ubuntu:26.04", "quay.io/rockylinux/rockylinux:8",
    "quay.io/rockylinux/rockylinux:9", "quay.io/rockylinux/rockylinux:10", "docker.io/library/fedora:45",
    "docker.io/library/amazonlinux:2023", "docker.io/opensuse/leap:16.0", "quay.io/centos/centos:7",
)


class ReleaseTest(ScratchTest):
    def setUp(self):
        """Make a standalone checkout fixture and its build outputs."""
        self.directory = self.scratch()
        self.source = self.directory / "source"
        (self.source / "packaging").mkdir(parents=True)
        (self.source / "docs").mkdir()
        self.notes = self.source / "docs/release-notes.md"
        self.write_notes(f"## {VERSION} (2027-01-01)\n\nA release.\n")
        for product in ("cli", "server"):
            manifest = self.source / f"crates/granary-{product}/Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(f'[package]\nversion = "{VERSION}"\n')
        for name in ("assemble-release.py", "test-install-packages.sh"):
            script = self.source / "packaging" / name
            script.symlink_to(PACKAGING / name)
        self.builds = self.directory / "release-build"
        self.bundle = self.builds / "x86_64"
        self.arm_bundle = self.builds / "aarch64"
        self.packages = self.bundle / "release-packages"
        self.archive = self.bundle / "release-archive"
        self.write_build(self.bundle, (EL7, *DEBS, *RPMS), SBOMS, ARCHIVE, GRAN, "x86_64-unknown-linux-musl")
        self.write_build(self.arm_bundle, (*ARM_DEBS, *ARM_RPMS), ARM_SBOMS, ARM_ARCHIVE, ARM_GRAN, ARM_TARGET)
        self.output = self.directory / "final"
        self.outputs = self.directory / "outputs"
        self.artifacts = self.scratch()
        self.context = {}
        self.log = self.directory / "calls"
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.env = os.environ | {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(self.outputs), "GITHUB_STEP_SUMMARY": "", "LC_ALL": "C", "LOG": str(self.log),
        }
        self.machine("x86_64")

    def run_command(self, *args, directory=None, settings=None, script=None):
        """Run a release command with the fixture inputs and capture its result."""
        return subprocess.run(args, cwd=directory or self.directory, env=self.env | (settings or {}),
                              input=script, capture_output=True, text=True, timeout=15, check=False)

    def write_notes(self, sections):
        """Put sections below the licence comment and title of the release notes."""
        self.notes.write_text(f"<!-- A licence comment. -->\n\n# Release notes\n\n{sections}")

    def write_archive(self, entries, directory=None, name=ARCHIVE):
        """Write a tar.gz and a matching sidecar, using a symlink for an entry with no bytes."""
        path = (directory or self.archive) / name
        with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in entries:
                member = tarfile.TarInfo(name)
                if data is None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "other"
                    archive.addfile(member)
                else:
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_name(f"{path.name}.sha256").write_text(f"{digest}  {path.name}\n")

    def write_build(self, bundle, package_names, sbom_names, name, gran, target):
        """Write one build fixture with names independent of the release assembler."""
        packages, archive = bundle / "release-packages", bundle / "release-archive"
        for directory in (packages, archive):
            directory.mkdir(parents=True)
        for package in package_names:
            (packages / package).write_text(package)
        for sbom, binary, program in zip(sbom_names, ("gran", "granary-server"), (gran, b"server\n")):
            (packages / sbom).write_text(json.dumps(APPLICATION_SBOM(program, binary, VERSION, target)))
        self.write_archive([(f"{name.removesuffix('.tar.gz')}/gran", gran)], archive, name)

    def assemble(self, error=None, *, bundle=None):
        """Assemble the fixture or assert that assembly refuses it."""
        script = self.source / "packaging/assemble-release.py"
        self.assertTrue(script.is_file(), "assemble-release.py is missing")
        result = self.run_command(sys.executable, "-I", script, "assemble", bundle or self.builds, self.output)
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
            self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
            self.assertFalse(self.outputs.exists())
            if self.output.exists():
                shutil.rmtree(self.output)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            return (self.output / "release-notes.md").read_text()

    def test_release_requires_both_architectures_and_accepts_the_complete_set(self):
        """Require both build directories even when a valid x86_64 bundle is supplied."""
        self.assemble("unexpected entries", bundle=self.bundle)
        bundles = self.directory / "builds"
        shutil.copytree(self.bundle, bundles / "x86_64")
        self.assemble("missing entries ['aarch64']", bundle=bundles)
        shutil.copytree(self.arm_bundle, bundles / "aarch64")
        shutil.rmtree(bundles / "x86_64")
        self.assemble("missing entries ['x86_64']", bundle=bundles)
        self.assemble()

    def test_assembly_refuses_arm64_name_changes_and_el7(self):
        """Require exactly the arm64 filenames and exclude the EL7 package."""
        packages = self.arm_bundle / "release-packages"
        path = packages / ARM_RPMS[0]
        for wrong, error in ((None, "missing entries"), (RPMS[0], "unexpected entries"),
                             (EL7.replace("x86_64", "aarch64"), "unexpected entries")):
            with self.subTest(wrong=wrong):
                data = path.read_bytes()
                if wrong and wrong.startswith(f"granary-client-{VERSION}-el7"):
                    (packages / wrong).touch()
                else:
                    path.unlink()
                    if wrong:
                        (packages / wrong).write_bytes(data)
                try:
                    self.assemble(f"{error} ['{wrong or path.name}']")
                finally:
                    if wrong:
                        (packages / wrong).unlink()
                    path.write_bytes(data)

    def test_assembly_refuses_cross_architecture_sboms(self):
        """Check the application target of each SBOM against its build architecture."""
        for product, x86, arm in zip(("client", "server"), SBOMS, ARM_SBOMS):
            paths = (self.packages / x86, self.arm_bundle / "release-packages" / arm)
            originals = [path.read_bytes() for path in paths]
            for path, original, wrong, target in zip(
                paths, originals, reversed(originals), ("x86_64-unknown-linux-musl", ARM_TARGET)
            ):
                with self.subTest(product=product, target=target):
                    path.write_bytes(wrong)
                    self.assemble(f"{path.name!r} has an invalid SBOM (expected application target {target})")
                    path.write_bytes(original)
            for path, wrong in zip(paths, reversed(originals)):
                path.write_bytes(wrong)
            self.assemble("expected application target x86_64-unknown-linux-musl")
            for path, original in zip(paths, originals):
                path.write_bytes(original)

    def test_assembly_refuses_program_from_the_other_archive(self):
        """A fresh sidecar cannot make the other build's program match the client SBOM."""
        for processor, name, wrong, original in (("x86_64", ARCHIVE, ARM_GRAN, GRAN),
                                                  ("aarch64", ARM_ARCHIVE, GRAN, ARM_GRAN)):
            with self.subTest(processor=processor):
                folder = self.builds / processor / "release-archive"
                member = f"{name.removesuffix('.tar.gz')}/gran"
                self.write_archive([(member, wrong)], folder, name)
                self.assemble(f"SHA-256 of gran in {name} differs from the client SBOM")
                self.write_archive([(member, original)], folder, name)

    def test_missing_file_is_refused(self):
        (self.packages / EL7).unlink()
        self.assemble("missing")

    def test_extra_file_is_refused(self):
        (self.archive / ".extra").touch()
        self.assemble(".extra")

    def test_missing_sbom_is_refused(self):
        (self.packages / SBOMS[0]).unlink()
        self.assemble(f"missing entries ['{SBOMS[0]}']")

    def test_extra_sbom_is_refused(self):
        (self.packages / "extra.cdx.json").write_bytes((self.packages / SBOMS[0]).read_bytes())
        self.assemble("unexpected entries ['extra.cdx.json']")

    def test_swapped_sboms_are_refused(self):
        client, server = (self.packages / name for name in SBOMS)
        client_bytes, server_bytes = client.read_bytes(), server.read_bytes()
        client.write_bytes(server_bytes)
        server.write_bytes(client_bytes)
        self.assemble("expected application name gran")

    def test_sbom_version_and_target_must_match_for_each_binary(self):
        for name, binary, program in zip(SBOMS, ("gran", "granary-server"), (GRAN, b"server\n")):
            path = self.packages / name
            original = path.read_bytes()
            for version, target, error in (
                ("0.2.0", "x86_64-unknown-linux-musl", f"expected application version {VERSION}"),
                (VERSION, "aarch64-unknown-linux-musl", "expected application target x86_64-unknown-linux-musl"),
            ):
                with self.subTest(binary=binary, error=error):
                    path.write_text(json.dumps(APPLICATION_SBOM(program, binary, version, target)))
                    self.assemble(error)
            path.write_bytes(original)

    def test_malformed_sbom_is_refused(self):
        for name, document in (("truncated", b"{ truncated\n"), ("not UTF-8", b'"\xff"'),
                               ("nested too deeply", b"[" * 1_000_000)):
            with self.subTest(name):
                (self.packages / SBOMS[0]).write_bytes(document)
                self.assemble(f"{SBOMS[0]!r} has an invalid SBOM (invalid CycloneDX JSON)")

    def test_sbom_application_fields_must_be_present_unique_and_well_formed(self):
        path = self.packages / SBOMS[0]
        target_error = "expected application target x86_64-unknown-linux-musl"
        hash_error = "expected one application SHA-256 with 64 lowercase hexadecimal digits"
        malformed_properties = "expected application properties with one"
        malformed_hashes = "expected application hashes with one"
        for field, value, diagnostic in (
            ("bomFormat", "SPDX", "expected CycloneDX 1.6"),
            ("specVersion", "1.5", "expected CycloneDX 1.6"),
            ("type", "library", "expected application type"),
            ("name", None, "expected application name"),
            ("name", ["gran"], "expected application name"),
            ("version", None, "expected application version"),
            ("version", 1, "expected application version"),
            ("properties", None, malformed_properties),
            ("properties", {"name": "granaryfs:target"}, malformed_properties),
            ("properties", [], target_error),
            ("properties", [None], malformed_properties),
            ("properties", [{"name": "granaryfs:target", "value": "x86_64-unknown-linux-musl"}] * 2, target_error),
            ("hashes", None, malformed_hashes),
            ("hashes", {"alg": "SHA-256"}, malformed_hashes),
            ("hashes", [], hash_error),
            ("hashes", [None], malformed_hashes),
            ("hashes", [{"alg": "SHA-256", "content": GRAN_DIGEST}] * 2, hash_error),
            *(("hashes", [{"alg": algorithm, "content": content}], hash_error) for algorithm, content in (
                ("SHA-512", GRAN_DIGEST), ("SHA-256", GRAN_DIGEST.upper()), ("SHA-256", GRAN_DIGEST[1:]),
                ("SHA-256", GRAN_DIGEST + "0"), ("SHA-256", "x" * 64))),
            ("hashes", [{"alg": "SHA-256", "content": 42}], hash_error),
        ):
            with self.subTest(field=field, value=value):
                bom = APPLICATION_SBOM(GRAN, "gran", VERSION)
                fields = bom if field in ("bomFormat", "specVersion") else bom["metadata"]["component"]
                if value is None:
                    del fields[field]
                else:
                    fields[field] = value
                path.write_text(json.dumps(bom))
                self.assemble(diagnostic)
        original = json.dumps(APPLICATION_SBOM(GRAN, "gran", VERSION))
        for field in ('"metadata":', '"component":', '"name": "gran",', '"alg": "SHA-256",'):
            with self.subTest(duplicate=field):
                start = original.index(field)
                if field.endswith(":"):
                    duplicate = f"{field} {{}}, "
                else:
                    duplicate = f"{field} "
                path.write_text(original[:start] + duplicate + original[start:])
                self.assemble("duplicate JSON field")
        for document in (b"[]", b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": []}',
                         b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": []}}'):
            with self.subTest(document=document):
                path.write_bytes(document)
                self.assemble("CycloneDX")
        path.write_text(original.replace('"version": 1', '"version": NaN', 1))
        self.assemble("invalid CycloneDX JSON")

    def test_archive_gran_must_match_the_client_sbom(self):
        self.write_archive([(GRAN_MEMBER, b"a different gran program\n")])
        self.assemble("differs from the client SBOM")

    def test_archive_gran_must_be_one_regular_file_at_the_expected_path(self):
        other = GRAN_MEMBER.removesuffix("gran") + "other"
        for entries, diagnostic in (
            ([(other, GRAN), ("other/gran", GRAN)], "must hold exactly one"),
            ([(GRAN_MEMBER, GRAN), (GRAN_MEMBER, GRAN)], "must hold exactly one"),
            ([(other, GRAN), (GRAN_MEMBER, None)], "must be a regular file"),
        ):
            with self.subTest(entries=entries):
                self.write_archive(entries)
                self.assemble(diagnostic)

    def test_archive_with_valid_sidecar_must_be_readable(self):
        data = b"not a tar.gz\n"
        (self.archive / ARCHIVE).write_bytes(data)
        (self.archive / f"{ARCHIVE}.sha256").write_text(f"{hashlib.sha256(data).hexdigest()}  {ARCHIVE}\n")
        self.assemble("could not read")

    def test_extra_folder_is_refused(self):
        (self.bundle / "extra-folder").mkdir()
        self.assemble("extra-folder")

    def test_wrong_version_in_filename_is_refused(self):
        (self.packages / EL7).rename(self.packages / EL7.replace(VERSION, "0.2.0"))
        self.assemble("0.2.0")

    def test_client_and_server_versions_must_agree(self):
        (self.source / "crates/granary-server/Cargo.toml").write_text('[package]\nversion = "0.2.0"\n')
        self.assemble("versions differ")

    def test_unsupported_version_is_refused(self):
        (self.source / "crates/granary-server/Cargo.toml").write_text('[package]\nversion = "0.2"\n')
        self.assemble("unsupported package version")

    def test_symlink_is_refused(self):
        path = self.packages / EL7
        path.symlink_to(path.rename(self.directory / EL7))
        self.assemble("must be a regular file")

    def test_changed_copy_is_refused(self):
        def damaged_copy(source, copy):
            """Simulate a copy whose destination differs from the source."""
            copy.write_bytes(source.read_bytes() + b"x")

        with patch.dict(RELEASE["assemble_release"].__globals__, ROOT=self.source, copyfile=damaged_copy):
            with self.assertRaisesRegex(ValueError, "differs from the built file"):
                RELEASE["assemble_release"](self.builds, self.output, VERSION)

    def test_archive_must_match_its_checksum(self):
        (self.archive / ARCHIVE).write_bytes(b"changed")
        self.assemble("does not match the archive")

    def test_files_keep_their_bytes_and_sums_are_in_byte_order(self):
        self.assemble()
        names = sorted(DOWNLOADS, key=os.fsencode)
        built = {path.name: path.read_bytes() for path in self.builds.glob("*/*/*")}
        self.assertEqual({path.name for path in (self.output / "files").iterdir()}, {*names, "SHA256SUMS"})
        self.assertEqual({name: (self.output / "files" / name).read_bytes() for name in names}, built)
        expected = "".join(f"{hashlib.sha256(built[name]).hexdigest()}  {name}\n" for name in names)
        self.assertEqual((self.output / "files/SHA256SUMS").read_text(), expected)
        self.assertIn(expected, self.outputs.read_text())

    def test_version_section_and_download_instructions(self):
        with self.notes.open("a") as notes:
            notes.write("## 0.0.1\n\nOlder release.\n")
        body = self.assemble()
        for line in ("early version", "A release.", *(f"- `{name}` – " for name in (*DEBS, *RPMS, EL7, ARCHIVE)),
                     f"- `{SBOMS[0]}` – CycloneDX SBOM for the client binary.",
                     f"- `{SBOMS[1]}` – CycloneDX SBOM for the server binary.",
                     f"- `{ARCHIVE}.sha256` – ", "- `SHA256SUMS` – ",
                     "sha256sum --check --ignore-missing SHA256SUMS",
                     "`gh attestation verify FILE --repo granaryfs/granary`"):
            self.assertIn(line, body)
        self.assertNotIn("Older release.", body)
        self.assertIn("has-release-notes=true", self.outputs.read_text())

    def test_sbom_verification_instructions(self):
        for source, text in (("release notes", self.assemble()),
                             ("packaging README", (PACKAGING / "README.md").read_text())):
            with self.subTest(source=source):
                self.assertIn(f"`{SBOM_VERIFY}`", text)
                self.assertIn("this repository's workflow bound the SBOM to that file", " ".join(text.split()))

    def test_release_notes_list_the_downloads_by_architecture(self):
        """Give each architecture its own download list."""
        body = self.assemble()
        x86, heading, arm = body.partition("### Downloads for arm64 (aarch64) Linux\n")
        self.assertTrue(heading, "missing arm64 download heading")
        self.assertIn("### Downloads for x86_64 Linux", x86)
        for section, names in ((x86, (*DEBS, *RPMS, EL7, *SBOMS, ARCHIVE)),
                               (arm, (*ARM_DEBS, *ARM_RPMS, *ARM_SBOMS, ARM_ARCHIVE))):
            self.assertEqual(set(re.findall(r"^- `(granary-[^`]+)`", section, re.MULTILINE)),
                             {*names, f"{names[-1]}.sha256"})

    def test_summary_supplies_the_signed_tag_command_for_the_built_commit(self):
        sha = "a" * 40
        summary = self.directory / "summary.md"
        self.env |= {"GITHUB_SHA": sha, "GITHUB_STEP_SUMMARY": str(summary)}
        self.assemble()
        self.assertTrue(summary.exists(), "release summary is missing")
        self.assertIn(f'git tag -s -m "GranaryFS {VERSION}" v{VERSION} {sha}', summary.read_text())
        self.assertIn(f"git push origin refs/tags/v{VERSION}", summary.read_text())

    def test_unreleased_section_is_usable_for_rehearsal(self):
        summary = self.directory / "summary.md"
        self.env["GITHUB_STEP_SUMMARY"] = str(summary)
        self.write_notes("## Unreleased\n\nNext changes.\n")
        self.assertIn("Next changes.", self.assemble())
        self.assertIn(f"Publication requires a ## {VERSION} section", summary.read_text())
        self.assertNotIn("git tag", summary.read_text())
        self.assertIn("has-release-notes=false", self.outputs.read_text())

    def test_notes_without_a_usable_section_are_refused(self):
        for sections, error in (
            ("## 0.0.1\n\nOlder release.\n", f"needs a ## {VERSION} or ## Unreleased section"),
            (f"## {VERSION}\n\n## Unreleased\n\nNext.\n", f"section for {VERSION} has no text"),
            (f"## {VERSION}\n\n[a]: b.md\n", f"section for {VERSION} has no text"),
            (f"## {VERSION}\n\n### Added\n\n-\n\n## 0.0.1\n\nOld.\n", "a heading that does not start"),
            (f"## {VERSION}\n\n### Added\n\n## 0.0.1\n\nOld.\n", f"section for {VERSION} has no text"),
            (f"## {VERSION}\n\n1.\n", f"section for {VERSION} has no text"),
            (f"## {VERSION}\n\n[](cli.md)\n", f"section for {VERSION} has no text"),
            (f"## {VERSION}\n\n### Changes\n\n___\n", f"section for {VERSION} has no text"),
            (f"## {VERSION}\n\nA.\n\n## {VERSION}\n\nB.\n", f"more than one section for {VERSION}"),
        ):
            with self.subTest(sections=sections):
                self.write_notes(sections)
                self.assemble(error)
        self.notes.write_text(f"## {VERSION}\n\nA release.\n")
        self.assemble("needs the title # Release notes")

    def test_notes_that_could_hide_a_heading_or_link_are_refused(self):
        for text, shape in (
            (f"<!--\n## {VERSION}\nHidden.\n-->", "HTML"),
            ("```\n## 0.0.1\n```", "a code block"), ("~~~\n## 0.0.1\n~~~", "a code block"),
            (" ## 0.0.1", "a heading that does not"), ("0.0.1\n---", "a heading that does not"),
            ("0.0.1\n===", "a heading that does not"), ("##  0.0.1", "a heading that does not"),
            ("##\t0.0.1", "a heading that does not"),
            ("[a](/docs/cli.md)", "a link target"), ("[a](<cli.md>)", "HTML"), ("[a]( cli.md)", "a link target"),
            (f"<pre>\n## {VERSION}\nExample.\n</pre>", "HTML"), ("&nbsp;", "HTML"),
            ("`a\nb`", "a code block"), ("    code", "a code block"), ("\tcode", "a code block"), ("> ## 0.0.1", "a heading or a link definition in a list"),
            ("1. - # 0.0.1", "a heading or a link definition in a list"),
            ("- [a]: cli.md", "a heading or a link definition in a list"),
            ('[a]: cli.md\n  "Title"', "a link definition"), ('[a]: cli.md "Title"', "a link definition"),
            ("[the\nguide]: cli.md", "a link definition"), ("[a]: cli.md\nText.", "a link definition"), ("Text.\n[a]: cli.md", "a link definition"),
            ("[a]: /docs/cli.md", "a link definition"), ("[a]:cli.md", "a link definition"),
            ("[a]:\tcli.md", "a link definition"), (" [a]: cli.md", "a link definition"),
        ):
            with self.subTest(text=text):
                self.write_notes(f"## Unreleased\n\nNext.\n\n{text}\n")
                self.assemble(f"docs/release-notes.md has {shape}")

    def outputs_of(self, path):
        """Read the names and values that a step wrote to GITHUB_OUTPUT."""
        written = {}
        lines = iter(path.read_text().splitlines() if path.exists() else ())
        for line in lines:
            if "<<" in line:
                name, end = line.split("<<", 1)
                value = list(takewhile(lambda text: text != end, chain(lines, (None,))))
                self.assertNotIn(None, value, f"{name} has no end mark {end}")
                written[name] = "\n".join(value)
            else:
                name, written[name] = line.split("=", 1)
        return written

    def replay(self, job_id, attempt="1"):
        """Run one job of the workflow with local artifacts and return its last result and its directory."""
        _, jobs = SUPPORT["workflow_mappings"](GUARD, WORKFLOW.name, WORKFLOW.read_text())
        job, sha = jobs[job_id], "a" * 40
        temporary, directory = self.scratch(), self.scratch()
        context = self.context | {"runner.temp": str(temporary), "github.sha": sha, "github.token": "job-token",
                                  "github.repository": "granaryfs/granary"}

        def expand(settings):
            """Fill in the expressions. An unknown one is an error."""
            return {name: re.sub(r"\$\{\{ (.+?) \}\}", lambda match: context[match[1]], value)
                    for name, value in (settings or {}).items()}

        environment = {"RUNNER_TEMP": str(temporary), "GITHUB_SHA": sha, "GITHUB_RUN_ATTEMPT": attempt,
                       **expand(job.get("env"))}
        result = None
        for step in job["steps"]:
            action, settings = step.get("uses", "").partition("@")[0], expand(step.get("with"))
            if action == "actions/checkout":
                self.assertEqual(settings, {"ref": sha, "persist-credentials": "false"})
                directory = self.source
            elif action == "actions/upload-artifact":
                shutil.copytree(settings["path"], self.artifacts / settings["name"])
            elif action == "actions/download-artifact":
                shutil.copytree(self.artifacts / settings["name"], directory / settings["path"], symlinks=True)
            elif action == "actions/attest":
                call = ["attest"]
                sbom = settings.get("sbom-path")
                if sbom:
                    self.assertEqual(step["uses"], ATTEST_ACTION, "SBOM attestation action pin")
                    self.assertTrue((directory / sbom).is_file(), f"SBOM not found: {sbom}")
                    # The action takes a file for CycloneDX only if it has these fields.
                    document = json.loads((directory / sbom).read_bytes())
                    for field in ("bomFormat", "serialNumber", "specVersion"):
                        self.assertTrue(document.get(field), f"SBOM without {field}")
                    call = ["attest-sbom", Path(sbom).name]
                # The guard preserves the literal block marker and indentation.
                records = csv.reader(settings["subject-path"].removeprefix("|\n").splitlines(), skipinitialspace=True)
                patterns = [field.strip() for row in records for field in row if field.strip()]
                self.assertTrue(patterns, "attestation needs a subject path")
                attested = []
                for pattern in patterns:
                    if sbom:
                        self.assertNotRegex(pattern, r"^!|[*?\[\]]", "SBOM subject must be a literal path")
                    matches = [path.name for path in directory.glob(pattern) if path.is_file()]
                    self.assertTrue(matches, f"subject not found: {pattern}")
                    attested.extend(matches)
                with self.log.open("a") as log:
                    print(json.dumps([*call, *sorted(attested)]), file=log)
            else:
                self.assertEqual(action, "")
                output = temporary / "step-output"
                output.unlink(missing_ok=True)
                result = self.run_command(
                    "bash", "-e", "-c", SUPPORT["literal_run"](step), directory=directory,
                    settings=environment | expand(step.get("env")) | {"GITHUB_OUTPUT": str(output)})
                if result.returncode:
                    return result, directory
                if "id" in step:
                    context |= {f"steps.{step['id']}.outputs.{name}": value
                                for name, value in self.outputs_of(output).items()}
        self.context |= {f"needs.{job_id}.outputs.{name}": value for name, value in expand(job.get("outputs")).items()}
        return result, directory

    def build(self):
        """Replay both build jobs with stand-ins for tools and kept build outputs."""
        for name in ("sudo", "rustup"):
            self.stand_in(name, LOG_CALL)
        shutil.copy(ROOT / "rust-toolchain.toml", self.source)
        for job, bundle in (("build-x86_64", self.bundle), ("build-arm64", self.arm_bundle)):
            for name, folder in (("packages", "release-packages"), ("client-archive", "release-archive")):
                script = self.source / f"packaging/check-reproducible-{name}.sh"
                script.write_text(f'[ "$1" = --keep ] && cp -R "{bundle / folder}" "$2"\n')
            result, _ = self.replay(job)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.context["needs.build-x86_64.outputs.bundle"],
                            self.context["needs.build-arm64.outputs.bundle"])

    def test_jobs_hand_the_built_files_to_the_release(self):
        """Run every job in order. A failed publish job runs again without the jobs before it."""
        self.env["GITHUB_REF"] = "refs/heads/main"
        result, _ = self.replay("check-ref")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.context["needs.check-ref.outputs.group"], "release")
        self.publish_tools()
        self.build()
        self.stand_in("docker", LOG_CALL)
        for job, attempt, failure in (("install-packages", "1", ""), ("install-packages-arm64", "1", ""),
                                      ("assemble", "2", ""),
                                      ("publish", "3", "unverified"), ("publish", "4", "")):
            if job == "install-packages-arm64":
                self.machine("aarch64")
            self.env["FAILURE"] = failure
            result, directory = self.replay(job, attempt)
            self.assertEqual(result.returncode != 0, failure != "", result.stdout + result.stderr)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([image for call in calls for image in IMAGES if image in call], [*IMAGES, *IMAGES[:-1]])
        self.assertTrue(any("install" in call and "rpm" in call for call in calls))
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        self.assertEqual([call[-1] for call in calls if call[:3] == ["toolchain", "install", toolchain]],
                         ["x86_64-unknown-linux-musl", ARM_TARGET])
        built = sorted(self.builds.glob("*/*/*"), key=lambda path: path.name)
        for path in built:
            self.assertEqual((directory / "uploaded-release/files" / path.name).read_bytes(), path.read_bytes())
        self.assertEqual(self.context["needs.assemble.outputs.sums"], "\n".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"
            for path in built))

    def test_download_jobs_verify_the_kept_build_bytes(self):
        """Damage the artifact of the build job before each job that downloads it."""
        self.build()
        self.stand_in("docker", LOG_CALL)
        for build, install, rpm, sbom, archive in (
            ("build-x86_64", "install-packages", RPMS[0], SBOMS[0], ARCHIVE),
            ("build-arm64", "install-packages-arm64", ARM_RPMS[0], ARM_SBOMS[0], ARM_ARCHIVE),
        ):
            bundle = self.artifacts / self.context[f"needs.{build}.outputs.bundle"]
            # The records must cover every file of the build, whatever its kind.
            self.assertCountEqual(self.context[f"needs.{build}.outputs.sums"].splitlines(), [
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(bundle)}"
                for path in bundle.rglob("*") if path.is_file()])
            original = self.directory / build
            shutil.copytree(bundle, original)
            for damage, diagnostic in (
                ("changed", "checksum differs for release-packages/" + rpm),
                ("changed SBOM", "checksum differs for release-packages/" + sbom),
                ("changed archive", "checksum differs for release-archive/" + archive),
                ("missing", "missing entries"), ("extra", "unexpected entries"),
            ):
                target = bundle / "release-packages" / rpm
                if damage == "changed":
                    target.write_text("changed")
                elif damage == "changed SBOM":
                    target.with_name(sbom).write_text("changed")
                elif damage == "changed archive":
                    (bundle / "release-archive" / archive).write_text("changed")
                elif damage == "missing":
                    target.unlink()
                else:
                    target.with_name(rpm.replace(VERSION, "0.0.1")).touch()
                for job in (install, "assemble"):
                    with self.subTest(job=job, build=build, damage=damage):
                        result, _ = self.replay(job)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(diagnostic, result.stderr)
                shutil.rmtree(bundle)
                shutil.copytree(original, bundle)
        self.assertNotIn("docker.io", self.log.read_text())

    def test_download_jobs_refuse_checksums_from_the_other_build(self):
        """Replaying a download job with the other build's records must fail."""
        self.build()
        keys = [f"needs.{job}.outputs.sums" for job in ("build-x86_64", "build-arm64")]
        self.assertIn(keys[1], self.context, "missing arm64 build checksums")
        self.assertNotEqual(self.context[keys[0]], self.context[keys[1]])
        for job, index in (("install-packages", 0), ("install-packages-arm64", 1), ("assemble", 0), ("assemble", 1)):
            with self.subTest(job=job, build=keys[index]), patch.dict(
                self.context, {keys[index]: self.context[keys[1 - index]]}
            ):
                result, _ = self.replay(job)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("expected SHA-256 records for all", result.stderr)

    def test_relative_links_point_to_the_tag(self):
        self.write_notes(f"""## {VERSION}

[Mount](operating-a-mount.md#install), [our terms][License] and `[code](sample.md)`.
Definitions look like `[license]: ../LICENSE-APACHE` and folders like `/gran/<volume>`.
See [the mount
guide] and [the server guide][Server].
The [first guide][Guide] counts.

[guide]: newer.md

[Here](#unreleased) and [upstream](https://example.com).

## 0.0.1

Old notes.

[license]: ../LICENSE-APACHE
[the mount guide]: mount.md
[trailing]: trailing.md
[server]: server.md
[Server]: older.md
[other]: other.md
""")
        self.notes.write_text(self.notes.read_text().replace("## ", "## Unreleased\n\n[guide]: first.md\n\n## ", 1))
        self.notes.write_text(self.notes.read_text().replace("[Mount]", "[Trailing space][trailing ] and\n[Mount]", 1))
        body = self.assemble()
        base = f"https://github.com/granaryfs/granary/blob/v{VERSION}"
        for link in (f"[Mount]({base}/docs/operating-a-mount.md#install)", f"[license]: {base}/LICENSE-APACHE",
                     f"[Here]({base}/docs/release-notes.md#unreleased)", "[upstream](https://example.com)",
                     "`[code](sample.md)`"):
            self.assertIn(link, body)
        for line in (f"[the mount guide]: {base}/docs/mount.md", f"[server]: {base}/docs/server.md",
                     f"[guide]: {base}/docs/first.md",
                     f"[trailing]: {base}/docs/trailing.md"):
            self.assertIn(line, body.splitlines())
        self.assertNotIn("Old notes.", body)
        self.assertLess(body.index("docs/first.md"), body.index("docs/newer.md"), "the first definition counts")

    def test_the_real_release_notes_can_be_published(self):
        """Read this checkout's notes with this checkout's version, as the release does."""
        notes, _ = RELEASE["release_notes"](RELEASE["release_version"]())
        for link in RELEASE["LINK"].finditer(notes):
            self.assertTrue(link["code"] or link["target"].startswith("https://"), link[0])

    def stand_in(self, name, script):
        """Put a stand-in for an external command on the fixture PATH."""
        WRITE_EXECUTABLE(self.bin / name, f"#!{sys.executable}\n{script}", 0o700)

    def machine(self, processor):
        """Answer uname -m with the processor and any other use of uname with an error."""
        self.stand_in("uname", f"import sys\nsys.exit('uname needs -m') if sys.argv[1:] != ['-m'] else print({processor!r})\n")

    def install(self, directory):
        """Record container invocations without fetching or starting images."""
        self.stand_in("docker", LOG_CALL + """\
from pathlib import Path
# Docker passes the script on only with --interactive.
Path("container-script").write_text(sys.stdin.read() if {"-i", "--interactive"} & set(sys.argv) else "")
sys.exit("quay.io/rockylinux/rockylinux:8" in sys.argv and os.environ.get("FAIL_IMAGE") == "1")
""")
        script = self.source / "packaging/test-install-packages.sh"
        self.assertTrue(script.is_file(), "test-install-packages.sh is missing")
        result = self.run_command("sh", script, directory)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return result, calls

    def test_each_system_runs_once_with_the_right_package_paths(self):
        result, calls = self.install(self.packages)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([tuple(image for image in IMAGES if image in call) for call in calls],
                         [(image,) for image in IMAGES])
        for image, call in zip(IMAGES, calls):
            manager, names = (
                ("apt", DEBS) if "/debian:" in image or "/ubuntu:" in image else
                ("yum", (EL7,)) if "centos" in image else
                ("zypper", RPMS) if "opensuse" in image else ("dnf", RPMS))
            self.assertEqual(call, [
                "run", "--rm", "-i", "--platform", "linux/amd64", "--volume", f"{self.packages}:/packages:ro",
                "--entrypoint", "/bin/sh", image, "-eu", "-s", "--", VERSION, manager,
                *(f"/packages/{name}" for name in names)])

    def test_arm64_installs_the_native_packages_without_centos_7(self):
        """Install the ordinary arm64 packages on every system except CentOS 7."""
        packages = self.arm_bundle / "release-packages"
        self.machine("aarch64")
        result, calls = self.install(packages)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([call[9] for call in calls], list(IMAGES[:-1]))
        for image, call in zip(IMAGES[:-1], calls):
            manager, names = (
                ("apt", ARM_DEBS) if "/debian:" in image or "/ubuntu:" in image else
                ("zypper", ARM_RPMS) if "opensuse" in image else ("dnf", ARM_RPMS))
            self.assertEqual(call, [
                "run", "--rm", "-i", "--platform", "linux/arm64", "--volume", f"{packages}:/packages:ro",
                "--entrypoint", "/bin/sh", image, "-eu", "-s", "--", VERSION, manager,
                *(f"/packages/{name}" for name in names)])
        self.log.unlink()
        (packages / EL7).touch()
        result, calls = self.install(packages)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(EL7, result.stderr)
        self.assertEqual(calls, [])

    def test_container_installs_checks_versions_and_removes_packages(self):
        result, calls = self.install(self.packages)
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("apt-get", "dnf", "zypper", "yum", "gran", "granary-server", "sed", "getent", "id"):
            self.stand_in(command, """
import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
if name == "sed" and sys.argv[1] != "-i":
    os.execv("/usr/bin/sed", sys.argv)
with open(os.environ["LOG"], "a") as log:
    print(json.dumps([name, *sys.argv[1:]]), file=log)
if "install" in sys.argv and os.environ["MISSING_INSTALL_RESULT"] == "install":
    sys.exit("The package manager failed")
if name == "getent":
    database, account = sys.argv[1:]
    sys.exit(account != "granary" or database == os.environ["MISSING_INSTALL_RESULT"])
if name == "id":
    if sys.argv[1:] != ["-gn", "granary"]:
        sys.exit("Unexpected account lookup")
    print("other" if os.environ["MISSING_INSTALL_RESULT"] == "membership" else "granary")
if name == "gran":
    print("gran " + os.environ["CLIENT_VERSION"])
if name == "granary-server":
    print("granary-server " + os.environ["SERVER_VERSION"])
""")
        script = (self.directory / "container-script").read_text()
        folders = ("/gran", "/var/cache/granary")
        dropin = "/usr/lib/systemd/system/gran-mount@.service.d/10-systemd-219.conf"
        # Keep the real shell file tests inside this scratch directory.
        for path in (*folders, dropin):
            script = script.replace(f'"{path}"', f'".{path}"')
        installed_dropin = self.directory / dropin.lstrip("/")
        installed_dropin.parent.mkdir(parents=True)

        for image, install, remove in (
            (IMAGES[0], ["apt-get", "install", "-y"], ["apt-get", "remove", "-y"]),
            (IMAGES[5], ["dnf", "-y", "install"], ["dnf", "-y", "remove"]),
            (IMAGES[10], ["zypper", "--non-interactive", "install", "--allow-unsigned-rpm"],
             ["zypper", "--non-interactive", "remove"]),
            (IMAGES[-1], ["yum", "-y", "install"], ["yum", "-y", "remove"]),
        ):
            call, = (call for call in calls if image in call)
            command = [call[call.index("--entrypoint") + 1], *call[call.index(image) + 1:]]
            _, manager, *packages = command[command.index("--") + 1:]
            failures = [
                ("install", "The package manager failed"),
                ("client", f"Expected gran {VERSION}"),
                ("gran", "/gran"),
                ("cache", "/var/cache/granary"),
            ]
            if manager != "yum":
                failures += [
                    ("server", f"Expected granary-server {VERSION}"),
                    ("group", "granary group"),
                    ("passwd", "granary user"),
                    ("membership", "primary group"),
                ]
            failures.append(("dropin", "10-systemd-219.conf"))
            for wrong, diagnostic in [(None, ""), *failures]:
                with self.subTest(image=image, wrong=wrong):
                    self.log.unlink()
                    for path, missing in zip(folders, ("gran", "cache")):
                        directory = self.directory / path.lstrip("/")
                        directory.mkdir(parents=True, exist_ok=True)
                        if wrong == missing:
                            directory.rmdir()
                    installed_dropin.unlink(missing_ok=True)
                    if (manager == "yum") != (wrong == "dropin"):
                        installed_dropin.touch()
                    self.env |= {
                        "CLIENT_VERSION": "0.0.1" if wrong == "client" else VERSION,
                        "SERVER_VERSION": "0.0.1" if wrong == "server" else VERSION,
                        "MISSING_INSTALL_RESULT": wrong or "",
                    }
                    result = self.run_command(*command, script=script)
                    commands = [json.loads(line) for line in self.log.read_text().splitlines()]
                    self.assertIn(install + packages, commands)
                    if manager == "apt":
                        self.assertEqual(commands[0], ["apt-get", "update"])
                    if diagnostic:
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn(diagnostic, result.stderr)
                        self.assertFalse(any("remove" in command for command in commands))
                        continue
                    self.assertIn(["gran", "--version"], commands)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if manager == "yum":
                        self.assertIn("vault.centos.org/7.9.2009/", str(commands[0]))
                        self.assertNotIn(["granary-server", "--version"], commands)
                        self.assertEqual(commands[-1], remove + ["granary-client"])
                    else:
                        self.assertIn(["granary-server", "--version"], commands)
                        self.assertEqual(commands[-1], remove + ["granary-client", "granary-server"])

    def test_container_failure_is_named_and_remaining_systems_run(self):
        self.env["FAIL_IMAGE"] = "1"
        result, calls = self.install(self.packages)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("quay.io/rockylinux/rockylinux:8", result.stderr)
        self.assertIn(IMAGES[-1], calls[-1])
        self.assertEqual(len(calls), len(IMAGES))

    def test_a_missing_folder_argument_is_refused(self):
        result = self.run_command("sh", self.source / "packaging/test-install-packages.sh")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage: ", result.stderr)

    @unittest.skipUnless(shutil.which("sha256sum"), "the guide needs sha256sum")
    def test_mount_guide_checks_the_archive_for_the_machine(self):
        """Run the guide's first step with the archives of both architectures present."""
        text = (ROOT / "docs/operating-a-mount.md").read_text()
        install = text.partition("## Install the static client archive\n")[2].partition("### Install\n")[2]
        command, replaced = re.subn(r"(?m)^( *version=).*", rf"\g<1>{VERSION}",
                                    re.search(r"```sh\n(.*?)```", install, re.DOTALL)[1])
        self.assertEqual(replaced, 1)
        for name in (ARCHIVE, ARM_ARCHIVE):
            path = self.directory / name
            path.write_text(name)
            path.with_name(f"{name}.sha256").write_text(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n")
        for processor, expected in (("x86_64", ARCHIVE), ("aarch64", ARM_ARCHIVE)):
            with self.subTest(processor=processor):
                self.machine(processor)
                result = self.run_command("sh", "-es", script=command)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"{expected}: OK\n")

    def test_invalid_folders_are_refused_before_containers_start(self):
        (self.packages / "unknown.rpm").touch()
        for directory, diagnostic in ((self.packages, "unknown.rpm"), (self.directory / "missing", "missing")):
            with self.subTest(directory=directory):
                result, calls = self.install(directory)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(calls, [])

    def publish_tools(self, failure=""):
        """Put a stand-in for gh on the fixture PATH, or skip without the tools that the job itself needs."""
        for tool in ("sha256sum", "jq"):
            if not shutil.which(tool):
                self.skipTest(f"publish verification needs {tool}")
        self.env["FAILURE"] = failure
        self.stand_in("gh", """
import argparse, json, os, shutil, sys
from pathlib import Path

args = sys.argv[1:]
if os.environ["GH_TOKEN"] != "job-token":
    sys.exit("gh needs the token of the job")
failure = os.environ["FAILURE"]
tag = os.environ["TAG"]
sha = os.environ["GITHUB_SHA"]
with open(os.environ["LOG"], "a") as log:
    print(json.dumps(args), file=log)
uploaded = Path("uploaded-release")
match args:
    case ["api", ref] if ref == f"repos/granaryfs/granary/git/ref/tags/{tag}":
        print(json.dumps({"object": {"type": "commit" if failure == "lightweight" else "tag",
                                     "sha": ("d" if failure == "retagged" and uploaded.exists() else "b") * 40}}))
    case ["api", ref] if ref == f"repos/granaryfs/granary/git/tags/{'b' * 40}":
        print(json.dumps({"tag": "v0.0.1" if failure == "tag-name" else tag,
                         "object": {"type": "commit", "sha": "c" * 40 if failure == "commit" else sha},
                         "verification": {"verified": failure != "unverified"}}))
    case ["api", "--paginate", "repos/granaryfs/granary/releases"]:
        if failure == "listing":
            sys.exit("gh could not list the releases")
        print("[]")
        if failure in ("draft", "release"):
            print(json.dumps([{"id": 24, "tag_name": tag, "draft": failure == "draft"}]))
    case ["release", "create", actual, *options] if actual == tag:
        parser = argparse.ArgumentParser(prog="gh release create")
        for flag in ("--verify-tag", "--draft", "--prerelease"):
            parser.add_argument(flag, action="store_true", required=True)
        parser.add_argument("--title", required=True)
        parser.add_argument("--notes-file", type=Path, required=True)
        parsed, files = parser.parse_known_args(options)
        uploaded.mkdir()
        (uploaded / "files").mkdir()
        (uploaded / "draft").touch()
        shutil.copyfile(parsed.notes_file, uploaded / "notes")
        for file in map(Path, files):
            shutil.copyfile(file, uploaded / "files" / file.name)
    case ["release", "download", actual, "--dir", dest] if actual == tag:
        shutil.copytree(uploaded / "files", dest, dirs_exist_ok=True)
        if failure == "upload":
            (Path(dest) / "SHA256SUMS").write_text("changed")
        if failure == "hidden-upload":
            (Path(dest) / ".extra").touch()
    case ["release", "edit", actual, "--draft=false"] if actual == tag:
        (uploaded / "draft").unlink()
    case ["api", ref] if ref.endswith(f"/releases/tags/{tag}"):
        print(json.dumps({"tag_name": "v0.0.1" if failure == "other-tag" else tag,
                         "draft": failure == "still-draft" or (uploaded / "draft").exists(),
                         "prerelease": failure != "full",
                         "immutable": failure != "mutable", "body": (uploaded / "notes").read_text()}))
    case _:
        sys.exit(f"unexpected gh call {args!r}")
""")

    def publish(self, failure=""):
        """Replay the publish job with a changed bundle or changed GitHub responses."""
        self.publish_tools(failure)
        self.artifacts = self.scratch()
        if failure == "unreleased":
            self.write_notes("## Unreleased\n\nNext changes.\n")
        self.build()
        result, _ = self.replay("assemble")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.artifacts / self.context["needs.assemble.outputs.bundle"]
        if damaged := {"digest": f"files/{EL7}", "manifest": "files/SHA256SUMS", "notes": "release-notes.md",
                       "extra": "files/.extra"}.get(failure):
            (bundle / damaged).write_bytes(b"changed")
        if failure in ("symlink", "notes-symlink"):
            path = bundle / ("release-notes.md" if failure == "notes-symlink" else f"files/{EL7}")
            path.symlink_to(path.rename(self.directory / path.name))
        self.log.unlink(missing_ok=True)
        result, directory = self.replay("publish")
        calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return result, calls, directory / "uploaded-release"

    def test_publish_refuses_rehearsal_before_gh(self):
        result, calls, _ = self.publish("unreleased")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"## {VERSION}", result.stderr)
        self.assertEqual(calls, [])

    def test_publish_rejects_changed_files_before_gh(self):
        for failure, diagnostic in (
            ("digest", EL7), ("manifest", "SHA256SUMS"), ("extra", ".extra"),
            ("notes", "The release notes digest differs"), ("symlink", f"Unexpected bundle entry {EL7}"),
            ("notes-symlink", "must contain files/ and release-notes.md"),
        ):
            with self.subTest(failure=failure):
                result, calls, _ = self.publish(failure)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(diagnostic, result.stdout + result.stderr)
                self.assertEqual(calls, [])

    def test_publish_refuses_wrong_tags_and_existing_releases(self):
        for failure, diagnostic in (
            ("lightweight", "must be an annotated tag"),
            ("tag-name", f"must be signed as v{VERSION}"),
            ("unverified", "has not verified the signature"), ("commit", "must name the commit"),
            ("draft", "already exists"), ("release", "already exists"), ("listing", "could not list"),
        ):
            with self.subTest(failure=failure):
                result, calls, _ = self.publish(failure)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(any(call[0] == "release" for call in calls))

    def test_publish_leaves_the_draft_if_evidence_changes(self):
        for failure, diagnostic in (
            ("upload", "SHA256SUMS"), ("hidden-upload", ".extra"), ("retagged", "changed while the release was a draft"),
        ):
            with self.subTest(failure=failure):
                result, calls, uploaded = self.publish(failure)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(diagnostic, result.stdout + result.stderr)
                self.assertEqual([call[1] for call in calls if call[0] == "release"], ["create", "download"])
                self.assertTrue((uploaded / "draft").is_file())

    def test_publish_reads_back_immutable_prerelease(self):
        result, calls, uploaded = self.publish()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commands = [call for call in calls if call[0] == "release"]
        self.assertEqual([call[1] for call in commands], ["create", "download", "edit"])
        files = sorted((*DOWNLOADS, "SHA256SUMS"))
        self.assertLess(calls.index(["attest", *files]), calls.index(commands[0]))
        self.assertIn(f"GranaryFS {VERSION}", commands[0])
        bundle = self.artifacts / self.context["needs.assemble.outputs.bundle"]
        self.assertEqual((uploaded / "notes").read_bytes(), (bundle / "release-notes.md").read_bytes())
        self.assertEqual(calls[-1], ["api", f"repos/granaryfs/granary/releases/tags/v{VERSION}"])

    def assert_sbom_attestations(self):
        """Check each SBOM binding and its position in the replayed publish job."""
        result, calls, _ = self.publish()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        sboms = [["attest-sbom", SBOMS[0], *sorted((DEBS[0], RPMS[0], EL7, ARCHIVE))],
                 ["attest-sbom", SBOMS[1], *sorted((DEBS[1], RPMS[1]))],
                 ["attest-sbom", ARM_SBOMS[0], *sorted((ARM_DEBS[0], ARM_RPMS[0], ARM_ARCHIVE))],
                 ["attest-sbom", ARM_SBOMS[1], *sorted((ARM_DEBS[1], ARM_RPMS[1]))]]
        self.assertCountEqual([call for call in calls if call[0] == "attest-sbom"], sboms,
                              "incorrect SBOM bindings")
        provenance, = (index for index, call in enumerate(calls) if call[0] == "attest")
        draft, = (index for index, call in enumerate(calls) if call[:2] == ["release", "create"])
        for attestation in sboms:
            self.assertLess(provenance, calls.index(attestation), "SBOM attested before provenance")
            self.assertLess(calls.index(attestation), draft, "SBOM attested after draft creation")

    def test_publish_attests_each_sbom_to_its_downloads(self):
        """Check the publish job's SBOM bindings using the assembled fixture version."""
        self.assert_sbom_attestations()

    def test_publish_sbom_attestation_controls(self):
        """Plant one workflow fault at a time and require the replay check to catch it."""
        text = WORKFLOW.read_text()
        version = "${{ needs.assemble.outputs.version }}"
        client_sbom, server_sbom = (name.replace(VERSION, version) for name in SBOMS)
        client_deb = DEBS[0].replace(VERSION, version)
        steps = re.split(r"(?=^      - )", text, flags=re.MULTILINE)
        self.assertEqual(sum("sbom-path:" in step for step in steps), 4, "expected four SBOM steps")
        provenance, = (step for step in steps if "subject-path: bundle/files/*" in step)
        client, = (step for step in steps if f"sbom-path: bundle/files/{client_sbom}" in step)
        server, = (step for step in steps if f"sbom-path: bundle/files/{server_sbom}" in step)
        arm_client_sbom = ARM_SBOMS[0].replace(VERSION, version)
        arm_client, = (step for step in steps if f"sbom-path: bundle/files/{arm_client_sbom}" in step)
        arm_client_deb = ARM_DEBS[0].replace(VERSION, version)
        for step, names in ((client, (DEBS[0], RPMS[0], EL7, ARCHIVE)), (server, (DEBS[1], RPMS[1]))):
            for name in names:
                self.assertIn(f"bundle/files/{name.replace(VERSION, version)}\n", step)
        fixture = self.directory / WORKFLOW.name
        for fault, changed, diagnostic in (
            ("swapped SBOMs", text.replace(client, client.replace(client_sbom, server_sbom)).replace(
                server, server.replace(server_sbom, client_sbom)), "incorrect SBOM bindings"),
            ("omitted subject", text.replace(f"            bundle/files/{client_deb}\n", ""), "incorrect SBOM bindings"),
            ("arm64 SBOM on x86_64 subject", text.replace(arm_client, arm_client.replace(arm_client_deb, client_deb)),
             "incorrect SBOM bindings"),
            ("x86_64 SBOM on arm64 subject", text.replace(client, client.replace(client_deb, arm_client_deb)),
             "incorrect SBOM bindings"),
            ("extra subject", text.replace(client, client + "            bundle/files/SHA256SUMS\n"),
             "incorrect SBOM bindings"),
            ("glob", text.replace(client_deb, "[g]" + client_deb[1:]), "SBOM subject must be a literal path"),
            ("missing step", text.replace(server, ""), "incorrect SBOM bindings"),
            ("wrong action pin", text.replace(client, client.replace(ATTEST_ACTION, "actions/attest@" + "0" * 40)),
             "SBOM attestation action pin"),
            ("before provenance", text.replace(provenance + client, client + provenance), "before provenance"),
            ("after draft", text.replace(server, "") + server, "after draft creation"),
        ):
            with self.subTest(fault=fault):
                self.assertNotEqual(changed, text)
                fixture.write_text(changed)
                with patch.dict(globals(), WORKFLOW=fixture), self.assertRaisesRegex(AssertionError, diagnostic):
                    self.assert_sbom_attestations()

    def test_replay_refuses_missing_attestation_inputs(self):
        """Reject an absent named input even when another subject is present."""
        text = WORKFLOW.read_text()
        fixture = self.directory / WORKFLOW.name
        for subjects, sbom, diagnostic in (
            (f"{DEBS[0]}, bundle/files/{DEBS[0]}.missing", SBOMS[0], f"subject not found: bundle/files/{DEBS[0]}.missing"),
            (DEBS[0], f"{SBOMS[0]}.missing", f"SBOM not found: bundle/files/{SBOMS[0]}.missing"),
        ):
            with self.subTest(diagnostic=diagnostic):
                fixture.write_text(text.replace("subject-path: bundle/files/*",
                                                f"sbom-path: bundle/files/{sbom}\n"
                                                f"          subject-path: bundle/files/{subjects}", 1))
                with patch.dict(globals(), WORKFLOW=fixture), self.assertRaisesRegex(AssertionError, re.escape(diagnostic)):
                    self.publish()

    def test_publish_reports_a_release_of_another_kind(self):
        for failure in ("mutable", "full", "still-draft", "other-tag"):
            with self.subTest(failure=failure):
                result, calls, _ = self.publish(failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("published immutable prerelease", result.stderr)
                self.assertIn(["release", "edit", f"v{VERSION}", "--draft=false"], calls)


class WorkflowTest(ScratchTest):
    def workflow(self):
        """Read the release workflow and its executable steps."""
        self.assertTrue(WORKFLOW.is_file(), "release.yml is missing")
        text = WORKFLOW.read_text()
        _, jobs = SUPPORT["workflow_mappings"](GUARD, WORKFLOW.name, text)
        return text, jobs

    def test_only_exact_main_passes_check_ref(self):
        _, jobs = self.workflow()
        script = SUPPORT["literal_run"](jobs["check-ref"]["steps"][0])
        for ref, expected in (("refs/heads/main", "release"), ("refs/heads/Main", "release-other"),
                              ("refs/tags/main", "release-other")):
            with self.subTest(ref=ref):
                group = SUPPORT["run_check_ref"](self, script, self.scratch() / "output",
                                                os.environ | {"GITHUB_REF": ref})
                self.assertEqual(group, expected)

    def test_arm64_jobs_use_the_native_runner_and_gate_assembly(self):
        """Both native builds and install jobs must complete before assembly."""
        _, jobs = self.workflow()
        self.assertEqual(list(jobs), ["check-ref", "build-x86_64", "build-arm64", "install-packages",
                                      "install-packages-arm64", "assemble", "publish"])
        for name in ("build-arm64", "install-packages-arm64"):
            self.assertEqual(jobs[name]["runs-on"], "ubuntu-24.04-arm")
        self.assertEqual(jobs["install-packages-arm64"]["needs"], ["check-ref", "build-arm64"])
        self.assertEqual(jobs["assemble"]["needs"],
                         ["check-ref", "build-x86_64", "build-arm64", "install-packages", "install-packages-arm64"])

    def test_release_guard_refuses_another_hosted_runner(self):
        """A new reviewed digest cannot change a release job's runner."""
        text, _ = self.workflow()
        changed = text.replace("    runs-on: ubuntu-24.04\n", "    runs-on: ubuntu-24.04-arm\n", 1)
        self.assertNotEqual(changed, text)
        with self.assertRaisesRegex(ValueError, "expected runner ubuntu-24.04"):
            SUPPORT["check_reviewed_workflow_fixture"](GUARD, WORKFLOW, changed)
        changed = text.replace("    runs-on: ubuntu-24.04-arm\n", "    runs-on: ubuntu-24.04\n", 1)
        self.assertNotEqual(changed, text)
        with self.assertRaisesRegex(ValueError, "expected runner ubuntu-24.04-arm"):
            SUPPORT["check_reviewed_workflow_fixture"](GUARD, WORKFLOW, changed)

    def test_reviewed_workflow_controls(self):
        """Check structural refusals separately from the pinned workflow bytes."""
        text, _ = self.workflow()
        check = SUPPORT["check_reviewed_workflow_fixture"]
        self.assertEqual(GUARD["check_workflow"](WORKFLOW.name, text, public=True, path=WORKFLOW), (7, 0))
        changed_step = text.replace("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")
        self.assertNotEqual(changed_step, text)
        with self.assertRaisesRegex(ValueError, "workflow differs from reviewed bytes"):
            GUARD["check_workflow"](WORKFLOW.name, changed_step, public=True, path=WORKFLOW)
        for old, new, error in (
            ("  workflow_dispatch:", "  push:", "only workflow_dispatch"),
            ("  workflow_dispatch:", "  workflow_dispatch:\n    inputs: {}", "only workflow_dispatch"),
            ("permissions: {}", "permissions: {contents: read}", "permissions must be empty"),
            ('[ "$GITHUB_REF" = refs/heads/main ]', '[ "$GITHUB_REF" = refs/heads/Main ]', "case-sensitive"),
            (" == 'release'", " != 'release'", "main-only condition"),
            ("needs: [check-ref, assemble]", "needs: assemble", "release dependencies"),
            ("install-packages, install-packages-arm64]", "install-packages]", "release dependencies"),
            ("install-packages, install-packages-arm64]", "install-packages-arm64]", "release dependencies"),
            ("    needs: [check-ref, assemble]\n", "    needs: [check-ref, assemble]\n    if: always()\n",
             "workers must be unconditional"),
            ("    permissions: {}", "    permissions: {contents: read}", "check-ref permissions"),
            ("    needs: check-ref", "    needs: check-ref\n    strategy: {fail-fast: false}", "matrix"),
            ("  build-arm64:\n", "  build-arm64:\n    strategy:\n      matrix:\n        arch: [arm64]\n", "matrix"),
            ("jobs:\n", "concurrency: release\njobs:\n", "workflow concurrency can cancel check-ref"),
            ("jobs:\n", "env: {BASH_ENV: /tmp/release-env}\njobs:\n", "check-ref cannot set env"),
            ("  check-ref:\n", "  check-ref:\n    env: {BASH_ENV: /tmp/release-env}\n", "check-ref cannot set env"),
            ("        id: ref", "        id: ref\n        env: {BASH_ENV: /tmp/release-env}", "check-ref cannot set env"),
            ("          # Actions compares refs case-insensitively.",
             "          # ${{ github.ref }}", "check-ref run cannot include expressions"),
            ("        id: ref", "        id: ref\n        if: false", "case-sensitive"),
            ("      - name: Require versioned release notes",
             "      - name: Require versioned release notes\n        if: false", "steps must run unconditionally"),
            ("      - name: Install the packages on each system",
             "      - name: Install the packages on each system\n        if: false", "steps must run unconditionally"),
            ("      - name: Verify the downloaded build",
             "      - name: Verify the downloaded build\n        if: false", "steps must run unconditionally"),
            ("      - name: Verify the downloaded build\n        env:\n          BUILD_SUMS: ${{ needs.build-arm64.outputs.sums }}",
             "      - name: Verify the downloaded build\n        if: false\n        env:\n"
             "          BUILD_SUMS: ${{ needs.build-arm64.outputs.sums }}", "steps must run unconditionally"),
            ("cancel-in-progress: false", "cancel-in-progress: true", "only publish can queue"),
            ("      contents: read", "      contents: write", "read-only"),
            ("      contents: read", "      actions: read", "exact reviewed scope"),
            ("      id-token: write", "      id-token: read", "exact reviewed scope"),
            ("      attestations: write", "      attestations: read", "exact reviewed scope"),
            ("      contents: write", "      contents: read", "exact reviewed scope"),
            ("      name: release", "      name: other", "release environment"),
            ("/releases/tag/v", "/releases/edit/v", "release environment"),
            ("    environment:", "    Environment:", "lowercase"),
            ("  assemble:\n", "  assemble:\n    environment: release\n", "environments"),
            ("  publish:\n", "  other:\n    runs-on: ubuntu-24.04\n  publish:\n", "release jobs in order"),
            ("    needs: check-ref", "    needs: check-ref\n    concurrency: other", "only publish can queue"),
            ("      group: ${{ needs.check-ref.outputs.group }}", "      group: release", "only publish can queue"),
            ("    steps:\n      - name: Require versioned release notes",
             "    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
             "      - name: Require versioned release notes", "publish cannot check out"),
        ):
            with self.subTest(old=old, new=new):
                changed = text.replace(old, new, 1)
                self.assertNotEqual(changed, text)
                with self.assertRaisesRegex(ValueError, error):
                    check(GUARD, WORKFLOW, changed)

    def test_shell_overrides_are_refused(self):
        text, _ = self.workflow()
        for selector, role in (("id: ref", "check-ref"), ("name: Require versioned release notes", "publish"),
                               ("name: Install the packages on each system", "install-packages"),
                               ("name: Install the arm64 packages on each system", "install-packages-arm64")):
            SUPPORT["assert_shell_overrides_refused"](
                self, lambda changed: SUPPORT["check_reviewed_workflow_fixture"](GUARD, WORKFLOW, changed),
                text, selector, f"{role} step must use the default shell")


if __name__ == "__main__":
    unittest.main()
