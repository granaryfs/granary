#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check the SBOM of each fake static build against its inputs and the CycloneDX schema."""

import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import shlex
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import UUID, uuid5

try:
    import fastjsonschema
except ModuleNotFoundError as error:
    if error.name != "fastjsonschema":
        raise
    fastjsonschema = None

PACKAGING = Path(__file__).resolve().parent
ARCHIVE = run_path(str(PACKAGING / "test-client-archive.py"))
write = ARCHIVE["write"]
EPOCH = str(ARCHIVE["EPOCH"])
TARGET = ARCHIVE["TARGET"]
ARM64 = "aarch64-unknown-linux-musl"
ZSTD = "2.1.2+zstd.1.5.7"
ZSTD_HEADER = "zstd/lib/zstd.h"
AWS_LC_HEADER = "aws-lc/include/openssl/base.h"
AWS_LC_LICENSE = "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause"
SCHEMA_HASHES = {
    "bom-1.6.schema.json": "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
}


def application_sbom(program, name, version, target=TARGET):
    """Make a small CycloneDX fixture bound to the supplied executable bytes."""
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": "urn:uuid:00000000-0000-5000-8000-000000000000",
        "metadata": {"component": {
            "type": "application", "name": name, "version": version,
            "properties": [{"name": "granaryfs:target", "value": target}],
            "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(program).hexdigest()}],
        }},
    }


def read_schemas():
    """Return the checked bytes of the three schemas from CycloneDX tag 1.6.2."""
    schemas = {name: (PACKAGING / "cyclonedx" / name).read_bytes() for name in SCHEMA_HASHES}
    for name, data in schemas.items():
        if hashlib.sha256(data).hexdigest() != SCHEMA_HASHES[name]:
            raise ValueError(f"{name} differs from CycloneDX tag 1.6.2")
    return schemas


class SbomBuild(ARCHIVE["ScratchTest"]):
    """Run the writer in a checkout with the archive tests' stand-in build."""

    def build(self, target=TARGET, label=""):
        """Create distinct artifact, toolchain and checkout paths plus the SBOM inputs."""
        root = self.scratch() / label
        checkout = root / "checkout"
        packaging = checkout / "packaging"
        for name in ("sbom.py", "third-party-notices.py", "LICENSE-musl-1.2.5"):
            source = PACKAGING / name
            if source.exists():
                write(packaging / name, source.read_bytes())
        if (PACKAGING / "cyclonedx").exists():
            shutil.copytree(PACKAGING / "cyclonedx", packaging / "cyclonedx")
        build = ARCHIVE["Build"](root / "build", target)
        write(checkout / "Cargo.toml", '[workspace.package]\nversion = "0.0.1"\nlicense = "Apache-2.0"\n'
              'repository = "https://github.com/granaryfs/granary"\n')
        for package, version, fields in (
            ("granary-cli", 'version = "0.8.0-rc.2"\n', "license.workspace = true\n"),
            ("granary-server", 'version = "2.3.4-beta.1"\n', 'license = "AGPL-3.0-or-later"\n'),
            ("granary-core", "version.workspace = true\n", "license.workspace = true\n"),
        ):
            manifest = write(checkout / "crates" / package / "Cargo.toml",
                             f'[package]\nname = "{package}"\n' + version + fields)
            source_id = f"path+{manifest.parent.as_uri()}#"
            if package == "granary-cli":
                build.client_manifest = manifest
                build.client_package_id = source_id + "0.8.0-rc.2"
            elif package == "granary-server":
                build.server_manifest = manifest
                build.server_package_id = source_id + "granary-server@2.3.4-beta.1"
            else:
                crate = build.deps / f"libgranary_core-{ARCHIVE['HASH']}.rlib"
                build.add_artifact("granary_core", source_id + "0.0.1", manifest, crate)
                build.linked.append(crate)

        for name, version in (("rustc-demangle", "0.1.27"), ("zstd-sys", ZSTD),
                              ("aws-lc-sys", "0.44.0"), ("aws-lc-rs", "1.18.0"),
                              ("blake3", "1.8.7"), ("zstd-safe", "8.2.0")):
            build.add_crate(name, version, "test license text\n")
        manifests = {row["target"]["name"]: Path(row["manifest_path"]) for row in build.artifacts}
        for name, expression in (("demo_crate", "Apache-2.0 / MIT"), ("rustc_demangle", "MIT/Apache-2.0"),
                                 ("zstd_sys", "BSD-3-Clause"), ("aws_lc_sys", AWS_LC_LICENSE),
                                 ("aws_lc_rs", "ISC AND (Apache-2.0 OR ISC)")):
            manifest = manifests[name]
            text = manifest.read_text(encoding="utf-8").replace('license = "MIT"', f'license = "{expression}"')
            write(manifest, text)
        rustc = build.deps / "rustck7ibyU"
        build.add_musl_linker_inputs(target)
        build.native += [
            *(["-m64", "-static-pie"] if target == TARGET else ["-static", "-no-pie"]),
            "-Wl,--as-needed", "-Wl,-Bstatic", "-Wl,-Bdynamic", "-Wl,--eh-frame-hdr",
            "-Wl,-z,noexecstack", "-nostartfiles", "-Wl,--gc-sections", "-Wl,-z,relro,-z,now",
            "-Wl,-O1", "-Wl,--strip-debug", "-nodefaultlibs",
            str(build.deps / "gran.rcgu.o"), str(rustc / "symbols.o"), "-L", str(rustc / "raw-dylibs"),
        ]
        for name, libraries in (
            ("zstd_sys", ["static=zstd"]),
            ("aws_lc_sys", ["static=aws_lc_0_44_0_crypto"]),
            ("blake3", ["static=blake3_neon"] if target == ARM64 else
             ["static=blake3_sse2_sse41_avx2_assembly", "static=blake3_avx512_assembly"]),
            ("aws_lc_rs", []),
            ("zstd_safe", []),
        ):
            artifact = next(row for row in build.artifacts if row["target"]["name"] == name)
            out = build.deps.parent / "build" / name / "out"
            out.mkdir(parents=True)
            for library in libraries:
                write(out / f"lib{library.removeprefix('static=')}.a", b"!<arch>\n")
            if libraries:
                build.native += ["-L", str(out)]
            build.build_scripts.append({
                "reason": "build-script-executed", "package_id": artifact["package_id"], "out_dir": str(out),
                "linked_libs": libraries, "linked_paths": [f"native={out}"] * len(libraries),
            })
        # Deliberately use a zstd header version different from the Cargo build metadata.
        write(manifests["zstd_sys"].parent / ZSTD_HEADER,
              "#define ZSTD_VERSION_MAJOR 9\n#define ZSTD_VERSION_MINOR 8\n#define ZSTD_VERSION_RELEASE 7\n")
        write(manifests["aws_lc_sys"].parent / AWS_LC_HEADER, '#define AWSLC_VERSION_NUMBER_STRING "5.4.3"\n')
        lock = []
        for row in build.artifacts:
            if row["package_id"].startswith(ARCHIVE["CRATES_IO"] + "#"):
                source, identity = row["package_id"].split("#")
                name, version = identity.split("@")
                lock.append(f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{source}"\n'
                            f'checksum = "{len(lock) + 1:064x}"\n')
        write(checkout / "Cargo.lock", "version = 4\n\n" + "\n".join(lock))
        machine = 183 if target == ARM64 else 62
        for executable in (build.gran, build.server):
            write(executable, ARCHIVE["elf_program"](machine=machine) + executable.name.encode()).chmod(0o755)
        return checkout, build, manifests

    def move_to_repository(self, checkout, build, manifests, name):
        """Turn a linked crate into a package of the checkout and return its build-script message."""
        target_name = name.replace("-", "_")
        source = manifests[target_name].parent
        local = shutil.copytree(source, checkout / "crates" / name)
        artifact = next(row for row in build.artifacts if row["target"]["name"] == target_name)
        script = next(row for row in build.build_scripts if row["package_id"] == artifact["package_id"])
        script["package_id"] = f"path+{local.as_uri()}#{source.name.removeprefix(name + '-')}"
        artifact.update(package_id=script["package_id"], manifest_path=str(local / "Cargo.toml"))
        return script

    def run_writer(self, checkout, build, *, binary="gran", target=TARGET, epoch=EPOCH, executable=None):
        """Run the CLI with the supplied artifact inputs and epoch."""
        env = os.environ.copy()
        if epoch is None:
            env.pop("SOURCE_DATE_EPOCH", None)
        else:
            env["SOURCE_DATE_EPOCH"] = epoch
        command = [sys.executable, "-I", "packaging/sbom.py"]
        if target != TARGET:
            command.extend(("--target", target))
        if binary != "gran":
            command.extend(("--binary", binary))
        executable = executable or (build.gran if binary == "gran" else build.server)
        return subprocess.run([*command, executable, build.write_output()], cwd=checkout, env=env,
                              capture_output=True, timeout=30)

    def sbom_bytes(self, *args, **kwargs):
        """Return the writer's bytes after asserting it succeeded without diagnostics."""
        result = self.run_writer(*args, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stderr, b"")
        return result.stdout

    def assert_refuses(self, result, message, status=1):
        """Assert a refusal leaves stdout empty and identifies the fault."""
        self.assertEqual((result.returncode, result.stdout), (status, b""), result.stderr.decode())
        self.assertIn(message, result.stderr.decode())


class SbomTests(SbomBuild):
    def test_schema_files_match_the_upstream_bytes(self):
        self.assertEqual(read_schemas().keys(), SCHEMA_HASHES.keys())

    def test_application_metadata_and_serial_number(self):
        for target in (TARGET, ARM64):
            checkout, build, _ = self.build(target)
            for binary, artifact, version, license_id in (
                ("gran", build.gran, "0.8.0-rc.2", "Apache-2.0"),
                ("granary-server", build.server, "2.3.4-beta.1", "AGPL-3.0-or-later"),
            ):
                with self.subTest(target=target, binary=binary):
                    bom = json.loads(self.sbom_bytes(checkout, build, target=target, binary=binary))
                    sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
                    content = json.dumps({key: value for key, value in bom.items() if key != "serialNumber"}, sort_keys=True)
                    serial = uuid5(UUID("608740e9-6eb0-5fcb-8e2b-8084364cdf17"), content)
                    self.assertEqual(set(bom), {
                        "bomFormat", "specVersion", "version", "serialNumber", "metadata", "components", "compositions",
                    })
                    self.assertEqual((bom["bomFormat"], bom["specVersion"], bom["version"], bom["serialNumber"]),
                                     ("CycloneDX", "1.6", 1, serial.urn))
                    self.assertEqual(bom["metadata"], {
                        "timestamp": "2023-11-14T22:13:20Z",
                        "lifecycles": [{"phase": "build"}],
                        "supplier": {"name": "GranaryFS", "url": ["https://github.com/granaryfs/granary"]},
                        "component": {
                            "type": "application", "name": binary, "version": version,
                            "bom-ref": f"application:{binary}@{version}",
                            "licenses": [{"expression": license_id, "acknowledgement": "declared"}],
                            "hashes": [{"alg": "SHA-256", "content": sha}],
                            "properties": [
                                {"name": "granaryfs:target", "value": target},
                                {"name": "granaryfs:origin", "value": "repository"},
                            ],
                        },
                    })

    def test_parts_equal_linked_records_for_each_binary(self):
        for target in (TARGET, ARM64):
            checkout, build, _ = self.build(target)
            notices = run_path(str(checkout / "packaging/third-party-notices.py"))
            for binary in ("gran", "granary-server"):
                with self.subTest(target=target, binary=binary):
                    bom = json.loads(self.sbom_bytes(checkout, build, target=target, binary=binary))
                    expected = []
                    output = notices["read_build_output"](build.write_output(), binary)
                    packages, _, _ = notices["linked_parts"](*output, target, binary)
                    for part in notices["linked_records"](packages):
                        name, version = part.name, part.version
                        ref_name = name.replace(" ", "%20")
                        ref_version = {ZSTD: "2.1.2%2Bzstd.1.5.7"}.get(version, version)
                        expression = {
                            "Apache-2.0 / MIT": "Apache-2.0 OR MIT",
                            "MIT/Apache-2.0": "MIT OR Apache-2.0",
                        }.get(part.license, part.license)
                        component = {
                            "type": "library", "name": name, "version": version,
                            "bom-ref": f"{part.origin}:{ref_name}@{ref_version}",
                            "licenses": [{"expression": expression, "acknowledgement": (
                                "concluded" if part.origin in ("rust-stdlib", "toolchain-native") else "declared"
                            )}],
                            "properties": [{"name": "granaryfs:origin", "value": part.origin}],
                        }
                        if part.origin == "toolchain-native" and name == "LLVM libunwind":
                            del component["version"]
                            component["bom-ref"] = "toolchain-native:LLVM%20libunwind@rust-1.97.1"
                            component["properties"].append({"name": "granaryfs:rust-version", "value": "1.97.1"})
                        if part.origin == "crates.io":
                            component["purl"] = f"pkg:cargo/{name}@{ref_version}"
                            component["externalReferences"] = [{
                                "type": "distribution", "hashes": [{"alg": "SHA-256", "content": part.checksum}],
                                "url": f"https://static.crates.io/crates/{name}/{name}-{ref_version}.crate",
                            }]
                        expected.append(component)
                    self.assertIn("granary-core", {part["name"] for part in expected})
                    self.assertEqual({part["name"] for part in expected} & {"demo-crate", "unused"},
                                     {"demo-crate"} if binary == "gran" else {"unused"})
                    self.assertEqual([{key: value for key, value in part.items() if key != "components"}
                                      for part in bom["components"]], expected)

    def test_bundled_components_have_header_versions(self):
        expected = {
            "zstd-sys": [{
                "type": "library", "name": "zstd", "version": "9.8.7",
                "bom-ref": "crates.io:zstd-sys@2.1.2%2Bzstd.1.5.7:bundled:zstd@9.8.7",
                "licenses": [{"expression": "BSD-3-Clause", "acknowledgement": "concluded"}],
                "properties": [{"name": "granaryfs:origin", "value": "bundled"}],
            }],
            "aws-lc-sys": [{
                "type": "library", "name": "AWS-LC", "version": "5.4.3",
                "bom-ref": "crates.io:aws-lc-sys@0.44.0:bundled:AWS-LC@5.4.3",
                "properties": [{"name": "granaryfs:origin", "value": "bundled"}],
            }],
        }
        for target in (TARGET, ARM64):
            checkout, build, _ = self.build(target)
            for binary in ("gran", "granary-server"):
                with self.subTest(target=target, binary=binary):
                    bom = json.loads(self.sbom_bytes(checkout, build, target=target, binary=binary))
                    self.assertEqual({part["name"]: part["components"] for part in bom["components"]
                                      if "components" in part}, expected)

    def test_composition_references_resolve_without_dependency_edges(self):
        checkout, build, _ = self.build()
        bom = json.loads(self.sbom_bytes(checkout, build))
        application = bom["metadata"]["component"]["bom-ref"]
        self.assertNotIn("dependencies", bom)
        self.assertEqual(bom["compositions"], [{
            "aggregate": "incomplete", "assemblies": [application], "dependencies": [application],
        }])
        components = bom["components"] + [bom["metadata"]["component"]]
        refs = [part["bom-ref"] for part in components]
        refs.extend(child["bom-ref"] for part in components for child in part.get("components", ()))
        self.assertEqual(len(set(refs)), len(refs))
        self.assertIn("crates.io:rustc-demangle@0.1.27", refs)
        self.assertIn("rust-vendored:rustc-demangle@0.1.27", refs)
        for composition in bom["compositions"]:
            self.assertLessEqual(set(composition["assemblies"] + composition["dependencies"]), set(refs))

    def test_output_bytes_are_independent_of_paths_and_environment(self):
        copies = []
        for label, zone in (("alice@build-east with space", "GMT+9"), ("bob@build-west", "GMT-10")):
            checkout, build, _ = self.build(label=label)
            with patch.dict(os.environ, TZ=zone, USER=label, HOSTNAME=label):
                data = self.sbom_bytes(checkout, build)
            for private in (label, str(checkout), str(build.sysroot), str(build.scratch)):
                self.assertNotIn(private.encode(), data)
            copies.append(data)
        self.assertEqual(*copies)

    def test_another_time_gives_another_serial_number(self):
        checkout, build, _ = self.build()
        serials = {json.loads(self.sbom_bytes(checkout, build, epoch=epoch))["serialNumber"] for epoch in ("1", "2")}
        self.assertEqual(len(serials), 2)

    def test_license_expressions_refuse_unknown_ids_and_malformed_form(self):
        checkout, build, manifests = self.build()
        manifest = manifests["demo_crate"]
        original = manifest.read_text(encoding="utf-8")
        for expression in ("MIT OR Unknown-License", "MIT WITH Unknown-Exception", "MIT WITH Apache-2.0",
                           "LLVM-exception", "MIT AND", "MIT WITH", "MIT ISC", "(MIT OR ISC", "MIT)",
                           "MIT) AND (ISC", "MIT OF LLVM-exception", "MIT XOR ISC",
                           "(MIT OR ISC) WITH LLVM-exception", "MIT WITH LLVM-exception WITH LLVM-exception",
                           "MIT//Apache-2.0", "MIT/Apache-2.0 AND ISC", "MIT OR Apache-2.0/ISC",
                           "MIT/Apache-2.0 WITH LLVM-exception", "(MIT/ISC)", "()", "MIT @ ISC",
                           "GPL-2.0++", "GPL-2.0-only+", "AGPL-3.0-or-later+", ""):
            with self.subTest(expression=expression):
                write(manifest, original.replace("Apache-2.0 / MIT", expression))
                self.assert_refuses(self.run_writer(checkout, build), "invalid SPDX license expression for demo-crate")

    def test_license_expressions_normalise_spaces_and_allow_adjacent_parentheses(self):
        checkout, build, manifests = self.build()
        manifest = manifests["demo_crate"]
        original = manifest.read_text(encoding="utf-8")
        for source, expected in (
            ("  MIT\\tOR\\nISC\\u00a0", "MIT OR ISC"),
            ("MIT OR(ISC)", "MIT OR (ISC)"),
            ("(MIT)OR(ISC)", "(MIT) OR (ISC)"),
            ("MIT+ AND (Apache-2.0 WITH LLVM-exception)", "MIT+ AND (Apache-2.0 WITH LLVM-exception)"),
        ):
            with self.subTest(source=source):
                write(manifest, original.replace("Apache-2.0 / MIT", source))
                bom = json.loads(self.sbom_bytes(checkout, build))
                demo = next(part for part in bom["components"] if part["name"] == "demo-crate")
                self.assertEqual(demo["licenses"], [{"expression": expected, "acknowledgement": "declared"}])

    def test_c_version_macros_must_occur_exactly_once(self):
        checkout, build, manifests = self.build()
        for crate, header, macro in (
            ("zstd_sys", ZSTD_HEADER, "ZSTD_VERSION_MINOR"),
            ("aws_lc_sys", AWS_LC_HEADER, "AWSLC_VERSION_NUMBER_STRING"),
        ):
            path = manifests[crate].parent / header
            original = path.read_text(encoding="utf-8")
            lines = original.splitlines(keepends=True)
            definition = next(line for line in lines if line.startswith(f"#define {macro} "))
            for altered in (original.replace(definition, ""), original + definition):
                with self.subTest(macro=macro, text=altered):
                    write(path, altered)
                    self.assert_refuses(self.run_writer(checkout, build), f"expected one definition of {macro}")
            write(path, original.replace(definition, f"#define {macro} bad\n"))
            self.assert_refuses(self.run_writer(checkout, build), "must be a version literal")
            write(path, original)

    def test_native_build_script_messages(self):
        checkout, build, _ = self.build()
        zstd, aws, blake3, _, _ = build.build_scripts
        original = build.build_scripts.copy()
        out = Path(zstd["out_dir"])
        for directory, filename in (
            (out, "libunrelated.a"),
            (checkout / "out", "libzstd.a"),
            (Path(aws["out_dir"]), "libaws_lc_0_43_0_crypto.a"),
            (Path(blake3["out_dir"]), "libother_blake.a"),
        ):
            write(directory / filename, b"!<arch>\n")
        for label, row, changes, reason in (
            ("missing zstd script", zstd, None, "build-script"),
            ("missing AWS-LC script", aws, None, "build-script"),
            ("missing blake3 script", blake3, None, "build-script"),
            ("empty zstd libraries", zstd, {"linked_libs": []}, "native library"),
            ("empty AWS-LC libraries", aws, {"linked_libs": []}, "native library"),
            ("missing search path", zstd, {"linked_paths": []}, "search path"),
            ("other search kind", zstd, {"linked_paths": [f"crate={out}"]}, "search path"),
            ("unqualified search path", zstd, {"linked_paths": [str(out)]}, "search path"),
            ("textually different directory", zstd, {"linked_paths": [f"native={out}/."]}, "search path"),
            ("relative out_dir and search", zstd,
             {"out_dir": "out", "linked_paths": ["native=out"]}, "build-script"),
            ("dynamic library", zstd, {"linked_libs": ["dylib=zstd"]}, "dylib=zstd"),
            ("link modifier", zstd, {"linked_libs": ["static:-bundle=zstd"]}, "static:-bundle=zstd"),
            ("unrelated archive", zstd, {"linked_libs": ["static=unrelated"]}, "static=unrelated"),
            ("different AWS-LC release", aws, {"linked_libs": ["static=aws_lc_0_43_0_crypto"]}, "0_43_0"),
            ("bad entry after good blake3 entry", blake3,
             {"linked_libs": [*blake3["linked_libs"], "static=other_blake"]}, "static=other_blake"),
            ("outside search with no library", blake3,
             {"linked_libs": [], "linked_paths": zstd["linked_paths"]}, "search path"),
            ("own search with no library", blake3, {"linked_libs": []}, "search path"),
        ):
            with self.subTest(case=label):
                build.build_scripts = [other for other in original if other is not row]
                if changes is not None:
                    build.build_scripts.append(dict(row, **changes))
                result = self.run_writer(checkout, build)
                self.assert_refuses(result, reason)
                self.assertIn(row["package_id"].split("#")[1].split("@")[0].encode(), result.stderr)

    def test_named_archives_must_be_regular_files_in_out_dir(self):
        checkout, build, _ = self.build()
        zstd = build.build_scripts[0]
        out = Path(zstd["out_dir"])
        archive = out / "libzstd.a"
        installed = write(build.scratch / "installed/libzstd.a", archive.read_bytes())
        write(out / "libunrelated.a", archive.read_bytes())
        for kind in ("missing", "symlink", "directory"):
            with self.subTest(kind=kind):
                archive.unlink()
                if kind == "symlink":
                    archive.symlink_to(installed)
                if kind == "directory":
                    archive.mkdir()
                result = self.run_writer(checkout, build)
                if kind == "directory":
                    archive.rmdir()
                write(archive, installed.read_bytes())
                self.assert_refuses(result, "libzstd.a")

    def test_every_build_script_message_for_a_linked_package_is_checked(self):
        checkout, build, _ = self.build()
        zstd, _, blake3, _, _ = build.build_scripts
        host_out = build.scratch / "target/release/build/zstd-sys/out"
        write(host_out / "libzstd.a", b"!<arch>\n")
        host = dict(zstd, out_dir=str(host_out), linked_paths=[f"native={host_out}"])
        empty = dict(host, linked_libs=[], linked_paths=[])
        # A library-free invocation can coexist with the invocation that supplies zstd.
        build.build_scripts.append(empty)
        self.sbom_bytes(checkout, build)
        build.build_scripts[-1] = host
        self.sbom_bytes(checkout, build)
        build.build_scripts[-1] = dict(host, linked_paths=zstd["linked_paths"])
        self.assert_refuses(self.run_writer(checkout, build), "search path")
        # A library built only for the host says nothing about the linked one.
        build.build_scripts[-1] = host
        build.build_scripts[0] = dict(zstd, linked_libs=[], linked_paths=[])
        self.assert_refuses(self.run_writer(checkout, build), "zstd-sys lacks build-script evidence")
        build.build_scripts[0] = zstd

        # The pure Rust blake3 build still runs a build script.
        build.build_scripts[-1] = host
        build.build_scripts[2] = dict(blake3, linked_libs=[], linked_paths=[])
        blake3_search = build.native.index(blake3["out_dir"])
        del build.native[blake3_search - 1:blake3_search + 1]
        self.sbom_bytes(checkout, build)

    def test_refuses_arguments_outside_the_linker_command_shape(self):
        checkout, build, _ = self.build()
        outside = build.scratch / "installed"
        output = build.output()
        gran = build.link_command("gran", build.linked)
        for arguments in (
            ["-Wl,-Bstatic,-lfoo"],
            ["-Wl,--whole-archive,/usr/lib/libzstd.a,--no-whole-archive"],
            ["-Wl,--whole-archive,/opt/lib/libfoo.a,--no-whole-archive"],
            ["/usr/lib/libfoo.so.1"],
            ["-lfoo"],
            ["/usr/lib/libfoo.a"],
            ["@response-file"],
            ["-Wl,-z,noexecstack,extra"],
            ["-no-pie"],
            [str(outside / "other.o")],
            [str(build.rustlib / ARM64 / "lib/self-contained/other.o")],
            [str(build.deps / "../other.o")],
            ["-L", str(outside)],
            ["-L", str(build.deps / "../installed")],
            ["-L", str(build.deps / "native")],
            ["-L", str(build.deps / "native/raw-dylibs")],
            ["-L", str(build.deps / "rustck7ibyU/native")],
            ["-L", str(build.deps / "native/rustck7ibyU/raw-dylibs")],
            ["-L", str(build.rustlib / ARM64 / "lib")],
            ["-L", str(build.deps.parent / "build/zstd_safe/out")],
            ["-L"],
            ["-o", str(outside / "other-output")],
            ["-o", str(build.gran)],
            ["-o", str(build.deps / f"other-{ARCHIVE['HASH']}")],
            [f"deps/libother-{ARCHIVE['HASH']}.rlib"],
            [f"{build.linked[0]}/"],
            [f"{build.deps / 'gran.rcgu.o'}/"],
        ):
            modified = output.replace(gran, f"{gran} {shlex.join(arguments)}")
            with self.subTest(arguments=arguments), patch.object(build, "output", return_value=modified):
                result = self.run_writer(checkout, build)
                self.assert_refuses(result, "linker argument")
                self.assertIn(arguments[-1].encode(), result.stderr)
                self.assertIn(b"links nothing", result.stderr)

    def test_refuses_c_and_unwind_libraries_from_outside_the_toolchain(self):
        for target, start in ((TARGET, "rcrt1.o"), (ARM64, "crt1.o")):
            checkout, build, _ = self.build(target)
            directory = build.rustlib / target / "lib/self-contained"
            native = build.native.copy()
            search = native.index(str(directory))
            for label, arguments, missing in (
                ("search directory", native[:search - 1] + native[search + 1:], directory),
                ("startup object", [value for value in native if value != str(directory / start)], directory / start),
            ):
                build.native = arguments
                with self.subTest(target=target, missing=label):
                    self.assert_refuses(self.run_writer(checkout, build, target=target),
                                        f"does not use the toolchain's {missing}\n")
            build.native = native
            (directory / "libunwind.a").unlink()
            with self.subTest(target=target, missing="libunwind.a"):
                self.assert_refuses(self.run_writer(checkout, build, target=target), "has no libunwind.a")

    def test_refuses_a_library_that_can_replace_the_toolchain_copy(self):
        for name in ("libc.a", "libunwind.a"):
            checkout, build, _ = self.build()
            out = Path(build.build_scripts[0]["out_dir"])
            for directory in (out, build.rustlib / TARGET / "lib"):
                archive = write(directory / name, b"!<arch>\n")
                with self.subTest(archive=archive):
                    self.assert_refuses(self.run_writer(checkout, build), f"the linker can take {archive} instead")
                archive.unlink()

    def test_refuses_two_sources_for_one_crate_version(self):
        for name, header, change, reason in (
            ("zstd-sys", ZSTD_HEADER, ("MINOR 8", "MINOR 9"), "zstd-sys has conflicting bundled versions"),
            ("demo-crate", "Cargo.toml", ("Apache-2.0 / MIT", "ISC"), "ambiguous linked component crates.io:demo-crate@"),
        ):
            checkout, build, manifests = self.build()
            target_name = name.replace("-", "_")
            first = next(row for row in build.artifacts if row["target"]["name"] == target_name)
            source = manifests[target_name].parent
            other = shutil.copytree(source, source.parents[1] / "other" / source.name)
            write(other / header, (other / header).read_text(encoding="utf-8").replace(*change))
            crate = build.deps / f"lib{target_name}-{'f' * 16}.rlib"
            build.add_artifact(target_name, first["package_id"], other / "Cargo.toml", crate)
            build.linked.append(crate)
            with self.subTest(name=name):
                self.assert_refuses(self.run_writer(checkout, build), reason)

    def test_refuses_a_target_directory_that_is_not_ascii(self):
        checkout, build, _ = self.build(label="cafe\u0301")
        self.assert_refuses(self.run_writer(checkout, build), "is not plain ASCII")

    def test_refuses_a_relative_search_directory(self):
        checkout, build, _ = self.build()
        write(checkout / "out/libzstd.a", b"!<arch>\n")
        zstd = build.build_scripts[0]
        build.native[build.native.index(zstd["out_dir"])] = "out"
        zstd.update(out_dir="out", linked_paths=["native=out"])
        self.assert_refuses(self.run_writer(checkout, build), "linker argument 'out'")

    def test_refuses_the_linker_flags_of_the_other_target(self):
        for target, flag in ((TARGET, "-static"), (TARGET, "-no-pie"), (ARM64, "-m64"), (ARM64, "-static-pie")):
            checkout, build, _ = self.build(target)
            build.native.append(flag)
            with self.subTest(target=target, flag=flag):
                self.assert_refuses(self.run_writer(checkout, build, target=target), f"linker argument '{flag}'")

    def test_refusal_hides_the_value_of_an_assignment(self):
        checkout, build, _ = self.build()
        build.native.append("NAME=private-value")
        result = self.run_writer(checkout, build)
        self.assert_refuses(result, "linker argument 'NAME'")
        self.assertNotIn(b"private-value", result.stderr)

    def test_refuses_another_linker(self):
        checkout, build, _ = self.build()
        modified = build.output().replace(" cc ", " ld.lld ")
        with patch.object(build, "output", return_value=modified):
            self.assert_refuses(self.run_writer(checkout, build), "unexpected linker 'ld.lld'")

    def test_refuses_an_executable_that_cargo_did_not_link(self):
        """One log can hold a cached executable of one target and the linker command of another."""
        checkout, build, _ = self.build()
        cached = build.scratch / "target" / ARM64 / "release/gran"
        write(cached, b"arm64 program")
        output = build.output()
        artifact = next(line for line in output.splitlines() if f'"executable": "{build.gran}"' in line)
        other = artifact.replace(str(build.gran), str(cached)).replace('"fresh": false', '"fresh": true')
        with patch.object(build, "output", return_value=f"{other}\n{output}"):
            self.sbom_bytes(checkout, build)
            for target in (TARGET, ARM64):
                with self.subTest(target=target):
                    self.assert_refuses(self.run_writer(checkout, build, executable=cached, target=target),
                                        "are not from one release build for")
        with patch.object(build, "output", return_value=output.replace('"fresh": false', '"fresh": true')):
            self.assert_refuses(self.run_writer(checkout, build), "without linking it, so use the output of one build by")

    def test_refuses_another_target_or_a_separate_build_directory(self):
        checkout, build, _ = self.build()
        self.assert_refuses(self.run_writer(checkout, build, target=ARM64), "are not from one release build for")
        build.gran = build.scratch / "final" / TARGET / "release/gran"
        write(build.gran, b"program").chmod(0o755)
        self.assert_refuses(self.run_writer(checkout, build), "are not from one release build for")

    def test_refuses_a_build_without_the_release_profile(self):
        checkout, build, _ = self.build()
        output = build.output().replace(f"{TARGET}/release/", f"{TARGET}/debug/")
        build.deps.parent.rename(build.deps.parents[1] / "debug")
        with patch.object(build, "output", return_value=output):
            result = self.run_writer(checkout, build, executable=build.deps.parents[1] / "debug/gran")
        self.assert_refuses(result, "are not from one release build for")

    def test_accepts_a_symbolic_link_in_the_path_to_the_target_directory(self):
        checkout, build, _ = self.build()
        link = build.scratch / "link"
        link.symlink_to(build.scratch / "target")
        executable = link / build.gran.relative_to(build.scratch / "target")
        self.assertEqual(self.sbom_bytes(checkout, build, executable=executable), self.sbom_bytes(checkout, build))

    def test_manifest_links_do_not_establish_native_provenance(self):
        checkout, build, manifests = self.build()
        manifest = manifests["demo_crate"]
        write(manifest, manifest.read_text(encoding="utf-8") + 'links = "surprise"\n')
        self.sbom_bytes(checkout, build)

    def test_unknown_native_inputs_are_refused_only_for_linked_crates(self):
        checkout, build, _ = self.build()
        out = build.scratch / "native-out"
        write(out / "libsurprise.a", b"!<arch>\n")
        for artifact_name, binary, libraries, paths in (
            ("unused", "granary-server", ["static=surprise"], [f"native={out}"]),
            ("granary_core", "gran", ["static=surprise"], []),
            ("demo_crate", "gran", [], [f"native={out}"]),
            ("granary_core", "gran", [], [f"native={out}"]),
        ):
            with self.subTest(crate=artifact_name, libraries=libraries, paths=paths):
                artifact = next(row for row in build.artifacts if row["target"]["name"] == artifact_name)
                build.build_scripts.append({
                    "reason": "build-script-executed", "package_id": artifact["package_id"],
                    "linked_libs": libraries, "linked_paths": paths, "out_dir": str(out),
                })
                if artifact_name == "unused":
                    self.sbom_bytes(checkout, build)
                result = self.run_writer(checkout, build, binary=binary)
                build.build_scripts.pop()
                self.assert_refuses(result, (libraries or paths)[0])
                self.assertIn(artifact_name.replace("_", "-").encode(), result.stderr)

    def test_refuses_a_repository_package_named_like_a_native_crate(self):
        for name in ("zstd-sys", "aws-lc-sys", "blake3"):
            checkout, build, manifests = self.build()
            self.move_to_repository(checkout, build, manifests, name)
            with self.subTest(name=name):
                self.assert_refuses(self.run_writer(checkout, build), f"{name} names unexpected native libraries")

    def test_a_repository_package_named_like_a_native_crate_has_no_bundled_part(self):
        for name in ("zstd-sys", "aws-lc-sys"):
            checkout, build, manifests = self.build()
            script = self.move_to_repository(checkout, build, manifests, name)
            build.build_scripts.remove(script)
            search = build.native.index(script["out_dir"])
            del build.native[search - 1:search + 1]
            with self.subTest(name=name):
                parts = json.loads(self.sbom_bytes(checkout, build))["components"]
                part = next(part for part in parts if part["name"] == name)
                self.assertIn({"name": "granaryfs:origin", "value": "repository"}, part["properties"])
                self.assertNotIn("components", part)

    def test_application_license_comes_from_the_artifact_manifest(self):
        checkout, build, _ = self.build()
        directory = checkout / "other sources"
        build.client_manifest = write(directory / "Cargo.toml",
                                      '[package]\nname = "granary-cli"\nversion = "0.8.0-rc.2"\nlicense = "ISC"\n')
        build.client_package_id = f"path+{directory.as_uri()}#granary-cli@0.8.0-rc.2"
        bom = json.loads(self.sbom_bytes(checkout, build))
        self.assertEqual(bom["metadata"]["component"]["licenses"],
                         [{"expression": "ISC", "acknowledgement": "declared"}])

    def test_application_manifest_must_agree_with_artifact_name_and_version(self):
        checkout, build, _ = self.build()
        original = build.client_manifest.read_text(encoding="utf-8")
        for field, value in (("granary-cli", "other-package"), ("0.8.0-rc.2", "0.0.1")):
            with self.subTest(field=field):
                write(build.client_manifest, original.replace(field, value))
                self.assert_refuses(self.run_writer(checkout, build), "disagrees with its manifest")

    def test_epoch_is_required_and_must_be_a_valid_utc_time(self):
        checkout, build, _ = self.build()
        for epoch in (None, "", "-1", "+1", "1.5", " 1", "٢", "253402300800", "9" * 50):
            with self.subTest(epoch=epoch):
                result = self.run_writer(checkout, build, epoch=epoch)
                self.assert_refuses(result, "SOURCE_DATE_EPOCH must be", status=2)
                self.assertIn(b'run export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)" in your checkout',
                              result.stderr)
        bom = json.loads(self.sbom_bytes(checkout, build, epoch="0"))
        self.assertEqual(bom["metadata"]["timestamp"], "1970-01-01T00:00:00Z")

    def test_accepts_a_relative_executable_path_with_dot_dot(self):
        checkout, build, _ = self.build()
        executable = Path("..") / build.gran.relative_to(checkout.parent)
        self.assertEqual(self.sbom_bytes(checkout, build, executable=executable), self.sbom_bytes(checkout, build))

    def test_refuses_an_executable_at_a_different_path(self):
        checkout, build, _ = self.build()
        other = write(build.gran.with_name("other-gran"), build.gran.read_bytes())
        self.assert_refuses(self.run_writer(checkout, build, executable=other), "expected one compiler artifact")
        other.unlink()
        other.symlink_to(build.gran)
        self.assert_refuses(self.run_writer(checkout, build, executable=other), "expected one compiler artifact")


class SchemaTests(SbomBuild):
    @classmethod
    def setUpClass(cls):
        if fastjsonschema is None:
            message = "install packaging/sbom-test-requirements.txt to validate the CycloneDX schema"
            if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
                raise RuntimeError(message)
            raise unittest.SkipTest(message)

    def validator(self):
        """Compile the pinned schema with its two local references and no remote lookups."""
        schemas = read_schemas()
        references = {f"http://cyclonedx.org/schema/{name}": json.loads(schemas[name])
                      for name in ("spdx.schema.json", "jsf-0.82.schema.json")}
        return fastjsonschema.compile(json.loads(schemas["bom-1.6.schema.json"]),
                                      handlers={"http": references.__getitem__}, use_default=False)

    def test_schema_accepts_both_binaries_and_targets(self):
        validate = None
        for target in (TARGET, ARM64):
            checkout, build, _ = self.build(target)
            for binary in ("gran", "granary-server"):
                with self.subTest(target=target, binary=binary):
                    bom = json.loads(self.sbom_bytes(checkout, build, target=target, binary=binary))
                    if validate is None:
                        validate = self.validator()
                    validate(bom)

    def test_schema_refuses_broken_examples(self):
        checkout, build, _ = self.build()
        good = self.sbom_bytes(checkout, build)
        validate = self.validator()
        validate(json.loads(good))
        for field, change in (
            ("bomFormat", lambda bom: bom.update(bomFormat="other")),
            ("specVersion", lambda bom: bom.update(specVersion=9)),
            ("serialNumber", lambda bom: bom.update(serialNumber="x")),
            ("timestamp", lambda bom: bom["metadata"].update(timestamp="yesterday")),
            ("licenses", lambda bom: bom["components"][0]["licenses"].append({"expression": "MIT"})),
            ("hashes", lambda bom: bom["metadata"]["component"]["hashes"][0].update(content="bad")),
            ("aggregate", lambda bom: bom["compositions"][0].update(aggregate="vague")),
            ("additional property", lambda bom: bom["components"][0].update(unexpected=True)),
        ):
            with self.subTest(field=field):
                bom = json.loads(good)
                change(bom)
                with self.assertRaises(fastjsonschema.JsonSchemaException):
                    validate(bom)


if __name__ == "__main__":
    unittest.main()
