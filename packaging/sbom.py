#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Write the CycloneDX SBOM for one static binary to standard output.

  SOURCE_DATE_EPOCH=SECONDS python3 -I packaging/sbom.py [--target TARGET] [--binary NAME] EXECUTABLE BUILD_OUTPUT

The only supported input is one build by build-static-client.sh, with one target
and one target directory. EXECUTABLE is the file that this build linked, and
BUILD_OUTPUT is what Cargo printed. Run directly after the build. Linker
arguments, native libraries and folders that this build does not have are
refused. TARGET and NAME default to x86_64-unknown-linux-musl and gran.
"""

import argparse
from datetime import UTC, datetime, timedelta
from hashlib import file_digest
from itertools import dropwhile
import json
import os
from pathlib import Path
import re
from runpy import run_path
import shlex
import subprocess
import sys
from urllib.parse import quote
from uuid import UUID, uuid5

PACKAGING = Path(__file__).resolve().parent
NOTICES = run_path(str(PACKAGING / "third-party-notices.py"))
APPLICATION_PACKAGES = {"gran": "granary-cli", "granary-server": "granary-server"}
SERIAL_NAMESPACE = UUID("608740e9-6eb0-5fcb-8e2b-8084364cdf17")  # GranaryFS binary SBOMs
BUNDLED_LIBRARIES = {
    "zstd-sys": ("zstd", "zstd/lib/zstd.h",
                 ("ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE"), r"([0-9]+)", "BSD-3-Clause"),
    "aws-lc-sys": ("AWS-LC", "aws-lc/include/openssl/base.h",
                   ("AWSLC_VERSION_NUMBER_STRING",), r'"([0-9]+\.[0-9]+\.[0-9]+)"', None),
}
# Rust 1.97.1's Linux musl link commands.
TOOLCHAIN_LIBRARIES = {"-lunwind", "-lc"}
LINK_FLAGS = TOOLCHAIN_LIBRARIES | {
    "-Wl,--as-needed", "-Wl,-Bstatic", "-Wl,-Bdynamic", "-Wl,--eh-frame-hdr", "-Wl,-z,noexecstack",
    "-nostartfiles", "-Wl,--gc-sections", "-Wl,-z,relro,-z,now", "-Wl,-O1", "-Wl,--strip-debug", "-nodefaultlibs",
}


def read_spdx_ids():
    """Read the license and exception identifiers from the kept CycloneDX schema."""
    identifiers = json.loads((PACKAGING / "cyclonedx/spdx.schema.json").read_text(encoding="utf-8"))["enum"]
    boundary = identifiers.index("389-exception")  # The schema lists exceptions after licenses.
    return set(identifiers[:boundary]), set(identifiers[boundary:])


def licenses(expression, acknowledgement, name, spdx_ids):
    """Return the one SPDX license entry after checking its identifiers and grammar."""
    license_ids, exception_ids = spdx_ids
    if "/" in expression:
        identifiers = [part.strip() for part in expression.split("/")]
        if not all(identifier in license_ids for identifier in identifiers):
            raise ValueError(f"invalid SPDX license expression for {name}")
        expression = " OR ".join(identifiers)
    tokens = re.findall(r"[()]|[^()\s]+", expression)
    # Check operand order and matching parentheses without recursing into groups.
    depth, expect_license, allow_with = 0, True, False
    remaining = iter(tokens)
    for token in remaining:
        if expect_license:
            if token == "(":
                depth += 1
                continue
            identifier = token.removesuffix("+")
            if (identifier not in license_ids or token.endswith("++")
                    or (token != identifier and identifier.endswith(("-only", "-or-later")))):
                break
            expect_license, allow_with = False, True
        elif token in ("AND", "OR"):
            expect_license = True
        elif token == ")" and depth:
            depth -= 1
            allow_with = False
        elif token == "WITH" and allow_with and next(remaining, None) in exception_ids:
            allow_with = False
        else:
            break
    else:
        if not expect_license and depth == 0:
            normalised = " ".join(tokens).replace("( ", "(").replace(" )", ")")
            return [{"expression": normalised, "acknowledgement": acknowledgement}]
    raise ValueError(f"invalid SPDX license expression for {name}")


def read_version_defines(header, macros, literal):
    """Read one valid literal definition per version macro, in the requested order."""
    text = header.read_text(encoding="utf-8")
    inspect = f"so inspect it with cat {shlex.quote(str(header))}"
    values = []
    for macro in macros:
        lines = re.findall(rf"^[ \t]*#[ \t]*define[ \t]+{macro}\b(.*)$", text, re.MULTILINE)
        if len(lines) != 1:
            raise ValueError(f"expected one definition of {macro} in {header}, found {len(lines)}, {inspect}")
        match = re.fullmatch(literal, lines[0].strip())
        if match is None:
            raise ValueError(f"{macro} in {header} must be a version literal, {inspect}")
        values.append(match[1])
    return ".".join(values)


def verify_native_libraries(origin, package, messages, searched):
    """Check each build-script message and yield its accepted native search directory."""
    name = package.name
    allowed = {
        "zstd-sys": {"static=zstd"}, "aws-lc-sys": {f"static=aws_lc_{package.version.replace('.', '_')}_crypto"},
        "blake3": {"static=blake3_sse2_sse41_avx2_assembly", "static=blake3_avx512_assembly", "static=blake3_neon"},
    }.get(name, set()) if origin == "crates.io" else set()
    # A build script can run for the host too, so the linker must search the directory of the bundled library.
    if allowed and (not messages or name in BUNDLED_LIBRARIES
                    and not any(row["linked_libs"] and row["out_dir"] in searched for row in messages)):
        raise ValueError(f"{name} lacks build-script evidence for a native library")
    for row in messages:
        out, libraries, paths = row["out_dir"], row["linked_libs"], row["linked_paths"]
        if unexpected := set(libraries) - allowed:
            raise ValueError(f"{name} names unexpected native libraries {sorted(unexpected)!r}")
        if set(paths) != ({f"native={out}"} if libraries else set()):
            raise ValueError(f"{name} has unexpected native search paths {paths!r}")
        for library in libraries:
            archive = Path(out) / f"lib{library.removeprefix('static=')}.a"
            if archive.is_symlink() or not archive.is_file():
                raise ValueError(f"{name} requires a regular archive at {archive}, "
                                 f"so inspect it with ls -ld -- {shlex.quote(str(archive))}")
        if libraries:
            yield Path(out)


def read_bundled_components(linked_artifacts, build_scripts, searched, spdx_ids):
    """Return the bundled components and their allowed native search directories."""
    bundled, out_dirs = {}, set()
    for origin, package, artifact in linked_artifacts:
        package_id = artifact["package_id"]
        out_dirs.update(verify_native_libraries(origin, package, build_scripts.get(package_id, ()), searched))
        if origin != "crates.io" or package.name not in BUNDLED_LIBRARIES:
            continue
        name, header, macros, literal, expression = BUNDLED_LIBRARIES[package.name]
        component = {
            "type": "library", "name": name,
            "version": read_version_defines(Path(artifact["manifest_path"]).parent / header, macros, literal),
            "properties": [{"name": "granaryfs:origin", "value": "bundled"}],
        }
        if expression is not None:
            component["licenses"] = licenses(expression, "concluded", name, spdx_ids)
        if bundled.setdefault((origin, package.name, package.version), component) != component:
            raise ValueError(f"{package.name} has conflicting bundled versions")
    return bundled, out_dirs


def verify_link_arguments(arguments, toolchain, target, out_dirs):
    """Allow only the observed linker flags, file types and directories, and require the toolchain's own libraries."""
    output = arguments[arguments.index("-o") + 1]
    deps, startup = Path(output).parent, toolchain / "self-contained"
    search_dirs = out_dirs | {toolchain, startup}
    flags = LINK_FLAGS | ({"-m64", "-static-pie"} if target == NOTICES["TARGET"] else {"-static", "-no-pie"})
    start = "rcrt1.o" if target == NOTICES["TARGET"] else "crt1.o"
    assignment = re.compile(r"[A-Za-z_][A-Za-z_0-9]*=").match
    directories = []
    args = dropwhile(assignment, arguments)
    if (linker := next(args)) != "cc":
        raise ValueError(f"unexpected linker {linker!r}")
    for argument in args:
        if argument in flags:
            continue
        value = next(args, argument) if argument in {"-L", "-o"} else argument
        path = Path(value)
        if argument == "-L":
            directories.append(path)
            allowed = path.is_absolute() and (path in search_dirs or path.parent.parent == deps
                                              and path.parent.name.startswith("rustc") and path.name == "raw-dylibs")
        elif argument == "-o":
            allowed = value == output
        else:
            allowed = path.is_absolute() and (value.endswith(".rlib") or value.endswith(".o")
                                              and (path.is_relative_to(startup) or path.is_relative_to(deps)))
        if not allowed or ".." in path.parts:
            argument_name = value.partition("=")[0] if assignment(value) else value
            raise ValueError(f"unexpected linker argument {argument_name!r}, "
                             "so add it to the list in packaging/sbom.py if it links nothing")
    # Without these, -lc and -lunwind name libraries of the build machine.
    for path in (startup, startup / start):
        if str(path) not in arguments:
            raise ValueError(f"the linker command does not use the toolchain's {path}")
    if not (startup / "libunwind.a").is_file():
        raise ValueError(f"the toolchain has no libunwind.a, so inspect it with ls -l -- {shlex.quote(str(startup))}")
    for directory in directories:
        for archive in (directory / "libc.a", directory / "libunwind.a"):
            if directory != startup and archive.exists():
                raise ValueError(f"the linker can take {archive} instead of the toolchain's copy, "
                                 f"so inspect it with ls -l -- {shlex.quote(str(archive))}")


def verify_build(executable, artifact, output, target):
    """Refuse an executable that the linker command with this output did not write for the target."""
    if not str(executable).isascii():  # rustc escapes some other characters in the linker command.
        raise ValueError(f"the path {executable} is not plain ASCII, so build in a target directory with such a path")
    deps = executable.parent / "deps"
    if executable.parts[-3:-1] != (target, "release") or output.parent != deps:
        raise ValueError(f"{executable} and the linker's output {output} are not from one release build for {target}, "
                         "so build with that --target, one --target-dir and no other build directory")
    if artifact["fresh"]:
        raise ValueError(f"cargo reused {executable} without linking it, so {NOTICES['REBUILD']}")


def build_sbom(executable, build_output, target, binary, timestamp):
    """Assemble the CycloneDX document from an executable path and the observed build inputs."""
    arguments, artifacts, build_scripts = NOTICES["read_build_messages"](build_output, binary)
    package_name = APPLICATION_PACKAGES[binary]
    artifact = NOTICES["find_executable_artifact"](artifacts, executable, binary)
    verify_build(executable, artifact, Path(arguments[arguments.index("-o") + 1]), target)
    version = NOTICES["artifact_version"](artifact, package_name)
    _, package = NOTICES["read_cargo_package"](artifact)
    if package.name != package_name:
        raise ValueError(f"{binary} has a package name that disagrees with its manifest, "
                         f"so inspect it with cat {shlex.quote(artifact['manifest_path'])}")
    with executable.open("rb") as source:
        sha256 = file_digest(source, "sha256").hexdigest()
    spdx_ids = read_spdx_ids()
    application_ref = f"application:{binary}@{version}"
    application = {
        "type": "application", "name": binary, "version": version, "bom-ref": application_ref,
        "licenses": licenses(package.license, "declared", binary, spdx_ids),
        "hashes": [{"alg": "SHA-256", "content": sha256}],
        "properties": [{"name": "granaryfs:target", "value": target},
                       {"name": "granaryfs:origin", "value": "repository"}],
    }
    inputs = [arg for arg in arguments if arg in TOOLCHAIN_LIBRARIES or arg.startswith("/") and arg.endswith(".rlib")]
    packages, linked_artifacts, rustlib = NOTICES["linked_parts"](inputs, artifacts, target, binary)
    searched = {value for flag, value in zip(arguments, arguments[1:]) if flag == "-L"}
    bundled, out_dirs = read_bundled_components(linked_artifacts, build_scripts, searched, spdx_ids)
    verify_link_arguments(arguments, rustlib / target / "lib", target, out_dirs)
    components = {}
    for record in NOTICES["linked_records"](packages):
        properties = [{"name": "granaryfs:origin", "value": record.origin}]
        name = quote(record.name, safe="")
        is_libunwind = (record.origin, record.name) == ("toolchain-native", "LLVM libunwind")
        rust_release = NOTICES["rust_version"](rustlib) if is_libunwind else None
        release = quote(f"rust-{rust_release}" if is_libunwind else record.version, safe="")
        if is_libunwind:
            properties.append({"name": "granaryfs:rust-version", "value": rust_release})
        ref = f"{record.origin}:{name}@{release}"
        if ref in components:
            raise ValueError(f"ambiguous linked component {ref}")
        acknowledgement = "concluded" if record.origin in ("rust-stdlib", "toolchain-native") else "declared"
        component = {
            "type": "library", "name": record.name, "bom-ref": ref, "properties": properties,
            "licenses": licenses(record.license, acknowledgement, record.name, spdx_ids),
        }
        if not is_libunwind:
            component["version"] = record.version
        if record.origin == "crates.io":
            component["purl"] = f"pkg:cargo/{name}@{release}"
            component["externalReferences"] = [{
                "type": "distribution", "url": f"https://static.crates.io/crates/{name}/{name}-{release}.crate",
                "hashes": [{"alg": "SHA-256", "content": record.checksum}],
            }]
        child = bundled.get((record.origin, record.name, record.version))
        if child is not None:
            child["bom-ref"] = f"{ref}:bundled:{child['name']}@{child['version']}"
            component["components"] = [child]
        components[ref] = component

    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": timestamp, "lifecycles": [{"phase": "build"}], "component": application,
            "supplier": {"name": "GranaryFS", "url": ["https://github.com/granaryfs/granary"]},
        },
        "components": list(components.values()),
        "compositions": [{"aggregate": "incomplete", "assemblies": [application_ref], "dependencies": [application_ref]}],
    }
    # The serial number follows from the document's content.
    bom["serialNumber"] = uuid5(SERIAL_NAMESPACE, json.dumps(bom, sort_keys=True)).urn
    return bom


def read_application(path, *, name, version, target):
    """Read the SHA-256 for the expected application in a GranaryFS CycloneDX SBOM."""
    def unique_fields(pairs):
        """Reject JSON objects that repeat a field."""
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate JSON field")
        return fields

    def invalid_constant(_):
        """Reject non-JSON numeric constants."""
        raise ValueError("invalid CycloneDX JSON")

    try:
        try:
            document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields,
                                  parse_constant=invalid_constant)
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            raise ValueError("invalid CycloneDX JSON") from None
        if not isinstance(document, dict) or (
            document.get("bomFormat"), document.get("specVersion")
        ) != ("CycloneDX", "1.6"):
            raise ValueError("expected CycloneDX 1.6")
        metadata = document.get("metadata")
        application = metadata.get("component") if isinstance(metadata, dict) else None
        if not isinstance(application, dict):
            raise ValueError("expected a CycloneDX metadata.component object")
        for field, expected in (("type", "application"), ("name", name), ("version", version)):
            if application.get(field) != expected:
                raise ValueError(f"expected application {field} {expected}")
        for field, expected in (("properties", "granaryfs:target"), ("hashes", "SHA-256")):
            entries = application.get(field)
            if not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries):
                raise ValueError(f"expected application {field} with one {expected} entry")
        targets = [row.get("value") for row in application["properties"] if row.get("name") == "granaryfs:target"]
        if targets != [target]:
            raise ValueError(f"expected application target {target}")
        hashes = [row.get("content") for row in application["hashes"] if row.get("alg") == "SHA-256"]
        if len(hashes) != 1 or not isinstance(hashes[0], str) or not re.fullmatch(r"[0-9a-f]{64}", hashes[0]):
            raise ValueError("expected one application SHA-256 with 64 lowercase hexadecimal digits")
        return hashes[0]
    except (OSError, ValueError) as error:
        raise ValueError(f"{path.name!r} has an invalid SBOM ({error})") from None


def main(arguments):
    """Write the SBOM for one Linux musl binary."""
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--target", choices=sorted(NOTICES["TARGETS"]), default=NOTICES["TARGET"])
    parser.add_argument("--binary", choices=APPLICATION_PACKAGES, default="gran")
    parser.add_argument("executable", type=Path)
    parser.add_argument("build_output", type=Path)
    options = parser.parse_args(arguments)
    try:
        epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
        if not re.fullmatch(r"[0-9]+", epoch):
            raise ValueError("expected decimal seconds")
        time = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=int(epoch))
        timestamp = time.isoformat().removesuffix("+00:00") + "Z"
    except (ValueError, OverflowError):
        print("SOURCE_DATE_EPOCH must be decimal UTC seconds from 1970 through 9999, "
              "so run export SOURCE_DATE_EPOCH=\"$(git show -s --format=%ct HEAD)\" in your checkout and try again",
              file=sys.stderr)
        return 2
    try:
        # The build gives Cargo the target directory without symbolic links.
        executable = options.executable.parent.resolve() / options.executable.name
        bom = build_sbom(executable, options.build_output, options.target, options.binary, timestamp)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Could not write the SBOM: {error}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write((json.dumps(bom, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
