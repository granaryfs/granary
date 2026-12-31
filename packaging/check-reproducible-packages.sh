#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds native packages twice from HEAD and checks all selected payloads.
set -eu
umask 022

case "${1:-}" in
    client | server) selection=$1; shift ;;
    *) selection=both ;;
esac

caller_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=packaging/nfpm-inputs.sh
. "$source_dir/packaging/nfpm-inputs.sh"
resolve_nfpm_inputs "$caller_dir"
# shellcheck source=packaging/reproducible.sh
. "$source_dir/packaging/reproducible.sh"
resolve_keep_directory ' [client|server]' "$@"
resolve_build_tmpdir "$caller_dir"
cd "$source_dir"
. ./packaging/build-static-client.sh

rustc_version=$(rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
target=$(client_musl_target "$rust_host")
processor=${target%%-*}
packages=
sboms=
if [ "$selection" != server ]; then
    packages='granary-client.deb granary-client.rpm'
    sboms=granary-client.cdx.json
    if [ "$processor" = x86_64 ]; then packages="$packages granary-client-rhel7.rpm"; fi
fi
if [ "$selection" != client ]; then
    packages="${packages:+$packages }granary-server.deb granary-server.rpm"
    sboms="${sboms:+$sboms }granary-server.cdx.json"
fi

# Prints the fixed output names for the selected packages and SBOMs.
built_file_names() {
    printf '%s %s\n' "$packages" "$sboms"
}

# Copies the SBOMs and extracts each package and its scripts for the build-path scan.
# check_two_builds passes the first artifact, so locate its siblings beside it.
extract_package() {
    package_dir=$(dirname -- "$1")
    mkdir "$2"
    for name in $sboms; do
        cp -- "$package_dir/$name" "$2/$name"
    done
    for name in $packages; do
        file="$package_dir/$name"
        extracted="$2/$name"
        mkdir "$extracted"
        case "$name" in
            *.deb)
                # Read the members separately so failure of ar cannot be hidden
                # by the extractor at the end of a pipeline.
                for member in data control; do
                    ar p "$file" "$member.tar.gz" > "$2/$member.tar.gz"
                    bsdtar -xf "$2/$member.tar.gz" -C "$extracted"
                    rm -- "$2/$member.tar.gz"
                done
                ;;
            *.rpm)
                bsdtar -xf "$file" -C "$extracted"
                # The scratch database can contain host paths and is not package content.
                rpm --dbpath "$2.rpmdb" -qp \
                    --qf '%{BUILDTIME}\n%{BUILDHOST}\n%{POSTIN}\n%{POSTUN}\n' \
                    "$file" > "$2/$name.metadata"
                ;;
        esac
        case "$name" in
            granary-server.*) binary=granary-server ;;
            *) binary=gran ;;
        esac
        python3 -I "$source_dir/packaging/check-client-archive.py" --check-program \
            "$processor" "$extracted/usr/bin/$binary"
    done
}

# Prints the entries of each package and leaves its extracted files for comparison.
list_package() {
    extract_package "$1" "$2"
    for name in $packages; do
        printf '%s\n' "$name"
        case "$name" in
            *.deb)
                ar p "$package_dir/$name" data.tar.gz > "$2/deb-data.tar.gz"
                bsdtar -tvf "$2/deb-data.tar.gz"
                rm -- "$2/deb-data.tar.gz"
                ;;
            *.rpm) rpm --dbpath "$2.rpmdb" -qplv "$package_dir/$name" ;;
        esac
    done
}

# Checks package versions and SBOMs, then prints download names in build order.
release_names() {
    python3 -I - "$1" "$processor" "$2" "$target" "$source_dir/packaging" <<'PY'
from hashlib import file_digest
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys

directory = Path(sys.argv[1])
processor = sys.argv[2]
packaging = Path(sys.argv[5])
deb_arch = {"x86_64": "amd64", "aarch64": "arm64"}[processor]
first = None
programs = {}
names = []
sboms = []
for name in sys.argv[3].split():
    product, extension = name.split(".", 1)
    if extension == "cdx.json":
        sboms.append((product, name))
        continue
    if extension == "deb":
        control = (directory / "data" / name / "control").read_text(encoding="utf-8")
        fields = re.findall(r"^Version: (.*)-1$", control, flags=re.MULTILINE)
        raw = fields[0] if len(fields) == 1 else ""
        platform = f"linux-{deb_arch}"
    else:
        try:
            raw = subprocess.check_output(["rpm", "--dbpath", directory / "data.rpmdb", "-qp",
                                           "--qf", "%{VERSION}", directory / name], text=True)
        except subprocess.CalledProcessError:
            sys.exit(f"Could not read the version of {name}.")
        if product == "granary-client-rhel7":
            product, platform = "granary-client", "el7-x86_64"
        else:
            platform = f"linux-{processor}"
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:~[a-z0-9]+\.[0-9]+)?", raw):
        sys.exit(f"{name} has unexpected version {raw!r}.")
    version = raw.replace("~", "-")
    if first is None:
        first = name, version
    other, previous = first
    if version != previous:
        sys.exit(f"{name} has version {version} and {other} has version {previous}.")
    # An underscore-delimited version such as _0.1.0-alpha.1_ reads as Debian revision alpha.1.
    names.append(f"{product}-{version}-{platform}.{extension}")
    programs.setdefault(product, []).append(name)

read_application = run_path(str(packaging / "sbom.py"))["read_application"]
try:
    for product, name in sboms:
        binary = {"granary-client": "gran", "granary-server": "granary-server"}[product]
        expected = read_application(directory / name, name=binary, version=version, target=sys.argv[4])
        for package in programs[product]:
            with (directory / "data" / package / "usr/bin" / binary).open("rb") as program:
                actual = file_digest(program, "sha256").hexdigest()
            if actual != expected:
                raise ValueError(f"SHA-256 of {binary} in {package} differs from {name}")
        names.append(f"{product}-{version}-linux-{processor}.cdx.json")
except (OSError, ValueError) as error:
    sys.exit(f"{error}.")
print("\n".join(names))
PY
}

if [ "$selection" = both ]; then set --; else set -- "$selection"; fi
check_two_builds "$source_dir" build-packages.sh "$@"
