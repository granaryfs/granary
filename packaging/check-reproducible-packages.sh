#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds native packages twice from HEAD and checks all selected payloads.
set -eu
umask 022

case "$#:${1:-}" in
    0:) selection=both ;;
    1:client | 1:server) selection=$1 ;;
    *) printf 'Usage: %s [client|server]\n' "$0" >&2; exit 2 ;;
esac

caller_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=packaging/nfpm-inputs.sh
. "$source_dir/packaging/nfpm-inputs.sh"
resolve_nfpm_inputs "$caller_dir"
# shellcheck source=packaging/reproducible.sh
. "$source_dir/packaging/reproducible.sh"
resolve_build_tmpdir "$caller_dir"
cd "$source_dir"
. ./packaging/build-static-client.sh

rustc_version=$(rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
target=$(client_musl_target "$rust_host")
processor=${target%%-*}
packages=
if [ "$selection" != server ]; then
    packages='granary-client.deb granary-client.rpm'
    if [ "$processor" = x86_64 ]; then packages="$packages granary-client-rhel7.rpm"; fi
fi
if [ "$selection" != client ]; then
    packages="${packages:+$packages }granary-server.deb granary-server.rpm"
fi

# Reads each selected package and its scripts into the build-path scan directory.
# check_two_builds passes the first artifact, so locate its siblings beside it.
extract_package() {
    package_dir=$(dirname -- "$1")
    mkdir "$2"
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

if [ "$selection" = both ]; then set --; else set -- "$selection"; fi
check_two_builds "$source_dir" "$packages" build-packages.sh "$@"
