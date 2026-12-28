#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds granary.deb twice from the committed HEAD and fails unless the two
# packages are byte-identical, or if the package names the directories of either
# build, the Cargo home or the rustup home. check_two_builds in reproducible.sh
# says how.

set -eu
umask 022

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s VERSION\n' "$0" >&2
    exit 2
fi
version=$1
dpkg --validate-version "$version"

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=reproducible.sh
. "$source_dir/packaging/reproducible.sh"

extract_package() {
    dpkg-deb --extract "$1" "$2"
    dpkg-deb --control "$1" "$2/DEBIAN"
}

list_package() {
    printf '== ar members\n'
    ar tv "$1"
    printf '== control\n'
    dpkg-deb --ctrl-tarfile "$1" | tar -tv --full-time
    dpkg-deb --field "$1"
    printf '== data\n'
    dpkg-deb --fsys-tarfile "$1" | tar -tv --full-time
    mkdir -p "$2"
    dpkg-deb --extract "$1" "$2"
}

check_two_builds "$source_dir" granary.deb build-deb.sh "$version"
