#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds the static client archive twice from the committed HEAD and fails
# unless the two archives and their checksum files are byte-identical, or if the
# archive names the directories of either build, the Cargo home or the rustup
# home. check_two_builds in reproducible.sh says how.

set -eu
umask 022
# GNU tar and gzip read extra options from these.
unset TAR_OPTIONS GZIP

if [ "$#" -ne 0 ]; then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=reproducible.sh
. "$source_dir/packaging/reproducible.sh"

extract_package() {
    mkdir "$2"
    tar -xzf "$1" -C "$2"
}

list_package() {
    # The gzip header can hold a name and a time.
    file -b -- "$1"
    tar -tvzf "$1" --full-time
    extract_package "$1" "$2"
}

archive=granary-client-x86_64-linux.tar.gz
check_two_builds "$source_dir" "$archive $archive.sha256" build-client-archive.sh
