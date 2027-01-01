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

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=packaging/reproducible.sh
. "$source_dir/packaging/reproducible.sh"
resolve_keep_directory "" "$@"
# shellcheck source=packaging/build-static-client.sh
. "$source_dir/packaging/build-static-client.sh"
rustc_version=$(cd -- "$source_dir" && rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
target=$(client_musl_target "$rust_host")
processor=${target%%-*}

# Unpacks the archive for the build-path scan.
extract_package() {
    mkdir "$2"
    tar -xzf "$1" -C "$2"
}

# Lists the gzip header and tar entries before extracting the archive.
list_package() {
    # The gzip header can hold a name and a time.
    file -b -- "$1"
    tar -tvzf "$1" --full-time
    extract_package "$1" "$2"
}

# Returns the only client archive in a build's output directory if it is for this host.
find_client_archive() {
    build_label=$2
    set -- "$1"/*.tar.gz
    if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
        printf 'The %s build must write exactly one client archive.\n' "$build_label" >&2
        return 1
    fi
    archive=${1##*/}
    case "$archive" in
        granary-client-*-linux-"$processor".tar.gz) ;;
        granary-client-*-linux-*.tar.gz)
            printf 'The %s build wrote %s but this host needs a linux-%s archive, so check the Rust host with rustc -vV\n' \
                "$build_label" "$archive" "$processor" >&2
            return 1
            ;;
        *) printf 'The %s build must write exactly one client archive.\n' "$build_label" >&2; return 1 ;;
    esac
    case "$archive" in
        *[!a-zA-Z0-9._-]*) printf 'Unexpected client archive name: %s\n' "$archive" >&2; return 1 ;;
    esac
    printf '%s\n' "$archive"
}

# Prints the archive and its checksum in comparison order.
built_file_names() {
    archive=$(find_client_archive "$1" "$2") || return
    printf '%s %s.sha256\n' "$archive" "$archive"
}

# Keeps the names the archive builder uses.
release_names() {
    printf '%s\n' "$2"
}

check_two_builds "$source_dir" build-client-archive.sh
