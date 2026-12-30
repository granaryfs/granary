#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Runs nFPM from a pinned release archive or an exact copy of its binary.
set -eu
umask 077

version=2.49.2
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)
        platform=Darwin_arm64
        archive_sha=fefbb37d38ab236eb467d01ae231354e87bdeca49556fab0a3799d75de1900c5
        binary_sha=7ce8f07ff6d4d4497e79471ec49507666eccd29a11b05b1e47601434a1330743
        ;;
    Linux-aarch64)
        platform=Linux_arm64
        archive_sha=c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
        binary_sha=6c27c5f3bca7e60530c14aa8651402579f00ac5ca734df000ec1c2d83f1e90c3
        ;;
    Linux-x86_64)
        platform=Linux_x86_64
        archive_sha=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
        binary_sha=d2291ef61f8547f891becf122e223baf843e3ac95d94237fe2a33888f0fdaeae
        ;;
    *)
        printf 'The pinned nFPM release has no supported build for %s.\n' "$(uname -s)-$(uname -m)" >&2
        exit 2
        ;;
esac
archive="nfpm_${version}_$platform.tar.gz"
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
cache=${CARGO_TARGET_DIR:-"$source_dir/target"}/nfpm
scratch=$(mktemp -d "${TMPDIR:-/tmp}/granary-nfpm.XXXXXX")
cached_copy=
trap 'if [ -n "$cached_copy" ]; then rm -f -- "$cached_copy" || :; fi; rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Compares the exact scratch copy to the pin before extracting or running it.
verify_sha256() {
    digest=$(shasum -a 256 < "$1") || return 1
    if [ "${digest%% *}" != "$2" ]; then
        if [ -n "$3" ]; then
            printf 'nFPM %s for %s does not match the pinned SHA-256, so check %s.\n' "$version" "$platform" "$3" >&2
        else
            printf 'nFPM %s for %s does not match the pinned SHA-256, so check the pins in %s.\n' \
                "$version" "$platform" "$source_dir/packaging/nfpm.sh" >&2
        fi
        return 1
    fi
}

if [ -n "${GRANARY_NFPM_BINARY:-}" ]; then
    cp -- "$GRANARY_NFPM_BINARY" "$scratch/nfpm"
    verify_sha256 "$scratch/nfpm" "$binary_sha" "$GRANARY_NFPM_BINARY"
else
    archive_input=
    if [ -n "${GRANARY_NFPM_ARCHIVE:-}" ]; then
        archive_input=$GRANARY_NFPM_ARCHIVE
    elif [ -f "$cache/$archive" ]; then
        archive_input="$cache/$archive"
    fi
    if [ -n "$archive_input" ]; then
        cp -- "$archive_input" "$scratch/$archive"
        verify_sha256 "$scratch/$archive" "$archive_sha" "$archive_input"
    else
        if [ "${GRANARY_NFPM_OFFLINE:-0}" != 0 ]; then
            printf 'Place the pinned nFPM archive at %s or set GRANARY_NFPM_ARCHIVE to its location.\n' \
                "$cache/$archive" >&2
            exit 1
        fi
        curl --disable -fsSL --connect-timeout 10 --max-time 120 -o "$scratch/$archive" \
            "https://github.com/goreleaser/nfpm/releases/download/v$version/$archive"
        verify_sha256 "$scratch/$archive" "$archive_sha" ""
        mkdir -p -- "$cache"
        cached_copy=$(mktemp "$cache/.nfpm.XXXXXX")
        # Copy beside the destination before the rename, even with a separate TMPDIR.
        cp -- "$scratch/$archive" "$cached_copy"
        # Publish to the exact cache path and let os.replace refuse a directory.
        python3 -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$cached_copy" "$cache/$archive"
        cached_copy=
    fi
    # tar and gzip read default options from these.
    unset TAR_OPTIONS GZIP
    tar -xOzf "$scratch/$archive" nfpm > "$scratch/nfpm"
    verify_sha256 "$scratch/nfpm" "$binary_sha" "$archive_input"
fi
chmod 0700 "$scratch/nfpm"
"$scratch/nfpm" "$@"
