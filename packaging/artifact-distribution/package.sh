#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: $0 OUTPUT.tar.gz" >&2
    exit 2
fi

# Resolve the parent separately: in one assignment a failed cd would be masked.
parent=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd -P)
output="$parent/$(basename "$1")"
if [ -e "$output" ] || [ -L "$output" ]; then
    echo "output already exists: $output" >&2
    exit 2
fi

caller_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
# shellcheck source=packaging/reproducible.sh
. "$source_dir/packaging/reproducible.sh"
resolve_build_tmpdir "$caller_dir"
cd "$source_dir"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
# Name the native target so a configured build target cannot redirect the
# build while stale binaries are copied from the default directory.
host=$(rustc -vV | sed -n 's/^host: //p')
if [ -z "$host" ]; then
    echo "cannot determine the Rust host target" >&2
    exit 2
fi
cargo build --locked --release --target "$host" -p granary-artifact-distribution --bins
release="$CARGO_TARGET_DIR/$host/release"

stage=$(mktemp -d "$(dirname "$output")/.granary-addon.XXXXXX")
trap 'rm -rf "$stage"' EXIT
# The staging root stays private; the payload directories are 0755 whatever the umask.
install -d -m 0755 "$stage/payload" "$stage/payload/bin" "$stage/payload/share"
for binary in granary-artifact-gateway granary-artifact-admin; do
    install -m 0755 "$release/$binary" "$stage/payload/bin/$binary"
done
install -m 0644 packaging/artifact-distribution/Caddyfile.release "$stage/payload/share/Caddyfile.release"
if [ "$(uname -s)" = Linux ]; then
    install -m 0755 "$release/granary-artifact-view" "$stage/payload/bin/granary-artifact-view"
    install -m 0644 packaging/artifact-distribution/Caddyfile.systemd-release "$stage/payload/share/"
    install -d -m 0755 "$stage/payload/share/systemd"
    install -m 0644 packaging/artifact-distribution/systemd/* "$stage/payload/share/systemd/"
fi
install -m 0644 LICENSE-APACHE "$stage/payload/share/LICENSE-APACHE"
tar -C "$stage/payload" -czf "$stage/bundle.tar.gz" bin share
# link(1) creates only the exact path, even if a directory races publication.
link "$stage/bundle.tar.gz" "$output"
