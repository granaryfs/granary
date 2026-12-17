#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

set -eu
# Package directories must remain accessible to unprivileged users.
umask 022

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s VERSION\n' "$0" >&2
    exit 2
fi
version=$1
dpkg --validate-version "$version"

output_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$source_dir"

arch=$(dpkg --print-architecture)
rustc_version=$(rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
case "$arch:$rust_host" in
    arm64:aarch64-unknown-linux-gnu | amd64:x86_64-unknown-linux-gnu) ;;
    *)
        printf 'A native GNU/Linux Rust toolchain for Debian arm64 or amd64 is required. Found %s on %s.\n' "$rust_host" "$arch" >&2
        exit 2
        ;;
esac

build_dir=${CARGO_TARGET_DIR:-"$source_dir/target"}
case "$build_dir" in
    /*) ;;
    *) build_dir="$source_dir/$build_dir" ;;
esac

# Rebuilding a commit must give the same bytes, so the package carries the
# commit time rather than the build time. A caller may supply its own
# SOURCE_DATE_EPOCH, as https://reproducible-builds.org/specs/source-date-epoch/
# describes.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$source_dir" log -1 --format=%ct) || {
        printf 'Set SOURCE_DATE_EPOCH when building outside a git checkout.\n' >&2
        exit 2
    }
fi
case "$SOURCE_DATE_EPOCH" in
    '' | *[!0-9]*)
        printf 'SOURCE_DATE_EPOCH must be a whole number of seconds, not %s.\n' "$SOURCE_DATE_EPOCH" >&2
        exit 2
        ;;
esac
export SOURCE_DATE_EPOCH

# Panic locations name registry sources under CARGO_HOME, standard library
# sources and generated code under the target directory, so map those
# build-machine paths to fixed names.
# Caller flags would change the binaries, so the build refuses them.
if [ -n "${RUSTFLAGS:-}${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
    printf 'Unset RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS: the package build sets its own compiler flags.\n' >&2
    exit 2
fi
cargo_home=${CARGO_HOME:-${HOME:?}/.cargo}
# With the rust-src component installed, rustc names inlined standard library
# code by its sysroot path, so map that back to the /rustc/<commit> name the
# standard library is built with.
rust_src="$(rustc --print sysroot)/lib/rustlib/src/rust"
rust_commit=$(printf '%s\n' "$rustc_version" | sed -n 's/^commit-hash: //p')
if [ -z "$rust_commit" ]; then
    printf 'Could not read the Rust toolchain commit from rustc -vV.\n' >&2
    exit 2
fi
# rustc applies the last matching prefix, and the target directory may sit
# inside the source tree, so it comes last.
flag_separator=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$rust_src=/rustc/$rust_commit$flag_separator--remap-path-prefix=$cargo_home=/cargo$flag_separator--remap-path-prefix=$source_dir=/granary$flag_separator--remap-path-prefix=$build_dir=/target"
export CARGO_ENCODED_RUSTFLAGS

staging=
archive=
cleanup() {
    if [ -n "$archive" ]; then rm -- "$archive"; fi
    if [ -n "$staging" ]; then rm -r -- "$staging"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
staging=$(mktemp -d "${TMPDIR:-/tmp}/granary-deb.XXXXXX")
archive=$(mktemp "$output_dir/.granary.deb.XXXXXX")

cargo build --locked --release --target "$rust_host" --target-dir "$build_dir" \
    -p granary-cli -p granary-server
release_dir="$build_dir/$rust_host/release"

cd "$staging"
package_dir=debian/granary
docs_dir="$package_dir/usr/share/doc/granary"
mkdir -p "$package_dir/DEBIAN" "$package_dir/usr/bin" "$docs_dir"
install -m 0755 "$release_dir/gran" "$release_dir/granary-server" "$package_dir/usr/bin"
install -m 0644 "$source_dir/LICENSE-APACHE" "$source_dir/LICENSE-AGPL" \
    "$source_dir/LICENSING.md" "$docs_dir"
install -m 0644 "$source_dir/packaging/debian-copyright" "$docs_dir/copyright"

cat > debian/control <<'CONTROL'
Source: granary
Section: utils
Priority: optional
Maintainer: Adrian Ana <adrian@adrianana.com>

Package: granary
Architecture: any
Description: GranaryFS filesystem client and server
CONTROL
shlibs=$(dpkg-shlibdeps -O -e"$package_dir/usr/bin/gran" -e"$package_dir/usr/bin/granary-server")
depends=${shlibs#shlibs:Depends=}
if [ -z "$depends" ] || [ "$depends" = "$shlibs" ]; then
    printf 'Could not derive package dependencies from the release binaries.\n' >&2
    exit 1
fi
# Count each file's size in KiB, rounded up, and 1 KiB for every other entry,
# as dpkg-gencontrol does. du would count the build filesystem's blocks.
installed_size=$(find "$package_dir/usr" -type f -printf 'file %s\n' -o -printf 'other\n' |
    awk '$1 == "file" { total += int(($2 + 1023) / 1024); next } { total += 1 } END { print total }')
cat > "$package_dir/DEBIAN/control" <<CONTROL
Package: granary
Version: $version
Architecture: $arch
Maintainer: Adrian Ana <adrian@adrianana.com>
Section: utils
Priority: optional
Depends: $depends
Installed-Size: $installed_size
Homepage: https://github.com/granaryfs/granary
Description: GranaryFS filesystem client and server
 Command-line client and server for publishing and reading GranaryFS volumes.
CONTROL

# dpkg-deb records each entry's mode and mtime. A default ACL on the staging
# directory can override the umask, so set the modes that install did not set,
# and date every entry at SOURCE_DATE_EPOCH.
find "$package_dir" -type d -exec chmod 0755 {} +
chmod 0644 "$package_dir/DEBIAN/control"
find "$package_dir" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
# With SOURCE_DATE_EPOCH exported, dpkg-deb sorts the archive entries and
# dates the ar members with it.
dpkg-deb --root-owner-group --build "$package_dir" "$archive"
chmod 0644 "$archive"
mv -fT -- "$archive" "$output_dir/granary.deb"
archive=
printf 'Built %s\n' "$output_dir/granary.deb"
