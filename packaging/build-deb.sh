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
# With the rust-src component installed, rustc names inlined standard library
# code by its sysroot path, so map that back to the /rustc/<commit> name the
# standard library is built with. Without it there is nothing to map, and a
# distribution's rustc may not know its commit.
rust_src="$(rustc --print sysroot)/lib/rustlib/src/rust"
rust_commit=
if [ -d "$rust_src" ]; then
    rust_commit=$(printf '%s\n' "$rustc_version" | sed -n 's/^commit-hash: //p')
    case "$rust_commit" in
        '' | unknown)
            printf 'Could not read the Rust toolchain commit from rustc -vV.\n' >&2
            exit 2
            ;;
    esac
fi

# Resolve a directory, relative to the source tree, to its absolute physical
# path, creating it if needed, so that the compiler flags below name the same
# paths that cargo and rustc see. This runs after every check above, so a
# refused build creates nothing.
physical_dir() {
    mkdir -p -- "$1" && CDPATH='' cd -- "$1" && pwd -P
}
build_dir=$(physical_dir "${CARGO_TARGET_DIR:-target}")
cargo_home=$(physical_dir "${CARGO_HOME:-${HOME:?}/.cargo}")
CARGO_HOME=$cargo_home
export CARGO_HOME
# rustc applies the last matching prefix, and these directories may nest, as
# a target directory or Cargo home inside the source tree does. A directory's
# path is shorter than the path of any directory inside it, so order the rules
# from the shortest prefix to the longest.
set -- "$source_dir=/granary" "$cargo_home=/cargo" "$build_dir=/target"
if [ -n "$rust_commit" ]; then set -- "$rust_src=/rustc/$rust_commit" "$@"; fi
flag_separator=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS=$(
    for rule in "$@"; do
        prefix=${rule%=*}
        printf '%s %s\n' "${#prefix}" "$rule"
    done | sort -n -k 1,1 | sed 's/^[0-9]* /--remap-path-prefix=/' | tr '\n' "$flag_separator"
)
CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS%"$flag_separator"}
# The shell sees only the last command's status in a pipeline, so check that
# every rule came through whole.
for rule in "$@"; do
    case "$flag_separator$CARGO_ENCODED_RUSTFLAGS$flag_separator" in
        *"$flag_separator--remap-path-prefix=$rule$flag_separator"*) ;;
        *)
            printf 'Could not build the compiler flag that maps %s.\n' "$rule" >&2
            exit 1
            ;;
    esac
done
export CARGO_ENCODED_RUSTFLAGS

staging=
archive=
# Run every cleanup step even if one fails, and keep the script's exit status.
cleanup() {
    exit_status=$?
    if [ -n "$archive" ]; then rm -- "$archive" || :; fi
    if [ -n "$staging" ]; then rm -r -- "$staging" || :; fi
    exit "$exit_status"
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
# in the manner of dpkg-gencontrol. du would count the build filesystem's blocks.
# Write the list to a file first, so that a failed find stops the build.
find "$package_dir/usr" -type f -printf 'file %s\n' -o -printf 'other\n' > installed-sizes
installed_size=$(awk '$1 == "file" { total += int(($2 + 1023) / 1024); next } { total += 1 } END { print total }' \
    installed-sizes)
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
# GNU chmod keeps a directory's setgid bit unless the mode clears it.
find "$package_dir" -type d -exec chmod 00755 {} +
chmod 0644 "$package_dir/DEBIAN/control"
find "$package_dir" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
# With SOURCE_DATE_EPOCH exported, dpkg-deb sorts the archive entries and
# dates the ar members with it.
dpkg-deb --root-owner-group --build "$package_dir" "$archive"
chmod 0644 "$archive"
mv -fT -- "$archive" "$output_dir/granary.deb"
archive=
printf 'Built %s\n' "$output_dir/granary.deb"
