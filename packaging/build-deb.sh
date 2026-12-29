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
# shellcheck source=reproducible.sh
. "$source_dir/packaging/reproducible.sh"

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

prepare_reproducible_build "$source_dir" "$rustc_version"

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
unit_dir="$package_dir/usr/lib/systemd/system"
mkdir -p "$package_dir/DEBIAN" "$package_dir/usr/bin" "$unit_dir" "$docs_dir"
install -m 0755 "$release_dir/gran" "$release_dir/granary-server" "$package_dir/usr/bin"
install -m 0644 "$source_dir/LICENSE-APACHE" "$source_dir/LICENSE-AGPL" \
    "$source_dir/LICENSING.md" "$docs_dir"
install -m 0644 "$source_dir/packaging/debian-copyright" "$docs_dir/copyright"
install -m 0644 "$source_dir/packaging/gran-boot@.service" "$unit_dir"
install -m 0755 "$source_dir/packaging/debian-postinst" "$package_dir/DEBIAN/postinst"
install -m 0755 "$source_dir/packaging/debian-postrm" "$package_dir/DEBIAN/postrm"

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
