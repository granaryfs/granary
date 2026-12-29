#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds the static x86_64 Linux programs and packs gran with the files a
# client needs. Writes granary-client-x86_64-linux.tar.gz and its .sha256 file
# in the current directory, after check-client-archive.py has passed.

set -eu
# The archive's directory must be accessible to unprivileged users.
umask 022

if [ "$#" -ne 0 ]; then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi

output_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$source_dir"
# shellcheck source=reproducible.sh
. "$source_dir/packaging/reproducible.sh"

rustc_version=$(rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
if [ "$rust_host" != x86_64-unknown-linux-gnu ]; then
    printf 'A native x86_64 GNU/Linux Rust toolchain is required. Found %s.\n' "$rust_host" >&2
    exit 2
fi
target=x86_64-unknown-linux-musl
name=granary-client-x86_64-linux

prepare_reproducible_build "$source_dir" "$rustc_version"
# These flags replace the ones for this target in .cargo/config.toml, so repeat
# crt-static. The notices are made from the linker command that link-args prints.
CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$flag_separator-Ctarget-feature=+crt-static"
CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$flag_separator--print=link-args"
# tar and gzip read default options from these.
unset TAR_OPTIONS GZIP

staging=
# Run every cleanup step even if one fails, and keep the script's exit status.
cleanup() {
    exit_status=$?
    if [ -n "$staging" ]; then rm -r -- "$staging" || :; fi
    exit "$exit_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Stage beside the output, so that the finished files can be renamed into place.
staging=$(mktemp -d "$output_dir/.granary-client.XXXXXX")

# Cargo prints a linker command only when it links, so remove the gran of an
# earlier build. Cargo then links it again and keeps its dependencies. `cargo
# clean` is no help here: it refuses a target directory that it did not create
# itself, and prepare_reproducible_build creates this one.
rm -f -- "$build_dir/$target/release/deps/gran-"????????????????
# Cargo merges the features of all packages in one command, so each build of
# this archive must name the same three. CI also needs the static granary-server.
cargo build --locked --release --target "$target" --target-dir "$build_dir" \
    --message-format=json-render-diagnostics \
    -p granary-cli -p granary-client -p granary-server > "$staging/build-output"

# To add a file, install it here and list it in check-client-archive.py and its test.
package_dir="$staging/$name"
mkdir "$package_dir"
install -m 0755 "$build_dir/$target/release/gran" "$package_dir"
install -m 0644 LICENSE-APACHE packaging/gran-boot@.service packaging/gran-mount@.service \
    packaging/gran-mount-systemd-219.conf docs/operating-a-mount.md "$package_dir"
python3 -I packaging/third-party-notices.py "$staging/build-output" > "$package_dir/THIRD-PARTY-NOTICES"

# A default ACL on the output directory can override the umask, so set the modes
# that install did not set. GNU chmod keeps a directory's setgid bit unless the
# mode clears it.
chmod 00755 "$package_dir"
chmod 0644 "$package_dir/THIRD-PARTY-NOTICES"
tar -C "$staging" --create --file="$staging/$name.tar" --format=ustar --sort=name \
    --owner=root:0 --group=root:0 --mtime="@$SOURCE_DATE_EPOCH" "$name"
# Without -n, gzip stores the name and time of the tar file.
gzip -n -9 "$staging/$name.tar"
(cd "$staging" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
python3 -I packaging/check-client-archive.py "$staging/$name.tar.gz" "$staging/build-output"

chmod 0644 "$staging/$name.tar.gz" "$staging/$name.tar.gz.sha256"
mv -fT -- "$staging/$name.tar.gz" "$output_dir/$name.tar.gz"
mv -fT -- "$staging/$name.tar.gz.sha256" "$output_dir/$name.tar.gz.sha256"
printf 'Built %s\n' "$output_dir/$name.tar.gz"
