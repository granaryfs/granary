#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds native Linux client packages from a single static gran build.
set -eu
umask 022

if [ "$#" -ne 0 ]; then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi

output_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=packaging/nfpm-inputs.sh
. "$source_dir/packaging/nfpm-inputs.sh"
resolve_nfpm_inputs "$output_dir"
cd "$source_dir"
# shellcheck source=packaging/reproducible.sh
. ./packaging/reproducible.sh
# shellcheck source=packaging/build-static-client.sh
. ./packaging/build-static-client.sh

rustc_version=$(rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
target=$(client_musl_target "$rust_host")
case "$target" in
    x86_64-*) GRANARY_PACKAGE_ARCH=amd64 ;;
    aarch64-*) GRANARY_PACKAGE_ARCH=arm64 ;;
esac

staging=$(mktemp -d "$output_dir/.granary-client.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Render the two fixed directives and their path references. Refuse any
# other use of the archive paths, including in comments and other directives.
if ! awk '
    /^[[:space:]]*\[/ { section = $0 }
    /^[[:space:]]*Documentation[[:space:]]*=/ {
        docs++
        if (section != "[Unit]" || $0 != "Documentation=file:///usr/share/doc/granary/operating-a-mount.md") exit 1
        sub("/usr/share/doc/granary/", "/usr/share/doc/granary-client/")
    }
    /^[[:space:]]*ExecStart[[:space:]]*=/ {
        commands++
        if (section != "[Service]" || $0 != "ExecStart=/usr/local/bin/gran mount %i ${GRAN_MOUNTPOINT} --endpoint ${GRAN_ENDPOINT} --pin ${GRAN_PIN} --root-key ${GRAN_ROOT_KEY} --cache-dir ${CACHE_DIRECTORY} --foreground $GRAN_MOUNT_EXTRA") exit 1
        sub("/usr/local/bin/gran", "/usr/bin/gran")
    }
    /^# (\/usr\/local\/bin\/gran,|status=203\/EXEC -- and \/usr\/local\/bin is bin_t by policy\.)/ {
        sub("/usr/local/bin", "/usr/bin")
    }
    /\/usr\/local\/bin|\/usr\/share\/doc\/granary\// { exit 1 }
    1
    END { if (docs != 1 || commands != 1) exit 1 }
' packaging/gran-mount@.service > "$staging/gran-mount@.service"; then
    python3 -I -c 'import shlex, sys
path = sys.argv[1]
print(f"The gran-mount@.service template at {path} has unexpected directives or archive paths, so inspect it with cat {shlex.quote(path)}", file=sys.stderr)' \
        "$source_dir/packaging/gran-mount@.service"
    exit 1
fi

prepare_reproducible_build "$source_dir" "$rustc_version"
build_static_client "$target" "$build_dir" "$flag_separator" "$staging/build-output"
gran="$build_dir/$target/release/gran"
install -m 0755 "$gran" "$staging/gran"
python3 -I packaging/check-client-archive.py --check-program "${target%%-*}" "$staging/gran" "$staging/build-output"
GRANARY_PACKAGE_VERSION=$(python3 -I -c 'import re, shlex, subprocess, sys
result = subprocess.run([sys.argv[1], "--version"], stdout=subprocess.PIPE)
answer = result.stdout.removesuffix(b"\n").decode("ascii", errors="backslashreplace")
match = re.fullmatch(r"gran ([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+\.[0-9]+)?)", answer)
if result.returncode or match is None:
    inspect = shlex.join([sys.argv[2], "--version"])
    sys.exit(f"Expected gran X.Y.Z or gran X.Y.Z-word.N and found {answer!r}, so inspect it with {inspect}")
print(match[1])' "$staging/gran" "$gran")
GRANARY_PACKAGE_RELEASE=1
GRANARY_PACKAGE_STAGE=$staging
GRANARY_RPM_FUSE=fuse3
GRANARY_RPM_SYSTEMD_CONFLICT='systemd < 235'
export GRANARY_PACKAGE_ARCH GRANARY_PACKAGE_VERSION GRANARY_PACKAGE_RELEASE GRANARY_PACKAGE_STAGE
export GRANARY_RPM_FUSE GRANARY_RPM_SYSTEMD_CONFLICT

cp -- LICENSE-APACHE packaging/gran-boot@.service docs/operating-a-mount.md "$staging"
cp -- packaging/client-copyright "$staging/copyright"
cp -- packaging/debian-postinst "$staging/postinst"
cp -- packaging/debian-postrm "$staging/postrm"
python3 -I packaging/third-party-notices.py --target "$target" "$staging/build-output" > "$staging/THIRD-PARTY-NOTICES"
"$staging/gran" completion bash > "$staging/gran.bash"
"$staging/gran" completion zsh > "$staging/gran.zsh"
"$staging/gran" completion fish > "$staging/gran.fish"

# nFPM reads script paths relative to its working directory.
cd "$staging"
export CARGO_TARGET_DIR="$build_dir"
mkdir legacy
for format in deb rpm; do
    sh "$source_dir/packaging/nfpm.sh" package -f "$source_dir/packaging/granary-client.yaml" \
        -p "$format" -t "granary-client.$format"
done
set -- granary-client.deb granary-client.rpm
if [ "$GRANARY_PACKAGE_ARCH" = amd64 ]; then
    GRANARY_PACKAGE_RELEASE=0.el7
    GRANARY_RPM_FUSE=
    GRANARY_RPM_SYSTEMD_CONFLICT=
    dropin_dir=legacy/gran-mount@.service.d
    mkdir "$dropin_dir"
    # GNU chmod keeps a directory's setgid bit unless the mode clears it.
    chmod 00755 "$dropin_dir"
    install -m 0644 "$source_dir/packaging/gran-mount-systemd-219.conf" "$dropin_dir/10-systemd-219.conf"
    # Use Python to set the tree's staged epoch timestamps without GNU touch's date syntax.
    python3 -I -c 'import os, sys
epoch = int(sys.argv[1])
for path in sys.argv[2:]:
    os.utime(path, (epoch, epoch))' "$SOURCE_DATE_EPOCH" "$dropin_dir" "$dropin_dir/10-systemd-219.conf"
    sh "$source_dir/packaging/nfpm.sh" package -f "$source_dir/packaging/granary-client.yaml" \
        -p rpm -t granary-client-rhel7.rpm
    set -- "$@" granary-client-rhel7.rpm
fi

# Publish finished packages only after nFPM has built them all.
chmod 0644 "$@"
for package in "$@"; do
    # Use Python to replace files and refuse directory destinations without GNU mv -T.
    python3 -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$package" "$output_dir/$package"
    printf 'Built %s\n' "$output_dir/$package"
done
