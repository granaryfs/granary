#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds native Linux packages from one static build. Run one build at a time:
# another build with the same target or output directory can mix its files in.
set -eu
umask 022

case "$#:${1:-}" in
    0:) selection=both ;;
    1:client | 1:server) selection=$1 ;;
    *) printf 'Usage: %s [client|server]\n' "$0" >&2; exit 2 ;;
esac

output_dir=$(pwd -P)
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
# shellcheck source=packaging/nfpm-inputs.sh
. "$source_dir/packaging/nfpm-inputs.sh"
resolve_nfpm_inputs "$output_dir"
# shellcheck source=packaging/reproducible.sh
. "$source_dir/packaging/reproducible.sh"
resolve_build_tmpdir "$output_dir"
cd "$source_dir"
# shellcheck source=packaging/build-static-client.sh
. ./packaging/build-static-client.sh

rustc_version=$(rustc -vV)
rust_host=$(printf '%s\n' "$rustc_version" | sed -n 's/^host: //p')
target=$(client_musl_target "$rust_host")
case "$target" in
    x86_64-*) GRANARY_PACKAGE_ARCH=amd64 ;;
    aarch64-*) GRANARY_PACKAGE_ARCH=arm64 ;;
esac

scratch=$(mktemp -d "$output_dir/.granary-packages.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Renders the client package's mount unit before starting the build.
render_client_mount_unit() {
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
}

# Packages the staged client, including the separate x86_64 RHEL 7 RPM.
package_client() {
    staging=$scratch/client
    stage_program gran
    GRANARY_PACKAGE_VERSION=$(python3 -I -c 'import re, shlex, subprocess, sys
result = subprocess.run([sys.argv[1], "--version"], stdout=subprocess.PIPE)
answer = result.stdout.removesuffix(b"\n").decode("ascii", errors="backslashreplace")
match = re.fullmatch(r"gran ([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+\.[0-9]+)?)", answer)
if result.returncode or match is None:
    inspect = shlex.join([sys.argv[2], "--version"])
    sys.exit(f"Expected gran X.Y.Z or gran X.Y.Z-word.N and found {answer!r}, so inspect it with {inspect}")
print(match[1])' "$staging/gran" "$gran")
    GRANARY_RPM_FUSE=fuse3
    GRANARY_RPM_SYSTEMD_CONFLICT='systemd < 235'
    export GRANARY_RPM_FUSE GRANARY_RPM_SYSTEMD_CONFLICT
    cp -- LICENSE-APACHE packaging/gran-boot@.service docs/operating-a-mount.md "$staging"
    cp -- packaging/client-copyright "$staging/copyright"
    cp -- packaging/client-postinst "$staging/postinst"
    cp -- packaging/systemd-postrm "$staging/postrm"
    "$staging/gran" completion bash > "$staging/gran.bash"
    "$staging/gran" completion zsh > "$staging/gran.zsh"
    "$staging/gran" completion fish > "$staging/gran.fish"

    # nFPM reads script paths relative to its working directory.
    cd "$staging"
    mkdir legacy
    package_formats granary-client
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
        run_nfpm granary-client rpm granary-client-rhel7.rpm
    fi
    cd "$source_dir"
}

# Packages the staged server with notices from its own linker output.
package_server() {
    staging=$scratch/server
    stage_program granary-server
    GRANARY_PACKAGE_VERSION=$(python3 -I packaging/server-package-version.py "$server" "$scratch/build-output")
    cp -- LICENSE-APACHE LICENSE-AGPL docs/operating-the-server.md docs/operating-the-authority-lifecycle.md \
        packaging/granary-server.service packaging/server.env.example "$staging"
    cp -- packaging/server-copyright "$staging/copyright"
    cp -- packaging/server-postinst "$staging/postinst"
    cp -- packaging/systemd-postrm "$staging/postrm"
    cd "$staging"
    package_formats granary-server
    cd "$source_dir"
}

# Stages the built executable $2 of product $1 and writes the SBOM of the same bytes.
stage_executable() {
    executable="$build_dir/$target/release/$2"
    install -m 0755 "$executable" "$scratch/$1/$2"
    python3 -I packaging/sbom.py --target "$target" --binary "$2" "$executable" "$scratch/build-output" \
        > "$scratch/$1/granary-$1.cdx.json"
    # Notice another build that replaced the executable after it was copied.
    cmp -- "$executable" "$scratch/$1/$2" >&2
}

# Checks a staged executable and stages its third-party notices.
stage_program() {
    python3 -I packaging/check-client-archive.py --check-program "${target%%-*}" "$staging/$1" "$scratch/build-output"
    python3 -I packaging/third-party-notices.py --target "$target" --binary "$1" "$scratch/build-output" \
        > "$staging/THIRD-PARTY-NOTICES"
}

# Builds one format using the staged inputs and the matching nFPM description.
run_nfpm() {
    sh "$source_dir/packaging/nfpm.sh" package -f "$source_dir/packaging/$1.yaml" -p "$2" -t "$3"
}

# Builds both formats with the ordinary package release number.
package_formats() {
    GRANARY_PACKAGE_STAGE=$staging
    GRANARY_PACKAGE_RELEASE=1
    export GRANARY_PACKAGE_STAGE GRANARY_PACKAGE_RELEASE GRANARY_PACKAGE_VERSION
    for format in deb rpm; do
        run_nfpm "$1" "$format" "$1.$format"
    done
}

if [ "$selection" != server ]; then
    staging=$scratch/client
    mkdir "$staging"
    render_client_mount_unit
fi
if [ "$selection" != client ]; then
    mkdir "$scratch/server"
fi
prepare_reproducible_build "$source_dir" "$rustc_version"
build_static_client "$target" "$build_dir" "$flag_separator" "$scratch/build-output"

# Stage the selected programs before any package work uses the staged copies.
if [ "$selection" != server ]; then
    gran="$build_dir/$target/release/gran"
    stage_executable client gran
fi
if [ "$selection" != client ]; then
    server="$build_dir/$target/release/granary-server"
    stage_executable server granary-server
fi
export GRANARY_PACKAGE_ARCH
export CARGO_TARGET_DIR="$build_dir"

set --
if [ "$selection" != server ]; then
    package_client
    set -- "$scratch/client/granary-client.deb" "$scratch/client/granary-client.rpm" "$scratch/client/granary-client.cdx.json"
    if [ "$GRANARY_PACKAGE_ARCH" = amd64 ]; then set -- "$@" "$scratch/client/granary-client-rhel7.rpm"; fi
fi
if [ "$selection" != client ]; then
    package_server
    set -- "$@" "$scratch/server/granary-server.deb" "$scratch/server/granary-server.rpm" "$scratch/server/granary-server.cdx.json"
fi

# Publish the finished packages and SBOMs after all selected outputs succeed.
chmod 0644 "$@"
for file in "$@"; do
    # Use Python to replace files and refuse directory destinations without GNU mv -T.
    python3 -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$file" "$output_dir/${file##*/}"
    printf 'Built %s\n' "$output_dir/${file##*/}"
done
