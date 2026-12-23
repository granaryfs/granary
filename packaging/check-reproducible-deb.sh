#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Builds granary.deb twice from the committed HEAD and fails unless the two
# packages are byte-identical and name no build-machine path. Each build runs
# build-deb.sh from its own fresh worktree with its own empty target directory,
# at a different path, so a timestamp, file order or host path that reaches
# the package shows up as a difference. Uncommitted changes are not part of
# either build.

set -eu
umask 022

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s VERSION\n' "$0" >&2
    exit 2
fi
version=$1
dpkg --validate-version "$version"

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)

# Build the commit that HEAD names now, even if HEAD moves during the builds.
commit=$(git -C "$source_dir" rev-parse --verify 'HEAD^{commit}')

scratch=
# Run every cleanup step even if one fails, and keep the script's exit status,
# or the first failing step's status if the script succeeded. A worktree that
# cannot be removed is left in place, with the scratch directory around it, and
# named, so that only this checker's worktrees are ever touched.
cleanup() {
    exit_status=$?
    if [ -n "$scratch" ]; then
        worktree_left=
        for build in first second; do
            if [ -e "$scratch/$build/source" ]; then
                git -C "$source_dir" worktree remove --force "$scratch/$build/source" || {
                    step_status=$?
                    if [ "$exit_status" -eq 0 ]; then exit_status=$step_status; fi
                    printf 'Could not remove the worktree %s.\n' "$scratch/$build/source" >&2
                    worktree_left=yes
                }
            fi
        done
        if [ -z "$worktree_left" ]; then
            rm -rf -- "$scratch" || {
                step_status=$?
                if [ "$exit_status" -eq 0 ]; then exit_status=$step_status; fi
            }
        fi
    fi
    exit "$exit_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
scratch=$(mktemp -d "${TMPDIR:-/tmp}/granary-reproducible.XXXXXX")
# build-deb.sh and the compiler use physical paths, so use them here too. This
# also keeps a relative TMPDIR from naming a different directory in git -C.
scratch=$(CDPATH='' cd -- "$scratch" && pwd -P)

for build in first second; do
    mkdir "$scratch/$build"
    git -C "$source_dir" worktree add --quiet --detach "$scratch/$build/source" "$commit"
    (
        # build-deb.sh changes directory, so give it an absolute TMPDIR.
        cd "$scratch/$build"
        TMPDIR="$scratch/$build" CARGO_TARGET_DIR="$scratch/$build/target" sh source/packaging/build-deb.sh "$version"
    )
done

first=$scratch/first/granary.deb
second=$scratch/second/granary.deb
status=0

# Neither build's directories nor the Cargo and rustup homes may appear in
# the package.
dpkg-deb --extract "$first" "$scratch/first/data"
dpkg-deb --control "$first" "$scratch/first/data/DEBIAN"
cargo_home=${CARGO_HOME:-${HOME:?}/.cargo}
rustup_home=${RUSTUP_HOME:-${HOME:?}/.rustup}
{
    printf '%s\n' "$scratch"
    for home in "$cargo_home" "$rustup_home"; do
        # A home that does not exist cannot appear in the package. The builds
        # resolve a relative one inside their worktrees, under $scratch.
        if [ -d "$home" ]; then (CDPATH='' cd -- "$home" && pwd -P); fi
    done
} > "$scratch/build-paths"
find "$scratch/first/data" -type f -exec strings -a -- {} + > "$scratch/strings"
# grep exits 1 when nothing matches and 2 when it fails.
leaks=$(grep -F -f "$scratch/build-paths" -- "$scratch/strings") || [ "$?" -eq 1 ]
if [ -n "$leaks" ]; then
    printf '%s\n' "$leaks" | LC_ALL=C sort -u > "$scratch/leaks"
    printf 'Not reproducible: the package names %s build-machine paths, such as:\n' \
        "$(wc -l < "$scratch/leaks")" >&2
    sed 5q "$scratch/leaks" >&2
    status=1
fi

if cmp -s -- "$first" "$second"; then
    printf 'Both builds of %s are byte-identical: %s\n' "$commit" "$(sha256sum -- "$first" | cut -d' ' -f1)"
else
    # Name what differs.
    printf 'Not reproducible: the two builds of %s differ.\n' "$commit" >&2
    sha256sum -- "$first" "$second" >&2
    for build in first second; do
        deb=$scratch/$build/granary.deb
        {
            printf '== ar members\n'
            ar tv "$deb"
            printf '== control\n'
            dpkg-deb --ctrl-tarfile "$deb" | tar -tv --full-time
            dpkg-deb --field "$deb"
            printf '== data\n'
            dpkg-deb --fsys-tarfile "$deb" | tar -tv --full-time
            mkdir -p "$scratch/$build/files"
            dpkg-deb --extract "$deb" "$scratch/$build/files"
            (cd "$scratch/$build/files" && find . -type f -exec sha256sum -- {} + | LC_ALL=C sort -k2)
        } > "$scratch/$build/listing"
    done
    diff -u -- "$scratch/first/listing" "$scratch/second/listing" >&2 || :
    status=1
fi
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
