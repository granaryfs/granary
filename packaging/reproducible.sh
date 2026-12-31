# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Shared by the package builds that must be reproducible and by their
# checkers, which build the same commit twice.
#
# SOURCED by POSIX sh scripts, not executed: no shebang. The caller runs with
# `set -eu` and calls each function directly, so that a refusal ends the
# calling script. SOURCE_DIR is the physical path of the source tree.

# Keeps a relative TMPDIR anchored to the caller when a builder changes directory.
resolve_build_tmpdir() {
    case "${TMPDIR:-}" in
        '' | /*) ;;
        *) TMPDIR="$1/$TMPDIR"; export TMPDIR ;;
    esac
}

# Resolves a directory, relative to the source tree, to its absolute physical
# path, creating it if needed, so that the compiler flags below name the same
# paths that cargo and rustc see.
physical_dir() {
    mkdir -p -- "$1" && CDPATH='' cd -- "$1" && pwd -P
}

# Sets the environment that gives a release build of one commit the same bytes
# in every directory: SOURCE_DATE_EPOCH, CARGO_HOME and
# CARGO_ENCODED_RUSTFLAGS. Arguments: SOURCE_DIR, which is also the caller's
# working directory, and the output of `rustc -vV`. Also sets build_dir, the
# target directory to pass to cargo, and flag_separator, which a caller puts
# before each compiler flag it adds. A refusal with exit status 2 creates
# nothing. Only the last check, of the finished flags, runs after the target
# directory and Cargo home were created, and it exits with status 1.
prepare_reproducible_build() {
    source_dir=$1
    rustc_version=$2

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
}

# Reads the optional keep destination relative to the caller and refuses an occupied name.
resolve_keep_directory() {
    keep_dir=
    selection_usage=$1
    shift
    case "$#:${1:-}:${2:+set}" in
        0::) return ;;
        2:--keep:set) ;;
        *)
            printf 'Usage: %s%s [--keep DIRECTORY]\n' "$0" "$selection_usage" >&2
            exit 2
            ;;
    esac
    case "$2" in
        /*) keep_dir=$2 ;;
        *) keep_dir="$(pwd -P)/$2" ;;
    esac
    while [ "$keep_dir" != / ] && [ "${keep_dir%/}" != "$keep_dir" ]; do
        keep_dir=${keep_dir%/}
    done
    check_keep_directory || exit 2
    keep_parent=${keep_dir%/*}
    keep_parent=${keep_parent:-/}
    if [ ! -d "$keep_parent" ] || [ ! -w "$keep_parent" ] || [ ! -x "$keep_parent" ]; then
        printf '%s is not a writable directory. Choose another parent for --keep.\n' "$keep_parent" >&2
        exit 1
    fi
}

# Refuses an occupied destination, including a dangling symlink.
check_keep_directory() {
    if [ -e "$keep_dir" ] || [ -L "$keep_dir" ]; then
        printf '%s already exists. Choose a new directory for --keep.\n' "$keep_dir" >&2
        return 1
    fi
}

# Stages the verified files beside the destination and publishes them together.
# The argument holds the names to keep, in the order of built_files. No name
# contains whitespace.
keep_verified_files() {
    keep_names="$1 "
    keep_stage=$(mktemp -d "$keep_parent/.granary-keep.XXXXXX")
    for file in $built_files; do
        kept=${keep_names%%[[:space:]]*}
        keep_names=${keep_names#*[[:space:]]}
        { cp -- "$scratch/first/$file" "$keep_stage/$kept" && chmod 0644 "$keep_stage/$kept"; } || {
            copy_status=$?
            printf 'Could not stage %s. Check that the destination parent is writable and has free space.\n' "$file" >&2
            return "$copy_status"
        }
    done
    keep_names="$1 "
    for file in $built_files; do
        kept=${keep_names%%[[:space:]]*}
        keep_names=${keep_names#*[[:space:]]}
        # The second build also shows a first file that changed after the comparison.
        cmp -s -- "$scratch/second/$file" "$keep_stage/$kept" || {
            printf 'The copy of %s differs from the verified file. Rerun the check.\n' "$file" >&2
            return 1
        }
    done
    chmod 00755 "$keep_stage"
    check_keep_directory
    mv -- "$keep_stage" "$keep_dir"
    keep_stage=
    printf 'Kept verified files in %s\n' "$keep_dir"
}

# Removes what check_two_builds made, as its exit trap. Runs every cleanup step
# even if one fails, and keeps the script's exit status,
# or the first failing step's status if the script succeeded. A worktree that
# cannot be removed is left in place, with the scratch directory around it, and
# named, so that only this checker's worktrees are ever touched.
remove_two_builds() {
    exit_status=$?
    # Neither another signal nor a closed output may end the cleanup halfway.
    trap '' HUP INT PIPE TERM
    if [ -n "$keep_stage" ]; then
        rm -rf -- "$keep_stage" || {
            step_status=$?
            if [ "$exit_status" -eq 0 ]; then exit_status=$step_status; fi
        }
    fi
    if [ -n "$scratch" ]; then
        worktree_left=
        for build in first second; do
            if [ -e "$scratch/$build/source" ]; then
                git -C "$source_dir" worktree remove --force "$scratch/$build/source" || {
                    step_status=$?
                    if [ "$exit_status" -eq 0 ]; then exit_status=$step_status; fi
                    worktree_left=yes
                    printf 'Could not remove the worktree %s.\n' "$scratch/$build/source" >&2 || :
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

# Builds the selected outputs twice from the committed HEAD. Fails if the two
# builds differ, or if an output names one of the directories this check knows:
# those of either build, the Cargo home and the rustup home. It does not look
# for any other path of the build machine, and it finds only paths of plain
# ASCII characters without a quote or a backslash. A very short home path,
# such as /static, can also match other text, and the check then fails.
#
# Arguments: SOURCE_DIR, the build script under packaging/, and the script's
# arguments. Each build runs from its own fresh
# worktree with its own empty target directory, at a different path, so a
# timestamp, file order or host path that reaches the package shows up as a
# difference. Uncommitted changes are not part of either build.
#
# The caller defines built_file_names DIRECTORY LABEL to print the output names,
# space-separated with the file to extract first, and release_names DIRECTORY
# NAMES to validate the verified files and print the names to keep in that
# order, even when they will be discarded. extract_package FILE DIRECTORY
# creates the directory and unpacks the package there. list_package FILE
# DIRECTORY prints the metadata of the entries and unpacks the files to install
# there. Call check_two_builds only once and last: it sets the EXIT, HUP, INT,
# PIPE and TERM traps of the calling script, and its EXIT trap removes the two
# builds.
check_two_builds() {
    source_dir=$1
    build_script=$2
    shift 2

    # Build the commit that HEAD names now, even if HEAD moves during the builds.
    commit=$(git -C "$source_dir" rev-parse --verify 'HEAD^{commit}')

    scratch=
    keep_stage=
    trap remove_two_builds EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    # A shell that dies of a closed output skips its EXIT trap.
    trap 'exit 141' PIPE
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/granary-reproducible.XXXXXX")
    # The build script and the compiler use physical paths, so use them here
    # too. This also keeps a relative TMPDIR from naming a different directory
    # in git -C.
    scratch=$(CDPATH='' cd -- "$scratch" && pwd -P)

    for build in first second; do
        mkdir "$scratch/$build"
        git -C "$source_dir" worktree add --quiet --detach "$scratch/$build/source" "$commit"
        (
            # The build script changes directory, so give it an absolute TMPDIR.
            cd "$scratch/$build" || exit
            TMPDIR="$scratch/$build" CARGO_TARGET_DIR="$scratch/$build/target" sh "source/packaging/$build_script" "$@"
        )
    done

    built_files=$(built_file_names "$scratch/first" first)
    second_files=$(built_file_names "$scratch/second" second)
    package=${built_files%% *}
    if [ "$built_files" != "$second_files" ]; then
        printf 'Not reproducible: the two builds of %s differ (%s and %s).\n' \
            "$commit" "$package" "${second_files%% *}" >&2
        return 1
    fi

    # Diagnose missing outputs before an extractor opens them.
    same_builds=yes
    missing=
    for file in $built_files; do
        for build in first second; do
            if [ ! -e "$scratch/$build/$file" ]; then
                printf 'The %s build wrote no %s.\n' "$build" "$file" >&2
                missing=yes
            fi
        done
        cmp -s -- "$scratch/first/$file" "$scratch/second/$file" || same_builds=
    done
    [ -z "$missing" ] || return 1

    first=$scratch/first/$package
    status=0

    extract_package "$first" "$scratch/first/data"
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
        printf 'Not reproducible: the built files have build-machine paths in %s different lines, such as:\n' \
            "$(wc -l < "$scratch/leaks")" >&2
        sed 5q "$scratch/leaks" >&2
        status=1
    fi

    if [ -n "$same_builds" ]; then
        printf 'Both builds of %s are byte-identical: %s\n' "$commit" "$(sha256sum -- "$first" | cut -d' ' -f1)"
    else
        # Name what differs.
        printf 'Not reproducible: the two builds of %s differ.\n' "$commit" >&2
        for build in first second; do
            {
                for file in $built_files; do
                    if [ -e "$scratch/$build/$file" ]; then (cd "$scratch/$build" && sha256sum -- "$file"); fi
                done
                list_package "$scratch/$build/$package" "$scratch/$build/files"
                (cd "$scratch/$build/files" && find . -type f -exec sha256sum -- {} + | LC_ALL=C sort -k2)
            } > "$scratch/$build/listing"
        done
        diff -u -- "$scratch/first/listing" "$scratch/second/listing" >&2 || :
        status=1
    fi
    [ "$status" -eq 0 ] || return "$status"
    kept_names=$(release_names "$scratch/first" "$built_files")
    if [ -n "${keep_dir:-}" ]; then
        keep_verified_files "$kept_names"
    fi
}
