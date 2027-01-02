#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Sourced by the archive and package builders and their checkers after reproducible.sh.

# Selects the musl target for a supported native GNU/Linux Rust toolchain.
client_musl_target() {
    case "$1" in
        x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu) printf '%s-musl\n' "${1%-gnu}" ;;
        *)
            printf 'A native x86_64 or arm64 GNU/Linux Rust toolchain is required. Found %s. Run rustc -vV\n' "$1" >&2
            return 2
            ;;
    esac
}

# Runs the release build of the client and server. Arguments are the target, the
# target directory and optionally a command that takes the build as its arguments.
run_static_build() {
    build_target=$1
    target_dir=$2
    shift 2
    # Keep the same union of features in both release builders. CI also needs
    # the static granary-server from the archive build.
    CARGO_ENCODED_RUSTFLAGS=$link_flags "$@" cargo build --locked --release --target "$build_target" \
        --target-dir "$target_dir" --message-format=json-render-diagnostics \
        -p granary-cli -p granary-client -p granary-server
}

# Builds the client and server for a musl target and records their link commands.
# Then links them again to check which signature code they can reach.
# Arguments are the target, target directory, rustflags separator and build log.
build_static_client() {
    # These flags replace the ones in .cargo/config.toml. The notices use the
    # linker command printed by --print=link-args.
    link_flags="$CARGO_ENCODED_RUSTFLAGS$3-Ctarget-feature=+crt-static$3--print=link-args"

    # Cargo prints a linker command only when it links. Remove the earlier binaries
    # from deps to relink them while keeping their dependencies. cargo clean
    # refuses a target directory created by prepare_reproducible_build.
    rm -f -- "$2/$1/release/deps/gran-"???????????????? "$2/$1/release/deps/granary_server-"????????????????
    run_static_build "$1" "$2" > "$4"
    run_static_build "$1" "$2" python3 -I packaging/check-signature-code.py \
        "$2/$1/release/gran" "$2/$1/release/granary-server" -- >&2
}
