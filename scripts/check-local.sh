#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

set -eu

if (( $# != 0 )); then
    printf 'Unexpected argument: %s\nUsage: check-local.sh\n' "$1" >&2
    exit 2
fi

# Resolve the script's own symlinks before taking its directory, unlike the
# plain dirname in stack.sh: a link to this script elsewhere still checks the
# checkout the link targets. readlink -n plus a sentinel keeps a trailing
# newline in a target, and a failed readlink stops before Cargo runs.
script=${BASH_SOURCE[0]}
[[ $script == /* ]] || script=./$script
for (( links=0; links<40; links++ )); do
    [[ -L $script ]] || break
    target=$(readlink -n "$script" && printf '.') || exit $?
    target=${target%.}
    if [[ $target == /* ]]; then
        script=$target
    else
        script=${script%/*}/$target
    fi
done
if [[ -L $script ]]; then
    printf '%s\n' 'check-local.sh: too many symlinks' >&2
    exit 1
fi
CDPATH='' cd -P -- "${script%/*}/.."
if ! command -v cargo >/dev/null 2>&1; then
    printf '%s\n' 'cargo is required. Install Rust with rustup and add Cargo to PATH.' >&2
    exit 127
fi
"$BASH" scripts/check-fsguard-sites.sh --check-fuzz-lints
check_status=0
cargo run --quiet --locked --package xtask -- check || check_status=$?
report_status=0
python3 -I scripts/check-consistency.py || report_status=$?
if (( report_status < 2 )); then
    printf '%s\n' 'If a consistency report was printed, use it to guide your review of the change.'
elif (( report_status > 2 )); then
    printf '%s\n' 'The consistency report could not finish.'
fi
exit "$check_status"
