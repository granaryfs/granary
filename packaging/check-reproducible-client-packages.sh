#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Checks reproducibility of the client packages.
set -eu

case "$#:${1:-}:${2:+set}" in
    0:: | 2:--keep:set) ;;
    *) printf 'Usage: %s [--keep DIRECTORY]\n' "$0" >&2; exit 2 ;;
esac

exec sh "$(dirname -- "$0")/check-reproducible-packages.sh" client "$@"
