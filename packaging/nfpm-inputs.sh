#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Resolve supplied nFPM paths against the caller's directory before changing it.
resolve_nfpm_inputs() {
    case "${GRANARY_NFPM_ARCHIVE:-}" in
        '' | /*) ;;
        *) export GRANARY_NFPM_ARCHIVE="$1/$GRANARY_NFPM_ARCHIVE" ;;
    esac
    case "${GRANARY_NFPM_BINARY:-}" in
        '' | /*) ;;
        *) export GRANARY_NFPM_BINARY="$1/$GRANARY_NFPM_BINARY" ;;
    esac
}
