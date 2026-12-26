# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# The millisecond clock of scripts/m10-propagate.sh and
# scripts/mount-capability-probe.sh. SOURCED, not executed: no shebang, and
# the caller defines `die MESSAGE`, which exits.

# Prints the time since the epoch in milliseconds. Dies when `date` fails or
# its answer is not 1 to 16 decimal digits, so a caller that assigns the
# output under `set -e` stops before doing arithmetic on it.
now_ms() {
  local out
  out="$(date -u +%s%3N)" \
    || die "the harness clock could not produce a millisecond stamp"
  case "$out" in
    ''|*[!0-9]*) die "the harness clock produced a non-numeric millisecond stamp: [$out]" ;;
  esac
  [ "${#out}" -le 16 ] \
    || die "the harness clock produced a ${#out}-digit millisecond stamp; the harness will not do arithmetic on it"
  printf '%s' "$out"
}
