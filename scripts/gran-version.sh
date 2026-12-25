# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Shared by scripts/stack.sh and scripts/linux-container.sh, which both run
# `gran --version` to prove that a binary executes.
#
# SOURCED, not executed: no shebang, and it must never itself `set -e` or
# `cd`, which would apply to the script that sources it.

# Accepts the output of `gran --version`: exit 0 with stdout exactly one line
# `gran <version>`, a strict SemVer 2.0.0 version (no leading zeros in a
# numeric identifier, prerelease included; build metadata allowed) and
# nothing else, or the exit-2 usage banner older gran binaries print, at the
# start of a line on stderr. Stdout is compared byte for byte from its file,
# never through a command substitution that would drop NUL bytes or trailing
# blank lines. stderr may also carry other lines, such as those of an ssh
# transport. Arguments: exit status, stdout file, stderr file.
gran_version_accepted() {
  local num='(0|[1-9][0-9]*)'
  local pre='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
  local build='[0-9A-Za-z-]+'
  local version="^gran $num\.$num\.$num(-$pre(\.$pre)*)?(\+$build(\.$build)*)?$"
  local line
  if [ "$1" -eq 0 ]; then
    # The first line must match, and that line plus its newline must equal
    # stdout byte for byte (`cmp`): a NUL, a missing newline or anything
    # after the line makes them differ.
    IFS= read -r line <"$2" || return 1
    # In a subshell with nocasematch off: an inherited `shopt -s nocasematch`
    # (exported BASHOPTS) would make the match case-insensitive. And in the C
    # locale: elsewhere a range such as [A-Za-z] follows the locale's
    # collation (glibc sv_SE.UTF-8 admits `e` with an accent and `ß`).
    (shopt -u nocasematch; LC_ALL=C; [[ $line =~ $version ]]) &&
      printf '%s\n' "$line" | cmp -s - "$2"
  else
    [ "$1" -eq 2 ] && grep -q '^usage: gran ' "$3"
  fi
}
