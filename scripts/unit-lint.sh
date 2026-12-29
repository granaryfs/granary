#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Sourced by unit-check.sh and boot-check.sh: what no mount unit may contain.

FORBIDDEN_DIRECTIVES=(
  'PrivateMounts=' 'ProtectSystem=' 'ProtectHome=' 'PrivateTmp='
  'ReadOnlyPaths=' 'ReadWritePaths=' 'InaccessiblePaths=' 'ExecPaths='
  'NoExecPaths=' 'BindPaths=' 'BindReadOnlyPaths=' 'TemporaryFileSystem='
  'PrivateDevices=' 'ProtectKernelTunables=' 'ProtectKernelModules='
  'ProtectKernelLogs=' 'ProtectControlGroups=' 'ProtectProc=' 'ProcSubset='
  'MountAPIVFS=' 'RootDirectory=' 'RootImage=' 'MountImages=' 'DynamicUser=' 'PrivateUsers='
  'PrivateNetwork=' 'MountFlags='
)

# Checks for forbidden namespace directives and overrides of the manifest prefetch opt-out.
lint_forbidden() {
  local file="$1" dirs names d
  # FORBIDDEN_DIRECTIVES entries carry their own trailing '=' (e.g.
  # 'PrivateMounts='), so a literal alternation built directly from them
  # anchors "name immediately followed by =" --
  # systemd itself strips whitespace around '=' before
  # parsing, so 'PrivateMounts = yes' is LEGAL,
  # ACTIVE systemd and this lint must not miss it. Strip the trailing '='
  # off each name here and require it back explicitly as "optional
  # whitespace, then =", rather than baking a zero-whitespace assumption
  # into the alternation.
  names=()
  for d in "${FORBIDDEN_DIRECTIVES[@]}"; do
    names+=("${d%=}")
  done
  dirs="$(printf '%s|' "${names[@]}")"
  dirs="${dirs%|}"
  awk -v dirs="$dirs" -v name="GRANARY_NO_MANIFEST_PREFETCH" '
    BEGIN {
      hex_width["x"] = 2
      hex_width["u"] = 4
      hex_width["U"] = 8
    }

    # Only printable ASCII escapes can contribute to an opt-out word.
    function escaped_ascii(digits, width, base,    i, digit, code) {
      if (!width || length(digits) != width) return ""
      for (i = 1; i <= width; i++) {
        digit = index("0123456789abcdef", tolower(substr(digits, i, 1))) - 1
        if (digit < 0 || digit >= base) return ""
        code = code * base + digit
      }
      return code >= 32 && code <= 126 ? sprintf("%c", code) : ""
    }

    function changes_prefetch(value, unset,    i, c, quote, word, kind, start, width, base, decoded) {
      for (i = 1; i <= length(value) + 1; i++) {
        c = substr(value, i, 1)
        if (c == "\\" && i < length(value)) {
          kind = substr(value, ++i, 1)
          start = i + 1
          width = hex_width[kind]
          base = 16
          if (kind ~ /^[0-7]$/) {
            start = i
            width = 3
            base = 8
          }
          decoded = escaped_ascii(substr(value, start, width), width, base)
          if (decoded != "") {
            word = word decoded
            i = start + width - 1
          } else {
            # Preserve token boundaries for escapes that cannot match.
            word = word c kind
          }
        } else if (quote != "") {
          if (c == quote) quote = ""
          else word = word c
        } else if (c == "\042" || c == "\047") {
          quote = c
        } else if (c == "" || c ~ /[ \t]/) {
          if (word == name "=1" || (unset && word == name))
            return 1
          word = ""
        } else {
          word = word c
        }
      }
      return 0
    }

    function check_line(text, nr,    value, directive) {
      sub(/[ \t]+$/, "", text)
      if (text ~ /^[ \t]*\[[^]]+\]$/) {
        sub(/^[ \t]+/, "", text)
        section = text
        return
      }
      value = text
      # The environment file supplies the service manifest prefetch opt-out.
      # Compare whole words so an unrelated assignment can mention its name.
      if (section == "[Service]") {
        if (sub(/^[ \t]*UnsetEnvironment[ \t]*=/, "", value))
          directive = "UnsetEnvironment"
        else if (sub(/^[ \t]*Environment[ \t]*=/, "", value))
          directive = "Environment"
      }
      # Assignment values can contain private data, including continued paths.
      if (directive != "" && changes_prefetch(value, directive == "UnsetEnvironment")) {
        print nr ": " directive "=" name
        found = 1
      } else if (match(text, "^[ \t]*(" dirs ")[ \t]*=")) {
        directive = substr(text, RSTART, RLENGTH)
        gsub(/[ \t=]/, "", directive)
        print nr ": " directive
        found = 1
      }
    }

    /^[ \t\r]*([#;]|$)/ { next }
    {
      if (line == "") first = NR
      sub(/[ \t\r]+$/, "")
      line = line $0
      # systemd replaces a trailing backslash with a space and joins the next line.
      if (sub(/\\$/, " ", line)) next
      check_line(line, first)
      line = ""
    }
    END {
      if (line != "") check_line(line, first)
      exit(found ? 1 : 0)
    }
  ' "$file"
}
