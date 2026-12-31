#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# The workspace forbids `unsafe_code`. This gate checks which crates may set
# `unsafe_code = "deny"` and counts licensed sites in their source text. It
# guards against honest mistakes. Known deliberate-evasion limits include
# shadowing built-in macro names such as `stringify!` and symlink aliasing
# through non-`.rs` Cargo target paths.
#
# The gate refuses `allow(unsafe_code)`, symlinked scan roots, directories
# and `.rs` files, `#[path]` inside a Rust scope or without a plain or raw
# string literal, and explicit source paths that resolve outside the package
# or the scanned files. Compiler-enforced `unsafe_code` site licensing is a
# follow-up.
#
#   scripts/check-unsafe-sites.sh              run the gate
#   scripts/check-unsafe-sites.sh --self-test  prove it can fail
set -euo pipefail

# ARGUMENT VALIDATION. An argv that is not exactly
# `--self-test` must not fall through to the real gate and
# exit 0 — if it did, `check-unsafe-sites.sh self-test`
# (dashes dropped) would print a GREEN verdict having run ZERO
# self-test controls, which is indistinguishable in a log from
# the self-test passing. Refused here rather than silently
# running: an unreadable INPUT is already always a refusal in
# these gates, and an unreadable INSTRUCTION must be too. This
# guard sits immediately after `set -euo pipefail`
# deliberately — before any top-level setup — so the
# diagnostic names the argument rather than whatever the setup
# fails on first.
#
# KNOWINGLY DUPLICATED across the `--self-test` gates rather than extracted
# into a shared sourced helper: most of them source nothing, and
# adding a new shared file for it is the trade check-vfs-root-shape.sh's
# "git-floor duplication tripwire" section declines for its own pair. The
# red that guards it is `selftest_argv_guard` in the three vfs gates.
if [[ $# -gt 1 || ( $# -eq 1 && "${1:-}" != "--self-test" ) ]]; then
  echo "unsafe-sites: unrecognised argument(s): $* — the only accepted form is '--self-test' (or no argument, to run the gate). Refused rather than silently running the gate and reporting green." >&2
  exit 2
fi

if ! python3 -I -c 'import sys, tomllib; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
  echo "unsafe-sites: Python 3.11 or newer with tomllib is required" >&2
  exit 2
fi

# Each `<crate>:<sites>` row licenses `unsafe_code = "deny"` and pins the
# number of `#[expect(unsafe_code)]` sites in that crate. All other crates
# must use the workspace's `unsafe_code = "forbid"`.
UNSAFE_LICENSED_CRATES=(
  "granary-artifact-distribution:1" # publisher sigaction
  "granary-client:15"       # cache x3, Apple extended ACL x1, descriptor-relative archive no-replace rename x2 (Linux syscall/macOS renameatx_np), rewound DirStream adapter x1, listing functions x2, verifier listing calls x3, fixture listing calls x2, unmerged DirStream adapter x1
  "granary-dir-stream:7"    # reader x1 (lib.rs); fixture stream opener x1, fd identity probe x1, raw d_type oracle x1, refill/refusal/offset tests x3 (tests.rs)
  "granary-cli:15"          # the process-credential/set-ID-taint snapshot, nine terminal sites in command/explore/tty.rs, and five in signals.rs, which tty.rs, attach/stop_signals.rs and command/sibling.rs share: signal set, thread mask, signal action, wait, send
)

# An EMPTY table is a refusal, not a run. Under `set -u` on bash 3.2 — the
# macOS system shell, which this script is run with — `"${arr[@]}"` on an
# empty array is an UNBOUND VARIABLE, so emptying the table would kill the
# gate with "UNSAFE_LICENSED_CRATES[@]: unbound variable" instead of saying
# what is wrong. The condition is legitimate to check for its own sake as
# well: a table with no rows licenses nothing, and silently running a gate
# that checks nothing is the shape this repository refuses everywhere else.
if [[ ${#UNSAFE_LICENSED_CRATES[@]} -eq 0 ]]; then
  echo "unsafe-sites: UNSAFE_LICENSED_CRATES is empty — no crate is licensed to diverge from the workspace 'unsafe_code = \"forbid\"'. Licensing one is a deliberate change to this table, and an empty table is not it." >&2
  exit 2
fi

# MATCHED ON THE FULL PATH, never on the crate name as a substring, and this
# is not a style preference. `granary-cli` is a proper string PREFIX of
# `granary-client` (`echo crates/granary-client/Cargo.toml | grep -c granary-cli`
# prints 1), so a membership test written as a substring match would accept
# BOTH the day the second row lands — and the exclusivity check below would
# then pass on the crate it exists to refuse. Every comparison here is `==`
# against the assembled path.
licensed_manifest() {
  local m="$1" row
  for row in "${UNSAFE_LICENSED_CRATES[@]}"; do
    [[ "$m" == "crates/${row%%:*}/Cargo.toml" ]] && return 0
  done
  return 1
}

# Count and diagnose the same attributes, and check explicit source paths.
# Reuse the filesystem guard's Rust token boundaries so comments and strings
# cannot contribute sites.
name_sites() {
  python3 -I - "$(dirname "${BASH_SOURCE[0]}")/fsguard-scan.py" "$@" <<'PYSCAN'
import os
from pathlib import Path
import re
import runpy
import sys
import tomllib

syntax = runpy.run_path(sys.argv[1])
ws = syntax["WS"]
attr_open = syntax["ATTR_OPEN_RE"]
attr_space = syntax["ATTR_SKIP_RE"]
path_attr = syntax["PATH_ATTR_RE"]
skip_trivia = syntax["skip_ws_and_comments"]
path_literal = re.compile(r'"([^"\\]*)"|r(#{0,255})"(.*?)"\2', re.DOTALL)
lint = re.compile(rf"{ws}*unsafe_code{ws}*")
lint_group = re.compile(rf"(allow|expect|cfg_attr){ws}*\(")
part_boundary = re.compile(r"[,({\[]")
matching = syntax["find_matching"]
delim_end = syntax["_DELIM_OPEN_TO_CLOSE"]
scan_token = re.compile(
    rf"{attr_open.pattern}|"
    rf"(?P<qualifier>(?:(?:\b\w+{ws}*)?::{ws}*)*)"
    rf"\bstringify{ws}*!{ws}*" r"(?P<token_tree>[({\[])"
)
stringify_qualifier = re.compile(rf"(?:(?:::{ws}*)?(?:core|std){ws}*::{ws}*)?")

def top_level_parts(body, start, end, closes):
    part_start = start
    while boundary := part_boundary.search(body, start, end):
        pos = boundary.start()
        if body[pos] == ",":
            yield part_start, pos
            part_start = pos + 1
        start = closes.get(pos, pos) + 1
    yield part_start, end

def inventory_attributes(body, start, end, closes):
    start = attr_space.match(body, start, end).end()
    if path := path_attr.match(body, start, end):
        yield "path", path, end
        return
    group = lint_group.match(body, start, end)
    if group is None:
        return
    close = closes.get(group.end() - 1)
    if close is None or close >= end:
        return
    parts = top_level_parts(body, group.end(), close, closes)
    if group[1] == "cfg_attr":
        # The predicate controls which attributes apply.
        next(parts)
        for first, last in parts:
            yield from inventory_attributes(body, first, last, closes)
    elif any(lint.fullmatch(body, first, last) for first, last in parts):
        yield group[1], group, end

def check_source_path(root, path, scanned, label, *, walked=False):
    try:
        resolved = path.resolve()
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f"{label} cannot be resolved: {error}")
    if not resolved.is_relative_to(root):
        sys.exit(f"{label} is outside the package")
    # A module can resolve its own paths relative to the name used to load it.
    # A directory alias that the scan never walked cannot establish that base.
    if resolved not in scanned.values() or (
        walked and scanned.get(Path(os.path.abspath(path))) != resolved
    ):
        sys.exit(f"{label} is outside the Rust source scan")

def scan(source, root, scanned):
    raw = source.read_text(encoding="utf-8")
    if "unsafe_code" not in raw and "path" not in raw:
        return
    clean = syntax["RAW_IDENT_RE"].sub(
        "  ", syntax["strip_comments_and_strings"](syntax["blank_shebang"](raw))
    )
    lines = raw.splitlines()
    scopes = None
    pos = 0
    while token := scan_token.search(clean, pos):
        start = token.end()
        pos = start
        if opener := token["token_tree"]:
            # Skip the built-in's input as data. A foreign macro of the same
            # name can use its input as code.
            if stringify_qualifier.fullmatch(token["qualifier"]):
                end = matching(clean, start - 1, opener, delim_end[opener])
                if end is not None:
                    pos = end + 1
            continue
        end = matching(clean, start - 1, "[", "]")
        if end is None:
            continue
        # The body parser follows cfg_attr entries. Resume after the closing
        # bracket so tokens in values such as doc = stringify!(...) stay data.
        pos = end + 1
        body = clean[start:end]
        closes = dict(syntax["delim_spans"](body))
        for kind, item, stop in inventory_attributes(body, 0, len(body), closes):
            line = clean.count("\n", 0, start + item.start()) + 1
            location = f"{source}:{line}"
            if kind == "allow":
                sys.exit(f"{location}: allow(unsafe_code) is not licensed")
            if kind == "path":
                # File-scope module paths start at the containing file's
                # directory. Inline scopes can change that lookup base.
                if scopes is None:
                    scopes = syntax["delim_spans"](clean)
                if syntax["innermost_end"](scopes, token.start(), len(clean)) != len(clean):
                    sys.exit(f"{location}: cannot verify #[path] inside a Rust scope")
                value = raw[start + item.end():start + stop]
                literal = path_literal.match(value, skip_trivia(value, 0))
                if literal is None or skip_trivia(value, literal.end()) != len(value):
                    sys.exit(f"{location}: cannot verify #[path] without a plain or raw path literal")
                path = literal[1] if literal[1] is not None else literal[3]
                check_source_path(root, source.parent / path, scanned,
                                  f"{location}: module path {path}", walked=True)
            else:
                print(f"{location}:{lines[line - 1]}")

def unreadable(error):
    raise error

def refuse_source_symlink(path):
    if path.is_symlink():
        sys.exit(f"{path}: symlinked Rust source is not allowed")

def rust_sources(root):
    for directory, subdirs, files in os.walk(root, onerror=unreadable):
        base = Path(directory)
        # Rust module resolution follows links that the source walk skips.
        for name in subdirs:
            refuse_source_symlink(base / name)
        for name in files:
            if name.endswith(".rs"):
                source = base / name
                refuse_source_symlink(source)
                yield source

def check_target_paths(root, scanned):
    manifest = root / "Cargo.toml"
    try:
        with manifest.open("rb") as source:
            package = tomllib.load(source)
        targets = [package.get("lib", {})]
        for kind in ("bin", "example", "test", "bench"):
            targets.extend(package.get(kind, []))
        build = package["package"].get("build")
        if isinstance(build, str):
            targets.append({"path": build})
        for path in (target["path"] for target in targets if "path" in target):
            check_source_path(root, root / path, scanned, f"{manifest}: target path {path}")
    except (OSError, TypeError, ValueError, KeyError, RuntimeError) as error:
        sys.exit(f"{manifest}: cannot check Cargo target paths: {error}")

roots = sys.argv[2:]
check_targets = roots[0] == "--check-targets"
if check_targets:
    roots.pop(0)
try:
    for directory in roots:
        root = Path(directory)
        refuse_source_symlink(root)
        root = root.resolve()
        scanned = {source: source.resolve() for source in rust_sources(root)}
        if check_targets:
            check_target_paths(root, scanned)
        for source in scanned:
            scan(source, root, scanned)
except (OSError, RuntimeError, UnicodeError) as error:
    sys.exit(f"unsafe-sites: could not scan Rust sources: {error}")
PYSCAN
}

count_sites() { name_sites "$@" | awk 'END {print NR}'; }

check_crate_inventory() {
  local dir="$1" expected="$2" crate got
  # Cargo applies the package lint table even to targets outside the scan.
  crate="${dir##*/}"
  got="$(count_sites --check-targets "$dir")" || return
  if [[ "$got" -ne "$expected" ]]; then
    echo "unsafe-sites: $crate has $got '#[expect(unsafe_code)]' sites; this gate's table licenses $expected." >&2
    name_sites "$dir" >&2
    echo "  Adding or removing one changes a licensed unsafe surface: justify it, then update this gate's table deliberately." >&2
    return 1
  fi
  printf '%s\n' "$got"
}

# Nothing outside the licensed set may relax the workspace forbid. Takes a
# ROOT so the self-test can plant a stray crate in a fixture tree instead of
# in the real one. Control X is the positive control.
check_exclusivity() {
  local root="$1" line m stray=""
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    m="${line%%:*}"
    licensed_manifest "${m#"$root/"}" || stray+="$line"$'\n'
  done < <(grep -rn 'unsafe_code' "$root"/crates/*/Cargo.toml 2>/dev/null || true)
  [[ -z "$stray" ]] && return 0
  printf '%s' "$stray" >&2
  return 1
}

if [[ "${1:-}" == "--self-test" ]]; then
  # Positive control: a gate with no demonstrated failure mode is not a gate.
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

  mkdir "$tmp/prerequisite"
  printf '#!/bin/sh\nexit 1\n' > "$tmp/prerequisite/python3"
  printf '#!/bin/sh\necho "fixture setup called" >&2\nexit 1\n' > "$tmp/prerequisite/mktemp"
  chmod +x "$tmp/prerequisite/python3" "$tmp/prerequisite/mktemp"
  status=0
  diagnostic="$(PATH="$tmp/prerequisite:$PATH" "$BASH" "${BASH_SOURCE[0]}" --self-test 2>&1)" || status=$?
  if [[ "$status" -ne 2 || "$diagnostic" != *"Python 3.11 or newer with tomllib"* || "$diagnostic" == *"fixture setup called"* ]]; then
    echo "unsafe-sites self-test FAILED: control V — expected the Python prerequisite before fixture setup (exit $status): $diagnostic" >&2
    exit 2
  fi
  echo "unsafe-sites self-test: control V — the Python prerequisite is reported before fixture setup"

  copy_inventory_fixture() {
    local crate_dir="$1" fixture="$2" expected="$3"
    mkdir -p "$fixture"
    cp -R "$crate_dir/." "$fixture/"
    if ! check_crate_inventory "$fixture" "$expected" >/dev/null; then
      echo "unsafe-sites self-test FAILED: the fixture and the table disagree before anything is planted" >&2
      exit 2
    fi
  }

  assert_inventory_refusal() {
    local fixture="$1" expected="$2" site="$3" control="$4" detail="${5:-}" diagnostic
    if diagnostic="$(check_crate_inventory "$fixture" "$expected" 2>&1)"; then
      echo "unsafe-sites self-test FAILED: control $control — the change at $site was accepted" >&2
      return 2
    elif ! grep -Fq "$site:$detail" <<< "$diagnostic"; then
      echo "unsafe-sites self-test FAILED: control $control — expected refusal at $site: $diagnostic" >&2
      return 2
    fi
    echo "unsafe-sites self-test: control $control — the change at $site is refused and named"
  }

  # THE COUNTING CONTROLS RUN PER ROW, not against one hard-coded crate, so a
  # second licensed crate gets the same two proofs the first one has rather
  # than riding on them.
  for row in "${UNSAFE_LICENSED_CRATES[@]}"; do
    crate="${row%%:*}"; expected="${row##*:}"
    fx="$tmp/count/$crate"
    copy_inventory_fixture "crates/$crate" "$fx" "$expected"
    printf '#[expect(\n    unsafe_code,\n    reason = "self-test"\n)]\nfn planted() {}\n' > "$fx/planted.rs"
    got="$(count_sites "$fx")"
    if [[ "$got" -ne $((expected + 1)) ]]; then
      echo "unsafe-sites self-test FAILED: planted a site in $crate, counted $got (want $((expected + 1)))" >&2; exit 2
    fi
    echo "unsafe-sites self-test: a planted site in $crate is counted ($got) — the gate can fail"

    # AND THE SAME SITE ONE DIRECTORY DOWN, because that is the case the
    # recursive scan must see and the one a module split creates.
    rm -f "$fx/planted.rs"
    mkdir -p "$fx/child"
    printf '#[expect(\n    unsafe_code,\n    reason = "self-test, one directory down"\n)]\nfn planted_deeper() {}\n' > "$fx/child/planted.rs"
    got="$(count_sites "$fx")"
    if [[ "$got" -ne $((expected + 1)) ]]; then
      echo "unsafe-sites self-test FAILED: a site in a SUBDIRECTORY of $crate was not counted (got $got, want $((expected + 1))). A module split would disarm this gate." >&2; exit 2
    fi
    echo "unsafe-sites self-test: a site one directory down in $crate is counted ($got) — a module split cannot blind the gate"
  done

  # A fresh binary crate can have a single source file with multiple sites.
  mkdir -p "$tmp/solo"
  printf '#[expect(\n    unsafe_code,\n    reason = "self-test, solo file A"\n)]\nfn a() {}\n#[expect(\n    unsafe_code,\n    reason = "self-test, solo file B"\n)]\nfn b() {}\n' > "$tmp/solo/only.rs"
  got="$(count_sites "$tmp/solo")"
  if [[ "$got" -ne 2 ]]; then
    echo "unsafe-sites self-test FAILED: control S — a single .rs file counted $got sites, want 2" >&2; exit 2
  fi
  echo "unsafe-sites self-test: control S — a single-file scan root counts both sites"

  # A readable scan root may have a licensed count of zero.
  mkdir -p "$tmp/none"
  printf 'fn nothing_here() {}\n' > "$tmp/none/a.rs"
  if ! got="$(count_sites "$tmp/none")"; then
    echo "unsafe-sites self-test FAILED: control E — a readable scan root without sites was refused" >&2; exit 2
  fi
  if [[ "$got" -ne 0 ]]; then
    echo "unsafe-sites self-test FAILED: control E — a scan root with no licensed site counted $got, want 0" >&2; exit 2
  fi
  # And a root that does NOT EXIST is refused, not counted as 0 — the two must
  # stay distinguishable now that 0 is a legitimate licensed count.
  if count_sites "$tmp/no-such-root" >/dev/null 2>"$tmp/e.err"; then
    echo "unsafe-sites self-test FAILED: control E — a NONEXISTENT scan root was counted instead of refused. A renamed crate would then satisfy a licensed count of 0." >&2; exit 2
  fi
  echo "unsafe-sites self-test: control E — an empty scan root counts 0 without aborting, and a missing one is refused"

  # The diagnostic names the source even when the scan has only one file.
  if ! name_sites "$tmp/solo" | grep -q 'only\.rs'; then
    echo "unsafe-sites self-test FAILED: control N — the single-file diagnostic did not name the source" >&2; exit 2
  fi
  echo "unsafe-sites self-test: control N — the diagnostic names its file on a single-file root"

  # Cargo applies the package lint table to integration tests too.
  fx="$tmp/integration"
  mkdir -p "$fx/src" "$fx/tests/common"
  cp "$tmp/solo/only.rs" "$fx/src/main.rs"
  printf 'fn main() {}\n' >> "$fx/src/main.rs"
  cat > "$fx/Cargo.toml" <<'TOML'
[package]
name = "unsafe-sites-fixture"
version = "0.1.0"
edition = "2024"

[lints.rust]
unsafe_code = "deny"
TOML
  if ! check_crate_inventory "$fx" 2 >/dev/null; then
    echo "unsafe-sites self-test FAILED: control I — a clean integration-test tree was refused" >&2
    exit 2
  fi
  printf '#[expect(\n    unsafe_code,\n    reason = "self-test, integration helper"\n)]\nfn planted() {}\n' > "$fx/tests/common/mod.rs"
  assert_inventory_refusal "$fx" 2 tests/common/mod.rs I

  # A licensed integration-test site belongs in the copied baseline.
  copy_inventory_fixture "$fx" "$tmp/copied-integration" 3
  echo "unsafe-sites self-test: control B — a licensed integration-test site is included in the fixture"

  printf '#[expect(unsafe_code, reason = "self-test")]\nfn planted() {}\n' > "$fx/src/inline.rs"
  assert_inventory_refusal "$fx" 3 src/inline.rs L
  rm "$fx/src/inline.rs"

  printf '#[cfg_attr(unix, expect(unsafe_code, reason = "self-test"))]\nfn planted() {}\n' > "$fx/src/conditional.rs"
  assert_inventory_refusal "$fx" 3 src/conditional.rs C
  rm "$fx/src/conditional.rs"

  cat > "$fx/src/conditional-doc.rs" <<'RUST'
#[cfg_attr(test, doc = stringify!(expect(unsafe_code)))]
#[cfg_attr(test, doc = stringify!(#[expect(unsafe_code)]))]
#[cfg_attr(all(unix, test), cfg_attr(test, doc = stringify!{note, expect(unsafe_code)}))]
fn documented() {}
RUST
  if ! check_crate_inventory "$fx" 3 >/dev/null; then
    echo "unsafe-sites self-test FAILED: control D — conditional documentation was counted as a site" >&2
    exit 2
  fi
  echo "unsafe-sites self-test: control D — conditional documentation preserves the licensed count"

  cat > "$fx/src/stringified.rs" <<'RUST'
const ROUND: &str = stringify! /* tokens */ (#[expect(unsafe_code)]);
const SQUARE: &str = stringify![#[expect(unsafe_code)]];
const BRACE: &str = stringify!{(#[expect(unsafe_code)])};
const QUALIFIED: &str = ::core::stringify!(#[expect(unsafe_code)]);
RUST
  if ! check_crate_inventory "$fx" 3 >/dev/null; then
    echo "unsafe-sites self-test FAILED: control D-stringify — standalone stringify! changed the licensed count" >&2
    exit 2
  fi
  echo "unsafe-sites self-test: control D-stringify — standalone stringify! preserves the licensed count"

  printf '#[expect(unsafe_code, reason = "self-test")]\nfn planted() {}\n' >> "$fx/src/stringified.rs"
  assert_inventory_refusal "$fx" 3 src/stringified.rs:5 D-stringify-following
  rm "$fx/src/stringified.rs"

  cat > "$fx/src/attribute-text.rs" <<'RUST'
// #[expect(unsafe_code)]
/* #[expect(unsafe_code)] */
const PLAIN: &str = "#[expect(unsafe_code)]";
const RAW: &str = r#"#![cfg_attr(unix, expect(unsafe_code, reason = "example"))]"#;
RUST
  if ! check_crate_inventory "$fx" 3 >/dev/null; then
    echo "unsafe-sites self-test FAILED: control D-lexical — attribute text in comments or strings changed the licensed count" >&2
    exit 2
  fi
  echo "unsafe-sites self-test: control D-lexical — comments and strings preserve the licensed count"
  rm "$fx/src/attribute-text.rs"

  printf '#[cfg_attr(all(unix, test), cfg_attr(test, expect(unsafe_code, reason = "self-test")))]\nfn planted() {}\n' > "$fx/src/conditional.rs"
  assert_inventory_refusal "$fx" 3 src/conditional.rs C2
  rm "$fx/src/conditional.rs"

  status=0
  for opener in '#[' '#!['; do
    for attribute in 'allow(unsafe_code, reason = "self-test")' \
        'cfg_attr(unix, cfg_attr(test, allow(dead_code, unsafe_code, reason = "self-test")))'; do
      printf '%s%s]\nfn planted() {}\n' "$opener" "$attribute" > "$fx/src/allow.rs"
      assert_inventory_refusal "$fx" 3 src/allow.rs:1 "A $opener$attribute]" ' allow(unsafe_code) is not licensed' || status=2
    done
  done
  if [[ "$status" -ne 0 ]]; then exit "$status"; fi
  rm "$fx/src/allow.rs"

  printf 'fn known() {}\n' > "$fx/src/known.rs"
  printf '#[path = "known.rs"]\nmod known;\n' > "$fx/src/lib.rs"
  if ! check_crate_inventory "$fx" 3 >/dev/null; then
    echo "unsafe-sites self-test FAILED: control M-in-scan — a module in the source scan was refused" >&2
    exit 2
  fi
  echo "unsafe-sites self-test: control M-in-scan — an explicit module in the scan preserves the licensed count"

  mkdir "$tmp/module-dir"
  cp "$fx/src/known.rs" "$tmp/module-dir/mod.rs"
  printf 'mod linked;\n' > "$fx/src/lib.rs"
  status=0
  ln -s "$tmp/module-dir" "$fx/src/linked"
  assert_inventory_refusal "$fx" 3 src/linked M-link-dir ' symlinked Rust source' || status=2
  rm "$fx/src/linked"
  ln -s known.rs "$fx/src/linked.rs"
  assert_inventory_refusal "$fx" 3 src/linked.rs M-link-file ' symlinked Rust source' || status=2
  rm "$fx/src/linked.rs"
  ln -s "$fx" "$tmp/linked-root"
  assert_inventory_refusal "$tmp/linked-root" 3 linked-root M-link-root ' symlinked Rust source' || status=2
  if [[ "$status" -ne 0 ]]; then exit "$status"; fi

  cp "$fx/tests/common/mod.rs" "$tmp/external-module.rs"
  cp "$fx/tests/common/mod.rs" "$fx/src/unscanned.rust"
  status=0
  for row in 'M-external|#[path = "../../external-module.rs"]|../../external-module.rs|is outside the package' \
      'M-unscanned|#[cfg_attr(unix, cfg_attr(test, path = r#"unscanned.rust"#))]|unscanned.rust|is outside the Rust source scan'; do
    IFS='|' read -r control attribute target reason <<< "$row"
    printf '%s\nmod planted;\n' "$attribute" > "$fx/src/lib.rs"
    assert_inventory_refusal "$fx" 3 src/lib.rs:1 "$control" " module path $target $reason" || status=2
  done
  if [[ "$status" -ne 0 ]]; then exit "$status"; fi
  ln -s "$tmp" "$fx/src/linked"
  printf '#[path = "linked/external-module.rs"]\nmod planted;\n' > "$fx/src/lib.rs"
  assert_inventory_refusal "$fx" 3 src/linked M-symlink ' symlinked Rust source'
  rm "$fx/src/lib.rs" "$fx/src/linked"

  # Use the multiline site to test package coverage independently of spelling.
  for target in examples/nested/demo.rs benches/bench.rs build.rs tools/custom.rs; do
    mkdir -p "$(dirname "$fx/$target")"
    cp "$fx/tests/common/mod.rs" "$fx/$target"
    assert_inventory_refusal "$fx" 3 "$target" T
    rm "$fx/$target"
  done

  assert_refused_manifest_target() {
    local fixture="$1" target="$2" reason="$3" control="$4" diagnostic
    mkdir -p "$(dirname "$fixture/$target")"
    cp "$fixture/tests/common/mod.rs" "$fixture/$target"
    printf 'fn main() {}\n' >> "$fixture/$target"
    printf '\n[[bin]]\nname = "custom"\npath = "%s"\n' "$target" >> "$fixture/Cargo.toml"
    if diagnostic="$(check_crate_inventory "$fixture" 3 2>&1)"; then
      echo "unsafe-sites self-test FAILED: control $control — Cargo target $target was accepted" >&2
      exit 2
    elif ! grep -Fq "Cargo.toml: target path $target $reason" <<< "$diagnostic"; then
      echo "unsafe-sites self-test FAILED: control $control — expected refusal for $target: $diagnostic" >&2
      exit 2
    fi
    echo "unsafe-sites self-test: control $control — Cargo target $target is refused and named"
  }

  assert_refused_manifest_target "$fx" tools/custom.rust 'is outside the Rust source scan' T-unscanned
  assert_refused_manifest_target "$tmp/copied-integration" ../external.rs 'is outside the package' T-external

  # CONTROL X — THE EXCLUSIVITY CHECK'S FIRST POSITIVE CONTROL. It had none:
  # nothing proved it could refuse anything. A fixture tree with one licensed
  # crate and one stray must be refused, naming the stray and not the licensed.
  mkdir -p "$tmp/x/crates/granary-client" "$tmp/x/crates/granary-store"
  printf '[lints.rust]\nunsafe_code = "deny"\n' > "$tmp/x/crates/granary-client/Cargo.toml"
  printf '[package]\nname = "granary-store"\n'   > "$tmp/x/crates/granary-store/Cargo.toml"
  if ! check_exclusivity "$tmp/x" 2>"$tmp/x.err"; then
    echo "unsafe-sites self-test FAILED: control X negative half — a tree whose ONLY unsafe_code line is the licensed crate's was refused: $(cat "$tmp/x.err")" >&2; exit 2
  fi
  printf '[lints.rust]\nunsafe_code = "deny"\n' > "$tmp/x/crates/granary-store/Cargo.toml"
  if check_exclusivity "$tmp/x" 2>"$tmp/x.err"; then
    echo "unsafe-sites self-test FAILED: control X — an UNLICENSED crate setting unsafe_code was not refused" >&2; exit 2
  elif ! grep -q 'granary-store' "$tmp/x.err" || grep -q 'granary-client' "$tmp/x.err"; then
    echo "unsafe-sites self-test FAILED: control X refused, but named the wrong crate: $(cat "$tmp/x.err")" >&2; exit 2
  fi
  echo "unsafe-sites self-test: control X — an unlicensed crate is refused and named, the licensed one is not"

  # CONTROL P — THE PREFIX TRAP, and the DIRECTION of it is the whole point.
  # `granary-cli` is a proper string PREFIX of `granary-client`, so the string
  # that contains the other is `granary-client`. A substring membership test
  # therefore mis-accepts in exactly ONE direction: with `granary-cli` in the
  # licensed set, `crates/granary-client/Cargo.toml` CONTAINS `granary-cli`
  # and is waved through unlicensed. (Planted the other way round —
  # licensed client, stray cli — this control would PASS under a
  # deliberately substring-matching mutant, because `granary-cli` contains no
  # `granary-client`, and so would prove nothing. Only the mutant shows
  # that, and a control that survives its own mutant is not a control.)
  #
  # The set is overridden for this row alone and restored immediately: the
  # hazard only exists once `granary-cli` is licensed, which came with that
  # crate's extraction, and this control landed BEFORE it so the mechanism arrives
  # already proven.
  p_saved=("${UNSAFE_LICENSED_CRATES[@]}")
  UNSAFE_LICENSED_CRATES=("granary-cli:2")
  mkdir -p "$tmp/p/crates/granary-cli" "$tmp/p/crates/granary-client"
  printf '[lints.rust]\nunsafe_code = "deny"\n' > "$tmp/p/crates/granary-cli/Cargo.toml"
  printf '[package]\nname = "granary-client"\n'  > "$tmp/p/crates/granary-client/Cargo.toml"
  if ! check_exclusivity "$tmp/p" 2>"$tmp/p.err"; then
    echo "unsafe-sites self-test FAILED: control P negative half — a tree whose only unsafe_code line is the licensed granary-cli's was refused: $(cat "$tmp/p.err")" >&2; exit 2
  fi
  printf '[lints.rust]\nunsafe_code = "deny"\n' > "$tmp/p/crates/granary-client/Cargo.toml"
  if check_exclusivity "$tmp/p" 2>"$tmp/p.err"; then
    UNSAFE_LICENSED_CRATES=("${p_saved[@]}")
    echo "unsafe-sites self-test FAILED: control P — 'granary-client' was accepted on the strength of 'granary-cli' being licensed. The membership test is matching a SUBSTRING, not a path." >&2; exit 2
  elif ! grep -q 'granary-client/Cargo.toml' "$tmp/p.err"; then
    UNSAFE_LICENSED_CRATES=("${p_saved[@]}")
    echo "unsafe-sites self-test FAILED: control P refused but did not name granary-client: $(cat "$tmp/p.err")" >&2; exit 2
  fi
  UNSAFE_LICENSED_CRATES=("${p_saved[@]}")
  echo "unsafe-sites self-test: control P — 'granary-client' is refused while 'granary-cli' is licensed; a substring cannot pass for the path"
  exit 0
fi

summary=""
for row in "${UNSAFE_LICENSED_CRATES[@]}"; do
  crate="${row%%:*}"; expected="${row##*:}"
  got="$(check_crate_inventory "crates/$crate" "$expected")"
  summary="${summary:+$summary, }$crate $got"
done

# Nothing outside the licensed set may relax the workspace forbid. The stray
# list is captured in a VARIABLE, not a temp file: a predictable name under a
# world-writable /tmp opened with a truncating `>` is a symlink-follow that
# lets any local user zero a file of their choosing, and a PID is five digits
# and cheap to blanket. This repo's CI runs on shared self-hosted runners.
if ! stray="$(check_exclusivity "." 2>&1 >/dev/null)"; then
  echo "unsafe-sites: a crate outside the licensed set sets unsafe_code in its lint table:" >&2
  printf '%s\n' "$stray" >&2
  exit 1
fi

# The COUNTS stay in this line. A green line that says only "counts match"
# costs a reader the number they came for, and the number is the thing a
# reviewer checks against the table above.
echo "unsafe-sites: $summary licensed sites, matching this gate's table; no other crate diverges"
