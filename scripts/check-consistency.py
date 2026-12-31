#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Advisory evidence for reviewing a change against rules 18-22 of docs/coding-standards.md.

  python3 -I scripts/check-consistency.py [--base REV]
      Compare the base with HEAD plus staged, unstaged and new files.
  python3 -I scripts/check-consistency.py [--base REV] --head REV
      Compare two commits.

The report lists recognised items a change adds, edits, moves, renames or
removes. It looks for likely copies in the resulting tree (scored 0-100,
shown from 50, strong from 85), possible callers of edited helpers, new
functions with no apparent callers, helpers that may have lost their last
caller and comments or documents that name a changed item.

What that covers, by rule:

  18  Where items were added, moved or removed. Whether the new home owns the
      item's invariant is not checked.
  19  Comments and documents that name a changed item. Whether a comment is
      true, narrates history or cites a line number is not checked.
  20  Likely copies, uncalled definitions and lost callers. Whether new code
      follows its neighbours is not checked.
  21  The names of added and renamed items. The closest existing names and the
      glossary are not checked.
  22  Possible callers of an edited helper. Whether a function's contract fits
      its callers, or a library function would do, is not checked.

The report reads Rust and shell with text parsers, Python with the standard
library and Markdown by its headings. It lists every changed path. Manual
review covers changed nonblank lines outside items, executable bit changes,
unsupported file types, unreadable files, symlinks and submodules.

A clean result can miss changes. Readers can misidentify items or group several
on a line. Blank lines outside items and reordering identical items can go
unreported. Only regular .rs, .py, .sh and .md files supply comparison evidence.
The working copy is read without the user's global Git settings, so a new file
that only those ignore is listed.
Copies compare only function bodies of at least 40 tokens on both sides, using
shared runs of eight tokens. Each changed body lists at most five matches.
Callers are same-language name matches outside the definition line. Imports,
recursion, shared names and quoted shell words can hide unused helpers. Python
strings (including runpy lookups), aliases and dynamic calls can hide callers.
Recognised entry points are exempt from unused and lost-caller checks. Moves
and renames are inferred at 85% similarity and bypass the new-definition check.
Stale references are sought only in unchanged comments in the same language
and unchanged Markdown lines, for snake_case or inner-capital names with at
most three definitions in that language in the resulting tree. A remaining
definition can mask a removal. Other callers and references to edited names
alone do not change the exit status.

The gates job compares the tested PR merge with its first parent, using the
checker from that parent. Use --summary for the GitHub job
summary form with a 128 KiB limit. Omit it for the full local report.
Unchanged parser gaps do not affect the outcome. The full report lists their
paths at the end, and the summary gives their count.

Once the checker has started, its exit status is 0 for a complete report
without findings, 1 for findings or changed paths without parser coverage, and
2 if the report could not finish.
The report is advisory. The gates job runs its tests as a separate check.
"""
import argparse
import ast
import bisect
from dataclasses import dataclass, field, replace
import difflib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tokenize


def git_environment():
    """This process's environment without Git's variables (GIT_DIR, GIT_WORK_TREE,
    GIT_INDEX_FILE and the rest), so an exported one cannot point Git at another
    repository, index or object store."""
    return {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}


GIT_ENV = {
    "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull,
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
}


def git(*args, cwd=None, env=None, data=None):
    """Run Git with hooks disabled and isolated defaults for the process environment."""
    settings = dict(os.environ, **GIT_ENV)
    if env:
        settings.update(env)
    result = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args],
                            cwd=cwd, env=settings, input=data, capture_output=True)
    if result.returncode:
        raise ValueError(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result


def diff_entries(base, target, cwd=None):
    """Read a raw Git diff with NUL-delimited paths and no rename folding."""
    raw = git("diff", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-textconv",
              base, target, "--", cwd=cwd).stdout
    fields = raw.split(b"\0")
    if fields.pop() != b"" or len(fields) % 2:
        raise ValueError("unreadable raw diff")
    entries = []
    for header, path in zip(fields[::2], fields[1::2]):
        match = re.fullmatch(rb":([0-7]{6}) ([0-7]{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z][0-9]*)", header)
        if match is None or not path:
            raise ValueError("unreadable raw diff entry")
        entries.append((*match.groups(), path))
    return entries


SHOW, STRONG = 50, 85
SHINGLE = 8
MIN_TOKENS = 40
MAX_LISTED = 5
REGULAR = {b"100644", b"100755"}
EMPTY_MODE = b"000000"
RUST_KEYWORDS = frozenset(
    "as async await break const continue crate dyn else enum extern false fn for if impl in let "
    "loop match mod move mut pub ref return self Self static struct super trait true type unsafe "
    "use where while union macro_rules".split())
PY_ENTRY = re.compile(r"(?:main|setUp\w*|tearDown\w*|test\w*|do_[A-Z]+|visit_\w+|handle_\w+|__\w+__)\Z")
RUST_ENTRY_ATTR = re.compile(r"#\s*\[\s*(?:\w+\s*:\s*:\s*)*(?:test|bench|no_mangle|proc_macro\w*|export_name)\b")
SHELL_FUNCTION = re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_:-]*)\s*\(\s*\)\s*\{?\s*(?:#.*)?$")
MD_HEADING = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# A name a comment can only mean as code: snake_case or an inner capital.
IDENTIFIER_LIKE = re.compile(r"[a-z0-9]_[a-z0-9]|[a-z][A-Z]")


class Unreadable(Exception):
    """The report cannot obtain the evidence it needs."""


@dataclass
class Item:
    path: str
    kind: str
    name: str
    start: int
    end: int
    text: str
    entry: bool = False
    tokens: list = field(default_factory=list, repr=False)
    note: str = ""
    head: int = 0
    origin: object = field(default=None, repr=False, compare=False)

    @property
    def key(self):
        return (self.kind, self.name)

    def label(self):
        return f"{self.path}:{self.start} {self.kind} {self.name}"


@dataclass
class Parsed:
    items: list
    error: str = ""
    code_words: dict = field(default_factory=dict)
    comment_words: dict = field(default_factory=dict)
    free_lines: set = field(default_factory=set)
    defined: dict = field(default_factory=dict)
    qualified: dict = field(default_factory=dict)


# --- Rust -------------------------------------------------------------------

RUST_COMMENT_DELIMITER = re.compile(r"/\*|\*/")
RUST_TOKEN = re.compile(r"""
    (?P<line>//[^\n]*)
  | (?P<block>/\*)
  | (?P<raw>[bc]?r(?P<hashes>\#*)")
  | (?P<string>[bc]?"(?:[^"\\]|\\.)*")
  | (?P<unterminated>[bc]?")
  | (?P<char>b?'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.))')
  | (?P<lifetime>'[A-Za-z_][A-Za-z0-9_]*)
  | (?P<ident>(?:r\#)?[A-Za-z_][A-Za-z0-9_]*)
  | (?P<number>[0-9](?:[0-9A-Za-z_]|\.(?![.A-Za-z_]))*)
  | (?P<space>\s+)
  | (?P<punct>.)
""", re.VERBOSE | re.DOTALL)


def rust_tokens(text):
    """Return (kind, value, line) tokens with comment and string text intact."""
    out, pos, line = [], 0, 1
    while pos < len(text):
        match = RUST_TOKEN.match(text, pos)
        kind = match.lastgroup
        if kind == "block":
            depth, end = 1, match.end()
            while depth:
                nxt = RUST_COMMENT_DELIMITER.search(text, end)
                if nxt is None:
                    raise Unreadable(f"unterminated block comment at line {line}")
                depth += 1 if nxt.group() == "/*" else -1
                end = nxt.end()
            value = text[pos:end]
            out.append(("comment", value, line))
        elif kind == "raw":
            closing = '"' + match.group("hashes")
            end = text.find(closing, match.end())
            if end < 0:
                raise Unreadable(f"unterminated raw string at line {line}")
            end += len(closing)
            value = text[pos:end]
            out.append(("string", value, line))
        else:
            end, value = match.end(), match.group()
            if kind == "unterminated":
                raise Unreadable(f"unterminated string at line {line}")
            if kind == "line":
                out.append(("comment", value, line))
            elif kind in {"string", "char"}:
                out.append(("string", value, line))
            elif kind in {"ident", "number", "punct", "lifetime"}:
                out.append((kind, value, line))
        line += text.count("\n", pos, end)
        pos = end
    return out


def rust_items(path, text):
    """Read Rust items with their outer attributes and enclosing modules, traits and impls."""
    tokens = rust_tokens(text)
    lines = text.split("\n")
    code = [t for t in tokens if t[0] not in {"comment", "string"}]
    items, attrs = [], []
    containers = []  # (closing depth, kind, name)
    depth, i = 0, 0
    while i < len(code):
        kind, value, line = code[i]
        if value == "#" and i + 1 < len(code):
            opening = i + 2 if code[i + 1][1] == "!" else i + 1
            if opening < len(code) and code[opening][1] == "[":
                end = bracket_match(code, opening, path)
                if opening == i + 1:
                    attrs.append((line, " ".join(t[1] for t in code[i:end + 1])))
                i = end + 1
                continue
        if value == "}":
            depth -= 1
            if depth < 0:
                raise Unreadable(f"{path}: unbalanced braces")
            while containers and containers[-1][0] == depth:
                containers.pop()
            attrs = []
            i += 1
            continue
        if value == "{":
            depth += 1
            attrs = []
            i += 1
            continue
        if value == ";":
            attrs = []
            i += 1
            continue
        keyword = value if kind == "ident" else ""
        if keyword in {"fn", "struct", "enum", "union", "trait", "mod", "impl", "type", "const", "static"} \
                or (keyword == "macro_rules" and i + 1 < len(code) and code[i + 1][1] == "!"):
            if keyword == "const" and i + 1 < len(code) and code[i + 1][1] in {"fn", "unsafe", "async", "extern", "{"}:
                i += 1
                continue
            name_at = i + (2 if keyword == "macro_rules" else 1)
            if keyword != "impl" and (name_at >= len(code) or code[name_at][0] != "ident"):
                i += 1
                continue
            j = i + 1
            stop = {";", "{"} if keyword != "macro_rules" else {"{", "(", "["}
            angles, header = 0, []
            while j < len(code):
                part, token, _ = code[j]
                if token == "<" and keyword not in {"const", "static"}:
                    angles += 1
                elif token == ">" and angles and code[j - 1][1] != "-":
                    angles -= 1
                elif token in stop and not (angles and token == "{"):
                    break
                elif token in {"(", "[", "{"}:
                    # A const argument such as Foo<{ N + 1 }> is part of the header.
                    j = bracket_match(code, j, path)
                elif keyword == "impl" and not angles and part == "ident" and "where" not in header:
                    header.append(token)
                j += 1
            name = impl_name(header) if keyword == "impl" else code[name_at][1].removeprefix("r#")
            if j == len(code):
                raise Unreadable(f"{path}: item {name} has no end")
            first = attrs[0][0] if attrs else line
            first = doc_start(lines, first)
            if code[j][1] == ";":
                end, body_at = code[j][2], None
            else:
                close = bracket_match(code, j, path)
                end, body_at = code[close][2], j
            qual = "::".join([c[2] for c in containers] + [name])
            outer = containers[-1][1] if containers else ""
            entry = (name == "main" and not containers) or any(RUST_ENTRY_ATTR.search(a) for _, a in attrs) \
                or outer in {"trait", "impl-for"}
            item_kind = "impl-for" if "for" in header else keyword
            item = Item(path, item_kind, qual, first, end, "\n".join(lines[first - 1:end]), entry, head=line)
            if keyword == "fn" and body_at is not None:
                item.tokens = normalise_rust(code[body_at:close + 1], code[i:j])
            items.append(item)
            attrs = []
            if keyword in {"mod", "trait", "impl"} and body_at is not None:
                containers.append((depth, item_kind, name))
                depth += 1
                i = j + 1
                continue
            i = (close + 1) if body_at is not None else j + 1
            continue
        i += 1
    if depth:
        raise Unreadable(f"{path}: unbalanced braces")
    return items, tokens


def doc_start(lines, first):
    """First line of the doc comments and attributes directly above `first`."""
    while first > 1 and lines[first - 2].lstrip().startswith(("///", "#[")):
        first -= 1
    return first


def bracket_match(code, index, path):
    pairs = {"{": "}", "(": ")", "[": "]"}
    want, level = pairs[code[index][1]], 0
    for j in range(index, len(code)):
        if code[j][1] == code[index][1]:
            level += 1
        elif code[j][1] == want:
            level -= 1
            if not level:
                return j
    raise Unreadable(f"{path}: unbalanced braces" if code[index][1] == "{" else f"{path}: unbalanced macro body")


def impl_name(header):
    """Find the implementing type among top-level identifiers before the where clause."""
    if "for" in header:
        header = header[header.index("for") + 1:]
    return next((word for word in reversed(header) if word not in {"where", "dyn", "mut", "crate", "self", "super"}),
                "impl")


def normalise_rust(body, header):
    """Body tokens with locally bound names abstracted, so a copy that renames them still matches."""
    local = set()
    params = False
    for k, token in enumerate(header):
        if token[1] == "(":
            params = True
        if params and token[0] == "ident" and k + 1 < len(header) and header[k + 1][1] == ":":
            local.add(token[1])
    for k, token in enumerate(body):
        if token[1] in {"let", "for"} or token[1] == "|":
            for follower in body[k + 1:k + 8]:
                if follower[1] in {"=", "in", "|", ";", "{"}:
                    break
                if follower[0] == "ident" and follower[1] not in RUST_KEYWORDS and follower[1][:1].islower():
                    local.add(follower[1])
    out = []
    for kind, value, _ in body:
        out.append("$" if kind == "ident" and value in local else value)
    return out


# --- Python -----------------------------------------------------------------

def python_items(path, text):
    try:
        tree = ast.parse(text, path)
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (SyntaxError, tokenize.TokenError, ValueError) as error:
        raise Unreadable(f"{path}: {error}") from error
    lines = text.split("\n")
    items = []
    # A decorator starts at its `@`, which is above the expression's own line when
    # the expression is wrapped in parentheses.
    at_lines = sorted(tok.start[0] for tok in tokens if tok.type == tokenize.OP and tok.string == "@"
                      and not tok.line[:tok.start[1]].strip())

    def decorator_start(line):
        k = bisect.bisect_right(at_lines, line)
        return at_lines[k - 1] if k else line

    def walk(body, prefix, in_class):
        for node in body:
            start = min([node.lineno] + [decorator_start(d.lineno) for d in getattr(node, "decorator_list", [])])
            end = node.end_lineno
            chunk = "\n".join(lines[start - 1:end])
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                item = Item(path, "def", prefix + node.name, start, end, chunk,
                            bool(PY_ENTRY.match(node.name)), head=node.lineno)
                try:
                    item.tokens = normalise_python(node, chunk)
                except (SyntaxError, tokenize.TokenError) as error:
                    raise Unreadable(f"{path}:{start}: {error}") from error
                items.append(item)
            elif isinstance(node, ast.ClassDef):
                items.append(Item(path, "class", prefix + node.name, start, end, chunk, head=node.lineno))
                walk(node.body, prefix + node.name + ".", True)
            elif not in_class and isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                if names:
                    items.append(Item(path, "const", prefix + ",".join(names), start, end, chunk))
            elif not in_class and isinstance(node, (ast.Import, ast.ImportFrom)):
                items.append(Item(path, "imports", "imports", start, end, chunk))
            elif not in_class and isinstance(node, ast.If) and "__main__" in ast.unparse(node.test):
                items.append(Item(path, "main-block", "__main__", start, end, chunk, True))
            elif not in_class and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str):
                items.append(Item(path, "docstring", "module docstring", start, end, chunk))

    walk(tree.body, "", False)
    out = []
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            out.append(("comment", tok.string, tok.start[0]))
        elif tok.type == tokenize.STRING:
            out.append(("string", tok.string, tok.start[0]))
        elif tok.type == tokenize.NAME:
            out.append(("ident", tok.string, tok.start[0]))
        elif tok.type == tokenize.OP and tok.string == ".":
            out.append(("punct", tok.string, tok.start[0]))
    return items, out


def normalise_python(node, chunk):
    local = {a.arg for a in ast.walk(node.args) if isinstance(a, ast.arg)}
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
            local.add(sub.id)
    out, body, depth, in_header = [], 0, 0, False
    for tok in tokenize.generate_tokens(io.StringIO(chunk).readline):
        if tok.type == tokenize.NAME:
            if tok.string == "def" and not body:
                in_header = True
            out.append("$" if tok.string in local else tok.string)
        elif tok.type in {tokenize.STRING, tokenize.NUMBER, tokenize.OP}:
            if in_header and tok.string in {"(", "[", "{"}:
                depth += 1
            elif in_header and tok.string in {")", "]", "}"}:
                depth -= 1
            elif in_header and tok.string == ":" and not depth:
                # The def header's own colon, not one in an annotation or decorator.
                in_header, body = False, len(out) + 1
            out.append(tok.string)
    return out[body:]


# --- Shell and Markdown -----------------------------------------------------

SHELL_TOKEN = re.compile(r"""(?P<comment>(?<![^\s;&|(])\#[^\n]*)|(?P<string>'[^']*'|"(?:[^"\\]|\\.)*")
                             |(?P<ident>[A-Za-z_][A-Za-z0-9_-]*)|(?P<space>\s+)|(?P<punct>.)""",
                         re.VERBOSE | re.DOTALL)


def shell_tokens(text):
    out, line = [], 1
    for match in SHELL_TOKEN.finditer(text):
        kind = match.lastgroup
        if kind != "space":
            out.append((kind, match.group(), line))
        line += match.group().count("\n")
    return out


def shell_items(path, text):
    lines = text.split("\n")
    items = []
    k = 0
    while k < len(lines):
        found = SHELL_FUNCTION.match(lines[k])
        if not found:
            k += 1
            continue
        indent = len(lines[k]) - len(lines[k].lstrip())
        end = next((j for j in range(k + 1, len(lines))
                    if lines[j].strip() == "}" and len(lines[j]) - len(lines[j].lstrip()) == indent), None)
        if end is None:
            raise Unreadable(f"{path}: function {found.group(1)} has no closing brace at its indent")
        chunk = "\n".join(lines[k:end + 1])
        item = Item(path, "function", found.group(1), k + 1, end + 1, chunk, head=k + 1)
        item.tokens = normalise_shell(chunk)
        items.append(item)
        k = end + 1
    return items, shell_tokens(text)


def normalise_shell(chunk):
    local = set(re.findall(r"\blocal\s+(?:-\w+\s+)*([A-Za-z_]\w*)", chunk))
    return ["$" if value in local else value
            for kind, value, _ in shell_tokens(chunk) if kind != "comment"][3:]


def markdown_items(path, text):
    lines = text.split("\n")
    heads = [(k + 1, MD_HEADING.match(line).group(2)) for k, line in enumerate(lines) if MD_HEADING.match(line)]
    items = []
    bounds = heads + [(len(lines) + 1, "")]
    if not heads or heads[0][0] > 1:
        items.append(Item(path, "section", "(preamble)", 1, (heads[0][0] - 1) if heads else len(lines),
                          "\n".join(lines[:heads[0][0] - 1] if heads else lines)))
    for (start, title), (nxt, _) in zip(bounds, bounds[1:]):
        items.append(Item(path, "section", title, start, nxt - 1, "\n".join(lines[start - 1:nxt - 1])))
    return items, [("comment", line, k + 1) for k, line in enumerate(lines)]


def reader_for(path):
    if path.endswith(".rs"):
        return rust_items
    if path.endswith(".py"):
        return python_items
    if path.endswith(".sh"):
        return shell_items
    if path.endswith(".md"):
        return markdown_items
    return None


def parse(path, data):
    """Index items, words and uncovered nonblank lines, or record why the file could not be read."""
    reader = reader_for(path)
    if reader is None:
        return Parsed([], "no reader for this file type")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return Parsed([], "not UTF-8 text")
    try:
        items, tokens = reader(path, text)
    except Unreadable as error:
        return Parsed([], str(error))
    parsed = Parsed(items)
    previous = ("", "")
    for kind, value, line in tokens:
        if kind == "ident" and (previous[1] == "." or previous == (":", ":")):
            # `support::helper` or `module.helper`: may name another file's definition.
            parsed.qualified.setdefault(value, set()).add(line)
        if kind != "comment":
            previous = (previous[1], value if kind == "punct" else "")
        # A shell trap can name its handler inside quotes on either side of the diff.
        if kind not in {"ident", "comment"} and not (kind == "string" and path.endswith(".sh")):
            continue
        target = parsed.comment_words if kind == "comment" else parsed.code_words
        words = [value] if kind == "ident" else WORD.findall(value)
        for word in words:
            target.setdefault(word, []).append(line)
    covered = set()
    for item in items:
        covered.update(range(item.start, item.end + 1))
        if item.head:
            parsed.defined.setdefault(short(item.name), set()).add(item.head)
    for number, line in enumerate(text.split("\n"), 1):
        if number not in covered and line.strip():
            parsed.free_lines.add(number)
    return parsed


# --- Trees ------------------------------------------------------------------

class Tree:
    """Every regular file of one Git tree, parsed on demand and cached by path and blob.

    The path is part of the key because the reader and every item's label come
    from it: an exact copy or a rename shares the blob but not the items."""

    cache = {}

    def __init__(self, oid, cwd):
        """Index tree entries without loading their blobs."""
        self.cwd = cwd
        rows = git("ls-tree", "-r", "-z", "--full-tree", oid, cwd=cwd).stdout.split(b"\0")
        if rows.pop() != b"":
            raise Unreadable("unreadable tree listing")
        self.entries = {}
        for row in rows:
            metadata, raw = row.split(b"\t", 1)
            mode, kind, blob = metadata.split()
            self.entries[raw.decode("utf-8", "surrogateescape")] = (mode, kind, blob.decode("ascii"))
        self.blobs = {}

    def load(self, paths):
        wanted = [self.entries[p][2] for p in paths
                  if p in self.entries and self.entries[p][0] in REGULAR and self.entries[p][2] not in self.blobs]
        wanted = sorted(set(wanted))
        if not wanted:
            return
        out = git("cat-file", "--batch", cwd=self.cwd, data=("\n".join(wanted) + "\n").encode()).stdout
        pos = 0
        for oid in wanted:
            header_end = out.index(b"\n", pos)
            header = out[pos:header_end].split()
            if len(header) != 3 or header[0].decode() != oid:
                raise Unreadable(f"object {oid} is unreadable")
            size = int(header[2])
            self.blobs[oid] = out[header_end + 1:header_end + 1 + size]
            pos = header_end + 2 + size

    def data(self, path):
        mode, _, oid = self.entries[path]
        if mode not in REGULAR:
            return None
        if oid not in self.blobs:
            self.load([path])
        return self.blobs[oid]

    def parsed(self, path):
        key = (path, self.entries[path][2])
        if key not in Tree.cache:
            data = self.data(path)
            Tree.cache[key] = parse(path, data) if data is not None else Parsed([], "not a regular file")
        return Tree.cache[key]

    def readable(self):
        return [p for p, (mode, _, _) in self.entries.items() if mode in REGULAR and reader_for(p)]


def worktree_tree(cwd):
    """A tree of the working copy: HEAD plus staged, unstaged and new files."""
    index = Path(git("rev-parse", "--path-format=absolute", "--git-path", "index", cwd=cwd).stdout.decode().strip())
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "index"
        if index.exists():
            # copy2 keeps the index's own time, which Git compares with a file's time to
            # decide whether a same-sized edit in the same second needs its bytes read.
            shutil.copy2(index, copy)
        env = {"GIT_INDEX_FILE": str(copy)}
        git("add", "-A", "--", ":/", cwd=cwd, env=env)
        return git("write-tree", cwd=cwd, env=env).stdout.decode().strip()


def resolve(rev, cwd):
    try:
        return git("rev-parse", "--verify", "--end-of-options", rev + "^{commit}", cwd=cwd).stdout.decode().strip()
    except ValueError as error:
        raise Unreadable(f"unknown revision {rev!r}") from error


# --- Comparison -------------------------------------------------------------

def shingles(tokens):
    """The token runs themselves, not their built-in hash, which differs between processes."""
    return {tuple(tokens[k:k + SHINGLE]) for k in range(len(tokens) - SHINGLE + 1)}


def changed_lines(old, new):
    """Line numbers changed on each side, by a line diff of the two texts."""
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    gone, came = set(), set()
    for tag, a1, a2, b1, b2 in matcher.get_opcodes():
        if tag != "equal":
            gone.update(range(a1 + 1, a2 + 1))
            came.update(range(b1 + 1, b2 + 1))
    return gone, came


def text_lines(data):
    return data.decode("utf-8", "replace").split("\n") if data is not None else []


def similarity(a, b):
    """Score a move candidate, skipping lengths that cannot reach the rounded threshold."""
    if not a or not b or 200 * min(len(a), len(b)) < (STRONG - 0.5) * (len(a) + len(b)):
        return 0
    return round(100 * difflib.SequenceMatcher(None, a, b, autojunk=False).ratio())


def report(base, target, cwd):
    """Compare changed paths and collect evidence against the resulting tree."""
    old, new = Tree(base, cwd), Tree(target, cwd)
    entries = diff_entries(base, target, cwd)
    report = {"base": base, "target": target, "paths": [], "copies": [], "callers": [], "uncalled": [],
              "lost_callers": [], "stale_references": [], "references": [], "manual": [], "gaps": []}
    paths = []
    for old_mode, new_mode, status, raw in entries:
        path = raw.decode("utf-8", "surrogateescape")
        paths.append((path, old_mode, new_mode, status.decode()))
    old.load([p for p, *_ in paths])
    new.load([p for p, *_ in paths])
    added, removed, edited, removed_words, touched = [], [], [], {}, {}
    for path, old_mode, new_mode, status in paths:
        record = {"path": path, "status": status, "items": []}
        report["paths"].append(record)
        sides, reasons = [], []
        for tree, mode in ((old, old_mode), (new, new_mode)):
            if mode == EMPTY_MODE:
                sides.append(None)
            elif mode not in REGULAR:
                reason = f"mode {mode.decode()} is not a regular file"
                if reason not in reasons:
                    reasons.append(reason)
                sides.append(None)
            else:
                sides.append(tree.parsed(path))
                if sides[-1].error and sides[-1].error not in reasons:
                    reasons.append(sides[-1].error)
        before, after = sides
        if reasons:
            report["gaps"].append({"path": path, "reason": "; ".join(reasons)})
            continue
        if before and after and old_mode != new_mode:
            report["manual"].append({"path": path, "reason": f"mode {old_mode.decode()} -> {new_mode.decode()}"})
        old_text = text_lines(old.data(path)) if before is not None else []
        new_text = text_lines(new.data(path)) if after is not None else []
        gone, came = changed_lines(old_text, new_text)
        touched[path] = came
        for verb, pair in match_items(before.items if before else [], after.items if after else []):
            if verb == "added":
                added.append(pair[1])
            elif verb == "edited":
                edited.append(pair)
            else:
                removed.append(pair[0])
            record["items"].append((verb, pair[1] if verb != "removed" else pair[0]))
        for side, lines_changed in ((before, gone), (after, came)):
            if side is None:
                continue
            loose = sorted(side.free_lines & lines_changed)
            if loose:
                report["manual"].append({"path": path, "reason": "changed lines outside any recognised item: "
                                         + spans(loose) + (" (base)" if side is before else "")})
        if before is not None:
            for word, lines in before.code_words.items():
                # A use, not the definition's own line, is what a former caller removed.
                own = before.defined.get(word, set())
                for line in lines:
                    if line in gone and line not in own:
                        # Where the use could resolve, by calls_of's rule: a qualified use
                        # anywhere, an unqualified one only where its file had no definition.
                        removed_words.setdefault((language(path), word), set()).add(
                            (path, line in before.qualified.get(word, ()), word in before.defined))
    pair_moves(added, removed, report)
    return finish(report, new, added, edited, removed, removed_words, touched)


def match_items(old, new):
    """("added" | "edited" | "removed", (old, new)) for two sides' items. Items that
    share a kind and name (cfg-gated twins, a file's imports) are all kept: an
    unchanged text pairs first, the rest pair in order."""
    groups = {}
    for side, items in ((0, old), (1, new)):
        for item in items:
            groups.setdefault(item.key, ([], []))[side].append(item)
    out = []
    for before, after in groups.values():
        before, after = list(before), list(after)
        for item in list(after):
            twin = next((b for b in before if b.text == item.text), None)
            if twin is not None:
                before.remove(twin)
                after.remove(item)
        for gone, came in zip(before, after):
            out.append(("edited", (gone, came)))
        out.extend(("added", (None, came)) for came in after[len(before):])
        out.extend(("removed", (gone, None)) for gone in before[len(after):])
    return out


def spans(numbers):
    out, start, prev = [], None, None
    for number in numbers:
        if start is None:
            start = prev = number
        elif number == prev + 1:
            prev = number
        else:
            out.append(f"{start}-{prev}" if prev != start else str(start))
            start = prev = number
    if start is not None:
        out.append(f"{start}-{prev}" if prev != start else str(start))
    return ", ".join(out)


MOVES = ("moved", "renamed", "moved and renamed")


def pair_moves(added, removed, report):
    """A removed item that reappears (same body, same or new name) is a move, a
    rename, or both. The pairing is recorded on a copy: parsed items are shared."""
    for gone in list(removed):
        best, score = None, 0
        for came in added:
            if came.kind != gone.kind or came.kind in {"imports", "section", "docstring", "main-block"}:
                continue
            if short(came.name) == short(gone.name):
                candidate = max(similarity(gone.tokens, came.tokens), similarity(gone.text.split(), came.text.split()))
            else:
                candidate = similarity(gone.tokens, came.tokens) if gone.tokens else 0
            if candidate > score or candidate == score and best is not None \
                    and short(came.name) == short(gone.name) != short(best.name):
                best, score = came, candidate
        if best is not None and score >= STRONG:
            removed.remove(gone)
            added.remove(best)
            renamed = short(gone.name) != short(best.name)
            how = ("moved and renamed" if renamed else "moved") if gone.path != best.path or not renamed \
                else "renamed"
            moved = replace(best, note=f"{how} from {gone.path}:{gone.start} {gone.name}", origin=gone)
            for record in report["paths"]:
                record["items"] = [(verb, it) for verb, it in record["items"] if it is not gone and it is not best]
                if record["path"] == best.path:
                    record["items"].append((how, moved))


def finish(report, new, added, edited, removed, removed_words, touched):
    """Find copies, callers and references and flag gaps in the resulting tree's coverage."""
    new.load(new.readable())
    trees = [(path, new.parsed(path)) for path in new.readable()]
    changed = {record["path"] for record in report["paths"]}
    report["unchanged_gaps"] = [path for path, parsed in trees if parsed.error and path not in changed]
    definitions = {}
    for path, parsed in trees:
        for item in parsed.items:
            if item.kind != "section":
                definitions.setdefault((language(path), short(item.name)), []).append(item)

    def references(name, lang):
        """Uses of `name` in the resulting tree's files of one language, not counting
        the lines defining it. Shell also counts a name inside quotes, as a trap
        names its handler."""
        hits = []
        for path, parsed in trees:
            if language(path) != lang:
                continue
            lines = parsed.code_words.get(name, [])
            own = parsed.defined.get(name, set())
            hits.extend((path, line) for line in lines if line not in own)
        return hits

    def calls_of(item):
        """References that can resolve to this definition: uses in its own file, in
        files that do not define the name, and qualified uses (`x::name`, `x.name`)
        anywhere. An unqualified use in a file with its own definition resolves there."""
        name, lang = short(item.name), language(item.path)
        hits = []
        for path, line in references(name, lang):
            parsed = new.parsed(path)
            if path == item.path or name not in parsed.defined \
                    or line in parsed.qualified.get(name, ()):
                hits.append((path, line))
        return hits

    # Likely copies: each new or edited body against every body in the tree.
    probes = [i for i in added + [pair[1] for pair in edited] if len(i.tokens) >= MIN_TOKENS]
    probes += [i for record in report["paths"] for verb, i in record["items"]
               if verb in MOVES and len(i.tokens) >= MIN_TOKENS]
    if probes:
        wanted, own = {}, {}
        for probe in probes:
            own[id(probe)] = shingles(probe.tokens)
            for sh in own[id(probe)]:
                wanted.setdefault(sh, []).append(probe)
        overlap = {}
        for path, parsed in trees:
            for item in parsed.items:
                if len(item.tokens) < MIN_TOKENS:
                    continue
                theirs = shingles(item.tokens)
                for sh in theirs:
                    for probe in wanted.get(sh, ()):
                        if probe.path == item.path and probe.start == item.start:
                            continue  # the probe itself; a same-named twin is compared
                        overlap.setdefault((id(probe), id(item)), [probe, item, 0, len(theirs)])[2] += 1
        # Score every orientation, then keep one row per unordered pair: the higher
        # score, then the earlier labels, so neither visiting order nor hash seed decides.
        pairs = {}
        for probe, item, shared, theirs in overlap.values():
            forward = shared / max(1, len(own[id(probe)]))
            backward = shared / max(1, theirs)
            score = round(100 * max(forward, backward))
            if score < SHOW:
                continue
            row = {"item": probe.label(), "match": item.label(), "score": score,
                   "strength": "strong" if score >= STRONG else "possible",
                   "shape": "partial copy" if forward >= backward and len(probe.tokens) < 0.8 * len(item.tokens)
                   else "contains the match" if backward > forward else "copy"}
            rank = (-score, row["item"], row["match"], row["shape"])
            pair = frozenset((row["item"], row["match"]))
            if pair not in pairs or rank < pairs[pair][0]:
                pairs[pair] = (rank, probe, row)
        best = {}
        for _, probe, row in pairs.values():
            best.setdefault(id(probe), (probe, []))[1].append(row)
        for probe, rows in sorted(best.values(), key=lambda g: (g[0].path, g[0].start, g[0].kind, g[0].name)):
            rows.sort(key=lambda r: (-r["score"], r["match"], r["shape"]))
            report["copies"].extend(rows[:MAX_LISTED])

    # Other callers of edited helpers.
    for before, after in edited:
        if after.kind not in {"fn", "def", "function"} or (after.entry and short(after.name) == "main"):
            continue
        name, lang = short(after.name), language(after.path)
        hits = [h for h in calls_of(after) if h[0] != after.path or h[1] not in touched.get(h[0], ())]
        if hits:
            report["callers"].append({"item": after.label(), "count": len(hits),
                                      "ambiguous": len(definitions.get((lang, name), [])) > 1,
                                      "sites": [f"{p}:{n}" for p, n in hits[:MAX_LISTED]]})

    # New definitions nothing calls.
    for item in added:
        if item.kind not in {"fn", "def", "function"} or item.entry:
            continue
        name, lang = short(item.name), language(item.path)
        hits = calls_of(item)
        sharing = definitions[lang, name]
        if not hits:
            report["uncalled"].append({"item": item.label()})
        elif len(sharing) > 1 and (not any(p == item.path for p, _ in hits)
                                   or any(other.path == item.path and other is not item for other in sharing)):
            report["manual"].append({"path": item.path, "reason": f"line {item.start} {item.kind} {item.name}: "
                                     f"callers matched by name only and {len(sharing)} definitions share it"})

    # Helpers that lost their last caller, under the name the removed call used:
    # a renamed helper is found by its old one.
    renamed = {}
    for record in report["paths"]:
        for verb, item in record["items"]:
            if verb in MOVES:
                renamed.setdefault((language(item.origin.path), short(item.origin.name)), []).append(item)
    for (lang, word), uses in sorted(removed_words.items()):
        seen = set()
        # A moved item first: only that copy knows the file it left.
        for item in renamed.get((lang, word), []) + definitions.get((lang, word), []):
            if item.kind not in {"fn", "def", "function"} or item.entry or (item.path, item.start) in seen:
                continue
            seen.add((item.path, item.start))
            home = item.origin.path if item.origin is not None and short(item.origin.name) == word else item.path
            paths = {path for path, qualified, local in uses if path == home or qualified or not local}
            if paths and not calls_of(item) and not any(item is a for a in added):
                report["lost_callers"].append({"item": item.label(), "last_seen": sorted(paths)})

    # Comments and documents that name a changed item.
    named = [(i, "removed") for i in removed] + [(pair[1], "edited") for pair in edited]
    named += [(i, verb) for record in report["paths"] for verb, i in record["items"] if verb in MOVES]
    for item, verb in named:
        if item.kind in {"imports", "section", "docstring", "main-block", "impl", "impl-for"}:
            continue
        name, lang = short(item.name), language(item.path)
        look = short(item.origin.name) if item.origin is not None else name
        if not IDENTIFIER_LIKE.search(look) or len(definitions.get((lang, look), [])) > 3:
            continue
        hits = []
        for path, parsed in trees:
            if language(path) not in {lang, "md"}:
                continue
            for line in parsed.comment_words.get(look, []):
                if line not in touched.get(path, ()):
                    hits.append(f"{path}:{line}")
        if not hits:
            continue
        row = {"item": item.label(), "change": verb, "name": look, "sites": hits[:MAX_LISTED], "count": len(hits)}
        stale = verb == "removed" and not definitions.get((lang, look)) or look != name
        report["stale_references" if stale else "references"].append(row)
    report["paths"] = [{"path": r["path"], "status": r["status"],
                        "items": [{"change": verb, "kind": it.kind, "name": it.name,
                                   "lines": f"{it.start}-{it.end}", "note": it.note}
                                  for verb, it in sorted(r["items"], key=lambda v: (v[1].start, v[0]))]}
                       for r in report["paths"]]
    return report


def language(path):
    return path.rsplit(".", 1)[-1] if path.endswith((".rs", ".py", ".sh", ".md")) else ""


def short(name):
    return name.rsplit("::", 1)[-1].rsplit(".", 1)[-1]


FINDINGS = ("copies", "uncalled", "lost_callers", "stale_references", "manual")


SUMMARY_LIMIT = 128 * 1024
CHECKLIST = """## Reviewer checklist

- [ ] Did we inspect what the report missed or could not resolve?
- [ ] Does each item belong with the rule or invariant it maintains?
- [ ] Did we record searches for helpers, tests, types and implementations, and any gaps?
- [ ] Can an existing helper keep the checks without widening access unnecessarily?
- [ ] Are copies and departures explained, with licence history and permission checked?
- [ ] Do new names match existing ones and describe what callers get?
- [ ] Do the chosen functions fit their callers, including errors, overflow, cancellation and durability?
- [ ] Does the change preserve local fault handling, locking, transaction order and test layout?
- [ ] Are comments, examples and guarantees still true, including outside the diff?
- [ ] Do changed commands have safe defaults, clear refusals, consent and before-and-after examples?
- [ ] Did behaviour tests fail before and pass after, and are missing checks reported?
- [ ] Could a changed check claim success without examining the right evidence?
"""


def outcome(report):
    """Return the advisory exit status for a completed comparison."""
    return int(bool(report["gaps"]) or any(report[key] for key in FINDINGS))


def inventory_rows(report):
    """Yield changed paths and items, followed by possible callers and references."""
    for record in report["paths"]:
        yield f"  {record['status']} {record['path']}"
        for item in record["items"]:
            note = f" ({item['note']})" if item["note"] else ""
            yield f"      {item['change']} {item['kind']} {item['name']} [{item['lines']}]{note}"
    if report["callers"]:
        yield "Possible callers of edited helpers"
        for row in report["callers"]:
            qualifier = " (name shared)" if row["ambiguous"] else ""
            sites = ", ".join(row["sites"])
            yield f"  {row['item']}: {row['count']} name match{'es' if row['count'] != 1 else ''}{qualifier}: {sites}"
    if report["references"]:
        yield "Comments and documents naming a changed item"
        for row in report["references"]:
            yield f"  {row['item']} ({row['change']}): {row['count']} sites: " + ", ".join(row["sites"])


def render(report, out, seconds, *, summary=False):
    """Write the comparison, keeping review evidence ahead of the item inventory."""
    base, target = report["base"], report["target"]
    count = sum(len(report[key]) for key in FINDINGS)
    findings = f"{count} finding{'s' if count != 1 else ''}"
    if report["gaps"]:
        status = f"Incomplete ({findings})."
    elif count:
        status = f"Complete with {findings}."
    else:
        status = "Complete without findings."
    prefix = f"{status}\n\nCompared {base} with {target} in {seconds:.2f} seconds.\n\n"
    unchanged = report["unchanged_gaps"]
    coverage = f"Unchanged files the parser could not read: {len(unchanged)}\n"
    title = f"Inventory: {len(report['paths'])} changed paths"
    opening = f"<details>\n<summary>{title}</summary>\n\n" if summary else f"{title}\n"
    closing = "\n</details>\n" if summary else ""
    advice = ("From a clean checkout of the pull request branch, run `python3 -I scripts/check-consistency.py` "
              "at the repository root. It uses the checker in your checkout and compares your branch with its "
              "merge base with `origin/main`.\n\n")
    shortened = "Review evidence shortened. "
    inventory_shortened = "Inventory shortened. "
    remaining = None

    def section(title, rows):
        """Keep complete rows in priority order and report whether any were omitted."""
        nonlocal remaining
        chunks = []
        for row in rows:
            # Repository data stays inside one physical line of an indented
            # code block in the summary, even if a field contains line breaks.
            line = ("    " if summary else "") + printable(row) + "\n"
            size = len(line.encode("utf-8"))
            if not chunks:
                size += len(title.encode("utf-8")) + bool(title)
            if remaining is not None:
                if size > remaining:
                    return "".join(chunks), True
                remaining -= size
            if not chunks:
                chunks.append(title)
            chunks.append(line)
        return "".join(chunks), False

    def copy_line(row):
        """Show both ends of the match and the score supporting it."""
        return f"  [{row['strength']} {row['score']}] {row['item']}  ~  {row['match']} ({row['shape']})"

    def review_sections():
        """Supply fresh rows in the order reviewers need them."""
        return (
            ("Strong copy matches", (copy_line(row) for row in report["copies"] if row["strength"] == "strong")),
            ("Helpers that lost their last caller", (
                f"  {row['item']} (last call removed in {', '.join(row['last_seen'])})" for row in report["lost_callers"])),
            ("Comments and documents naming a removed or renamed item", (
                f"  {row['item']} ({row['change']}, {row['name']}): {row['count']} sites: " + ", ".join(row["sites"])
                for row in report["stale_references"])),
            ("Possible copy matches", (copy_line(row) for row in report["copies"] if row["strength"] != "strong")),
            ("New definitions with no apparent callers", (f"  {row['item']}" for row in report["uncalled"])),
            ("Other changes needing manual review", (f"  {row['path']}: {row['reason']}" for row in report["manual"])),
            ("Changed paths without parser coverage", (f"  {row['path']}: {row['reason']}" for row in report["gaps"])),
        )

    before_inventory = (coverage + "\n" if summary and unchanged else "") + CHECKLIST + "\n"
    fixed_size = len((prefix + before_inventory + opening + closing).encode("utf-8"))
    notice_size = len((shortened + inventory_shortened + advice).encode("utf-8"))
    # Budget for notices only after the first pass has omitted a row.
    for reserved in (0, notice_size):
        remaining = SUMMARY_LIMIT - fixed_size - reserved if summary else None
        evidence = []
        clipped = False
        for heading, rows in review_sections():
            # Reserve the blank line that ends each block, including the last one.
            heading = f"### {heading}\n\n" if summary else f"{heading}\n"
            block, clipped = section(heading, rows)
            if block:
                evidence.append(block + "\n")
            if clipped:
                break
        inventory, clipped_inventory = ("", True) if clipped else section("", inventory_rows(report))
        if not clipped_inventory:
            break

    out.write(prefix)
    out.writelines(evidence)
    out.write(before_inventory)
    if clipped or clipped_inventory:
        out.write((shortened if clipped else "") + (inventory_shortened if clipped_inventory else "") + advice)
    out.write(opening)
    out.write(inventory)
    out.write(closing)
    if not summary and unchanged:
        out.write("\n" + coverage)
        out.writelines(f"  {printable(path)}\n" for path in unchanged)


def top_level(cwd):
    """The work tree's top directory, so that paths are whole even where the
    repository sets diff.relative; a bare repository stays where it is."""
    try:
        return git("rev-parse", "--show-toplevel", cwd=cwd).stdout.decode().strip()
    except ValueError:
        return cwd


def main(argv=None):
    """Run the advisory report, reserving status 2 for missing evidence or a failed report."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog=__doc__.split("\n\n", 1)[1])
    parser.add_argument("--base", help="base revision (default: merge base of --head or HEAD with origin/main)")
    parser.add_argument("--head", help="compare with this commit instead of the working copy")
    parser.add_argument("--summary", action="store_true", help="write the bounded GitHub job summary")
    parser.add_argument("-C", dest="cwd", default=".", help="repository directory")
    args = parser.parse_args(argv)
    start = time.monotonic()
    base = target = None
    # The shared runner starts from this process's environment.
    saved = {key: os.environ[key] for key in set(os.environ).difference(git_environment())}
    try:
        for key in saved:
            del os.environ[key]
        cwd = top_level(args.cwd)
        head = resolve(args.head, cwd) if args.head is not None else "HEAD"
        if args.base is not None:
            base = resolve(args.base, cwd)
        else:
            base = git("merge-base", head, resolve("origin/main", cwd), cwd=cwd).stdout.decode().strip()
        target = head if args.head is not None else worktree_tree(cwd)
        result = report(base, target, cwd)
        out = io.StringIO()
        render(result, out, time.monotonic() - start, summary=args.summary)
        sys.stdout.write(out.getvalue())
        return outcome(result)
    except Exception as error:
        reason = printable(f"could not obtain evidence: {type(error).__name__}: {error}")
        pair = f"Selected {base} and {target}." if base and target else "No comparison was verified."
        sys.stderr.write(f"DID NOT FINISH: {reason}\n\n{pair} Elapsed {time.monotonic() - start:.2f} seconds.\n")
        return 2
    finally:
        os.environ.update(saved)


def printable(text):
    """Escape backslashes, control characters and non-UTF-8 bytes in a report field."""
    escaped = []
    for char in text:
        if char == "\\":
            escaped.append(r"\\")
        elif char.isprintable() or "\udc80" <= char <= "\udcff":
            escaped.append(char)
        elif "\x80" <= char <= "\xff":
            # Keep Unicode characters distinct from invalid path bytes.
            escaped.append(f"\\u{ord(char):04x}")
        else:
            escaped.append(ascii(char)[1:-1])
    return "".join(escaped).encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


if __name__ == "__main__":
    sys.exit(main())
