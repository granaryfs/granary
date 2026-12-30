#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check a PR draft, merge queue commit, squash proof, or landed commit."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import html
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unicodedata

try:
    import cmarkgfm
    from cmarkgfm.cmark import Options
except ImportError:
    cmarkgfm = None
    Options = None


SIGNOFF = "signed-off-by"
AI_TRAILERS = {"assisted-by": "Assisted-by", "ai-reviewed-by": "AI-Reviewed-by"}
METADATA_TRAILERS = {"class", SIGNOFF, *AI_TRAILERS}
IDENTITY = re.compile(r"[^<>\s][^<>]*[ \t]<[^\s<>@]+@[^\s<>@]+>")
SPAN = re.compile(r"([1-9][0-9]{0,8}):([1-9][0-9]{0,8})-([1-9][0-9]{0,8}):([0-9]{1,9})")
VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
TRAILER_LINE = re.compile(r"[a-zA-Z0-9-]+[ \t]*:.*")
CLASS_CODE = r"[EIPSR]"
CLASS_LINE = re.compile(rf"Class: ({CLASS_CODE})")
CLASS_LABEL = re.compile(rf"class:({CLASS_CODE})")
TASK_LINE = re.compile(r"Task: [A-Za-z0-9#./-][A-Za-z0-9 #./-]*")
FILLERS = frozenset("\u115f\u1160\u3164\uffa0")
OID = re.compile(r"[0-9a-f]{40}")
QUEUE_REF = re.compile(r"refs/heads/gh-readonly-queue/main/pr-([1-9][0-9]*)-([0-9a-f]{40})")
QUEUE_BODY_BYTES = 128 * 1024
APPROVAL_FIELDS = {"base", "head", "tested_merge", "tree", "author", "message_sha256"}


@dataclass(frozen=True)
class Commit:
    tree: str
    parents: tuple[str, ...]
    author: str
    message: bytes


def read_utf8(path):
    return path.read_bytes().decode("utf-8")


def check_title(title):
    if not isinstance(title, str) or not title.strip():
        raise ValueError("title is empty")
    if title.splitlines() != [title] or any(ord(char) < 32 or ord(char) == 127 for char in title):
        raise ValueError("title must be one line without control characters")
    if len(title) > 72:
        print(f"warning: squash subject is {len(title)} characters, aim for 72 or fewer", file=sys.stderr)


@dataclass
class Block:
    tag: str
    span: tuple[int, int, int, int] | None
    text: list[str]
    omitted_html: bool = False


class RootBlocks(HTMLParser):
    """Collect positioned root blocks from the renderer with raw HTML disabled."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.blocks = []
        self.last = None

    def handle_starttag(self, tag, attrs):
        if not self.stack:
            positions = [value for key, value in attrs if key == "data-sourcepos"]
            match = SPAN.fullmatch(positions[0]) if len(positions) == 1 and positions[0] else None
            self.last = Block(tag, tuple(map(int, match.groups())) if match else None, [])
            self.blocks.append(self.last)
        if tag not in VOID:
            if len(self.stack) >= 256:
                raise ValueError("local renderer nesting exceeds limit")
            self.stack.append(tag)
        elif tag == "br":
            self.handle_data("\n")

    def handle_startendtag(self, tag, attrs):
        if tag not in VOID:
            raise ValueError("local renderer used an ambiguous self-closing element")
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if not self.stack or self.stack.pop() != tag:
            raise ValueError("local renderer has mismatched HTML")

    def handle_data(self, data):
        if self.stack:
            if "pre" not in self.stack:
                self.last.text.append(data)
        elif data.strip(" \t\n\r\f"):
            self.last = None

    def handle_comment(self, _data):
        if self.stack:
            self.last.omitted_html = True
        else:
            self.last = None

    def handle_decl(self, _decl):
        raise ValueError("local renderer has an unexpected declaration")

    unknown_decl = handle_decl
    handle_pi = handle_decl


def render_gfm(body):
    """Render GFM with source positions and raw HTML disabled."""
    if cmarkgfm is None:
        raise ValueError("required cmarkgfm dependency is unavailable. "
                         "Install scripts/ready-pr-metadata-requirements.txt with pip --require-hashes")
    try:
        return cmarkgfm.github_flavored_markdown_to_html(
            body, options=Options.CMARK_OPT_SOURCEPOS | Options.CMARK_OPT_HARDBREAKS)
    except Exception as exc:
        raise ValueError("local GFM conversion failed") from exc


def gfm_blocks(rendered):
    roots = RootBlocks()
    roots.feed(rendered)
    roots.close()
    if roots.stack:
        raise ValueError("local GFM HTML has an unclosed element")
    return roots


def check_description(body):
    if not isinstance(body, str) or not body.strip():
        raise ValueError("description is empty")
    if "\0" in body:
        raise ValueError("description contains a NUL")


def normalize_body_line_endings(body):
    body = body.replace("\r\n", "\n")
    if "\r" in body:
        raise ValueError("body contains a lone carriage return")
    return body


def trailer_parts(line):
    key, separator, value = line.partition(":")
    return (key.rstrip(" \t").lower(), value.strip(" \t")) if separator else ("", "")


def visible_assistance(value):
    return any(
        unicodedata.category(char)[0] in "LN" and char not in FILLERS
        for char in value
    )


def complete_trailer_block(block, trailers, label):
    """Validate the common literal trailer grammar and return Class's index."""
    keys = [key for key, _ in trailers]
    missing = f"{label} needs one valid Class and one Assisted-by"
    if keys.count("class") != 1 or keys.count("assisted-by") != 1:
        raise ValueError(missing)
    class_at, assisted_at = keys.index("class"), keys.index("assisted-by")
    if assisted_at != class_at + 1:
        raise ValueError("Class must immediately precede Assisted-by")
    literal_class = CLASS_LINE.fullmatch(block[class_at])
    if (not trailers[assisted_at][1].strip()
            or (literal_class is None and not CLASS_LINE.fullmatch(f"Class: {trailers[class_at][1]}"))):
        raise ValueError(missing)
    if literal_class is None or not block[assisted_at].startswith("Assisted-by: "):
        raise ValueError(f"{label}: Class and Assisted-by must use their literal format")
    if class_at > 1 or any(not TASK_LINE.fullmatch(line) or line.endswith(" ")
                           for line in block[:class_at]):
        raise ValueError(f"{label}: at most one literal Task may precede Class")
    return class_at


def metadata_line(line):
    return TRAILER_LINE.fullmatch(line) and trailer_parts(line)[0] in METADATA_TRAILERS


def metadata_keys(lines):
    return {trailer_parts(line)[0] for line in lines if metadata_line(line)}


def gfm_terminal_block(body, last):
    if last is None or last.tag != "p" or last.span is None:
        return []
    start, column, end, _ = last.span
    lines = body.split("\n")
    # The source block must have a blank separator and be last in the source.
    if (column != 1 or not start <= end <= len(lines)
            or (start > 1 and lines[start - 2].strip(" \t"))
            or any(line.strip(" \t") for line in lines[end:])):
        return []
    block = lines[start - 1:end]
    if last.omitted_html:
        # Require literal declarations to survive omission of inline HTML.
        if (any("<!--" in line for line in block)
                or metadata_keys(block) - metadata_keys("".join(last.text).split("\n"))):
            return []
    return block


def check_credit_values(block):
    """Check the source values of Class and AI credit trailers."""
    for line in block:
        key = trailer_parts(line)[0]
        if key == "class" or key in AI_TRAILERS:
            value = line.partition(":")[2]
            if (not re.fullmatch(r"[ -~]+", value) or not re.search(r"[A-Za-z0-9]", value)
                    or re.search(r"[<>\[\]`\\*~]|&(?! )", value)):
                label = AI_TRAILERS.get(key, "Class")
                raise ValueError(f"{label} must contain printable ASCII and a letter or digit, "
                                 "with no angle brackets, square brackets, backticks, backslashes, "
                                 "asterisks or tildes and a space after each ampersand")


def check_layout(body, *, final=False, roots=None, plain_credits=False):
    """Check the rendered body layout and return the terminal source trailers and class."""
    if roots is None:
        roots = gfm_blocks(render_gfm(body))
    if not roots.blocks:
        raise ValueError("description is empty")
    block = gfm_terminal_block(body, roots.last)
    if not any(metadata_line(line) for line in block) or not all(TRAILER_LINE.fullmatch(line) for line in block):
        block = []

    lines = body.split("\n")
    preceding = roots.blocks[:-1] if block else roots.blocks
    words = 0
    for root in preceding:
        rendered = "".join(root.text)
        words += len(rendered.split())
        if root.span is not None:
            start, _, end, _ = root.span
            if metadata_keys(lines[start - 1:end]) & metadata_keys(rendered.split("\n")):
                raise ValueError("keep the trailers together at the end, after a blank line")
    if not words:
        raise ValueError("explain what changed before the trailer block")

    trailers = [trailer_parts(line) for line in block]
    keys = [key for key, _ in trailers]
    class_code = None
    if final or ("class" in keys and "assisted-by" in keys):
        label = "final trailer block" if final else "trailer block"
        class_at = complete_trailer_block(block, trailers, label)
        _, class_code = trailers[class_at]
        _, assistance = trailers[class_at + 1]
        if not plain_credits and not visible_assistance(html.unescape(assistance)):
            raise ValueError("Assisted-by needs a visible value")
    elif "class" in keys:
        match = CLASS_LINE.fullmatch(block[keys.index("class")])
        if keys.count("class") != 1 or match is None:
            raise ValueError("use one Class: trailer in literal format (Class: S, P, I, E or R)")
        class_code = match[1]
    if plain_credits:
        check_credit_values(block)
    if SIGNOFF in keys and "ai-reviewed-by" in keys[keys.index(SIGNOFF) + 1:]:
        raise ValueError("AI-Reviewed-by must precede human sign-offs")
    if final and words > 500:
        print(f"warning: squash body is {words} words, consider shortening it", file=sys.stderr)
    return block, class_code


def check_trailers(message, *, check_ai=True):
    # Git defines the terminal trailer block. Its parser also distinguishes
    # a separate sign-off from one folded into a different trailer's value.
    result = subprocess.run(
        ["git", "-c", "trailer.separators=:", "interpret-trailers", "--parse", "--no-divider"],
        input=message, text=True, encoding="utf-8", capture_output=True, check=True,
    )
    signoffs = set()
    for line in result.stdout.split("\n"):
        key, value = trailer_parts(line)
        if key == SIGNOFF:
            if not IDENTITY.fullmatch(value):
                raise ValueError("malformed Signed-off-by trailer")
            signoffs.add(value)
        if check_ai and key in AI_TRAILERS and not value.strip():
            raise ValueError(f"{AI_TRAILERS[key]} is empty")
    return signoffs


def check_class_label(pr, class_code):
    labels = pr.get("labels")
    if not isinstance(labels, list) or any(
        not isinstance(label, dict) or not isinstance(label.get("name"), str)
        or not label["name"] for label in labels
    ):
        raise ValueError("event has no valid pull request labels")

    class_labels = [label["name"] for label in labels if label["name"].casefold().startswith("class:")]
    if len(class_labels) > 1:
        raise ValueError("use at most one class label")
    label = class_labels[0] if class_labels else None
    label_match = CLASS_LABEL.fullmatch(label) if label is not None else None
    if label is not None and label_match is None:
        raise ValueError("use one of class:S, class:P, class:I, class:E, class:R")

    if class_code is None:
        if label_match and pr.get("draft") is not True:
            raise ValueError(f"label {label} requires a Class: {label_match[1]} trailer")
        return
    expected = f"class:{class_code}"
    if label != expected:
        actual = f"found {label!r}" if label is not None else "but no class label is set"
        raise ValueError(f"Class: {class_code} requires label {expected}, {actual}")


def check_draft(event_path):
    event = json.loads(read_utf8(event_path))
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not isinstance(pr, dict):
        raise ValueError("event has no pull request object")
    check_pr_message(pr)


def check_pr_message(pr):
    """Check a PR's title, description, credits and class label."""
    title, body = pr.get("title"), pr.get("body")
    check_title(title)
    check_description(body)
    block, class_code = check_layout(normalize_body_line_endings(body), plain_credits=pr.get("draft") is False)
    if block:
        check_trailers(f"{title}\n\n" + "\n".join(block))
    check_class_label(pr, class_code)


def raw_signoffs(message, body=None, roots=None, *, check_ai=True):
    parsed = check_trailers(message, check_ai=check_ai)
    if not parsed:
        return
    if body is None:
        body = message
    if roots is None:
        roots = gfm_blocks(render_gfm(body))
    for line in gfm_terminal_block(body, roots.last):
        key, value = trailer_parts(line)
        if key == SIGNOFF and value in parsed:
            yield line


def is_human_signoff(line):
    """Return True when a Signed-off-by trailer line names a visible non-bot signer."""
    value = trailer_parts(line)[1]
    name, _, _ = value.partition("<")
    return not value.lower().endswith("[bot]@users.noreply.github.com>") and visible_assistance(name)


def check_squash_message(message, required_lines, *, plain_credits=False):
    """Validate a final squash message and return its terminal Signed-off-by lines."""
    if "\r" in message:
        raise ValueError("squash message must use LF line endings")
    title, separator, body = message.partition("\n\n")
    check_title(title)
    if not separator:
        raise ValueError("separate the squash subject and description with a blank line")
    check_description(body)
    roots = gfm_blocks(render_gfm(body))
    present = set(raw_signoffs(message, body, roots))
    for line in required_lines:
        if not line:
            continue
        key, value = trailer_parts(line)
        if key != SIGNOFF or not IDENTITY.fullmatch(value):
            raise ValueError("malformed required sign-off")
        if line not in present:
            raise ValueError("missing required sign-off in the final trailer block")
    check_layout(body, final=True, roots=roots, plain_credits=plain_credits)
    return present


def check_squash(message_path, signoffs_path):
    check_squash_message(read_utf8(message_path), read_utf8(signoffs_path).split("\n"))


def git(*args):
    # Proofs describe real objects. Read them without local replacements,
    # grafts, or an implicit fetch from a promisor remote.
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], stderr=subprocess.PIPE,
        env=dict(os.environ, GIT_GRAFT_FILE=os.devnull, GIT_NO_LAZY_FETCH="1"),
    )


def require_oid(oid):
    if not isinstance(oid, str) or not OID.fullmatch(oid):
        raise ValueError("expected a full commit SHA or tree ID")


def read_commit(oid):
    require_oid(oid)
    if git("cat-file", "-t", oid) != b"commit\n":
        raise ValueError("object is not a commit")
    headers, separator, message = git("cat-file", "commit", oid).partition(b"\n\n")
    lines = headers.split(b"\n")
    trees = [line[5:].decode("ascii") for line in lines if line.startswith(b"tree ")]
    authors = [line[7:] for line in lines if line.startswith(b"author ")]
    if not separator or len(trees) != 1 or len(authors) != 1:
        raise ValueError("could not read the commit headers")
    require_oid(trees[0])
    parents = tuple(line[7:].decode("ascii") for line in lines if line.startswith(b"parent "))
    author, timestamp, timezone = authors[0].rsplit(b" ", 2)
    if not timestamp.lstrip(b"-").isdigit() or not re.fullmatch(rb"[+-][0-9]{4}", timezone):
        raise ValueError("could not read the commit author")
    return Commit(trees[0], parents, author.decode("utf-8"), message)


def contribution_signoffs(base, head):
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("contribution sign-offs require complete Git history")
    commits = git("rev-list", "--reverse", f"{base}..{head}").decode("ascii").splitlines()
    if not commits:
        raise ValueError("no contribution commits between base and head")
    required = set()
    for oid in commits:
        message = read_commit(oid).message.decode("utf-8")
        signed = [
            line for line in raw_signoffs(message, check_ai=False)
            if is_human_signoff(line)
        ]
        if not signed:
            raise ValueError(f"commit {oid} has no human sign-off")
        required.update(signed)
    return required


def prepare_squash(message_path, base, head, tested_merge, author):
    read_commit(base)
    read_commit(head)
    tested = read_commit(tested_merge)
    if tested.parents != (base, head):
        raise ValueError("tested merge parents differ from base and head")
    if not IDENTITY.fullmatch(author):
        raise ValueError("expected the approved author as Name <email>")
    message = message_path.read_bytes()
    check_squash_message(message.decode("utf-8"), contribution_signoffs(base, head))
    return {
        "base": base, "head": head, "tested_merge": tested_merge, "tree": tested.tree,
        "author": author, "message_sha256": sha256(message).hexdigest(),
    }


def verify_landed(approval_path, landed_oid):
    approval = json.loads(read_utf8(approval_path))
    if not isinstance(approval, dict) or set(approval) != APPROVAL_FIELDS:
        raise ValueError("approval has unexpected fields")
    for key in ("base", "head", "tested_merge", "tree"):
        require_oid(approval[key])
    if not isinstance(approval["author"], str) or not IDENTITY.fullmatch(approval["author"]):
        raise ValueError("approval has an invalid author")
    digest = approval["message_sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("approval has an invalid message digest")
    landed = read_commit(landed_oid)
    if landed.parents != (approval["base"],):
        raise ValueError("landed commit has a different base or is not a squash")
    if landed.tree != approval["tree"]:
        raise ValueError("landed tree differs from approval")
    if landed.author != approval["author"]:
        raise ValueError("landed author differs from approval")
    if sha256(landed.message).hexdigest() != digest:
        raise ValueError("landed message differs from approval")


def rejoin_queue_signoffs(body):
    """Undo the single blank line GitHub's merge queue inserts before terminal Signed-off-by lines."""
    has_newline = body.endswith("\n")
    lines = (body[:-1] if has_newline else body).split("\n")
    tail_start = len(lines)
    while tail_start > 0 and lines[tail_start - 1].strip(" \t"):
        tail_start -= 1
    tail = lines[tail_start:]
    if (not tail or tail_start < 2 or lines[tail_start - 1] != ""
            or not lines[tail_start - 2].strip(" \t")
            or any(not TRAILER_LINE.fullmatch(line) or trailer_parts(line)[0] != SIGNOFF for line in tail)):
        return body
    prev_start = tail_start - 1
    while prev_start > 0 and lines[prev_start - 1].strip(" \t"):
        prev_start -= 1
    prev = lines[prev_start:tail_start - 1]
    if (not prev or any(not TRAILER_LINE.fullmatch(line) for line in prev)
            or not any(metadata_line(line) for line in prev)
            or any(trailer_parts(line)[0] == SIGNOFF for line in prev)):
        return body
    return "\n".join(lines[:tail_start - 1] + tail) + ("\n" if has_newline else "")


def check_queue_commit(commit_oid, base_oid, ref):
    """Verify a merge queue commit's single base parent and final message."""
    require_oid(commit_oid)
    require_oid(base_oid)
    if commit_oid == base_oid:
        raise ValueError("queue commit matches its base")
    match = QUEUE_REF.fullmatch(ref)
    if match is None:
        raise ValueError("expected a main merge queue ref")
    number, ref_base = match.groups()
    if ref_base != base_oid:
        raise ValueError("merge queue ref base SHA differs from base")
    head = git("rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
    if head != commit_oid:
        raise ValueError("checkout HEAD differs from the queue commit")
    read_commit(base_oid)
    commit = read_commit(commit_oid)
    if commit.parents != (base_oid,):
        raise ValueError("queue commit must have only the merge group base as its parent")
    message = commit.message.decode("utf-8")
    if "\r" in message:
        raise ValueError("queue commit message must use LF line endings")
    trimmed = message[:-1] if message.endswith("\n") else message
    if not trimmed or not trimmed.rsplit("\n", 1)[-1].strip(" \t"):
        raise ValueError("queue commit message must not end with a blank line")
    title, separator, body = message.partition("\n\n")
    if not title.strip():
        raise ValueError("title is empty")
    if title.splitlines() != [title]:
        raise ValueError("title must be one line without control characters")
    suffix = f" (#{number})"
    if not title.endswith(suffix):
        raise ValueError(f"queue commit title must end with '{suffix}'")
    subject = title[:-len(suffix)]
    if not separator:
        raise ValueError("separate the squash subject and description with a blank line")
    if len(body.encode("utf-8")) > QUEUE_BODY_BYTES + 1:
        raise ValueError("body exceeds the byte limit")
    approved_body = rejoin_queue_signoffs(body)
    if len(approved_body.encode("utf-8")) > QUEUE_BODY_BYTES:
        raise ValueError("body exceeds the byte limit")
    present = check_squash_message(f"{subject}\n\n{approved_body}", (), plain_credits=True)
    if not any(is_human_signoff(line) for line in present):
        raise ValueError("queue commit has no human sign-off in the final trailer block")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Install scripts/ready-pr-metadata-requirements.txt with pip --require-hashes "
               "and run this command with the same Python.",
    )
    subcommands = parser.add_subparsers(dest="mode", required=True)
    draft = subcommands.add_parser("draft")
    draft.add_argument("event", type=Path, help="pull request event JSON")
    # A caller using a target branch's checker can require this capability.
    draft.add_argument(
        "--require-class-label-check", action="store_true", dest=argparse.SUPPRESS,
        help="require a checker that validates the pull request's class label",
    )
    squash = subcommands.add_parser("squash")
    squash.add_argument("message", type=Path, help="exact squash message")
    squash.add_argument(
        "--required-signoffs", type=Path, required=True,
        help="trusted list of the required sign-off lines, one per line",
    )
    prepare = subcommands.add_parser("prepare-squash", help="prepare a proof for a signed contribution")
    prepare.add_argument("message", type=Path, help="exact squash message")
    prepare.add_argument("--base", required=True, help="verified base commit SHA")
    prepare.add_argument("--head", required=True, help="verified PR head commit SHA")
    prepare.add_argument("--tested-merge", required=True, help="merge commit used by verified CI")
    prepare.add_argument("--author", required=True, help="approved Git author, Name <email>")
    landed = subcommands.add_parser("verify-landed")
    landed.add_argument("approval", type=Path, help="trusted, approved prepare-squash JSON")
    landed.add_argument("commit", help="landed squash commit SHA")
    queue = subcommands.add_parser("queue-commit", help="check a merge queue commit and its final message")
    queue.add_argument("commit", help="queue commit SHA")
    queue.add_argument("--base", required=True, help="merge group base commit SHA")
    queue.add_argument("--ref", required=True, help="merge queue ref")
    args = parser.parse_args()
    try:
        if args.mode == "draft":
            check_draft(args.event)
        elif args.mode == "squash":
            check_squash(args.message, args.required_signoffs)
        elif args.mode == "prepare-squash":
            print(json.dumps(prepare_squash(
                args.message, args.base, args.head, args.tested_merge, args.author,
            )))
            return 0
        elif args.mode == "queue-commit":
            check_queue_commit(args.commit, args.base, args.ref)
        else:
            verify_landed(args.approval, args.commit)
    except (OSError, UnicodeError, json.JSONDecodeError, subprocess.CalledProcessError):
        print("refused: could not read the input or required Git data", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"{args.mode} message checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
