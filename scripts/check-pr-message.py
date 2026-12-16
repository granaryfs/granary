#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Check a PR draft, prepare a squash proof, or verify a landed commit."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unicodedata


SIGNOFF = "signed-off-by"
AI_TRAILERS = {"assisted-by": "Assisted-by", "ai-reviewed-by": "AI-Reviewed-by"}
METADATA_TRAILERS = {"class", SIGNOFF, *AI_TRAILERS}
IDENTITY = re.compile(r"[^<>\s][^<>]*[ \t]<[^\s<>@]+@[^\s<>@]+>")
MESSAGE_EXAMPLE = re.compile(
    r"""
      (?P<comment> <!-- .*? --> | ^[ ]{0,3} <!-- .*? \Z )
    | ^[ ]{0,3} (?P<backticks>`{3,}) [^`\n]* \n .*? (?: ^[ ]{0,3}(?P=backticks)`*[ \t]*$ | \Z )
    | ^[ ]{0,3} (?P<tildes>~{3,}) [^\n]* \n .*? (?: ^[ ]{0,3}(?P=tildes)~*[ \t]*$ | \Z )
    """,
    re.MULTILINE | re.DOTALL | re.VERBOSE,
)
TRAILER_LINE = re.compile(r"[a-zA-Z0-9-]+[ \t]*:.*")
CLASS_LINE = re.compile(r"Class: [EIPSR]")
TASK_LINE = re.compile(r"Task: [A-Za-z0-9#./-][A-Za-z0-9 #./-]*")
FILLERS = frozenset("\u115f\u1160\u3164\uffa0")
OID = re.compile(r"[0-9a-f]{40}")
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


def mask_examples(message, *, comments_only=False):
    # Keep source line and paragraph boundaries. When ignoring only comments,
    # leave fenced Markdown intact so an apparent comment in code stays literal.
    def replace(match):
        if comments_only and match["comment"] is None:
            return match[0]
        return re.sub(r"[^ \t\n]", " " if comments_only else "\0", match[0])

    return MESSAGE_EXAMPLE.sub(replace, message)


def check_description(body):
    if not isinstance(body, str) or not mask_examples(body, comments_only=True).strip():
        raise ValueError("description is empty")
    if "\0" in body:
        raise ValueError("description contains a NUL")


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
    if (not CLASS_LINE.fullmatch(f"Class: {trailers[class_at][1]}")
            or not trailers[assisted_at][1].strip()):
        raise ValueError(missing)
    if (not CLASS_LINE.fullmatch(block[class_at])
            or not block[assisted_at].startswith("Assisted-by: ")):
        raise ValueError(f"{label}: Class and Assisted-by must use their literal format")
    if class_at > 1 or any(not TASK_LINE.fullmatch(line) or line.endswith(" ")
                           for line in block[:class_at]):
        raise ValueError(f"{label}: at most one literal Task may precede Class")
    return class_at


def metadata_line(line):
    return TRAILER_LINE.fullmatch(line) and trailer_parts(line)[0] in METADATA_TRAILERS


def check_layout(body, *, final=False):
    prose, block = terminal_paragraph(body)
    masked = mask_examples(body)
    _, visible_block = terminal_paragraph(masked)
    if (block != visible_block or not any(metadata_line(line) for line in block)
            or not all(TRAILER_LINE.fullmatch(line) for line in block)):
        prose, block = body.split("\n"), []

    preceding = masked.split("\n")[:len(prose)]
    if any(metadata_line(line) for line in preceding):
        raise ValueError("keep the trailers together at the end, after a blank line")
    words = len("\n".join(preceding).replace("\0", " ").split())
    if not words:
        raise ValueError("explain what changed before the trailer block")

    trailers = [trailer_parts(line) for line in block]
    keys = [key for key, _ in trailers]
    if final or ("class" in keys and "assisted-by" in keys):
        label = "final trailer block" if final else "trailer block"
        class_at = complete_trailer_block(block, trailers, label)
        _, assistance = trailers[class_at + 1]
        # Draft and squash checks have source text. The ready check also
        # compares the rendered trailers with the source.
        if not visible_assistance(html.unescape(assistance)):
            raise ValueError("Assisted-by needs a visible value")
    if SIGNOFF in keys and "ai-reviewed-by" in keys[keys.index(SIGNOFF) + 1:]:
        raise ValueError("AI-Reviewed-by must precede human sign-offs")
    if final and words > 500:
        print(f"warning: squash body is {words} words, consider shortening it", file=sys.stderr)
    return block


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


def check_draft(event_path):
    event = json.loads(read_utf8(event_path))
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not isinstance(pr, dict):
        raise ValueError("event has no pull request object")
    title, body = pr.get("title"), pr.get("body")
    check_title(title)
    check_description(body)
    block = check_layout(body.replace("\r\n", "\n"))
    if block:
        check_trailers(f"{title}\n\n" + "\n".join(block))


def terminal_paragraph(message):
    lines = message.split("\n")
    end = len(lines)
    while end and not lines[end - 1].strip(" \t"):
        end -= 1
    start = end
    while start and lines[start - 1].strip(" \t"):
        start -= 1
    return lines[:start], lines[start:end]


def raw_signoffs(message, *, check_ai=True):
    parsed = check_trailers(message, check_ai=check_ai)
    # Git can parse trailer-shaped text inside comments and fenced examples.
    # Mask those characters without changing line and paragraph boundaries.
    _, block = terminal_paragraph(mask_examples(message))
    for line in block:
        key, value = trailer_parts(line)
        if key == SIGNOFF and "\0" not in line and value in parsed:
            yield line


def check_squash_message(message, required_lines):
    if "\r" in message:
        raise ValueError("squash message must use LF line endings")
    title, separator, body = message.partition("\n\n")
    check_title(title)
    if not separator:
        raise ValueError("separate the squash subject and description with a blank line")
    check_description(body)
    present = set(raw_signoffs(message))
    for line in required_lines:
        if not line:
            continue
        key, value = trailer_parts(line)
        if key != SIGNOFF or not IDENTITY.fullmatch(value):
            raise ValueError("malformed required sign-off")
        if line not in present:
            raise ValueError("missing required sign-off in the final trailer block")
    check_layout(body, final=True)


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
            if not trailer_parts(line)[1].lower().endswith("[bot]@users.noreply.github.com>")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="mode", required=True)
    draft = subcommands.add_parser("draft")
    draft.add_argument("event", type=Path, help="pull request event JSON")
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
