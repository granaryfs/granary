#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Sync a catalog of flat YAML mappings with quoted string values."""

from http import HTTPStatus
import json
from pathlib import Path
import re
import subprocess
import sys


FIELD = re.compile(r"""([A-Za-z_][A-Za-z0-9_-]*): +("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')""")
LINE_END = re.compile(r"(?:[ \t]+#.*)?[ \t]*")
COLOR = re.compile(r"[0-9a-fA-F]{6}")


def read_fields(text, label, flow=False):
    while True:
        match = FIELD.match(text)
        if not match or match[1] in label:
            raise ValueError("expected distinct label fields with quoted string values")
        key, raw = match.groups()
        label[key] = json.loads(raw) if raw.startswith('"') else raw[1:-1].replace("''", "'")
        tail = text[match.end():]
        if not flow:
            break
        tail = tail.lstrip()
        if tail.startswith("}"):
            tail = tail[1:]
            break
        if not tail.startswith(","):
            raise ValueError("expected ',' or '}' after a label field")
        text = tail[1:].lstrip()
    if not LINE_END.fullmatch(tail):
        raise ValueError("unexpected text after a label field")


def load_catalog(path):
    labels = []
    block_label = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            if line.startswith("- "):
                label = {}
                labels.append(label)
                entry = line[2:]
                if entry.startswith("{"):
                    read_fields(entry[1:].lstrip(), label, flow=True)
                    block_label = None
                else:
                    read_fields(entry, label)
                    block_label = label
            elif line.startswith("  ") and block_label is not None:
                read_fields(line[2:], block_label)
            else:
                raise ValueError("expected a label mapping")
        except ValueError as exc:
            raise ValueError(f"{path}:{number}: {exc}") from exc
    if not labels:
        raise ValueError("expected a nonempty label catalog")

    names = set()
    for label in labels:
        if label.keys() != {"name", "color", "description"}:
            raise ValueError("each label must contain exactly name, color, and description")
        name, color, description = label["name"], label["color"], label["description"]
        if not name.strip() or not COLOR.fullmatch(color) or not description.strip():
            raise ValueError("each label needs a name, six-digit color, and description")
        for field, value in (("name", name), ("description", description)):
            if "\0" in value:
                raise ValueError(f"label {field} contains a NUL")
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(f"label {field} is not UTF-8 encodable") from exc
        key = name.casefold()
        if key in names:
            raise ValueError(f"duplicate label name: {name!r}")
        names.add(key)
    return labels


def existing_label_names():
    result = subprocess.run(
        ["gh", "api", "repos/{owner}/{repo}/labels?per_page=100", "--paginate", "--slurp"],
        check=False, capture_output=True, text=True, timeout=20,
    )
    if result.returncode:
        # Report only the status code and its standard phrase. gh can include
        # response text and local details in stderr.
        match = re.search(r"^gh: (?:HTTP ([45][0-9]{2})\b|[^\r\n]* \(HTTP ([45][0-9]{2})\))",
                          result.stderr[:4096], re.MULTILINE)
        detail = ""
        if match:
            code = int(match[1] or match[2])
            detail = f" (HTTP {code}"
            try:
                detail += f" {HTTPStatus(code).phrase}"
            except ValueError:
                pass
            detail += ")"
        raise ValueError(f"gh api exited with status {result.returncode}{detail}")
    pages = json.loads(result.stdout)
    if not isinstance(pages, list) or not pages or not all(isinstance(page, list) for page in pages):
        raise ValueError("expected pages of repository labels")
    names = {}
    for page in pages:
        for label in page:
            name = label.get("name") if isinstance(label, dict) else None
            if not isinstance(name, str) or not name.strip():
                raise ValueError("expected a repository label name")
            key = name.casefold()
            if key in names:
                raise ValueError(f"duplicate repository label name: {name!r}")
            names[key] = name
    return names


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python3 -I scripts/sync-labels.py LABELS_YAML")
    try:
        labels = load_catalog(Path(sys.argv[1]))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))

    try:
        existing_names = existing_label_names()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"could not read existing labels: {exc}")

    for label in labels:
        name = label["name"]
        existing = existing_names.get(name.casefold())
        if existing is not None and existing != name:
            sys.exit(f"rename repository label {existing!r} to {name!r} before syncing. "
                     "Pause landing and revalidate affected open PRs as described in "
                     "CONTRIBUTING.md#rename-a-repository-label")

    for label in labels:
        name = label["name"]
        # --force updates an existing label in place and preserves its attachments.
        try:
            subprocess.run(
                ["gh", "label", "create", "--force", "--color", label["color"],
                 "--description", label["description"], "--", name],
                check=True,
            )
        except (OSError, subprocess.CalledProcessError):
            sys.exit(f"could not sync label {name!r}")


if __name__ == "__main__":
    main()
