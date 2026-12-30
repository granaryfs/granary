# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Markdown and Git object fixtures shared by the message and landing test suites."""

import os
import subprocess

DEFAULT_AUTHOR = "Alice Example <alice@example.invalid>"


def gfm_container_summaries(summary):
    """Return GFM list-and-fence summaries that enclose a trailing paragraph."""
    return (
        f"{summary}\n2. Example\n\n   ~~~sh\necho example\n~~~",
        f"{summary}\n\n-\n  ~~~sh\n  make test\n    ~~~",
    )


def git(repo, *args, data=None, author=DEFAULT_AUTHOR):
    """Run Git in a fixture repository with fixed author and committer identity."""
    name, email = author.split(" <", 1)
    env = dict(os.environ, GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=email[:-1],
               GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")
    return subprocess.check_output(["git", *args], cwd=repo, env=env, input=data)


def create_tree(repo, contents, author=DEFAULT_AUTHOR):
    """Create a one-file Git tree object from text contents and return its OID."""
    blob = git(repo, "hash-object", "-w", "--stdin", data=contents.encode(), author=author).strip()
    return git(repo, "mktree", data=b"100644 blob " + blob + b"\tfile\n", author=author).decode("ascii").strip()


def create_commit(repo, tree, parents, message, author=DEFAULT_AUTHOR):
    """Create a Git commit object for tree and parents and return its OID."""
    args = ["commit-tree", tree]
    for parent in parents:
        args.extend(["-p", parent])
    if isinstance(message, str):
        message = message.encode("utf-8")
    return git(repo, *args, data=message, author=author).decode("ascii").strip()
