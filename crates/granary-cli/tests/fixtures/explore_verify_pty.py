# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""`gran explore --verify <root>` on a real terminal: one case per argv[2]."""

import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

BASE_ENV = {
    key: value
    for key, value in os.environ.items()
    if not key.startswith(("GRANARY_", "LC_"))
    and key not in ("NO_COLOR", "COLORTERM", "TERM", "LANG")
}

# The environment of a `gran` run on the terminal.
CHILD_ENV = {**BASE_ENV, "TERM": "xterm", "LANG": "C.UTF-8", "NO_COLOR": "1"}


def resize(fd, cols, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def spawn(args, cwd=None, stderr=None, term="xterm"):
    """Run args on a new pseudo-terminal, in `cwd`, with stderr on the write
    end of a pipe when one is given and TERM set to `term`. The child is the
    terminal's session leader in its foreground, so gran finds a terminal it
    may open; it exits 111 if the terminal modes were not restored."""
    pid, fd = pty.fork()
    if pid == 0:
        resize(0, 100, 24)
        original = termios.tcgetattr(0)
        result = subprocess.run(
            args, env={**CHILD_ENV, "TERM": term}, cwd=cwd, stderr=stderr
        )
        os._exit(result.returncode if termios.tcgetattr(0) == original else 111)
    return pid, fd


def read_until_exit(pid, fd):
    data = b""
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            # Drain what the child wrote before it exited.
            while select.select([fd], [], [], 0.05)[0]:
                try:
                    chunk = os.read(fd, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                data += chunk
            return os.waitstatus_to_exitcode(status), data
        if select.select([fd], [], [], 0.05)[0]:
            try:
                data += os.read(fd, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
    raise AssertionError(("did not exit", data[-1500:]))


def close_terminal(pid, fd):
    try:
        try:
            done, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return  # read_until_exit already reaped the child.
        if not done:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass  # The child exited before the signal arrived.
            os.waitpid(pid, 0)
    finally:
        os.close(fd)


def expect(fd, data, *needles):
    deadline = time.monotonic() + 8
    while True:
        frame, update, _ = snapshot(data)
        # The renderer can split a diagnostic at any column, depending on TMPDIR.
        text = re.sub(rb"\x1b\[(?:\d+;\d+H|K)", b"", frame)
        if update and all(needle in text for needle in needles):
            return frame
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise AssertionError((needles, data[-1500:]))
        try:
            chunk = os.read(fd, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            raise AssertionError((needles, data[-1500:])) from error
        assert chunk, (needles, data[-1500:])
        data += chunk


def check_view(binary, root, *needles):
    """Open the view on root, start the check with Enter, expect needles,
    leave with Esc, and require exit 0 with the terminal restored."""
    pid, fd = spawn([binary, "explore", "--verify", str(root)])
    try:
        data = bytearray()
        expect(fd, data, b"Ready")
        os.write(fd, b"\r")
        expect(fd, data, *needles)
        os.write(fd, b"\x1b")
        status, _ = read_until_exit(pid, fd)
        assert status == 0, status
    finally:
        close_terminal(pid, fd)


def refuse(binary, cwd, path, shown_path, error, term="xterm"):
    """Open the view on `cwd`/`path`, which cannot be anchored: exit 2 with
    one line on stderr naming the path and the anchor's error, and not one
    byte on the terminal. The child could have opened that terminal (it is
    the session's foreground), so nothing drawn is what gran did, not what a
    terminal refusing it forced; exit 2 also says the modes were restored
    (`spawn` exits 111 otherwise). The line is read from a pipe of its own,
    so the terminal must show nothing, not even the alternate screen's entry.
    `path` is the operand as the child's argv holds it and `shown_path` the
    exact text the line names it by, so a byte the path holds outside
    printable ASCII is pinned in its escaped form, not recomputed here.
    The child runs in `cwd` and is given a relative path, so no pinned line
    depends on the name of the scratch directory, whatever TMPDIR is. `term`
    is the child's TERM, so a row can pin a refusal that precedes the
    terminal-type check."""
    read_end, write_end = os.pipe()
    pid, fd = spawn(
        [binary, "explore", "--verify", path], cwd=cwd, stderr=write_end, term=term
    )
    os.close(write_end)
    try:
        status, shown = read_until_exit(pid, fd)
    finally:
        close_terminal(pid, fd)
    # The write end is closed here and in the exited child: the pipe ends.
    line = b""
    while chunk := os.read(read_end, 65536):
        line += chunk
    os.close(read_end)
    assert status == 2, (path, status, line, shown)
    assert line == (
        f"gran explore: --verify {shown_path}: {error}; run 'gran explore --help' for usage.\n".encode()
    ), (path, line)
    assert b"\x1b[?1049h" not in shown, (path, shown)
    assert shown == b"", (path, shown)


def harvest(binary, source, target):
    subprocess.run(
        [binary, "--quiet", "harvest", str(source), str(target)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=BASE_ENV,
    )


binary = str(Path(sys.argv[1]).resolve())
case = sys.argv[2]
with tempfile.TemporaryDirectory(prefix="gran-explore-verify-") as scratch:
    root = Path(scratch).resolve()
    source = root / "source"
    source.mkdir()
    (source / "example.txt").write_text("granary\n")
    if case == "missing":
        refuse(binary, root, "missing", "missing", "No such file or directory (os error 2)")
    elif case == "missing-dumb-term":
        # The starting path is anchored before the terminal type is checked,
        # so TERM=dumb does not replace the missing-path refusal with the
        # terminal-type one.
        refuse(
            binary,
            root,
            "missing",
            "missing",
            "No such file or directory (os error 2)",
            term="dumb",
        )
    elif case == "non-ascii":
        # The operand as the child's argv holds it, so `é` reaches gran as
        # its two UTF-8 bytes; the line shows each as `\xHH`, not the
        # character and not a replacement.
        refuse(
            binary,
            root,
            "café/absent".encode(),
            r"caf\xC3\xA9/absent",
            "No such file or directory (os error 2)",
        )
    elif case == "not-a-directory":
        refuse(
            binary,
            root,
            "source/example.txt",
            "source/example.txt",
            "Not a directory (os error 20)",
        )
    elif case == "symlink":
        # Refused, never resolved: the directory-only open reports a symlink
        # as not a directory.
        (root / "link").symlink_to(source)
        refuse(binary, root, "link", "link", "Not a directory (os error 20)")
    elif case == "ends-in-dotdot":
        # Refused before any open: a final `.` or `..` is not a symlink, so
        # O_NOFOLLOW would not bind, and `source` could be one. It is a real
        # directory here, and the path is still refused.
        refuse(
            binary,
            root,
            "source/..",
            "source/..",
            "a path ending in `/.` or `/..` cannot be anchored without following",
        )
    elif case == "corrupt":
        store = root / "store"
        harvest(binary, source, store)
        objects = sorted(p for p in (store / "objects").rglob("*") if p.is_file())
        assert objects, "the harvest wrote an object"
        objects[0].chmod(0o600)
        objects[0].write_bytes(b"not the object's bytes")
        check_view(binary, store, b"Findings", b"Findings: 1")
    elif case == "both-markers":
        store = root / "store"
        harvest(binary, source, store)
        (store / "granary-cache").write_text("granary-cache-version 1\n")
        check_view(binary, store, b"Cannot inspect", b"BOTH a store marker and a cache marker")
    elif case == "neither":
        check_view(binary, source, b"Cannot inspect", b"neither a granary")
    else:
        raise AssertionError(f"unknown case {case}")
