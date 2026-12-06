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


def resize(fd, cols, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def spawn(args):
    """Run args on a new pseudo-terminal; the child exits 111 if the
    terminal modes were not restored."""
    pid, fd = pty.fork()
    if pid == 0:
        resize(0, 100, 24)
        original = termios.tcgetattr(0)
        result = subprocess.run(
            args, env={**BASE_ENV, "TERM": "xterm", "LANG": "C.UTF-8", "NO_COLOR": "1"}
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


def expect(fd, *needles):
    data = b""
    deadline = time.monotonic() + 8
    while True:
        frame = data.rsplit(b"\x1b[2J", 1)[-1]
        # The renderer can split a diagnostic at any column, depending on TMPDIR.
        text = re.sub(rb"\x1b\[\d+;\d+H", b"", frame)
        if all(needle in text for needle in needles):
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
        expect(fd, b"Ready")
        os.write(fd, b"\r")
        expect(fd, *needles)
        os.write(fd, b"\x1b")
        status, _ = read_until_exit(pid, fd)
        assert status == 0, status
    finally:
        close_terminal(pid, fd)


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
        # Inside a terminal, a path that names no directory is still a
        # usage error: exit 2 before the console draws, terminal untouched.
        pid, fd = spawn([binary, "explore", "--verify", str(root / "absent")])
        try:
            status, data = read_until_exit(pid, fd)
        finally:
            close_terminal(pid, fd)
        assert status == 2, (status, data)
        assert b"\x1b[?1049h" not in data, data
        assert b"gran explore: --verify " in data, data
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
