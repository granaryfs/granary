# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Read positioned rows from the console's synchronized terminal updates."""

import errno
import fcntl
import os
import re
import select
import struct
import subprocess
import termios
import time

ENTER = b"\x1b[?1049h"
BEGIN_FRAME = b"\x1b[?2026h"
END_FRAME = b"\x1b[?2026l"
UPDATE = re.compile(re.escape(BEGIN_FRAME) + rb"(.*?)" + re.escape(END_FRAME), re.S)
POSITION = re.compile(rb"\x1b\[(\d+);\d+H")
ERASE_LINE_TAIL = b"\x1b[K"
CLEAR = b"\x1b[2J"
# The caller's environment without `GRANARY_*` and without the terminal,
# locale and color variables that would change what `gran` draws.
BASE_ENV = {
    key: value
    for key, value in os.environ.items()
    if not key.startswith(("GRANARY_", "LC_"))
    and key not in ("NO_COLOR", "COLORTERM", "TERM", "LANG")
}
# The environment of a `gran` run on the terminal.
CHILD_ENV = {**BASE_ENV, "TERM": "xterm", "LANG": "C.UTF-8", "NO_COLOR": "1"}
# The count is a whole cell: the direct verify view prints it at column 1,
# the folder picker in its details pane.
FINDINGS_CELL = re.compile(rb"\x1b\[\d+;\d+H(Findings: \d+)" + re.escape(ERASE_LINE_TAIL))


def resize(fd, cols, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def harvest(binary, source, target):
    """Harvest `source` into the store `target`, away from the terminal."""
    subprocess.run(
        [binary, "--quiet", "harvest", str(source), str(target)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=BASE_ENV,
    )


def verify_contains(frame, needle, wrapped=True):
    if needle.startswith(b"Findings: "):
        # The count follows the root, which can itself wrap across rows.
        counts = FINDINGS_CELL.findall(frame)
        return bool(counts) and counts[-1] == needle
    if not wrapped:
        return needle in frame
    # A diagnostic may wrap at any column depending on TMPDIR.
    return needle in POSITION.sub(b"", frame).replace(ERASE_LINE_TAIL, b"")


def snapshot(data):
    """Return the displayed rows, last complete update, and its end offset.

    The console replaces each addressed row through its trailing EL. Keep
    the original spans and SGR bytes for assertions about pane positions and
    colors. An interrupted update is followed by a full repaint.
    """
    _, _, screen = data.rpartition(ENTER)
    rows = {}
    latest = None
    for match in UPDATE.finditer(screen):
        update = match[1]
        if update.endswith(b"\x1b[0m"):
            rows.clear()
            latest = None
            continue
        if CLEAR in update:
            rows.clear()
        for part in update.split(ERASE_LINE_TAIL)[:-1]:
            position = POSITION.search(part)
            assert position, part
            rows[int(position[1])] = part[position.start():] + ERASE_LINE_TAIL
        latest = match
    if latest is None or latest.start() != screen.rfind(BEGIN_FRAME):
        return b"", b"", 0
    visible = b"".join(rows[row] for row in sorted(rows))
    return visible, latest[1], len(data) - len(screen) + latest.end()


class Screen:
    def __init__(self, fd):
        self.fd = fd
        self.screen = b""
        self.seen = 0

    def read_some(self, deadline):
        """Return True for data, False for EOF, and None for a timeout."""
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
            return None
        try:
            chunk = os.read(self.fd, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            chunk = b""
        if not chunk:
            return False
        self.screen += chunk
        if time.monotonic() >= deadline:
            return None
        return True

    def wait(self, matches, expected):
        deadline = time.monotonic() + 8
        while True:
            visible, update, end = snapshot(self.screen)
            if update:
                result = matches(visible, update, end)
                if result is not None:
                    return result
            if not self.read_some(deadline):
                raise AssertionError((expected, self.screen[-1500:]))

    def expect(self, *needles, status=None, absent=(), entered=0, raw_update=False):
        """Match a fresh frame and return its displayed rows or raw update.

        Direct verify puts its status on row two. A findings count must be
        a whole cell, so Findings: 10 does not satisfy Findings: 1. After a
        suspend, require the requested number of alternate screen entries
        before matching.
        """
        def matches(frame, update, end):
            if end <= self.seen or self.screen.count(ENTER) < entered:
                return
            if any(needle in frame for needle in absent):
                return
            if status is not None:
                if b"\x1b[2;1H" + status + ERASE_LINE_TAIL not in frame:
                    return
                if not all(verify_contains(frame, needle) for needle in needles):
                    return
            elif not all(verify_contains(frame, needle, wrapped=False) for needle in needles):
                return
            self.seen = end
            return update if raw_update else frame

        return self.wait(matches, (status, needles, absent, entered))
