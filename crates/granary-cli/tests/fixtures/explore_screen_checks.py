# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Exercise the shared terminal reader with a finite stream of updates."""

import os
import time
from contextlib import contextmanager
from unittest.mock import patch


@contextmanager
def screen_with(rows):
    reader, writer = os.pipe()
    try:
        with os.fdopen(writer, "wb") as stream:
            stream.write(BEGIN_FRAME + rows + END_FRAME)
        yield Screen(reader)
    finally:
        os.close(reader)


def expect_refusal(screen, status, *needles):
    try:
        screen.expect(*needles, status=status)
    except AssertionError:
        return
    raise AssertionError(("accepted an unexpected update", status, needles, screen.screen))


ready = b"\x1b[2;1HReady\x1b[K\x1b[3;1HRoot: Findings: 1\x1b[K"
with screen_with(ready) as screen:
    # A readable descriptor must not extend an expired deadline.
    assert not screen.read_some(time.monotonic() - 1)
    expect_refusal(screen, b"Findings")
    screen.expect(status=b"Ready")
    expect_refusal(screen, b"Ready")


def check_read_deadline():
    read = os.read
    now = 0.0

    def late_read(fd, size):
        nonlocal now
        chunk = read(fd, size)
        now = 8.1
        return chunk

    with screen_with(ready) as screen, patch.object(time, "monotonic", lambda: now):
        with patch.object(os, "read", late_read):
            expect_refusal(screen, b"Ready")


check_read_deadline()


def check_count(root, actual):
    with screen_with(
        b"\x1b[2;1HFindings\x1b[K"
        + b"\x1b[3;1HRoot: " + root + ERASE_LINE_TAIL
        + b"\x1b[4;1H" + actual + ERASE_LINE_TAIL
    ) as screen:
        expect_refusal(screen, b"Findings", b"Findings: 1")
        screen.expect(actual, status=b"Findings")


check_count(b"/store", b"Findings: 10")
check_count(b"/store/Findings: 1", b"Findings: 2")
