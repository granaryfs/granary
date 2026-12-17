# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Exercise the shared terminal reader with a finite stream of updates."""

import errno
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


def check_expired_read():
    # A readable descriptor must not extend an expired deadline.
    with screen_with(ready) as screen:
        assert screen.read_some(time.monotonic() - 1) is None


check_expired_read()

with screen_with(ready) as screen:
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
            assert screen.read_some(8.0) is None


check_read_deadline()


def check_eof_at_deadline(eio):
    with screen_with(ready) as screen:
        assert screen.read_some(time.monotonic() + 8) is True
        read = os.read
        now = 0.0

        def late_eof(fd, size):
            nonlocal now
            now = 8.0
            if eio:
                raise OSError(errno.EIO, "closed PTY")
            return read(fd, size)

        with (
            patch.object(time, "monotonic", lambda: now),
            patch.object(os, "read", late_eof),
        ):
            assert screen.read_some(8.0) is False, ("late EOF", eio)


check_eof_at_deadline(False)
check_eof_at_deadline(True)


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


def check_picker_count(root, actual):
    # The folder picker shows the count in its details pane, without a status.
    with screen_with(
        b"\x1b[5;1H> store two\x1b[5;61HRoot: " + root + ERASE_LINE_TAIL
        + b"\x1b[9;61H" + actual + ERASE_LINE_TAIL
    ) as screen:
        expect_refusal(screen, None, b"> store two", b"Findings: 1")
        screen.expect(b"> store two", actual)


check_picker_count(b"/store", b"Findings: 10")
check_picker_count(b"/store/Findings: 1", b"Findings: 2")
