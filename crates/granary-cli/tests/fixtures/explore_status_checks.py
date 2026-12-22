# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check the Status view driver's deadline against a scripted terminal.

Runs after explore_screen.py. The second argument is the source of
explore_status_pty.py. The driver runs a temporary stand-in in place of
gran; the stand-in draws one Status frame and then stays quiet.
"""

import os
import sys
import tempfile
import time
from unittest.mock import patch

STATUS_DRIVER = sys.argv[2]
FRAME_NEEDLES = (b"Status  photos", b"Read failed", b"R Refresh  Esc Exit")
STAND_IN = """\
import os
import time

os.write(1, {frame!r})
time.sleep(2)
"""


def status_frame():
    rows = b"".join(
        b"\x1b[%d;1H" % row + text + ERASE_LINE_TAIL
        for row, text in enumerate(FRAME_NEEDLES, start=1)
    )
    return ENTER + BEGIN_FRAME + CLEAR + rows + END_FRAME


def write_stand_in(path, frame):
    with open(path, "w", encoding="utf-8") as script:
        script.write(f"#!{sys.executable} -I\n" + STAND_IN.format(frame=frame))
    os.chmod(path, 0o700)


def run_driver(stand_in, late, cut):
    """Run the "environment" journey, optionally reading its frame late.

    Return the driver's AssertionError, or None, with what each read saw.
    """
    read = os.read
    monotonic = time.monotonic
    read_some = Screen.read_some
    skew = 0.0
    seen = {"chunks": [], "received": b"", "reads": []}

    def read_late(fd, size):
        nonlocal skew
        # A read can stop short of the cut, but must not cross it.
        received = len(seen["received"])
        if cut is not None and received < cut:
            size = min(size, cut - received)
        chunk = read(fd, size)
        seen["chunks"].append(chunk)
        seen["received"] += chunk
        # Match what has arrived so far, as the driver does: a PTY is a
        # byte stream, so the frame may be split across reads.
        if late and FRAME_NEEDLES[0] in seen["received"]:
            # The frame arrives after the driver's 20-second deadline.
            skew = 30.0
        return chunk

    def recorded_read_some(screen, deadline):
        result = read_some(screen, deadline)
        seen["reads"].append((result, time.monotonic() >= deadline))
        return result

    argv = ["explore_status_pty.py", stand_in, "https://127.0.0.1:1", "pin", "environment"]
    with (
        patch.object(sys, "argv", argv),
        patch.object(os, "read", read_late),
        patch.object(time, "monotonic", lambda: monotonic() + skew),
        patch.object(Screen, "read_some", recorded_read_some),
    ):
        try:
            exec(compile(STATUS_DRIVER, "explore_status_pty.py", "exec"), dict(globals()))
        except AssertionError as error:
            return error, seen
    return None, seen


def check_late_frame(stand_in, cut=None):
    # The stand-in satisfies the journey when its frame arrives in time.
    error, _ = run_driver(stand_in, late=False, cut=cut)
    assert error is None, error

    error, seen = run_driver(stand_in, late=True, cut=cut)
    if error is None:
        raise AssertionError("the status driver accepted a frame read after its deadline")
    assert error.args and error.args[0][0] == FRAME_NEEDLES, error
    if cut is not None:
        assert not any(FRAME_NEEDLES[0] in chunk for chunk in seen["chunks"]), seen["chunks"]
    assert FRAME_NEEDLES[0] in seen["received"], seen["received"]
    # The read that delivered the frame returned after the deadline had
    # passed and reported a timeout (None), not EOF or EIO (False).
    assert seen["reads"] and seen["reads"][-1] == (None, True), seen["reads"]
    assert all(result is not False for result, _ in seen["reads"]), seen["reads"]


with tempfile.TemporaryDirectory() as scratch:
    frame = status_frame()
    stand_in = os.path.join(scratch, "gran")
    write_stand_in(stand_in, frame)
    check_late_frame(stand_in)

    # Put the read boundary inside the first needle to exercise matching across reads.
    check_late_frame(stand_in, cut=frame.index(FRAME_NEEDLES[0]) + 6)
