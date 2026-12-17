# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Check the Status view driver's deadline against a scripted terminal.

Runs after explore_screen.py. The second argument is the source of
explore_status_pty.py, which is run in place of gran against a stand-in
that draws one Status frame and then stays quiet.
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


def run_driver(stand_in, late):
    """Run the "environment" journey, optionally reading its frame late."""
    read = os.read
    monotonic = time.monotonic
    skew = 0.0

    def read_late(fd, size):
        nonlocal skew
        chunk = read(fd, size)
        if late and FRAME_NEEDLES[0] in chunk:
            # The frame arrives after the driver's 20-second deadline.
            skew = 30.0
        return chunk

    argv = ["explore_status_pty.py", stand_in, "https://127.0.0.1:1", "pin", "environment"]
    with (
        patch.object(sys, "argv", argv),
        patch.object(os, "read", read_late),
        patch.object(time, "monotonic", lambda: monotonic() + skew),
    ):
        exec(compile(STATUS_DRIVER, "explore_status_pty.py", "exec"), dict(globals()))


with tempfile.TemporaryDirectory() as scratch:
    stand_in = os.path.join(scratch, "gran")
    with open(stand_in, "w", encoding="utf-8") as script:
        script.write(f"#!{sys.executable} -I\n" + STAND_IN.format(frame=status_frame()))
    os.chmod(stand_in, 0o700)

    # The stand-in satisfies the journey when its frame arrives in time.
    run_driver(stand_in, late=False)

    try:
        run_driver(stand_in, late=True)
    except AssertionError as error:
        assert error.args and error.args[0][0] == FRAME_NEEDLES, error
    else:
        raise AssertionError("the status driver accepted a frame read after its deadline")
