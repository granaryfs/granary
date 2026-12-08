# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Read positioned rows from the console's synchronized terminal updates."""

import re

ENTER = b"\x1b[?1049h"
BEGIN_FRAME = b"\x1b[?2026h"
END_FRAME = b"\x1b[?2026l"
UPDATE = re.compile(re.escape(BEGIN_FRAME) + rb"(.*?)" + re.escape(END_FRAME), re.S)
POSITION = re.compile(rb"\x1b\[(\d+);\d+H")
ERASE_LINE_TAIL = b"\x1b[K"
CLEAR = b"\x1b[2J"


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
