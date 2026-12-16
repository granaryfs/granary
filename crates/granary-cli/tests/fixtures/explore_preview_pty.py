# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Drive revision preview cases at output markers using the preloaded Screen."""

import os
import pty
import signal
import sys
import time

VT = re.compile(rb"\x1b\[[0-?]*[ -/]*(?:[@-~]|(?=\x1b|$))|\x1b\][^\x07]*\x07|[ -~]+")
ESCAPE_LABEL = re.compile(rb"(?:^|  )Esc (Back|Cancel|Parent|Status)(?: |$)")


def visible_escape(data, sizes):
    """Replay the printable cells in committed revision updates."""
    cells = {}
    row = col = 1
    timeline = [(offset, (width, height)) for offset, width, height in sizes]
    timeline.extend((update.start(), update[1]) for update in UPDATE.finditer(data))
    for _, event in sorted(timeline, key=lambda item: item[0]):
        if isinstance(event, tuple):
            width, height = event
            cells = {(r, c): byte for (r, c), byte in cells.items()
                     if r <= height and c <= width}
            continue
        for match in VT.finditer(event):
            token = match[0]
            if token == CLEAR:
                cells.clear()
            elif token == b"\x1b[H":
                row = col = 1
            elif position := re.fullmatch(rb"\x1b\[(\d+);(\d+)H", token):
                row, col = map(int, position.groups())
            elif token == ERASE_LINE_TAIL:
                cells = {pos: byte for pos, byte in cells.items()
                         if pos[0] != row or pos[1] < col}
            elif token == b"\x1b[J":
                cells = {pos: byte for pos, byte in cells.items() if pos < (row, col)}
            elif token[0] != 27:
                for byte in token:
                    if row <= height and col <= width:
                        cells[row, col] = byte
                    col += 1
    labels = []
    for r in {r for r, _ in cells}:
        line = bytes(cells.get((r, c), 32) for c in range(1, width + 1))
        labels.extend(ESCAPE_LABEL.findall(line))
    return [label.decode() for label in labels]


_, executable, child, rows, *actions = sys.argv
rows = int(rows)
cols = 100
pid, fd = pty.fork()
if pid == 0:
    resize(0, cols, rows)
    os.execv(executable, [executable, '--ignored', '--nocapture', '--color', 'never', '--exact', child])

screen = Screen(fd)
sizes = [(0, cols, rows)]
actions = iter(zip(actions[::3], actions[1::3], actions[2::3], strict=True))
action = next(actions, None)
reaped = False
deadline = time.monotonic() + 15
try:
    while True:
        read = screen.read_some(deadline)
        if read is None:
            raise TimeoutError(screen.screen)
        if not read:
            break
        if action and action[0].encode() in screen.screen:
            marker, kind, value = action
            if kind == 'resize':
                rows = int(value)
                sizes.append((len(screen.screen), cols, rows))
                resize(fd, cols, rows)
            elif kind == 'resize-columns':
                cols = int(value)
                sizes.append((len(screen.screen), cols, rows))
                resize(fd, cols, rows)
            elif kind == 'escape':
                footer, count = value.split(':')
                actual = visible_escape(screen.screen, sizes)
                assert actual == ([footer] if footer else []), (actual, footer, screen.screen)
                os.write(fd, b'\x1b' * int(count) + b'\x04')
            elif kind == 'exit-after-conflicting-footers':
                before_escape = screen.screen.split(marker.encode(), 1)[0]
                synchronized = visible_escape(before_escape, sizes)
                immediate = visible_escape(before_escape + END_FRAME, sizes)
                assert synchronized == ["Status"], (synchronized, before_escape)
                assert immediate == ["Parent"], (immediate, before_escape)
                os.write(fd, b'\x04')
            else:
                os.write(fd, value.encode())
            action = next(actions, None)
    while time.monotonic() < deadline:
        finished, status = os.waitpid(pid, os.WNOHANG)
        reaped = bool(finished)
        if time.monotonic() >= deadline:
            raise TimeoutError(screen.screen)
        if reaped:
            break
        time.sleep(0.01)
    else:
        raise TimeoutError(screen.screen)
    output = screen.screen
    assert action is None and os.waitstatus_to_exitcode(status) == 0, output
    lines = output.splitlines()
    assert lines.count(b'running 1 test') == 1, output
    assert output.count(b'test ' + child.encode() + b' ... ') == 1, output
    summaries = [line for line in lines if line.startswith(b'test result:')]
    passed = b'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; '
    assert len(summaries) == 1 and summaries[0].startswith(passed), output
    sys.stdout.buffer.write(output)
finally:
    if not reaped:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(fd)
