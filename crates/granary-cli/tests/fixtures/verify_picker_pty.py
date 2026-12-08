# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Drive the shipping Verify workflow through a real Unix terminal."""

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


def exercise(args, home, long_target):
    pid, fd = pty.fork()
    if pid == 0:
        resize(0, 104, 24)
        os.chdir(home)
        original = termios.tcgetattr(0)
        result = subprocess.run(
            args, env={**BASE_ENV, "TERM": "xterm", "LANG": "C.UTF-8", "NO_COLOR": "1"}
        )
        os._exit(result.returncode if termios.tcgetattr(0) == original else 111)

    data = b""
    seen = 0

    def expect(*needles):
        nonlocal data, seen
        deadline = time.monotonic() + 8
        while True:
            frame, _, end = snapshot(data)
            if end > seen and all(needle in frame for needle in needles):
                seen = end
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

    def send(keys):
        os.write(fd, keys)

    reaped = False
    try:
        expect(b"thresh")
        send(b"verify")
        expect(b"> verify")
        send(b"\r")
        expect(b"Verify  Choose a folder", b"Name", b"Kind", b"Size", b"I Hide details", b"> .  Use this folder", b"..  Parent folder", b"browse", b"link", b"6 B")
        send(b"\x1b[B")
        send(b"\x1b[C")
        expect(b"store one", b"store two")
        resize(fd, 40, 11)
        expect(b"store one", b"store two", b"I Details")
        send(b"\x1b[BI")
        expect(b"Details", b"Esc Back", b"Kind  Folder")
        send(b"\x1b")
        expect(b"> store one", b"I Details")
        send(b"\r\r")
        expect(b"granaryfs", b"Store root", b"V Verify")
        resize(fd, 120, 24)
        expect(b"Name", b"> store one", b"Store root", b"V Verify")
        send(b"\x1b[B")
        expect(b"Verify  Choose a folder", b"> store two")
        send(b"\r")
        expect(b"Name", b"> store two", b"Store root", b"V Verify")
        send(b"\x1b[Bv")
        expect(b"Name", b"> store two", b"Findings: 1")
        send(b"\x1b[A")
        frame = expect(b"Verify  Choose a folder", b"> store one")
        assert b"V Verify" not in frame, "changing selection must dismiss confirmation"
        send(b"\r")
        expect(b"Name", b"> store one", b"Store root", b"V Verify")
        send(b"v")
        expect(b"Name", b"> store one", b"No findings", b"Findings: 0")
        resize(fd, 40, 11)
        expect(b"granaryfs", b"No findings", b"Esc Back")
        send(b"\x1b")
        expect(b"> store one")
        send(b"\x1b[B\r")
        expect(b"Store root", b"V Verify")
        send(b"v")
        expect(b"Findings: 1")
        resize(fd, 120, 24)
        expect(b"Name", b"> store two", b"Findings: 1", b"Up/Down Select")
        send(b"\x1b[A")
        expect(b"Verify  Choose a folder", b"> store one")
        send(b"\x1b[B")
        expect(b"> store two")
        resize(fd, 40, 11)
        expect(b"> store two", b"I Details")
        send(b"\x1b[C")
        expect(b"> .  Use this folder", b"granary-store")
        send(b"E")
        expect(b"Verify  Enter a path")
        send(b"\x15.\r")
        expect(b"Store root", b"V Verify")
        send(b"\x1b")
        expect(b"> .  Use this folder")
        send(b"\x1b[D")
        expect(b"> store two")
        send(b"\x1b[A\x1b[A\x1b[A")
        expect(b"> ..  Parent folder", b"Left Parent")
        send(b"\r")
        expect(b"> browse")
        send(b"\x1b[C")
        expect(b"> .  Use this folder", b"store one", b"store two")
        send(b"\x7f")
        expect(b"> browse")
        send(b"\x1b[C")
        expect(b"> .  Use this folder", b"store one")
        send(b"E")
        expect(b"Verify  Enter a path")
        send(b"\x15x\x7f..\r")
        expect(b"> browse")
        send(b"\x1b[B\x1b[B\r")
        expect(b"> link", b"Choose a directory")
        send(b"E")
        expect(b"Verify  Enter a path")
        send(b"\x15\x1b[200~browse/store one\x1b[201~\r")
        expect(b"Store root", b"V Verify")
        resize(fd, 120, 24)
        frame = expect(b"Name", b"Store root", b"V Verify", b"Root:")
        cells = re.findall(rb"\x1b\[\d+;(\d+)H([^\x1b]+)", frame)
        pane = b"".join(text for column, text in cells if int(column) > 1 and text.rstrip() != b"|")
        assert b"/browse/store one" in pane, pane
        assert b"> link" not in frame, "the check must not highlight a different path"
        send(b"\x1b")
        expect(b"> link")
        resize(fd, 104, 13)
        expect(b"> link", b"I Hide details")
        send(b"E")
        expect(b"Verify  Enter a path")
        send(b"\x15\x1b[200~" + os.fsencode(long_target) + b"\x1b[201~\r")
        expect(b"Name", b"Store root", b"D Full details")
        send(b"d")
        frame = expect(b"Verify  Local integrity check", b"Store root", b"V Verify")
        assert b"Name" not in frame, "expanded check must hide the folder table"
        send(b"\x1b")
        expect(b"Name", b"Store root", b"D Full details")
        send(b"\x1b")
        expect(b"> link")
        send(b"\x1b")
        expect(b"> verify")
        send(b"H")
        expect(b"gran help verify")
        send(b"\x1b")
        expect(b"> verify", b"Enter Browse")
        send(b"\x04")

        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                reaped = True
                assert os.waitstatus_to_exitcode(status) == 0, status
                break
            if select.select([fd], [], [], 0.02)[0]:
                try:
                    os.read(fd, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
        assert reaped, "interactive process did not exit"
    finally:
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix="gran-verify-picker-") as scratch:
    root = Path(scratch).resolve()
    home = root / "home"
    browser = home / "browse"
    browser.mkdir(parents=True)
    (home / "file").write_text("hello\n")
    (home / "link").symlink_to(browser, target_is_directory=True)
    source = root / "source"
    source.mkdir()
    (source / "example.txt").write_text("granary\n")
    long_target = root / ("a" * 180) / ("b" * 180) / "long store"
    long_target.parent.mkdir(parents=True)
    for target in [browser / "store one", browser / "store two", long_target]:
        subprocess.run(
            [binary, "--quiet", "harvest", str(source), str(target)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=BASE_ENV,
        )
    objects = sorted(p for p in (browser / "store two" / "objects").rglob("*") if p.is_file())
    assert objects, "the harvest wrote an object"
    objects[0].chmod(0o600)
    objects[0].write_bytes(b"not the object's bytes")
    exercise([binary, "--color=never", "explore"], home, long_target)
