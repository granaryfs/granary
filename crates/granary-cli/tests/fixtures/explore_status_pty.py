# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Drive the read-only Status view through a real Unix terminal."""

import errno
import os
import pty
import select
import subprocess
import sys
import termios
import time


# A well-formed pin that matches no fixture certificate.
WRONG_PIN = "sha256/BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="


def main(gran, endpoint, pin, journey, root_key=""):
    # The "environment" journey names a wrong --pin and puts the server's
    # real pin in GRANARY_TLS_PINS, which this path must not read.
    named = WRONG_PIN if journey == "environment" else pin
    args = [gran, "explore", "--status", "photos", "--endpoint", endpoint, "--pin", named]
    if root_key:
        args.extend(["--root-key", root_key])
    pid, fd = pty.fork()
    if pid == 0:
        resize(0, 100, 24)
        original = termios.tcgetattr(0)
        env = {**os.environ, "TERM": "xterm", "NO_COLOR": "1"}
        if journey == "environment":
            env["GRANARY_TLS_PINS"] = pin
        result = subprocess.run(args, env=env)
        os._exit(result.returncode if termios.tcgetattr(0) == original else 111)

    buffer = [b""]

    def expect(*needles, absent=(), structure=None):
        structure_row = None if structure is None else b"\x1b[3;1H" + structure + ERASE_LINE_TAIL
        deadline = time.monotonic() + 20
        while True:
            current, _, _ = snapshot(buffer[0])
            if ((structure_row is None or structure_row in current)
                    and all(n in current for n in needles)
                    and not any(a in current for a in absent)):
                return current
            if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                raise AssertionError((needles, absent, structure, current[-1500:]))
            try:
                chunk = os.read(fd, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                raise AssertionError((needles, buffer[0][-1500:])) from error
            assert chunk, (needles, buffer[0][-1500:])
            buffer[0] += chunk

    def quiet(seconds):
        """Read for a while and require that no new frame arrives."""
        before = buffer[0]
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            if select.select([fd], [], [], left)[0]:
                buffer[0] += os.read(fd, 65536)
        assert buffer[0] == before, "the view must not redraw or read on its own"

    def send(keys):
        os.write(fd, keys)

    def page_root_and_back():
        send(b"\x1b[C")
        expect(b"> z12", b"z17", absent=(b"empty.txt",))
        send(b"\x1b[D")
        expect(b"> empty.txt", absent=(b"z17",))

    reaped = False
    exit_within = 8
    try:
        if journey == "revision-missing":
            expect(b"Status  photos", b"Sequence 7", b"O Open revision")
            send(b"o")
            expect(b"Open a published revision", b"Sequence  7")
            send(b"\x7f0\r")
            expect(b"Sequence 0 is reserved.")
            send(b"\x7f12\r")
            expect(b"Open revision 12?")
            send(b"\x1b")
            expect(b"Status  photos", b"Sequence 7")
            send(b"o")
            expect(b"Open a published revision", b"Sequence  7")
            send(b"\x7f12\r")
            expect(b"Open revision 12?")
            send(b"\r")
            expect(b"Could not open revision 12", b"Esc Back",
                   absent=(b"Revision 7, opened",))
            send(b"\x1b")
            expect(b"Status  photos", b"Sequence 7")
        elif journey.startswith("revision-"):
            expect(b"Status  photos", b"Sequence 7", b"O Open revision")
            send(b"o")
            expect(b"Open a published revision", b"Sequence  7")
            send(b"\x7f1\r")
            expect(b"Open revision 1?")
            send(b"\r")
            if journey == "revision-wrong-key":
                expect(b"Could not open revision 1", b"Esc Back", absent=(b"Root folder",))
            elif journey in ("revision-root-only", "revision-folders", "revision-preview"):
                trust = (b"Revision 1, opened", b"Root signature checked",
                         b"History: not checked")
                structure = b"Structure checked. File contents unread."
                expect(*trust, b"Root folder", b"folder/", absent=(b"payload.txt",),
                       structure=structure)
                if journey in ("revision-folders", "revision-preview"):
                    page_root_and_back()
                    send(b"\x1b[B" * 24)
                    expect(*trust, b"Root folder", b"> zz\\x1Bfolder/", absent=(b"empty.txt",),
                           structure=structure)
                    resize(fd, 100, 12)
                    expect(b"Root folder", b"> zz\\x1Bfolder/", absent=(b"z15",))
                    send(b"\r")
                    expect(*trust, b"Folder  zz\\x1Bfolder/", b"> alias -> inner", b"inner/",
                           absent=(b"Root folder", b"payload.txt", b"Enter Open"),
                           structure=structure)
                    send(b"\r\x1b[B")
                    expect(b"Folder  zz\\x1Bfolder/", b"> inner/", b"Enter Open",
                           absent=(b"payload.txt",))
                    send(b"\x1b[D\r")
                    expect(*trust, b"Folder  inner/", b"> empty/", b"payload.txt  5 B",
                           structure=structure)
                    send(b"\x1b[B\r")
                    expect(b"Folder  inner/", b"> payload.txt  5 B", absent=(b"hello", b"Enter Open"))
                    if journey == "revision-preview":
                        send(b"p")
                        expect(b"Text preview: 5 of 5 B", b"payload.txt", b"hello")
                        send(b"\x1b")
                        structure = b"Structure checked."
                        expect(*trust, b"Folder  inner/", b"> payload.txt  5 B", absent=(b"hello",),
                               structure=structure)
                    else:
                        send(b"\x1b[A\r")
                        expect(*trust, b"Folder  empty/", b"Empty folder", absent=(b"payload.txt",),
                               structure=structure)
                        send(b"\x1b")
                        expect(*trust, b"Folder  inner/", b"> empty/", b"payload.txt  5 B",
                               structure=structure)
                    send(b"\x1b")
                    expect(*trust, b"Folder  zz\\x1Bfolder/", b"> inner/", absent=(b"payload.txt",),
                           structure=structure)
                    resize(fd, 34, 7)
                    expect(b"Resize terminal", b"Esc Parent")
                    send(b"\x1b")
                    expect(b"Resize terminal", b"Esc Back", absent=(b"Esc Parent",))
                    resize(fd, 100, 24)
                    expect(*trust, b"Root folder", b"> zz\\x1Bfolder/", absent=(b"inner/",),
                           structure=structure)
                    assert b"zz\x1bfolder" not in buffer[0]
            else:
                mode = (b"Root signature checked" if journey == "revision-signed"
                        else b"Integrity only. Signature not checked.")
                expect(b"Revision 1, opened", mode, b"Structure checked. File contents unread.",
                       b"History: not checked", b"Latest revision: not checked",
                       b"Earlier root agreement: not checked", b"Root folder", b"folder/",
                       b"empty.txt  0 B  executable", b"escape\\x1Bname", b"jump -> bad\\x1B[31m",
                       b"Arrows Move/Page", absent=(b"z17",))
                assert b"escape\x1bname" not in buffer[0]
                assert b"jump -> bad\x1b[31m" not in buffer[0]
                resize(fd, 34, 7)
                expect(b"Resize terminal", b"Esc Back", absent=(b"Root folder",))
                resize(fd, 100, 24)
                expect(b"Revision 1, opened", mode, b"Root folder")
                page_root_and_back()
                send(b"\x1b[B" * 16)
                expect(b"> z12", b"z17", absent=(b"empty.txt",))
                send(b"\x1b[A")
                expect(b"> z11", b"empty.txt  0 B", absent=(b"z17",))
            send(b"\x1b")
            expect(b"Status  photos", b"Sequence 7")
        elif journey == "environment":
            expect(b"Status  photos", b"Read failed", b"R Refresh  Esc Exit",
                   absent=(b"Observed", b"Head "))
            quiet(1.0)
        else:
            expect(b"Status  photos", b"Observed", b"Head        Sequence ", b"Revision    None selected",
                   b"checked no root signature", b"R Refresh  Esc Exit", absent=(b"root-key",))
            if journey == "stopped":
                print("observed", flush=True)
                assert sys.stdin.readline().strip() == "stopped"
                send(b"r")
                expect(b"Read failed", b"The exchange with the server failed",
                       b"Earlier     Observed", b"Sequence 2")
            else:
                expect(b"Sequence 7", b"R Refresh  Esc Exit", absent=(b"Earlier",))
                quiet(1.5)
                resize(fd, 40, 11)
                expect(b"Endpoint: https://", b"Up/Down Scroll", absent=(b"tree for it.",))
                send(b"\x1b[B" * 30)
                expect(b"tree for it.", absent=(b"Endpoint:",))
                resize(fd, 100, 24)
                expect(b"Endpoint    https://", b"Note        The authority reports its head.")
                earlier = b"Sequence 7, as last checked"
                send(b"r")
                expect(b"Unavailable", b"(503 unavailable)", b"Earlier     Observed", earlier,
                       absent=(b"refreshing",))
                send(b"R")
                expect(b"Refused", b"(404 unknown-volume)", earlier)
                send(b"r")
                expect(b"Server error", b"(500 internal)", earlier)
                send(b"r")
                expect(b"Read failed", b"failed a protocol check", b"media type", earlier,
                       absent=(b"Sequence 99", b"head 99"))
                send(b"r")
                # Not the wrong-media frame before it: no media mismatch here.
                expect(b"Read failed", b"failed a protocol check", earlier,
                       absent=(b"SECRET", b"media type"))
                send(b"r")
                expect(b"Read failed", b"The exchange with the server failed", earlier)
                # R reads at any size, even where the body cannot be drawn.
                resize(fd, 19, 5)
                expect(b"Read failed", b"Resize terminal", b"Esc exit")
                send(b"r")
                expect(b"Observed", b"Resize terminal")
                resize(fd, 100, 24)
                expect(b"Head        Unknown: no completed head check", absent=(b"Earlier",))
                send(b"r")
                expect(b"Head        Empty chain", absent=(b"Unknown",))
                send(b"r")
                expect(b"Next        No sequence remains", absent=(b"Empty chain",))
                send(b"r")
                expect(b"(refreshing...)")
                send(b"rr")
                expect(b"Observed", b"Sequence 10", b"Next        Sequence 11", b"Decision 12",
                       b"R Refresh  Esc Exit", absent=(b"Earlier", b"Read failed"))
                # The malformed token never reached the terminal, in any frame.
                assert b"SECRET" not in buffer[0]
                quiet(1.0)
                # Esc while a read is in flight exits without waiting for it.
                send(b"r")
                expect(b"(refreshing...)")
                exit_within = 2
        send(b"\x1b")
        deadline = time.monotonic() + exit_within
        while time.monotonic() < deadline:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                reaped = True
                assert os.waitstatus_to_exitcode(status) == 0, os.waitstatus_to_exitcode(status)
                break
            if select.select([fd], [], [], 0.02)[0]:
                try:
                    os.read(fd, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
        assert reaped, "interactive process did not exit after Escape"
    finally:
        if not reaped:
            try:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
            except ProcessLookupError:
                pass
        os.close(fd)


main(*sys.argv[1:])
