# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Submit one card with terminal EOF, then optionally confirm on the same tty."""

import os
import pty
import select
import subprocess
import sys
import termios
import time


def read_until(stream, marker):
    received = bytearray()
    deadline = time.monotonic() + 10
    while marker not in received:
        if not select.select([stream], [], [], max(0, deadline - time.monotonic()))[0]:
            raise AssertionError(f"missing prompt {marker!r}: {received!r}")
        chunk = os.read(stream.fileno(), 4096)
        if not chunk:
            raise AssertionError(f"exit before prompt {marker!r}: {received!r}")
        received.extend(chunk)
    return received


def main(gran, card, *options):
    master, slave = pty.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        attrs[3] = (attrs[3] | termios.ICANON) & ~termios.ECHO
        attrs[6][termios.VEOF] = b"\x04"
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        with subprocess.Popen(
                [gran, "profile", "import", *options],
                stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                stderr = read_until(
                    child.stderr, b"Paste one connection card, then press Enter and Ctrl-D.\n")
                os.write(master, card.encode("ascii") + b"\n\x04")
                if "--replace" in options:
                    stderr.extend(read_until(child.stderr, b"? Type yes to confirm.\n"))
                    os.write(master, b"yes\n")
                stdout, tail = child.communicate(timeout=10)
                sys.stdout.buffer.write(stdout)
                sys.stderr.buffer.write(stderr + tail)
                return child.returncode
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(slave)
        os.close(master)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
