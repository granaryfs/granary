# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Drive `gran explore` and other commands through a real Unix terminal.

The test harness loads explore_screen.py first and supplies GRAN and CASE.
Each case raises on a failed check and exits 0 when every check holds.
"""

import errno
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time

GRAN = sys.argv[1]
LEAVE = b"\x1b[?2004l\x1b[?25h\x1b[?1049l"


class Terminal(Screen):
    """One `gran` run on a pseudo-terminal under a minimal job-control shell.

    The child side is the terminal's session leader. Like a job-control
    shell it starts `gran` in a process group of its own and gives that
    group the terminal (with `own_group=False`, `gran` stays in the
    leader's group, which no shell controls: an orphaned process group). It
    reports `gran`'s pid through a pipe, then each time `gran` stops whether
    the terminal modes were restored by then (and resumes the group, as
    `fg` would), and finally the exit status and whether the modes after
    exit equal the modes before start.
    """

    def __init__(
        self, args, env, cols=80, rows=24, own_group=True, take_terminal=False, blocked=()
    ):
        report_read, report_write = os.pipe()
        pid, fd = pty.fork()
        if pid == 0:
            os.close(report_read)
            resize(0, cols, rows)
            original = termios.tcgetattr(0)
            def foreground():
                # A launcher that starts the console with signals blocked.
                signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                os.setpgid(0, 0)
                os.tcsetpgrp(0, os.getpid())
                signal.signal(signal.SIGTTOU, signal.SIG_DFL)

            owner = {"modes": original}

            def take_terminal_now(*_):
                # As a shell taking the terminal back: it becomes the
                # foreground with modes of its own (here: echo off), which
                # the console must leave alone from then on.
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                os.tcsetpgrp(0, os.getpgrp())
                modes = list(original)
                modes[3] &= ~termios.ECHO
                termios.tcsetattr(0, termios.TCSANOW, modes)
                # macOS sets PENDIN when canonical mode returns, and a later
                # poll for input can clear it. Clear it before recording the
                # modes, so that is not mistaken for a change by the console.
                termios.tcflush(0, termios.TCIFLUSH)
                owner["modes"] = termios.tcgetattr(0)

            signal.signal(signal.SIGUSR1, take_terminal_now)
            child = subprocess.Popen(
                [GRAN, *args], env=env, preexec_fn=foreground if own_group else None
            )
            os.write(report_write, b"pid %d\n" % child.pid)
            while True:
                _, status = os.waitpid(child.pid, os.WUNTRACED)
                if os.WIFSTOPPED(status):
                    same = termios.tcgetattr(0) == original
                    os.write(report_write, b"stopped %s\n" % (b"restored" if same else b"raw"))
                    if take_terminal:
                        # As a shell after `bg`: the job resumes without it.
                        take_terminal_now()
                    os.killpg(os.getpgid(child.pid), signal.SIGCONT)
                    continue
                code = os.waitstatus_to_exitcode(status)
                same = termios.tcgetattr(0) == owner["modes"]
                os.write(report_write, b"exit %d %s\n" % (code, b"restored" if same else b"raw"))
                os._exit(0)
        os.close(report_write)
        super().__init__(fd)
        self.pid, self.report = pid, report_read
        self.reports = b""
        line = self.report_line()
        assert line.startswith("pid "), line
        self.gran = int(line[4:])

    def expect(self, *needles, absent=(), entered=0):
        return super().expect(*needles, absent=absent, entered=entered, raw_update=True)

    def send(self, keys):
        os.write(self.fd, keys)

    def report_line(self, drain=True, wait=8):
        deadline = time.monotonic() + wait
        while b"\n" not in self.reports:
            # Keep draining the terminal so gran never blocks on a full pty,
            # unless the case is about a terminal that stopped reading.
            if drain:
                self.read_some(min(deadline, time.monotonic() + 0.05))
            else:
                select.select([self.report], [], [], 0.05)
            if select.select([self.report], [], [], 0)[0]:
                chunk = os.read(self.report, 4096)
                assert chunk, ("report pipe closed", self.reports, self.screen[-800:])
                self.reports += chunk
            if time.monotonic() >= deadline:
                raise AssertionError(("no report", self.reports, self.screen[-1500:]))
        line, self.reports = self.reports.split(b"\n", 1)
        return line.decode()

    def drain(self, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and self.read_some(deadline):
            pass

    def finish_quietly(self):
        while self.read_some(time.monotonic() + 0.2):
            pass
        os.waitpid(self.pid, 0)
        os.close(self.fd)
        os.close(self.report)

    def finish(self):
        line = self.report_line()
        self.finish_quietly()
        return line


def env(**extra):
    return {**BASE_ENV, "TERM": "xterm", "LANG": "C.UTF-8", **extra}


def palette_freshness():
    # Feed the palette matcher a single update followed by EOF.
    reader, writer = os.pipe()
    try:
        with os.fdopen(writer, "wb") as stream:
            stream.write(ENTER + BEGIN_FRAME + b"\x1b[2;1Hthresh\x1b[K" + END_FRAME)
        term = Terminal.__new__(Terminal)
        Screen.__init__(term, reader)
        term.expect(b"thresh", absent=(b"overlay",), entered=1)
        try:
            term.expect(b"thresh", absent=(b"overlay",), entered=1)
        except AssertionError:
            return
        raise AssertionError("palette accepted the same frame twice")
    finally:
        os.close(reader)


def palette_plain():
    term = Terminal(["explore"], env(NO_COLOR="1"), rows=29)
    frame = term.expect(
        b"granaryfs", b"> ", b"thresh", b"verify", b"  version ", b"support-bundle", b"explore"
    )
    assert b"\x1b[2J" in frame, frame
    assert b"\x1b[1;33m" not in frame and b"\x1b[38;" not in frame, frame
    term.send(b"ver")
    term.expect(b"> ver", b"verify")
    term.send(b"\r")
    term.expect(b"Verify  Choose a folder")
    term.send(b"\x1b")
    term.expect(b"> ver", b"> verify ")
    term.send(b"\x15")  # Ctrl-U clears the search.
    term.expect(b"thresh")
    # Filtering, then navigation within the filtered list.
    mark = len(term.screen)
    term.send(b"over")
    term.expect(b"> over", b"> overlay ", b"overlay discard")
    updates = term.screen[mark:]
    assert updates.count(BEGIN_FRAME) == updates.count(END_FRAME), updates
    term.send(b"\x1b[B")
    frame = term.expect(b"> overlay discard")
    assert b"\x1b[2J" not in frame and b"\x1b[K" in frame and b"\x1b[J" not in frame, frame
    assert b"> over\x1b[" not in frame and b"granaryfs" not in frame, frame
    term.send(b"\x0e")  # Ctrl-N
    term.expect(b"> overlay reconcile")
    term.send(b"\x10")  # Ctrl-P
    term.expect(b"> overlay discard")
    # Help for the selection, then back to the same selection.
    term.send(b"\r")
    term.expect(b"gran help overlay discard", b"Esc back")
    term.send(b"\x1b")
    term.expect(b"> overlay discard", absent=(b"gran help",))
    # Shortcuts.
    term.send(b"?")
    term.expect(b"Keyboard shortcuts", b"Ctrl-C  Quit with status 130")
    term.send(b"\x1b")
    term.expect(b"> overlay discard", absent=(b"Keyboard shortcuts",))
    # A small terminal shows only the resize notice; restoring the size
    # returns to the same selection.
    resize(term.fd, 16, 4)
    frame = term.expect(b"Resize", absent=(b"overlay",))
    assert b"\x1b[2J" in frame, frame
    resize(term.fd, 80, 24)
    term.expect(b"> overlay discard", b"\x1b[2;1H> over\x1b[")
    # Tab completes the search to the selection.
    term.send(b"\t")
    term.expect(b"\x1b[2;1H> overlay discard\x1b[")
    # Two quick Esc presses are two keys: close the shortcuts, then quit.
    term.send(b"?")
    term.expect(b"Keyboard shortcuts")
    term.send(b"\x1b\x1b")
    assert term.finish() == "exit 0 restored"
    assert term.screen.rsplit(ENTER, 1)[-1].endswith(LEAVE), term.screen[-200:]


def palette_color():
    term = Terminal(["explore"], env(TERM="xterm-256color"))
    frame = term.expect(b"granaryfs", b"thresh")
    assert b"\x1b[38;5;" in frame, frame  # the badge in indexed color
    assert b"\x1b[1;33m" in frame, frame  # the selected row
    term.send(b"\x04")  # Ctrl-D quits
    assert term.finish() == "exit 0 restored"
    # --color never on a terminal is plain; --color always overrides NO_COLOR.
    term = Terminal(["--color", "never", "explore"], env(TERM="xterm-256color"))
    frame = term.expect(b"granaryfs", b"thresh")
    assert b"\x1b[1;33m" not in frame and b"\x1b[38;" not in frame, frame
    term.send(b"\x1b")
    assert term.finish() == "exit 0 restored"
    term = Terminal(["--color", "always", "explore"], env(NO_COLOR="1"))
    frame = term.expect(b"granaryfs", b"thresh")
    assert b"\x1b[1;33m" in frame, frame
    term.send(b"\x1b")
    assert term.finish() == "exit 0 restored"


def palette_interrupt():
    term = Terminal(["explore"], env(NO_COLOR="1"))
    term.expect(b"thresh")
    term.send(b"ver\x03")
    assert term.finish() == "exit 130 restored"
    assert term.screen.rsplit(ENTER, 1)[-1].endswith(LEAVE), term.screen[-200:]
    # A termination signal restores the terminal as well.
    term = Terminal(["explore"], env(NO_COLOR="1"))
    term.expect(b"thresh")
    os.kill(term.gran, signal.SIGTERM)
    assert term.finish() == "exit 143 restored"
    assert term.screen.rsplit(ENTER, 1)[-1].endswith(LEAVE), term.screen[-200:]
    # Started with SIGTERM and SIGTSTP blocked: the console unblocks them.
    term = Terminal(["explore"], env(NO_COLOR="1"), blocked={signal.SIGTERM, signal.SIGTSTP})
    term.expect(b"thresh")
    os.kill(term.gran, signal.SIGTERM)
    assert term.finish() == "exit 143 restored"
    term = Terminal(["explore"], env(NO_COLOR="1"))
    term.expect(b"thresh")
    os.kill(term.gran, signal.SIGQUIT)
    assert term.finish() == "exit 131 restored"
    assert term.screen.rsplit(ENTER, 1)[-1].endswith(LEAVE), term.screen[-200:]


def stall(term):
    """Send selection changes without reading the PTY, skipping blocked writes."""
    mark = len(term.screen)
    # Non-blocking: if the console stops reading keys, the setup must not
    # hang on a full input queue; the assertions after it then fail.
    os.set_blocking(term.fd, False)
    for _ in range(1200):
        try:
            term.send(b"\x1b[B" if _ % 2 else b"\x1b[A")
        except BlockingIOError:
            pass
        time.sleep(0.003)
    os.set_blocking(term.fd, True)
    time.sleep(0.5)
    return mark


def stalled(term, mark, resumed=False):
    """Check the output bound and balanced frame markers. Queued input
    can suppress redraws, so the byte count cannot establish queue fullness.
    Unless the terminal resumed reading, a final whole repaint may lack its
    end if the console did not leave the alternate screen after it."""
    received = len(term.screen) - mark
    assert 0 < received < 100_000, ("terminal output did not stall", received)
    updates = term.screen[mark:]
    earlier, _, last = updates.rpartition(BEGIN_FRAME)
    if not resumed and CLEAR in last and END_FRAME not in last and LEAVE not in last:
        updates = earlier
    assert updates.count(BEGIN_FRAME) == updates.count(END_FRAME), updates[-800:]


def palette_stalled_output():
    """A terminal that stopped reading cannot hold an interrupt back."""
    # Two changed rows and the cursor fit in one write at 32 columns, so
    # such an update can finish once it starts, even with no further POLLOUT.
    # A key that arrives before one starts cancels it, and the whole repaint
    # drawn next can stall partway through.
    term = Terminal(["explore"], env(NO_COLOR="1"), cols=32)
    term.expect(b"thresh")
    # Send selection changes while leaving the terminal output unread.
    mark = stall(term)
    # One signal ends the console with the modes restored; leaving the
    # alternate screen waits a bounded time for the stalled terminal.
    os.kill(term.gran, signal.SIGTERM)
    assert term.report_line(drain=False, wait=5) == "exit 143 restored"
    term.finish_quietly()
    stalled(term, mark)
    # A stop while the terminal is not reading cannot leave the alternate
    # screen, so the console does not stop (the shell would get its screen);
    # it still ends on one signal.
    term = Terminal(["explore"], env(NO_COLOR="1"), cols=32)
    term.expect(b"thresh")
    mark = stall(term)
    os.kill(term.gran, signal.SIGTSTP)
    time.sleep(2)
    os.kill(term.gran, signal.SIGTERM)
    assert term.report_line(drain=False, wait=5) == "exit 143 restored"
    term.finish_quietly()
    stalled(term, mark)
    # Ctrl-C is a byte in raw mode: it is read while a frame waits.
    term = Terminal(["explore"], env(NO_COLOR="1"), cols=32)
    term.expect(b"thresh")
    mark = stall(term)
    term.send(b"\x03")
    assert term.report_line(drain=False, wait=5) == "exit 130 restored"
    term.finish_quietly()
    stalled(term, mark)
    # At 80 columns an update can stall partway through. Start reading
    # again during termination so a pending end can get its POLLOUT.
    term = Terminal(["explore"], env(NO_COLOR="1"))
    term.expect(b"thresh")
    mark = stall(term)
    os.kill(term.gran, signal.SIGTERM)
    assert term.finish() == "exit 143 restored"
    stalled(term, mark, resumed=True)
    assert term.screen.endswith(LEAVE), term.screen[-200:]


def palette_suspend_orphaned():
    """With no job-control shell, Ctrl-Z does not stop the console."""
    term = Terminal(["explore"], env(NO_COLOR="1"), own_group=False)
    term.expect(b"thresh")
    term.send(b"\x1a")
    # The stop is discarded: the console takes the terminal back at once.
    term.expect(b"thresh", entered=2)
    term.send(b"over")
    term.expect(b"> over", b"> overlay ")
    term.send(b"\x1b")
    assert term.finish() == "exit 0 restored"


def palette_resumed_in_background():
    """Resumed without the terminal after a stop it did not ask for, the
    console ends with an error instead of drawing over the new owner."""
    term = Terminal(["explore"], env(NO_COLOR="1"), take_terminal=True)
    term.expect(b"thresh")
    term.drain(0.3)
    mark = len(term.screen)
    os.kill(term.gran, signal.SIGSTOP)
    assert term.report_line() == "stopped raw"
    # "restored" here: the modes are the new owner's, untouched.
    line = term.finish()
    assert line == "exit 1 restored", line
    after = term.screen[mark:]
    assert b"gran explore: terminal is not in the foreground" in after, after
    assert all(code not in after for code in (ENTER, LEAVE, BEGIN_FRAME, END_FRAME, b"\x1b[2J")), after


def palette_foreground_taken():
    """The foreground passes to another job with no stop or resume: the
    console's next frame ends it instead of drawing over that job."""
    term = Terminal(["explore"], env(NO_COLOR="1"))
    term.expect(b"thresh")
    term.drain(0.3)
    mark = len(term.screen)
    os.kill(term.pid, signal.SIGUSR1)  # the harness takes the terminal
    time.sleep(0.5)
    os.kill(term.gran, signal.SIGWINCH)
    line = term.finish()
    assert line == "exit 1 restored", line
    after = term.screen[mark:]
    assert b"gran explore: terminal is not in the foreground" in after, after
    assert all(code not in after for code in (ENTER, LEAVE, BEGIN_FRAME, END_FRAME, b"\x1b[2J")), after


def palette_suspend():
    term = Terminal(["explore"], env(NO_COLOR="1"))
    term.expect(b"thresh")
    term.send(b"over")
    term.expect(b"> overlay ")
    mark = len(term.screen)
    term.send(b"\x1a")  # Ctrl-Z
    assert term.report_line() == "stopped restored"
    term.drain(0.3)
    assert LEAVE in term.screen[mark:], term.screen[-300:]
    frame = term.expect(b"> over", b"> overlay ", entered=2)
    assert b"\x1b[2J" in frame, frame
    term.send(b"\x1b[B")
    term.expect(b"> overlay discard")
    # A stop signal from outside suspends the same way.
    entered = term.screen.count(ENTER)
    os.kill(term.gran, signal.SIGTSTP)
    assert term.report_line() == "stopped restored"
    term.expect(b"> overlay discard", entered=entered + 1)
    term.send(b"\x1b")
    assert term.finish() == "exit 0 restored"


def redirected_side(side, log_file, exists=False):
    """Run `gran explore` with only stdin or only stdout redirected."""
    args = [GRAN, *(["--log-file", str(log_file)] if log_file else []), "explore"]
    master, slave = pty.openpty()
    resize(slave, 80, 24)
    stdin = subprocess.DEVNULL if side == "stdin" else slave
    stdout = subprocess.PIPE if side == "stdout" else slave
    process = subprocess.run(
        args, stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, env=env(), timeout=20
    )
    os.close(slave)
    shown = b""
    while select.select([master], [], [], 0.2)[0]:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        shown += chunk
    os.close(master)
    stdout_bytes = process.stdout if side == "stdout" else shown
    assert process.returncode == 2, (side, log_file, process)
    assert stdout_bytes == b"", (side, log_file, stdout_bytes)
    assert process.stderr == (
        b"gran explore: needs an interactive terminal on stdin and stdout; "
        b"use --list to list commands or --help for usage\n"
    ), (side, process.stderr)
    if log_file and not exists:
        assert not log_file.exists(), (side, "log file created")


def redirected():
    with tempfile.TemporaryDirectory() as scratch:
        for side in ("stdin", "stdout"):
            for log_file in (None, Path(scratch) / f"{side}.log"):
                redirected_side(side, log_file)
            # A log file that already exists is neither written nor truncated.
            existing = Path(scratch) / f"{side}-existing.log"
            existing.write_bytes(b"earlier log\n")
            redirected_side(side, existing, exists=True)
            assert existing.read_bytes() == b"earlier log\n", side
    # TERM=dumb on the controlling terminal is refused the same way, with
    # nothing drawn: no alternate screen, only the reason.
    term = Terminal(["explore"], env(TERM="dumb"))
    assert term.finish() == "exit 2 restored"
    assert b"TERM is unset, empty or dumb" in term.screen, term.screen
    assert b"\x1b[" not in term.screen, term.screen


def same_on_a_terminal(args, cwd):
    """`gran ARGS` with stdin and stdout on a terminal matches a redirected run."""
    redirected_run = subprocess.run(
        [GRAN, *args], stdin=subprocess.DEVNULL, capture_output=True, cwd=cwd, env=env(), timeout=60
    )
    master, slave = pty.openpty()
    resize(slave, 80, 24)
    attrs = termios.tcgetattr(slave)
    attrs[1] &= ~termios.OPOST  # no newline translation, so bytes compare exactly
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    stderr_file = tempfile.TemporaryFile()
    process = subprocess.Popen(
        [GRAN, *args], stdin=slave, stdout=slave, stderr=stderr_file, cwd=cwd, env=env()
    )
    os.close(slave)
    shown = b""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if not select.select([master], [], [], 0.2)[0]:
            if process.poll() is not None:
                break
            continue
        try:
            chunk = os.read(master, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not chunk:
            break
        shown += chunk
    code = process.wait(timeout=5)
    stderr_file.seek(0)
    stderr = stderr_file.read()
    os.close(master)
    assert (code, shown, stderr) == (
        redirected_run.returncode,
        redirected_run.stdout,
        redirected_run.stderr,
    ), (args, code, shown, stderr, redirected_run)
    return code


def other_commands():
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "source").mkdir()
        (root / "source" / "a.txt").write_bytes(b"chunk me\n" * 64)
        assert same_on_a_terminal(["thresh", "source/a.txt"], root) == 0
        subprocess.run(
            [GRAN, "harvest", "source", "store"], cwd=root, check=True, capture_output=True,
            env=env(), timeout=60,
        )
        assert same_on_a_terminal(["verify", "store"], root) == 0
        assert same_on_a_terminal(["verify", "missing"], root) == 2


CASES = {
    "palette-freshness": palette_freshness,
    "palette-plain": palette_plain,
    "palette-color": palette_color,
    "palette-interrupt": palette_interrupt,
    "palette-suspend": palette_suspend,
    "palette-suspend-orphaned": palette_suspend_orphaned,
    "palette-stalled-output": palette_stalled_output,
    "palette-resumed-in-background": palette_resumed_in_background,
    "palette-foreground-taken": palette_foreground_taken,
    "redirected": redirected,
    "other-commands": other_commands,
}

CASES[sys.argv[2]]()
