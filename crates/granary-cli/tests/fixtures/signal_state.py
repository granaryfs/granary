# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Run a command with a chosen state of one signal, whatever this process inherited.

signal_state.py <signal> <default|ignored> <open|blocked> <none|process|thread> <command>...

The SIGHUP, SIGINT and SIGTERM actions default unless chosen, and their mask
is set together. The fourth word selects whether to queue the chosen signal
for the process or for its one thread.
"""

import os
import signal
import sys

name, action, mask, pending, *command = sys.argv[1:]
chosen = signal.Signals[name]
wanted = {"default": signal.SIG_DFL, "ignored": signal.SIG_IGN}[action]
stops = {signal.SIGHUP, signal.SIGINT, signal.SIGTERM}
blocked = {"open": set(), "blocked": stops}[mask]
for stop in stops:
    signal.signal(stop, signal.SIG_DFL)
signal.signal(chosen, wanted)
signal.pthread_sigmask(signal.SIG_UNBLOCK, stops)
signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
state = (signal.getsignal(chosen), signal.pthread_sigmask(signal.SIG_BLOCK, []) & stops)
if state != (wanted, blocked):
    sys.exit(f"{name} state is {state}")
{
    "none": lambda: None,
    "process": lambda: os.kill(os.getpid(), chosen),
    "thread": lambda: signal.raise_signal(chosen),
}[pending]()
# Python ignores these two; the command must not inherit that.
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
os.execv(command[0], command)
