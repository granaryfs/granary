# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Run a command with a chosen SIGHUP state, whatever this process inherited.

signal_state.py <default|ignored> <open|blocked> <none|process|thread> <command>...

The third word leaves a SIGHUP pending for the process or for its one thread.
"""

import os
import signal
import sys

action, mask, pending, *command = sys.argv[1:]
hangup = {signal.SIGHUP}
wanted = {"default": signal.SIG_DFL, "ignored": signal.SIG_IGN}[action]
blocked = {"open": False, "blocked": True}[mask]
signal.signal(signal.SIGHUP, wanted)
signal.pthread_sigmask(signal.SIG_BLOCK if blocked else signal.SIG_UNBLOCK, hangup)
state = (signal.getsignal(signal.SIGHUP), signal.pthread_sigmask(signal.SIG_BLOCK, []))
if state[0] != wanted or (signal.SIGHUP in state[1]) != blocked:
    sys.exit(f"SIGHUP state is {state}")
{
    "none": lambda: None,
    "process": lambda: os.kill(os.getpid(), signal.SIGHUP),
    "thread": lambda: signal.raise_signal(signal.SIGHUP),
}[pending]()
# Python ignores these two; the command must not inherit that.
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
os.execv(command[0], command)
