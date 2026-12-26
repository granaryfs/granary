# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Run a command that may not wait for a signal: the kernel answers EPERM.

refuse_signal_wait.py <command>...
"""

import ctypes
import os
import platform
import signal
import struct
import sys

PR_SET_SECCOMP, PR_SET_NO_NEW_PRIVS, FILTER = 22, 38, 2
# rt_sigtimedwait
number = {"x86_64": 128, "aarch64": 137}[platform.machine()]
LOAD, EQUAL, RETURN = 0x20, 0x15, 0x06
ALLOW, REFUSE = 0x7FFF0000, 0x00050001
# Load the call's number; the wait goes to the third step, others skip it.
steps = [(LOAD, 0, 0, 0), (EQUAL, 0, 1, number), (RETURN, 0, 0, REFUSE), (RETURN, 0, 0, ALLOW)]
code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *step) for step in steps))
program = ctypes.create_string_buffer(struct.pack("HP", len(steps), ctypes.addressof(code)))
prctl = ctypes.CDLL(None, use_errno=True).prctl
none = ctypes.c_ulong(0)
for arguments in [
    (PR_SET_NO_NEW_PRIVS, ctypes.c_ulong(1), none, none, none),
    (PR_SET_SECCOMP, ctypes.c_ulong(FILTER), program, none, none),
]:
    if prctl(*arguments):
        sys.exit(f"prctl {arguments[0]}: {os.strerror(ctypes.get_errno())}")
# Under nohup it would be ignored, and an ignored SIGHUP is never waited for.
signal.signal(signal.SIGHUP, signal.SIG_DFL)
os.execv(sys.argv[1], sys.argv[1:])
