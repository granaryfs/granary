# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Exercise the preview driver's read and child-exit deadlines."""

import os
import pty
import signal
import socket
import sys
import time
import unittest
from unittest.mock import patch

DRIVER = sys.argv[1]
PASSED_CHILD = (
    b"running 1 test\n"
    b"test child ... ok\n"
    b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
)


class PreviewDeadline(unittest.TestCase):
    def check_timeout(self, expires):
        driver, child = socket.socketpair()
        self.addCleanup(driver.close)
        self.addCleanup(child.close)
        child.sendall(PASSED_CHILD)
        child.shutdown(socket.SHUT_WR)
        # Keep the socket open so we can drain the unread marker before the
        # last close, which would reset the peer on Linux.
        fd = os.dup(driver.fileno())
        argv = ["driver", "executable", "child", "24", "running 1 test", "key", "x"]

        now = 0
        real_read = os.read

        def monotonic():
            nonlocal now
            current = now
            if expires == "before read":
                now = 16
            return current

        def read(fd, size):
            nonlocal now
            data = real_read(fd, size)
            if expires == "during read":
                now = 16
            return data

        def waitpid(pid, options):
            nonlocal now
            if expires == "after EOF" and options == os.WNOHANG:
                now = 16
                return 0, 0
            return pid, 0

        with (
            patch.object(pty, "fork", return_value=(42, fd)),
            patch.object(sys, "argv", argv),
            patch.object(os, "read", side_effect=read) as read_calls,
            patch.object(os, "waitpid", side_effect=waitpid) as wait_calls,
            patch.object(os, "kill") as kill,
            patch.object(time, "monotonic", monotonic),
        ):
            with self.assertRaises(TimeoutError):
                exec(DRIVER, globals().copy())
            kill.assert_called_once_with(42, signal.SIGKILL)
            self.assertEqual(wait_calls.call_args.args, (42, 0))
            if expires == "before read":
                read_calls.assert_not_called()
            if expires == "after EOF":
                self.assertEqual(wait_calls.call_args_list[0].args, (42, os.WNOHANG))
        if expires == "before read":
            self.assertEqual(driver.recv(len(PASSED_CHILD), socket.MSG_WAITALL), PASSED_CHILD)
        driver.close()
        # Before the deadline the marker triggers a real write to the child.
        child.setblocking(False)
        self.assertEqual(child.recv(1), b"x" if expires == "after EOF" else b"")

    def test_ready_descriptor_cannot_extend_an_expired_deadline(self):
        self.check_timeout("before read")

    def test_read_that_crosses_deadline_cannot_trigger_an_action(self):
        self.check_timeout("during read")

    def test_eof_does_not_allow_unbounded_child_exit_wait(self):
        self.check_timeout("after EOF")

    def test_success_reaped_after_deadline_is_a_timeout(self):
        pid, fd = pty.fork()
        if pid == 0:
            os.write(1, PASSED_CHILD)
            os._exit(0)

        now = 0
        real_waitpid = os.waitpid

        def waitpid(pid, options):
            nonlocal now
            finished, status = real_waitpid(pid, options)
            if finished and options == os.WNOHANG:
                now = 16
            return finished, status

        with (
            patch.object(pty, "fork", return_value=(pid, fd)),
            patch.object(sys, "argv", ["driver", "executable", "child", "24"]),
            patch.object(os, "waitpid", side_effect=waitpid) as wait_calls,
            patch.object(os, "kill") as kill,
            patch.object(time, "monotonic", lambda: now),
        ):
            with self.assertRaises(TimeoutError):
                exec(DRIVER, globals().copy())
            kill.assert_not_called()
            self.assertEqual(wait_calls.call_args.args, (pid, os.WNOHANG))
            self.assertEqual(now, 16)


unittest.main(argv=[sys.argv[0]], verbosity=2)
