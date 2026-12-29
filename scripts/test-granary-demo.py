# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the standalone demo's shutdown without a live server."""

from contextlib import suppress
from decimal import Decimal
from itertools import product
import os
from pathlib import Path
import signal
import subprocess
from tempfile import TemporaryDirectory
import unittest


DEMO = Path(__file__).with_name("granary-demo.sh")
FIXTURE = r'''
exit_after=$GRANARY_SELFTEST_DEMO_EXIT_AFTER
fixture_dir=$TMPDIR
phase=running
ticks=0
server_exited() {
    case "$exit_after:$phase" in
        exit-during-kill:kill) return 0 ;;
        term:term|kill:kill|term-probe-refused:kill|kill-probe-refused:kill|file-capture-refused:kill)
            [ "$ticks" -ge 2 ] ;;
        *) return 1 ;;
    esac
}
kill() {
    [ "$#" -eq 2 ] && [ "$2" = "$!" ] || return 1
    case "$1" in
        -TERM) phase=term; ticks=0 ;;
        -KILL)
            phase=kill; ticks=0
            case "$exit_after" in kill-refused*|exit-during-kill) return 1 ;; esac
            ;;
        -0)
            # If shutdown polls with kill -0, simulate a failed probe
            # while the child is still running.
            case "$exit_after:$phase" in
                term-probe-refused:term|kill-probe-refused:kill|kill-refused-probe-refused:kill)
                    return 1 ;;
            esac
            ! server_exited
            ;;
    esac
}
jobs() {
    [ "$#" -ne 0 ] || return 0
    [ "$1" = -p ] || return 2
    if ! server_exited; then
        (
            if [ "$exit_after" = file-capture-refused ]; then
                # The file-size limit blocks writes to regular files.
                # The pipe used by command substitution still carries the PID.
                trap '' XFSZ
                ulimit -f 0 || return 2
            fi
            # Bash jobs can report success after a failed output write.
            printf '%s\n' "$!" || :
        )
    fi
}
sleep() {
    if [ "$phase" = running ]; then
        command sleep "$1"
    else
        printf '%s %s\n' "$phase" "$1" >> "$fixture_dir/shutdown-sleeps"
        ticks=$((ticks + 1))
    fi
}
wait() {
    # Record the attempted wait even if the caller redirects its streams.
    if [ "$#" -ne 1 ] || [ "$1" != "$!" ]; then
        printf 'wrong pid after %s\n' "$phase" >> "$fixture_dir/waits"
        return 127
    fi
    if ! server_exited; then
        printf 'blocked after %s\n' "$phase" >> "$fixture_dir/waits"
        return 97
    fi
    printf 'reaped after %s\n' "$phase" >> "$fixture_dir/waits"
}
'''
TERM_RESISTANT_SERVER = """trap '' TERM
ready
exec sleep 60
"""


class DemoShutdown(unittest.TestCase):
    def run_demo(self, exit_after, server_script="ready\n", *, readback_status=0, removal_status=0,
                 stderr="read"):
        """Run the demo with stand-in commands and check what its shutdown leaves behind."""
        with TemporaryDirectory() as directory:
            commands = {
                "openssl": ":\n",
                "timeout": r"""case "$4" in
    publish) printf 'generated publishing key: ed25519:%064d\n' 0 ;;
    *)
        printf '%s\n' "${HOME%/home}" > "$TMPDIR/demo-work"
        if [ "$GRANARY_SELFTEST_DEMO_READBACK_STATUS" -ne 0 ]; then
            trap '' PIPE # The fixture's own status must survive an unread stderr.
            echo 'fixture readback failed' >&2
            exit "$GRANARY_SELFTEST_DEMO_READBACK_STATUS"
        fi
        cat "$HOME/../source/hello" ;;
esac
""",
                "granary-server": r"""ready() {
    printf '%s\n' "$$" > "$TMPDIR/server-pid"
    echo '"addr":"127.0.0.1:8443"'
}
""" + server_script,
                # Record the directory the demo removes, then remove it or fail.
                "rm": r"""for work; do :; done
printf '%s\n' "$work" > "$TMPDIR/demo-removed"
if [ "$GRANARY_SELFTEST_DEMO_REMOVAL_STATUS" -ne 0 ]; then
    echo 'fixture removal failed' >&2
    exit "$GRANARY_SELFTEST_DEMO_REMOVAL_STATUS"
fi
exec /bin/rm "$@"
""",
            }
            for name, body in commands.items():
                command = Path(directory) / name
                command.write_text("#!/bin/sh\n" + body)
                command.chmod(0o700)
            fixture_env = {"PATH": f"{directory}:/usr/bin:/bin", "TMPDIR": directory,
                           "GRANARY_SELFTEST_DEMO_READBACK_STATUS": str(readback_status),
                           "GRANARY_SELFTEST_DEMO_REMOVAL_STATUS": str(removal_status)}
            if exit_after not in ("real", "real-resistant"):
                # Inject simulated signals and sleeps at Bash startup.
                fixture = Path(directory) / "shutdown-fixture"
                fixture.write_text(FIXTURE)
                fixture_env["BASH_ENV"] = str(fixture)
                fixture_env["GRANARY_SELFTEST_DEMO_EXIT_AFTER"] = exit_after
            waits = Path(directory) / "waits"
            waits.touch()
            sleeps = Path(directory) / "shutdown-sleeps"
            sleeps.touch()
            args = [str(DEMO)] if stderr != "closed" else ["/bin/sh", "-c", 'exec "$0" 2>&-', str(DEMO)]
            unread = None
            if stderr == "unread":
                # A pipe whose read end is closed: a write to it raises SIGPIPE.
                reader, unread = os.pipe()
                os.close(reader)
                self.addCleanup(os.close, unread)
            with subprocess.Popen(
                args, env=fixture_env, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE if unread is None else unread,
                text=True, start_new_session=True,
            ) as demo:
                try:
                    stdout, errors = demo.communicate(timeout=25)
                    if exit_after == "real-resistant":
                        child = int((Path(directory) / "server-pid").read_text())
                        with self.assertRaises(ProcessLookupError, msg="TERM-resistant child survived demo exit"):
                            os.kill(child, 0)
                    work = Path((Path(directory) / "demo-removed").read_text().strip())
                    if stderr != "read":
                        self.assertFalse(errors)
                    elif removal_status:
                        self.assertIn("fixture removal failed", errors)
                        self.assertIn(f"Could not remove the demo work directory: {work}", errors)
                    if not removal_status:
                        self.assertFalse(work.exists(), f"demo work directory survived exit: {work}")
                    if readback_status:
                        self.assertEqual(demo.returncode, readback_status, errors)
                    self.assertEqual(Path((Path(directory) / "demo-work").read_text().strip()), work)
                except subprocess.TimeoutExpired:
                    self.fail("demo did not exit within 25 seconds")
                finally:
                    # A hung demo and any surviving fixture children share this group.
                    with suppress(ProcessLookupError):
                        os.killpg(demo.pid, signal.SIGKILL)
            result = subprocess.CompletedProcess(args, demo.returncode, stdout, errors)
            return result, waits.read_text().splitlines(), sleeps.read_text().splitlines()

    def test_reaps_after_exit_and_refuses_a_server_that_survives_sigkill(self):
        for exit_after, code in (("term", 0), ("kill", 1), ("never", 1)):
            with self.subTest(exit_after=exit_after):
                result, waits, _ = self.run_demo(exit_after)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual("Published a signed sample." in result.stdout, code == 0)
                if exit_after == "never":
                    self.assertIn("exited after SIGKILL", result.stderr)
                    self.assertEqual(waits, [])
                else:
                    self.assertEqual(waits, [f"reaped after {exit_after}"])

    def test_refuses_failed_sigkill_delivery(self):
        for exit_after in ("kill-refused", "kill-refused-probe-refused"):
            with self.subTest(exit_after=exit_after):
                result, waits, _ = self.run_demo(exit_after)
                self.assertEqual(waits, [])
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Could not send SIGKILL", result.stderr)
                self.assertNotIn("exited after SIGKILL", result.stderr)
                self.assertNotIn("Published a signed sample.", result.stdout)

    def assert_reaps_after_sigkill(self, exit_after):
        result, waits, sleeps = self.run_demo(exit_after)
        self.assertEqual(waits, ["reaped after kill"])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Published a signed sample.", result.stdout)
        return result, sleeps

    def test_reaps_child_that_exits_before_sigkill_delivery(self):
        result, sleeps = self.assert_reaps_after_sigkill("exit-during-kill")
        self.assertTrue(sleeps)
        self.assertTrue(all(call.startswith("term ") for call in sleeps), sleeps)
        self.assertIn("did not shut down cleanly", result.stderr)
        self.assertNotIn("Could not send SIGKILL", result.stderr)

    def test_shutdown_confirms_exit_even_if_a_signal_probe_would_fail(self):
        for exit_after in ("term-probe-refused", "kill-probe-refused"):
            with self.subTest(exit_after=exit_after):
                self.assert_reaps_after_sigkill(exit_after)

    def test_job_listing_capture_works_with_zero_file_size_limit(self):
        self.assert_reaps_after_sigkill("file-capture-refused")

    def test_limits_shutdown_polling_to_ten_seconds_per_signal(self):
        result, waits, sleeps = self.run_demo("never")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(waits, [])
        totals = {"term": Decimal(0), "kill": Decimal(0)}
        for call in sleeps:
            phase, seconds = call.split()
            totals[phase] += Decimal(seconds)
        for phase, seconds in totals.items():
            with self.subTest(phase=phase):
                self.assertGreater(seconds, 0)
                self.assertLessEqual(seconds, 10)

    def test_preserves_the_status_of_a_real_child_that_exits_on_sigterm(self):
        result, _, _ = self.run_demo("real", """trap 'exit 43' TERM
ready
sleep 5
""")
        self.assertEqual(result.returncode, 43, result.stderr)
        self.assertNotIn("Published a signed sample.", result.stdout)

    def test_escalates_for_a_live_child_that_ignores_sigterm(self):
        result, _, _ = self.run_demo("real-resistant", TERM_RESISTANT_SERVER)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("did not shut down cleanly", result.stderr)
        self.assertNotIn("Could not send SIGKILL", result.stderr)
        self.assertNotIn("exited after SIGKILL", result.stderr)
        self.assertNotIn("Published a signed sample.", result.stdout)

    def test_failed_readback_preserves_status_and_stops_live_server(self):
        # run_demo checks the readback status, the stopped server and the removal.
        for removal_status in (0, 53):
            with self.subTest(removal_status=removal_status):
                result, _, _ = self.run_demo("real-resistant", TERM_RESISTANT_SERVER,
                                             readback_status=47, removal_status=removal_status)
                self.assertIn("fixture readback failed", result.stderr)
                self.assertIn("did not shut down cleanly", result.stderr)
                self.assertNotIn("Published a signed sample.", result.stdout)

    def test_unwritable_stderr_preserves_the_exit_status(self):
        # A failed removal makes the exit trap report on stderr.
        for stderr, (readback_status, removal_status, code) in product(
                ("closed", "unread"), ((47, 53, 47), (0, 53, 53), (0, 0, 0))):
            with self.subTest(stderr=stderr, readback_status=readback_status, removal_status=removal_status):
                result, waits, _ = self.run_demo("term", readback_status=readback_status,
                                                 removal_status=removal_status, stderr=stderr)
                self.assertEqual(result.returncode, code)
                self.assertEqual(waits, ["reaped after term"])

    def test_removal_failure_alone_fails_the_demo(self):
        result, waits, _ = self.run_demo("term", removal_status=53)
        self.assertEqual(result.returncode, 53, result.stderr)
        self.assertEqual(waits, ["reaped after term"])
        self.assertIn("Published a signed sample.", result.stdout)


if __name__ == "__main__":
    unittest.main()
