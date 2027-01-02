#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Exercise the mount measurement's timing and accounting without FUSE."""

import io
import os
import runpy
import signal
import socket
import ssl
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr
from http.client import HTTPResponse, IncompleteRead
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread, Timer, active_count
from types import SimpleNamespace
from unittest.mock import Mock, patch

READ_COUNTERS = ('{"level":"INFO","target":"granary_client::event",'
                 '"event":"client.mount.read_counters",'
                 '"message":"mount teardown: read-path counters for the read phase",'
                 '"via":"shutdown","inflight_high_water":1,"window":32,'
                 '"origin_requests":71,"ram_hits":80,"cache_hits":80}')


class FakeClock:
    """Advance probe time without sleeping."""

    def __init__(self, now=0.0):
        self.now = now

    def advance(self, seconds):
        """Add elapsed seconds to the simulated time."""
        self.now += seconds


@contextmanager
def pollable_listener():
    """Give the real server a pollable socket without opening a TCP listener."""
    listener, peer = socket.socketpair()

    def activate(server):
        """Replace the unbound socket before the server starts polling."""
        server.socket.close()
        server.socket = listener

    with (listener, peer, patch.object(ThreadingHTTPServer, "server_bind"),
          patch.object(ThreadingHTTPServer, "server_activate", activate)):
        yield listener, peer


def interrupt_origin_start(cert, key, phase):
    """Interrupt real server startup in a subprocess isolated from the test runner."""
    signal.signal(signal.SIGINT, signal.default_int_handler)
    script = runpy.run_path(Path(__file__).with_name("measure-mount-reads.py"))
    start, run, fileno = Thread.start, Thread.run, ThreadingHTTPServer.fileno
    serving, poll = Event(), Event()
    native_name = "_start_joinable_thread" if hasattr(threading, "_start_joinable_thread") else "_start_new_thread"
    native_start = getattr(threading, native_name)
    native_started = False

    def ready(server):
        """Observe when the server registers its socket for polling."""
        serving.set()
        return fileno(server)

    def wait_to_poll(worker):
        """Hold the started thread before its server loop for the startup fault."""
        poll.wait()
        run(worker)

    def interrupt(worker):
        """Interrupt before or after the real thread start, or arm the native fault."""
        if phase == "before":
            raise KeyboardInterrupt
        start(worker)
        if phase == "starting":
            return
        if phase == "serving" and not serving.wait(2):
            raise RuntimeError("the origin did not begin polling")
        try:
            signal.raise_signal(signal.SIGINT)
        finally:
            poll.set()

    def interrupt_native(*args, **kwargs):
        """Send SIGINT from inside Thread.start before the native thread is launched."""
        nonlocal native_started
        if phase == "starting":
            signal.raise_signal(signal.SIGINT)
        result = native_start(*args, **kwargs)
        native_started = True
        return result

    if phase != "started":
        poll.set()
    with (pollable_listener() as (listener, _), patch.object(ThreadingHTTPServer, "fileno", ready),
          patch.object(threading, native_name, interrupt_native),
          patch.object(Thread, "start", interrupt), patch.object(Thread, "run", wait_to_poll)):
        try:
            with script["delaying_origin"]("unused", cert, key):
                raise AssertionError("the interrupted origin was yielded")
        except KeyboardInterrupt:
            if phase == "starting" and not native_started:
                raise AssertionError("SIGINT interrupted native thread startup")
            if active_count() != 1 or listener.fileno() != -1:
                raise AssertionError("the origin left its thread or socket open")


class MountReadsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = runpy.run_path(Path(__file__).with_name("measure-mount-reads.py"))

    def test_held_requests_share_release_and_count_overlap(self):
        delay = self.script["BodyDelay"](8, hold=True)
        self.assertEqual(delay.begin("a", 100), 8)
        self.assertTrue(delay.started.is_set())
        self.assertEqual(delay.begin("b", 102), 6)
        delay.end()
        delay.end()
        self.assertEqual(delay.begin("a", 110), 0)
        delay.end()
        self.assertEqual((delay.active, delay.peak, delay.requests), (0, 2, 3))
        self.assertEqual(delay.extents, {"a", "b"})

    def test_fixed_delay_applies_to_every_body(self):
        delay = self.script["BodyDelay"](0.02)
        self.assertEqual(delay.begin("a", 100), 0.02)
        self.assertEqual(delay.begin("b", 102), 0.02)

    def test_latency_summary_uses_nearest_rank(self):
        self.assertEqual(self.script["latencies"](range(20, 0, -1)), (10, 19, 20))

    def test_read_counters_use_top_level_fields_and_observed_sample_counts(self):
        rows = {"quiet": {"samples": {"ram": 20, "disk": 20}},
                "1": {"samples": {"ram": 1, "disk": 2}}, "burst": {"samples": {}}}
        self.assertEqual(self.script["cache_hits"](READ_COUNTERS, rows), {"ram": 80, "disk": 80})
        counters = READ_COUNTERS.replace('"ram_hits":80,"cache_hits":80', '"ram_hits":21,"cache_hits":22')
        self.assertEqual(self.script["cache_hits"](counters, rows), {"ram": 21, "disk": 22})
        with self.assertRaisesRegex(RuntimeError, "both sets of cache hits"):
            self.script["cache_hits"](counters.replace('"cache_hits":22', '"cache_hits":21'), rows)

    def test_publish_refusal_includes_stdout(self):
        lab = self.script["LAB"]
        args = SimpleNamespace(gran="gran", results=Path("/example"))
        refusal = b'{"reason":"store ancestor must be owned by root or the effective uid"}'
        with patch.object(lab["run"].__globals__["subprocess"], "run",
                          return_value=SimpleNamespace(returncode=1, stdout=refusal, stderr=b"")):
            with self.assertRaisesRegex(RuntimeError, "store ancestor must be owned"):
                lab["publish"](args, args.results, args.results, 1, [], show_failure_stdout=True)

    def test_main_enters_a_private_mount_namespace(self):
        main = self.script["main"]
        with (patch("sys.argv", ["measure-mount-reads.py"]), patch("sys.platform", "linux"),
              patch("os.geteuid", return_value=0), patch("os.execvp") as launch,
              patch("os.access", return_value=True), patch("ssl.OPENSSL_VERSION", "OpenSSL 3.5.0"),
              patch.dict(main.__globals__, {"measure": Mock(side_effect=AssertionError)})):
            main()
        program, command = launch.call_args.args
        self.assertEqual(program, "unshare")
        self.assertEqual(command[:5], ["unshare", "--mount", "--propagation", "private", "--"])

    def test_main_reports_missing_binaries_before_launch(self):
        main = self.script["main"]
        with (patch("sys.argv", ["measure-mount-reads.py"]), patch("sys.platform", "linux"),
              patch("os.geteuid", return_value=0), patch("os.access", return_value=False),
              patch("os.execvp") as launch, patch("sys.stderr") as error,
              self.assertRaises(SystemExit) as refusal):
            main()
        launch.assert_not_called()
        self.assertEqual(refusal.exception.code, 2)
        self.assertTrue(error.write.call_args.args[0].rstrip().endswith(
            "cargo build --locked -p granary-cli -p granary-server"))

    def test_main_reports_old_openssl_before_launch(self):
        main = self.script["main"]
        with (patch("sys.argv", ["measure-mount-reads.py"]), patch("sys.platform", "linux"),
              patch("os.geteuid", return_value=0), patch("os.access", return_value=True),
              patch("ssl.OPENSSL_VERSION", "OpenSSL 3.0.13 30 Jan 2024"),
              patch("os.execvp") as launch, patch("sys.stderr") as error,
              self.assertRaises(SystemExit) as refusal):
            main()
        launch.assert_not_called()
        self.assertEqual(refusal.exception.code, 2)
        self.assertIn("this Python uses OpenSSL 3.0.13, but GranaryFS accepts only", error.write.call_args.args[0])

    def test_fixture_uses_private_run_and_var_tmp(self):
        measure = self.script["measure"]
        run = Mock()
        with (patch.dict(measure.__globals__, {"RUN": run}),
              patch("tempfile.mkdtemp", side_effect=InterruptedError) as scratch,
              patch("signal.signal"), self.assertRaises(InterruptedError)):
            measure()
        run.assert_called_once_with("mount", "-t", "tmpfs", "-o", "mode=0755,nodev,nosuid", "tmpfs", "/run")
        self.assertEqual(scratch.call_args.kwargs["dir"], "/var/tmp")

    def test_interrupted_mount_cleans_up_only_its_image(self):
        """Check the resolved disk target before removing scratch created through a symlink."""
        measure = self.script["measure"]
        lab = self.script["LAB"]
        owned, foreign = b"/dev/loop7 ext4\n", b"/dev/loop8 ext4\n"
        for source in (owned, foreign, b""):
            with self.subTest(source=source), TemporaryDirectory() as parent:
                root = Path(parent).resolve()
                work = root / "scratch with spaces"
                work.mkdir()
                alias = root / "alias"
                alias.symlink_to(root, target_is_directory=True)
                payload = work / "disk" / "keep"
                mounted = False

                def run(program, *args):
                    """Interrupt the loop mount and simulate its resulting device state."""
                    nonlocal mounted
                    if program == "mount" and args[0] == "-o":
                        mounted = bool(source)
                        if mounted:
                            payload.write_bytes(b"mounted filesystem data")
                        raise KeyboardInterrupt
                    if program == "umount":
                        mounted = False
                    return {"findmnt": source, "losetup": b"/dev/loop7\n"}.get(program, b"")

                command = Mock(side_effect=run)
                with (patch.dict(measure.__globals__, {"RUN": command}),
                      patch.dict(os.environ), patch("signal.signal"),
                      patch("tempfile.mkdtemp", return_value=str(alias / work.name)),
                      patch.dict(lab, {"tls_keys": Mock(return_value=(None, None, None)),
                                       "mount_id": lambda path: "42" if mounted and path == payload.parent else None}),
                      redirect_stderr(io.StringIO()) as stderr,
                      self.assertRaises((KeyboardInterrupt, SystemExit)) as failure):
                    measure()
                unmounts = [call.args for call in command.call_args_list if call.args[0] == "umount"]
                self.assertEqual(unmounts, [("umount", "--", payload.parent)] if source == owned else [])
                if source == foreign:
                    self.assertTrue(payload.is_file(), "scratch cleanup erased the mounted file")
                    self.assertEqual(payload.read_bytes(), b"mounted filesystem data")
                    self.assertIsInstance(failure.exception, SystemExit)
                    self.assertEqual(failure.exception.code, 1)
                    self.assertIn(f"a filesystem is still mounted at {payload.parent}", stderr.getvalue())
                    self.assertIn(f"sudo ls -la -- '{work}'", stderr.getvalue())
                else:
                    self.assertFalse(work.exists())
                    self.assertIsInstance(failure.exception, KeyboardInterrupt)

    def test_scratch_is_kept_when_mount_cleanup_cannot_be_verified(self):
        """Preserve files when the view remains mounted or a mount lookup fails."""
        measure = self.script["measure"]
        for target, lookup, reason in (("view", "42", "a filesystem is still mounted at"),
                                       ("disk", RuntimeError("mount lookup failed"), "mount lookup failed"),
                                       ("disk", KeyboardInterrupt(), "interrupted")):
            with self.subTest(reason=reason), TemporaryDirectory() as scratch:
                view = Path(scratch) / "view"
                view.mkdir()
                payload = view / "keep"
                payload.write_bytes(b"fixture data")
                def mount_id(path):
                    """Report the selected mount state or fail its lookup."""
                    if path.name == target:
                        if isinstance(lookup, BaseException):
                            raise lookup
                        return lookup
                    return None

                with (patch.dict(measure.__globals__, {"RUN": Mock(),
                                                      "baseline": Mock(side_effect=InterruptedError)}),
                      patch.dict(os.environ), patch("signal.signal"),
                      patch("tempfile.mkdtemp", return_value=scratch),
                      patch.dict(self.script["LAB"], {"mount_id": mount_id}),
                      redirect_stderr(io.StringIO()) as stderr,
                      self.assertRaises((InterruptedError, SystemExit)) as failure):
                    measure()
                self.assertTrue(payload.is_file(), "scratch cleanup erased the file")
                self.assertEqual(payload.read_bytes(), b"fixture data")
                self.assertIsInstance(failure.exception, SystemExit)
                self.assertEqual(failure.exception.code, 1)
                self.assertIn(reason, stderr.getvalue())

    def test_view_unmount_precedes_daemon_stop_and_disk_unmount_follows_it(self):
        baseline = self.script["baseline"]
        events = []

        @contextmanager
        def process(*args):
            """Record when the fixture exits the daemon's process guard."""
            try:
                yield object()
            finally:
                events.append("stop")

        unmount = Mock(side_effect=lambda path, image=None: events.append(path.name))

        with (TemporaryDirectory() as scratch,
              patch.dict(baseline.__globals__, {"RUN": Mock(), "unmount_fixture": unmount,
                  "delaying_origin": Mock(return_value=nullcontext(SimpleNamespace(server_port=1)))}),
              patch.dict(self.script["LAB"], {"tls_keys": Mock(return_value=(None, None, None)),
                  "granary_server": Mock(return_value=nullcontext((None, "localhost"))),
                  "publish": Mock(), "publisher_key": Mock(), "process": process,
                  "mount_id": Mock(return_value="42"),
                  "wait_for": Mock(side_effect=InterruptedError)}), self.assertRaises(InterruptedError)):
            baseline(Path(scratch))
        self.assertEqual(events, ["view", "stop", "disk"])

    def test_cold_timing_excludes_probe_schedule(self):
        cell = self.script["cell"]
        origin = SimpleNamespace()
        clock = FakeClock(1.0)

        def read(*_):
            """Finish the one cold read before the probes are scheduled."""
            origin.delay.begin("extent", clock.now)
            origin.delay.end()
            clock.advance(0.05)

        def submit(operation, *args):
            """Run the small timing control immediately and expose its result as a future."""
            return Mock(result=Mock(return_value=operation(*args)))

        with (patch.dict(cell.__globals__, {"read_grain": read, "sleep": clock.advance, "RUN": Mock(),
                                            "monotonic": lambda: clock.now, "SAMPLES": 1}),
              TemporaryDirectory() as scratch):
            view = Path(scratch)
            for label in ("quiet", "1"):
                (view / f"stat-{label}-0").touch()
            (view / "cold-1-0").touch()
            with patch.dict(cell.__globals__, {"direct": None}):
                pool = SimpleNamespace(submit=submit)
                self.assertIsNone(cell(pool, origin, view, {}, {}, "quiet")["cold_ms"])
                result = cell(pool, origin, view, {"cold-1-0": b""}, {}, "1")
        self.assertAlmostEqual(result["cold_ms"], 50)

    def test_probes_wait_after_completion_and_stop_at_release(self):
        probe = self.script["probe"]
        clock = FakeClock()
        starts = []

        def operation(_):
            """Record a probe start and spend 250 ms in the simulated request."""
            starts.append(round(clock.now, 2))
            clock.advance(0.25)

        with patch.dict(probe.__globals__, {"monotonic": lambda: clock.now, "sleep": clock.advance}):
            result = probe(operation, 0.9)
        self.assertIsInstance(result, tuple, "probe results omit the pre-release completion count")
        samples, completed_before_release = result
        self.assertEqual(starts, [0.0, 0.35, 0.70])
        self.assertEqual(len(samples), 3)
        self.assertEqual(completed_before_release, 2)

    def test_thread_peak_samples_until_reads_finish(self):
        peak = self.script["thread_peak"]
        with patch.dict(peak.__globals__, {"status_fields": Mock(side_effect=[
                {"Threads": "7"}, {"Threads": "12"}, {"Threads": "8"}])}):
            done = Mock()
            done.wait.side_effect = [False, False, True]
            self.assertEqual(peak(Path("status"), done), 12)

    def test_interrupted_origin_start_stops_the_server(self):
        """A signal during startup must close the socket and let the process exit."""
        with TemporaryDirectory() as scratch:
            cert, key, _ = self.script["LAB"]["tls_keys"](Path(scratch))
            for phase in ("before", "starting", "started", "serving"):
                with self.subTest(phase=phase):
                    try:
                        result = subprocess.run(
                            [sys.executable, "-I", "-c",
                             "import runpy, sys; runpy.run_path(sys.argv[1])"
                             "['interrupt_origin_start'](*sys.argv[2:])",
                             __file__, str(cert), str(key), phase],
                            capture_output=True, text=True, timeout=5)
                    except subprocess.TimeoutExpired:
                        self.fail(f"origin startup interrupted at {phase} hung for five seconds")
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_origin_stops_after_readiness_without_a_connection(self):
        """Bound shutdown when the operation after the readiness poll must wait again."""
        accepting, timed_out = Event(), Event()

        def get_request(server):
            """Consume the readiness byte and model an accept with nothing queued."""
            server.socket.recv(1)
            accepting.set()
            try:
                server.socket.recv(1)
            except TimeoutError:
                timed_out.set()
                raise
            raise ConnectionAbortedError

        with (TemporaryDirectory() as scratch, pollable_listener() as (_, peer),
              patch.object(ThreadingHTTPServer, "get_request", get_request)):
            cert, key, _ = self.script["LAB"]["tls_keys"](Path(scratch))
            peer.sendall(b"x")
            # Release the pending read if the listener has lost its timeout.
            watchdog = Timer(2, peer.shutdown, (socket.SHUT_WR,))
            watchdog.start()
            try:
                with self.script["delaying_origin"]("unused", cert, key):
                    self.assertTrue(accepting.wait(1), "the origin did not attempt to accept")
                self.assertTrue(timed_out.is_set(), "the origin needed the watchdog to stop")
            finally:
                watchdog.cancel()
                watchdog.join()

    def test_fixture_allows_32_overlapping_tls_requests(self):
        clients = 32
        arrived = Barrier(clients, timeout=5)

        def connection(*args, **kwargs):
            """Hold each upstream reply until every downstream request has arrived."""
            def reply():
                """Release the replies together after the expected fan-out."""
                if arrived is not None:
                    arrived.wait()
                return SimpleNamespace(status=206, read=lambda: b"grain", getheader=lambda _: None)

            return SimpleNamespace(request=Mock(), getresponse=reply, close=Mock())

        # Connected sockets exercise TLS and HTTP workers where TCP bind is denied.
        with (TemporaryDirectory() as scratch, ExitStack() as held, pollable_listener(),
              patch("http.client.HTTPSConnection", side_effect=connection)):
            cert, key, _ = self.script["LAB"]["tls_keys"](Path(scratch))
            context = ssl.create_default_context(cafile=str(cert))
            with self.script["delaying_origin"]("unused", cert, key) as fixture:
                fixture.delay = self.script["BodyDelay"](0.02)
                self.assertNotIsInstance(fixture.socket, ssl.SSLSocket)
                self.assertGreaterEqual(fixture.request_queue_size, clients)
                raw, accepted = socket.socketpair()
                with raw, accepted:
                    fixture.process_request(accepted, ("127.0.0.1", 0))

                    def request(index):
                        """Send one distinct TLS range request to a fixture worker."""
                        raw, accepted = socket.socketpair()
                        with raw, accepted:
                            raw.settimeout(8)
                            fixture.process_request(accepted, ("127.0.0.1", index))
                            with context.wrap_socket(raw, server_hostname="localhost") as client:
                                client.sendall(f"GET /bin/{index} HTTP/1.1\r\nHost: localhost\r\n"
                                               "Range: bytes=0-4\r\nConnection: close\r\n\r\n".encode())
                                with HTTPResponse(client) as response:
                                    response.begin()
                                    return response.read()

                    with ThreadPoolExecutor(max_workers=clients) as pool:
                        responses = list(pool.map(request, range(clients)))
                self.assertEqual(responses, [b"grain"] * clients)
                self.assertEqual((fixture.delay.requests, fixture.delay.peak), (clients, clients))
                arrived = None
                fixture.delay = self.script["BodyDelay"](10, hold=True)
                raw, accepted = socket.socketpair()
                held.enter_context(raw)
                held.enter_context(accepted)
                raw.settimeout(12)
                fixture.process_request(accepted, ("127.0.0.1", 0))
                client = held.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
                client.sendall(b"GET /bin/held HTTP/1.1\r\nHost: localhost\r\n"
                               b"Range: bytes=0-4\r\nConnection: close\r\n\r\n")
                response = held.enter_context(HTTPResponse(client))
                response.begin()
            with self.assertRaises((IncompleteRead, ConnectionError)):
                response.read()


if __name__ == "__main__":
    unittest.main()
