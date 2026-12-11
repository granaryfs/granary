#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Socket-free regression tests for the loopback load generator."""

import asyncio
from contextlib import redirect_stderr, redirect_stdout
import csv
import importlib.util
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "fleet_loadgen", Path(__file__).with_name("fleet-loadgen.py")
)
loadgen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(loadgen)


def load_args(**overrides):
    options = dict(endpoint="https://127.0.0.1:1", cacert="unused", digest="fixture",
                   bin_bytes=10_000, range_bytes=100, seed=1, venue="test",
                   backend_delay_s=0, connections=1, rate=[20, 40],
                   duration_s=0.2, drain_s=0.01, rest_s=0,
                   lag_budget_s=0.05, stop_p99_s=8, stop_error_share=0.5,
                   clients=1, wants=35, max_run_s=0.35)
    options.update(overrides)
    return SimpleNamespace(**options)


class LoadTests(unittest.IsolatedAsyncioTestCase):
    async def test_sweep_timeout_records_unfinished_schedule_and_stops(self):
        started = []
        canceled = []
        closed = []

        async def get_range(conn, path, first, length):
            if not started:
                started.append(conn)
                return 206, length
            started.append(conn)
            try:
                await asyncio.Future()
            finally:
                canceled.append(conn)

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", get_range),
              patch.object(loadgen.Conn, "close", lambda conn: closed.append(conn)),
              redirect_stdout(io.StringIO())):
            steps, records = await loadgen.sweep(load_args())

        self.assertEqual(len(steps), 1, "an unfinished step must stop escalation")
        step = steps[0]
        self.assertEqual(
            {key: step.get(key) for key in ("scheduled", "started", "completed",
                                            "timed_out", "not_started")},
            dict(scheduled=4, started=1, completed=0, timed_out=1, not_started=3),
        )
        self.assertEqual(step["sent"], 1)
        self.assertTrue(step.get("drain_timed_out"))
        self.assertIsNone(step["achieved_ok_per_s"])
        self.assertEqual([r["outcome"] for r in records],
                         ["timed_out", "not_started", "not_started", "not_started"])
        self.assertTrue(all(r["status"] is None and r["end_s"] is None for r in records))
        self.assertEqual(canceled, [started[1]])
        self.assertIn(started[1], closed)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "records.csv"
            loadgen.write_outputs(SimpleNamespace(json=None, records=path), steps, records)
            with path.open(newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames,
                                 ["step", "client", "want", "attempt", "scheduled_s",
                                  "start_s", "end_s", "status", "body_bytes", "outcome"])
                self.assertEqual([r["outcome"] for r in reader],
                                 ["timed_out", "not_started", "not_started", "not_started"])

    async def test_stalled_readiness_probe_is_bounded_and_closed(self):
        closed = []

        async def get_range(conn, path, first, length):
            await asyncio.sleep(0.1)
            return 206, length

        for run in (loadgen.sweep, loadgen.fetchers):
            with (self.subTest(run=run.__name__),
                  patch.object(loadgen, "tls_context"),
                  patch.object(loadgen, "READINESS_TIMEOUT_S", 0.01, create=True),
                  patch.object(loadgen.Conn, "get_range", get_range),
                  patch.object(loadgen.Conn, "close", lambda conn: closed.append(conn)),
                  redirect_stdout(io.StringIO())):
                with self.assertRaisesRegex(SystemExit, "readiness probe timed out"):
                    await run(load_args(rate=[], clients=0))
        self.assertEqual(len(set(closed)), 2)

    async def test_fetcher_timeout_keeps_attempts_and_awaits_child_cleanup(self):
        calls = []
        canceled = []
        closed = []

        async def get_range(conn, path, first, length):
            calls.append(conn)
            if len(calls) <= 2:
                return 206, length
            if len(calls) == 3:
                return 503, 0
            try:
                await asyncio.Future()
            finally:
                await asyncio.sleep(0)
                canceled.append(conn)

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", get_range),
              patch.object(loadgen.Conn, "close", lambda conn: closed.append(conn)),
              redirect_stdout(io.StringIO())):
            try:
                (summary,), records = await loadgen.fetchers(load_args())
            except asyncio.TimeoutError:
                self.fail("fetchers must return its records after a run timeout")

        self.assertTrue(summary["timed_out"])
        self.assertEqual(summary["total_wants"], 35)
        self.assertEqual(summary["completed_wants"], 1)
        self.assertEqual(summary["pending_wants"], 34)
        self.assertEqual(summary["completed_clients"], 0)
        self.assertEqual(summary.get("successful_clients"), 0)
        self.assertEqual(summary.get("failed_clients"), 0)
        self.assertIsNone(summary["achieved_ok_per_s"])
        self.assertEqual(summary["attempts"], 32)
        self.assertEqual(summary["other_errors"], 0)
        self.assertEqual([r["status"] for r in records[:2]], [206, 503])
        self.assertEqual([r["outcome"] for r in records[:2]], ["completed", "completed"])
        self.assertEqual([r["outcome"] for r in records[2:]], ["timed_out"] * 30)
        self.assertEqual(set(canceled), set(calls[3:]))
        self.assertLessEqual(set(calls), set(closed))
        self.assertEqual(len(set(closed)), 33)

    async def test_fetcher_counts_a_second_unavailable_as_one_failed_want(self):
        calls = []

        async def get_range(conn, path, first, length):
            calls.append(asyncio.get_running_loop().time())
            return (206, length) if len(calls) == 1 else (503, 0)

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen, "UNAVAILABLE_RETRY_DELAY_S", 0.02),
              patch.object(loadgen.Conn, "get_range", get_range),
              redirect_stdout(io.StringIO())):
            (summary,), records = await loadgen.fetchers(load_args(wants=1, max_run_s=1))

        self.assertEqual([(r["attempt"], r["status"]) for r in records], [(0, 503), (1, 503)])
        self.assertGreaterEqual(calls[2] - calls[1], 0.02)
        self.assertEqual(summary["failed_reads"], 1)
        self.assertEqual(summary.get("completed_wants"), 1)
        self.assertEqual(summary.get("pending_wants"), 0)
        self.assertEqual(summary.get("completed_clients"), 1)
        self.assertEqual(summary.get("successful_clients"), 0)
        self.assertEqual(summary.get("failed_clients"), 1)
        self.assertFalse(summary.get("timed_out"))
        self.assertEqual(summary["completion_s"], dict(p50=None, p95=None, p99=None))


class ArgumentTests(unittest.TestCase):
    def test_invalid_rates_and_durations_are_refused_before_network_work(self):
        common = ["--endpoint", "https://127.0.0.1:1", "--cacert", "unused",
                  "--digest", "fixture", "--bin-bytes", "10000", "--venue", "test"]
        cases = [
            ("sweep", common, "--rate=-1", "--rate"),
            ("sweep", common, "--rate=0", "--rate"),
            ("sweep", common, "--rate=NaN", "--rate"),
            ("sweep", common + ["--rate=10"], "--duration-s=inf", "--duration-s"),
            ("sweep", common + ["--rate=10"], "--drain-s=-1", "--drain-s"),
            ("fetchers", common + ["--clients=1"], "--max-run-s=inf", "--max-run-s"),
            ("delay-proxy", ["--upstream=127.0.0.1:1"], "--delay-s=-1", "--delay-s"),
        ]

        def unexpected(_args):
            self.fail("invalid arguments must be refused before starting the command")

        with (patch.object(loadgen, "sweep", new=unexpected),
              patch.object(loadgen, "fetchers", new=unexpected),
              patch.object(loadgen, "delay_proxy", new=unexpected)):
            for command, required, invalid, label in cases:
                error = io.StringIO()
                with self.subTest(option=invalid), redirect_stderr(error):
                    with self.assertRaises(SystemExit) as refused:
                        loadgen.main([command, *required, invalid])
                    self.assertEqual(refused.exception.code, 2)
                    self.assertIn(f"argument {label}:", error.getvalue())


class ProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_backpressures_a_stalled_receiver_and_closes_after_write_error(self):
        reads = 0
        reading_canceled = asyncio.Event()
        draining = asyncio.Event()
        fail_write = asyncio.Event()

        class Upstream:
            async def read(self, size):
                nonlocal reads
                reads += 1
                return b"x" * size if reads < 100 else b""

        class Client:
            async def read(self, size):
                try:
                    await asyncio.Future()
                finally:
                    reading_canceled.set()

        class Writer:
            closed = False

            def write(self, data):
                self.data = data

            async def drain(self):
                draining.set()
                await fail_write.wait()
                raise BrokenPipeError

            def close(self):
                self.closed = True

        client_writer, upstream_writer = Writer(), Writer()

        async def start_server(handle, host, port):
            self.assertEqual(host, "127.0.0.1")

            class Server:
                sockets = [SimpleNamespace(getsockname=lambda: (host, 8080))]

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *exc):
                    pass

                async def serve_forever(self):
                    await handle(Client(), client_writer)

            return Server()

        args = SimpleNamespace(upstream="127.0.0.1:8081", listen_port=0, delay_s=0.01)
        with (patch.object(loadgen.asyncio, "start_server", start_server),
              patch.object(loadgen.asyncio, "open_connection",
                           return_value=(Upstream(), upstream_writer)),
              redirect_stdout(io.StringIO())):
            proxy = asyncio.create_task(loadgen.delay_proxy(args))
            try:
                await asyncio.wait_for(draining.wait(), 1)
                self.assertLess(reads, 100, "a stalled receiver must stop upstream reads")
                fail_write.set()
                await asyncio.wait_for(proxy, 1)
                self.assertTrue(reading_canceled.is_set())
                self.assertTrue(client_writer.closed and upstream_writer.closed)
            finally:
                fail_write.set()
                proxy.cancel()
                await asyncio.gather(proxy, return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
