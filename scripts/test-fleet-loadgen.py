#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Socket-free regression tests for the loopback load generator."""

import asyncio
from contextlib import asynccontextmanager, contextmanager, redirect_stderr, redirect_stdout
import csv
import errno
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import random
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch


SPEC = importlib.util.spec_from_file_location(
    "fleet_loadgen", Path(__file__).with_name("fleet-loadgen.py")
)
loadgen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(loadgen)


def load_args(**overrides):
    options = dict(endpoint="https://127.0.0.1:1", cacert="unused", digest="fixture",
                   bin_bytes=10_000, range_bytes=100, first_byte=0, seed=1, venue="test",
                   backend_delay_s=0, connections=1, rate=[20, 40],
                   duration_s=0.2, drain_s=1, rest_s=0,
                   lag_budget_s=0.05, stop_p99_s=8, stop_error_share=0.5,
                   clients=1, wants=35, max_run_s=0.35)
    options.update(overrides)
    return SimpleNamespace(**options)


def streams(reply=None, writes=None):
    reader = asyncio.StreamReader()
    if reply == b"":
        reader.feed_eof()

    def write(data):
        if writes is not None:
            writes.append(data)
        if reply:
            reader.feed_data(reply)
            reader.feed_eof()

    writer = SimpleNamespace(is_closing=lambda: False, can_write_eof=lambda: False, write=write,
                             drain=lambda: asyncio.sleep(0), close=lambda: None,
                             wait_closed=AsyncMock())
    return reader, writer


FULL = b"HTTP/1.1 206 OK\r\nContent-Length: 3\r\nContent-Range: bytes 4-6/*\r\n\r\nabc"
FULL_AT_ZERO = FULL.replace(b"4-6", b"0-2")
# What fetchers asked for and reported before --frames existed.
RECORDED_RANGES = [(140891, 118000), (596853, 118000), (841235, 118000), (800875, 118000)]
RECORDED_SUMMARY_FIELDS = [
    "achieved_ok_per_s", "attempts", "backend_delay_s", "clients",
    "clients_with_failed_reads", "completed_clients", "completed_wants", "completion_s",
    "connection_setup", "failed_clients", "failed_reads", "label", "ok_206", "other_errors",
    "pending_wants", "range_bytes", "sender_errors", "sender_limited", "service_s",
    "shed_503", "short_reads", "successful_clients", "timed_out", "timed_out_attempts",
    "total_wants", "venue", "wants_per_client"]


class FakeClock:
    def __init__(self, *, wakeup_lag=0, cooperative=False):
        self.now = 0.0
        self.wakeup_lag = wakeup_lag
        self.cooperative = cooperative
        self.yield_once = asyncio.sleep

    def monotonic(self):
        return self.now

    async def sleep(self, seconds):
        self.now += seconds + self.wakeup_lag
        if self.cooperative:
            await self.yield_once(0)

    @contextmanager
    def patched(self, *, sleep=None):
        with (patch.object(loadgen, "time", self),
              patch.object(asyncio, "sleep", self.sleep if sleep is None else sleep)):
            yield


class RequestConcurrency:
    def __init__(self, delay=0):
        self.active = self.peak = 0
        self.delay = delay

    async def respond(self, path, first, length):
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(self.delay)
            return 206, length
        finally:
            self.active -= 1


def successful_response(answered):
    async def respond(conn, path, first, length):
        answered.set()
        return 206, length

    return respond


class LoadTests(unittest.IsolatedAsyncioTestCase):
    async def read_response(self, reply, *, writes=None, keep=None):
        conn = loadgen.Conn("127.0.0.1", 1, None)
        conn.reader, conn.writer = streams(reply, writes)
        result = await loadgen.one_request(conn, "/bin/test", 4, 3)
        if keep is not None:
            self.assertEqual(conn.writer is not None, keep)
        return result

    @contextmanager
    def stalled_requests(self, initial_statuses, *, yield_on_cancel=False):
        replies = iter(initial_statuses)
        calls, canceled, closed = [], [], []

        async def get_range(conn, path, first, length):
            calls.append(conn)
            status = next(replies, None)
            if status is not None:
                return status, length if status == 206 else 0
            try:
                await asyncio.Future()
            finally:
                if yield_on_cancel:
                    await asyncio.sleep(0)
                canceled.append(conn)

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", get_range),
              patch.object(loadgen.Conn, "close", lambda conn: closed.append(conn)),
              redirect_stdout(io.StringIO())):
            yield calls, canceled, closed

    @contextmanager
    def successful_sweep(self):
        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", return_value=(206, 100)),
              redirect_stdout(io.StringIO())):
            yield

    async def test_scrape_load_requires_complete_body(self):
        body = b"granary_server_metrics_schema_version 1\n"
        head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        for reply, expected, stalled in (
            (head + body, 0, False),
            (head + body[:-1], 1, False),
            (head.replace(b"200 OK", b"401 Unauthorized") + body, 1, False),
            (head.replace(b"200 OK", b"401 Unauthorized") + body, 1, True),
            (head.replace(b"\r\n\r\n", b"\r\nTransfer-Encoding: chunked\r\n\r\n") + body, 1, False),
        ):
            reader, writer = streams(reply)
            writer.transport = SimpleNamespace(abort=lambda: None, pause_reading=lambda: None)
            args = SimpleNamespace(endpoint="https://127.0.0.1:9843",
                                   credentials_dir=Path("."), duration_s=1, stalled=stalled)
            with (FakeClock().patched(),
                  patch.object(loadgen, "tls_context"),
                  patch.object(Path, "open", return_value=io.BytesIO(b"a" * 64 + b"\n")),
                  patch.object(loadgen.socket, "socket"),
                  patch.object(asyncio.get_running_loop(), "sock_connect", new_callable=AsyncMock),
                  patch.object(asyncio, "open_connection", return_value=(reader, writer)),
                  redirect_stdout(io.StringIO()) as output):
                self.assertEqual(await loadgen.scrape_load(args), expected)
            observations = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(observations[0].get("scrape_load"), "ready" if expected == 0 else None)

    async def test_stalled_scrape_holds_after_connect_timeout(self):
        """A two-second handshake leaves the full five-second stalled hold available."""
        clock = FakeClock()
        preflight = True

        @asynccontextmanager
        async def timeout(seconds):
            """Apply the deadline to the same fake time as the connect and hold."""
            started = clock.now
            yield
            if clock.now - started > seconds:
                raise TimeoutError

        async def connect(*args, **kwargs):
            """Spend two seconds handshaking TLS and return a mock stream."""
            nonlocal preflight
            if kwargs.get("ssl") and not preflight:
                await clock.sleep(2)
            preflight = False
            body = b"granary_server_metrics_schema_version 1\n"
            head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode()
            reader, writer = streams(head + body)
            writer.transport = SimpleNamespace(abort=lambda: None, pause_reading=lambda: None)
            return reader, writer

        async def gather(*workers):
            """Give each worker an independent timeline after preflight."""
            results = []
            started = clock.now
            for worker in workers:
                clock.now = started
                results.append(await worker)
            return results

        args = SimpleNamespace(endpoint="https://127.0.0.1:9843",
                               credentials_dir=Path("."), duration_s=10, stalled=True)
        with (clock.patched(), patch.object(loadgen, "tls_context"),
              patch.object(asyncio, "gather", gather),
              patch.object(Path, "open", return_value=io.BytesIO(b"a" * 64)),
              patch.object(loadgen.socket, "socket"),
              patch.object(asyncio.get_running_loop(), "sock_connect", new_callable=AsyncMock),
              patch.object(asyncio, "open_connection", side_effect=connect),
              patch.object(asyncio, "timeout", timeout),
              redirect_stdout(io.StringIO()) as output):
            self.assertEqual(await loadgen.scrape_load(args), 0)
        observations = [json.loads(line) for line in output.getvalue().splitlines()]
        ready = {"scrape_load": "ready"}
        self.assertEqual(observations.count(ready), 1)
        self.assertEqual(observations[observations.index(ready) + 1], {"scrape_load": "holding"})
        stalled = observations[observations.index(ready) + 2]
        self.assertEqual(stalled["result"], "request_sent_without_reading")
        self.assertAlmostEqual(stalled["end_s"] - stalled["start_s"], 7)

    @contextmanager
    def load_with_fake_clock(self, clock, *, sleep=None):
        with (patch.object(loadgen, "tls_context"), patch.object(loadgen, "check_readiness"),
              clock.patched(sleep=sleep), redirect_stdout(io.StringIO())):
            yield

    @contextmanager
    def fetchers_with_responder(self, respond):
        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen, "check_readiness", return_value=None),
              patch.object(loadgen.Conn, "get_range", respond), redirect_stdout(io.StringIO())):
            yield

    async def test_partial_body_bytes_survive_eof_and_timeout(self):
        for timed_out in (False, True):
            for received in (17, 65_536, 65_537):
                with self.subTest(timed_out=timed_out, received=received):
                    reader, writer = streams()
                    header = (b"HTTP/1.1 206 OK\r\nContent-Length: 65538\r\n"
                              b"Content-Range: bytes 0-65537/*\r\n\r\n")

                    def respond(_data):
                        reader.feed_data(header + b"x" * received)
                        if not timed_out:
                            reader.feed_eof()

                    writer.write = respond
                    writer.drain = AsyncMock()
                    conn = loadgen.Conn("127.0.0.1", 1, None)
                    conn.reader, conn.writer = reader, writer
                    origin = loadgen.time.monotonic()
                    record = loadgen.request_record(0, 0, 0, 0, 0)
                    request = loadgen.record_request(conn, "/bin/test", 0, 65_538,
                                                     origin, record)
                    if timed_out:
                        task = asyncio.create_task(request)
                        await asyncio.sleep(0)
                        task.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await task
                    else:
                        await request
                    self.assertTrue(record["sent"])
                    self.assertEqual(record["outcome"], "timed_out" if timed_out else "completed")
                    self.assertEqual(record["status"], None if timed_out else 0)
                    self.assertEqual(record["body_bytes"], received)

    async def test_error_body_limit_is_independent_of_transfer_chunk_size(self):
        reply = b"HTTP/1.1 500 Error\r\nContent-Length: 5\r\n\r\nerror"
        with patch.object(loadgen, "BODY_CHUNK", 4):
            self.assertEqual(await self.read_response(reply), (500, 5))

    async def test_close_delimited_error_waits_for_eof_and_counts_body(self):
        reader, writer = streams()
        writer.write = lambda _data: reader.feed_data(
            b"HTTP/1.1 500 Error\r\nConnection: close\r\n\r\n")
        writer.drain = AsyncMock()
        conn = loadgen.Conn("127.0.0.1", 1, None)
        conn.reader, conn.writer = reader, writer
        task = asyncio.create_task(loadgen.one_request(conn, "/bin/test", 4, 3))
        await asyncio.sleep(0)
        finished_at_headers = task.done()
        reader.feed_data(b"error")
        await asyncio.sleep(0)
        finished_before_eof = task.done()
        reader.feed_eof()
        self.assertEqual(await asyncio.wait_for(task, 1), (500, 5))
        self.assertFalse(finished_at_headers)
        self.assertFalse(finished_before_eof)
        self.assertIsNone(conn.writer)

    async def test_close_delimited_error_body_is_bounded(self):
        reply = b"HTTP/1.1 500 Error\r\n\r\n" + b"x" * 65_538
        self.assertEqual(await self.read_response(reply, keep=False), (0, 65_537))

    async def test_tls_shutdown_finishes_before_replacing_a_transport(self):
        for use_probe in (False, True):
            with self.subTest(probe=use_probe):
                active = peak = opened = 0
                shutdowns = []
                reply = FULL_AT_ZERO.replace(b"OK\r\n", b"OK\r\nConnection: close\r\n")

                async def connect(*args, **kwargs):
                    nonlocal active, peak, opened
                    opened += 1
                    active += 1
                    peak = max(peak, active)
                    reader, writer = streams(reply)

                    async def shutdown():
                        nonlocal active
                        await asyncio.sleep(0.3 if use_probe else 0)
                        active -= 1

                    def close():
                        writer.shutdown = asyncio.create_task(shutdown())
                        shutdowns.append(writer.shutdown)

                    async def wait_closed():
                        await writer.shutdown

                    writer.close = close
                    writer.wait_closed = wait_closed
                    return reader, writer

                with (patch.object(asyncio, "open_connection", connect),
                      patch.object(loadgen, "tls_context"), redirect_stdout(io.StringIO())):
                    if use_probe:
                        (row,), _ = await loadgen.fetchers(
                            load_args(bin_bytes=3, range_bytes=3, wants=1))
                        self.assertEqual(row["ok_206"], 1)
                    else:
                        conn = loadgen.Conn("127.0.0.1", 1, None)
                        for _ in range(2):
                            self.assertEqual(await loadgen.one_request(conn, "/bin/test", 0, 3),
                                             (206, 3))
                # Let the final shutdown finish before checking the lifetime peak.
                await asyncio.gather(*shutdowns)
                self.assertEqual(opened, 2)
                self.assertEqual(active, 0)
                self.assertEqual(peak, 1)

    async def test_buffered_reply_cannot_answer_next_request(self):
        for during_probe in (True, False):
            reader, writer = streams()
            writes = []

            def respond(request):
                writes.append(request)
                if len(writes) == 1:
                    reader.feed_data(FULL_AT_ZERO * (2 if during_probe else 1))

            writer.write = respond
            conn = loadgen.Conn("127.0.0.1", 1, None)
            with (self.subTest(during_probe=during_probe),
                  patch.object(asyncio, "open_connection",
                               side_effect=[(reader, writer), ConnectionRefusedError()])):
                await loadgen.check_readiness(conn, "/bin/test", 3)
                if not during_probe:
                    reader.feed_data(FULL_AT_ZERO)
                result = await asyncio.wait_for(loadgen.one_request(conn, "/bin/test", 0, 3), 1)
                self.assertEqual(result, (0, 0))
                self.assertEqual(len(writes), 1)

    async def test_bodyless_status_never_waits_for_payload(self):
        for status, header, expected in (
                (304, "Content-Length: 123", 304),
                (304, "Content-Length: x", 0),
                (204, "X-Test: empty", 204),
                (204, "Content-Length: 0", 0),
                (204, "Transfer-Encoding: chunked", 0),
                (205, "Content-Length: 1", 0)):
            conn = loadgen.Conn("127.0.0.1", 1, None)
            reader, writer = streams()
            reader.feed_data(f"HTTP/1.1 {status} test\r\n{header}\r\n\r\n".encode())
            with (self.subTest(status=status, header=header),
                  patch.object(asyncio, "open_connection", return_value=(reader, writer))):
                try:
                    result = await asyncio.wait_for(loadgen.one_request(conn, "/bin/test", 0, 3), 0.2)
                except asyncio.TimeoutError:
                    self.fail("waited for a body on a bodyless response")
                self.assertEqual(result, (expected, 0))
                self.assertIsNone(conn.writer)

    async def test_sweep_bounds_workers_by_connections(self):
        baseline = len(asyncio.all_tasks())
        requests = RequestConcurrency(delay=0.01)

        async def get_range(conn, path, first, length):
            self.assertLessEqual(len(asyncio.all_tasks()) - baseline, 2)
            return await requests.respond(path, first, length)

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", get_range),
              redirect_stdout(io.StringIO())):
            (row,), records = await loadgen.sweep(
                load_args(connections=2, rate=[500], duration_s=0.1, drain_s=1))
        self.assertGreater(len(records), 20)
        self.assertEqual(row["ok_206"], len(records))
        self.assertEqual(requests.peak, 2)

    async def test_actual_schedule_cannot_overrun_record_budget(self):
        with self.successful_sweep(), patch.object(loadgen, "MAX_RECORDS", 3):
            with self.assertRaisesRegex(SystemExit, "record"):
                await loadgen.sweep(load_args(rate=[20]))

    async def test_range_framing(self):
        async def response(headers, body=b"abc", status=206, *, keep=False, line=None):
            line = line or f"HTTP/1.1 {status} test"
            return await self.read_response(f"{line}\r\n{headers}\r\n\r\n".encode() + body,
                                            keep=keep)

        valid = "Content-Length: 3\r\nContent-Range: bytes 4-6/"
        self.assertEqual(await response(valid + "*", keep=True), (206, 3))
        for line in ("oops 206 OK", "HTTP/1.1 +206 OK", "HTTP/1.1 0206 OK", "HTTP/1.1 206"):
            with self.subTest(line=line):
                self.assertEqual(await response(valid + "*", line=line), (0, 0))
        for value in ("close", "keep-alive, Close", "close\r\nConnection: keep-alive"):
            with self.subTest(connection=value):
                self.assertEqual(await response(valid + "*\r\nConnection: " + value), (206, 3))
        for headers in ("Content-Range: bytes 4-6/*", "Content-Length: 3",
                        "Content-Length: 1\r\nContent-Range: bytes 4-5/*",
                        valid + "7", valid.replace("bytes", "Bytes") + "*",
                        valid + "*\r\nX : 1",
                        "Content-Length: 3\r\nContent-Range: bytes 3-5/*",
                        valid + "6", valid + "*\r\nContent-Length: 3",
                        valid + "*\r\nTransfer-Encoding: chunked",
                        valid + "*\r\nX: a\nContent-Length: 12",
                        valid + "*\r\nX: a\rb", valid + "*\r\nX: a\x00b",
                        valid + "*\r\nX: a\x7fb"):
            with self.subTest(headers=headers):
                self.assertEqual(await response(headers), (0, 0))
        oversized = "Content-Length: 4\r\nContent-Range: bytes 4-7/*"
        self.assertEqual(await response(oversized, b"abcd"), (0, 0))
        self.assertEqual(await response(valid + "*", b"ab"), (0, 2))
        self.assertEqual(await response("Content-Length: 1000000", b"x" * 1000000, 500),
                         (0, 0))
        self.assertEqual(await response("X-Test: shed", b"", 503), (503, 0))

    async def test_header_limit_accepts_long_valid_fields(self):
        for size, expected in ((300, (206, 3)), (65537, (0, 0))):
            with self.subTest(size=size):
                reply = FULL.replace(b"OK\r\n", b"OK\r\nX: " + b"x" * size + b"\r\n")
                self.assertEqual(await self.read_response(reply), expected)

    async def test_long_decimal_framing(self):
        zeros = b"0" * 4500
        for reply, expected in (
                (FULL.replace(b"Length: 3", b"Length: " + zeros + b"3"), (206, 3)),
                (FULL.replace(b"4-6", zeros + b"4-" + zeros + b"6"), (206, 3)),
                (FULL.replace(b"4-6", b"4-1" + zeros), (0, 0)),
                (b"HTTP/1.1 503 busy\r\nContent-Length: 1" + zeros + b"\r\n\r\n", (503, 0)),
                (b"HTTP/1.1 503 busy\r\nContent-Length: 1x\r\n\r\n", (0, 0))):
            with self.subTest(expected=expected):
                self.assertEqual(await self.read_response(reply), expected)

    async def test_congestion_retries_without_reading_body(self):
        for status, size in ((429, 65537), (503, 65537), (429, 100), (503, 100),
                             (429, None), (503, None)):
            reader, writer = streams()
            framing = "" if size is None else f"Content-Length: {size}\r\n"
            header = f"HTTP/1.1 {status} busy\r\n{framing}\r\n".encode()
            # Leave the body pending. A reader waiting for it would time out.
            writer.write = lambda data: reader.feed_data(header)
            closed = asyncio.Event()
            writer.close = closed.set
            with (self.subTest(status=status, size=size), patch.object(loadgen, "tls_context"),
                  patch.object(loadgen, "UNAVAILABLE_RETRY_WAITS_S", ((0.01, 0.01),) * 2),
                  patch.object(asyncio, "open_connection",
                               side_effect=[streams(FULL_AT_ZERO), (reader, writer),
                                            streams(FULL_AT_ZERO)]),
                  redirect_stdout(io.StringIO())):
                (row,), records = await loadgen.fetchers(
                    load_args(wants=1, bin_bytes=3, range_bytes=3, max_run_s=1))
                self.assertEqual([(r["status"], r["body_bytes"]) for r in records],
                                 [(status, 0), (206, 3)])
                self.assertTrue(closed.is_set())
                self.assertGreaterEqual(records[1]["start_s"] - records[0]["end_s"], 0.01)
                self.assertEqual(row["shed_503"], int(status == 503))
                self.assertEqual(row["successful_clients"], 1)

    async def test_transfer_coded_errors_are_not_empty_sheds(self):
        for value in ("", "chunked, chunked", "chunked"):
            with self.subTest(value=value):
                reply = (f"HTTP/1.1 503 busy\r\nTransfer-Encoding: {value}\r\n\r\n".encode()
                         + b"4\r\nbusy\r\n0\r\n\r\n")
                self.assertEqual(await self.read_response(reply, keep=False), (0, 0))

    async def test_informational_responses_before_final_range(self):
        hints = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n"
        for prefix, expected in (
                (b"HTTP/1.1 100 Continue\r\n\r\n" + hints, (206, 3)),
                (hints * 8, (206, 3)),
                (hints * 9, (0, 0)),
                (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", (0, 0)),
                (b"HTTP/1.1 103 Hints\r\nContent-Length: 0\r\n\r\n", (0, 0)),
                (b"HTTP/1.1 103 Hints\r\nTransfer-Encoding: chunked\r\n\r\n", (0, 0))):
            with self.subTest(prefix=prefix):
                writes = []
                result = await self.read_response(prefix + FULL, writes=writes, keep=expected == (206, 3))
                self.assertEqual(result, expected)
                self.assertEqual(len(writes), 1)

    async def test_ipv6_host(self):
        writes = []
        host, port = loadgen.loopback_endpoint("https://[::1]:9443")
        conn = loadgen.Conn(host, port, None)
        conn.reader, conn.writer = streams(FULL, writes)
        self.assertEqual(await loadgen.one_request(conn, "/bin/test", 4, 3), (206, 3))
        self.assertIn(b"\r\nHost: [::1]:9443\r\n", writes[0])

    async def test_short_206_and_probe(self):
        conn = loadgen.Conn("127.0.0.1", 1, None)
        short = b"HTTP/1.1 206 OK\r\nContent-Length: 2\r\nContent-Range: bytes 0-1/*\r\n\r\nab"
        conn.reader, conn.writer = streams(short)
        with self.assertRaisesRegex(SystemExit, "short.*2.*3"):
            await loadgen.check_readiness(conn, "/bin/test", 3)
        conn.reader, conn.writer = streams(short)
        self.assertEqual(await loadgen.one_request(conn, "/bin/test", 0, 3), (206, 2))

    async def test_short_read_accounting(self):
        for runner in (loadgen.sweep, loadgen.fetchers):
            with (self.subTest(runner=runner.__name__), patch.object(loadgen, "tls_context"),
                  patch.object(loadgen.Conn, "get_range", side_effect=[(206, 100)] + [(206, 80)] * 4),
                  redirect_stdout(io.StringIO())):
                (row,), records = await runner(load_args(rate=[20], wants=4))
                self.assertEqual(row["ok_206"], 0)
                self.assertEqual(row["short_reads"], 4)
                self.assertEqual(row["other_errors"], 0)
                self.assertIsNone(row["service_s"]["p50"])
                self.assertEqual([r["outcome"] for r in records], ["short_read"] * 4)
                if runner is loadgen.fetchers:
                    self.assertEqual(row["failed_reads"], 4)
                    self.assertEqual(row["failed_clients"], 1)
                    self.assertEqual(row["timed_out_attempts"], 0)
                else:
                    self.assertEqual(row["completed"], 4)

    async def test_failed_drain_is_unsent(self):
        async def broken_drain():
            raise BrokenPipeError

        reader, writer = streams(FULL)
        writer.drain = broken_drain
        conn = loadgen.Conn("127.0.0.1", 1, None)
        record = loadgen.request_record(0, -1, 0, 0, 0)
        with patch.object(asyncio, "open_connection", return_value=(reader, writer)):
            await loadgen.record_request(conn, "/bin/test", 4, 3, 0, record)
        self.assertEqual(record["status"], 0)
        self.assertFalse(record["sent"])

    async def test_sent_requires_submission(self):
        conn = loadgen.Conn("127.0.0.1", 1, None)
        records = []
        with patch.object(loadgen.asyncio, "open_connection", side_effect=[
                streams(FULL), ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
                ConnectionResetError(errno.ECONNRESET, "reset"), streams(b"")]):
            for i in range(4):
                rec = loadgen.request_record(0, -1, i, 0, 0)
                await loadgen.record_request(conn, "/bin/test", 4, 3, 0, rec)
                records.append(rec)
                conn.close()
        row = loadgen.summarize(0, records, 1, 1, 1, False)
        self.assertEqual(row["sender_errors"], 0)
        self.assertEqual(row["other_errors"], 3)
        self.assertEqual(row["sent"], 2)
        self.assertEqual([r["sent"] for r in records], [True, False, False, True])

    async def test_idle_connection_rotation(self):
        socket_errors = {"reset": errno.ECONNRESET, "aborted": errno.ECONNABORTED,
                         "not_connected": errno.ENOTCONN}
        for failure in ("idle", "eof", *socket_errors, "partial"):
            with self.subTest(failure=failure):
                conn = loadgen.Conn("127.0.0.1", 1, None)
                writes = []
                reply = {"partial": b"HTTP/1", "idle": b""}.get(failure)
                conn.reader, conn.writer = streams(reply, writes)
                if failure == "eof" or failure in socket_errors:
                    def race(data):
                        writes.append(data)
                        if failure in socket_errors:
                            conn.reader.set_exception(OSError(socket_errors[failure], failure))
                        else:
                            conn.reader.feed_eof()
                    conn.writer.write = race
                with patch.object(loadgen.asyncio, "open_connection", return_value=streams(FULL)):
                    result = await loadgen.one_request(conn, "/bin/test", 4, 3)
                self.assertEqual(result, (0, 0) if failure == "partial" else (206, 3))
                self.assertEqual(len(writes), 0 if failure == "idle" else 1)

    async def test_reset_after_buffered_prefix_never_replays(self):
        for during_drain in (True, False):
            conn = loadgen.Conn("127.0.0.1", 1, None)
            conn.reader, conn.writer = streams()

            async def reset():
                conn.reader.feed_data(b"HTTP/1")
                if during_drain:
                    raise ConnectionResetError
                conn.reader.set_exception(ConnectionResetError())

            conn.writer.drain = reset
            with (self.subTest(during_drain=during_drain),
                  patch.object(asyncio, "open_connection", return_value=streams(FULL))):
                self.assertEqual(await loadgen.one_request(conn, "/bin/test", 4, 3), (0, 0))
                self.assertIsNone(conn.writer)

    async def test_reconnect_only_once(self):
        conn = loadgen.Conn("127.0.0.1", 1, None)
        conn.reader, conn.writer = streams()
        conn.writer.write = lambda data: conn.reader.feed_eof()
        writes = []
        with patch.object(loadgen.asyncio, "open_connection",
                          side_effect=[streams(b"", writes), streams(FULL)]):
            self.assertEqual(await loadgen.one_request(conn, "/bin/test", 4, 3), (0, 0))
        self.assertEqual(len(writes), 1)

    async def test_local_exhaustion_is_sender_limited(self):
        for runner in (loadgen.sweep, loadgen.fetchers):
            with (self.subTest(runner=runner.__name__), patch.object(loadgen, "tls_context"),
                  patch.object(loadgen.Conn, "get_range",
                               side_effect=[(206, 100)] + [OSError(errno.EMFILE, "local")] * 20),
                  redirect_stdout(io.StringIO())):
                rows, records = await runner(load_args(wants=4, stop_error_share=1))
                row = rows[0]
                self.assertEqual(row["other_errors"], 0)
                self.assertEqual(len(rows), 1)
                self.assertEqual(row["sender_errors"], 4)
                self.assertTrue(row["sender_limited"])
                self.assertIsNone(row["achieved_ok_per_s"])
                self.assertEqual([r["outcome"] for r in records], ["sender_error"] * 4)
                if runner is loadgen.sweep:
                    for field in ("sent", "completed", "timed_out"):
                        self.assertEqual(row[field], 0)
                else:
                    self.assertEqual(row["completed_clients"], 1)
                    self.assertEqual(row["failed_clients"], 1)
                    self.assertIsNone(row["completion_s"]["p50"])
                    for field in ("failed_reads", "successful_clients", "completed_wants",
                                  "timed_out_attempts", "pending_wants"):
                        self.assertEqual(row[field], 0)

    async def test_sender_failure_with_other_wants(self):
        for replies in ((None, 206), (206, None)):
            responses = iter(replies)

            async def respond(conn, path, first, length):
                if next(responses) is None:
                    raise OSError(errno.EMFILE, "local")
                return 206, length

            with self.subTest(replies=replies), self.fetchers_with_responder(respond):
                (row,), _ = await loadgen.fetchers(load_args(wants=2))
                self.assertEqual((row["completed_wants"], row["sender_errors"], row["pending_wants"]),
                                 (1, 1, 0))
                self.assertEqual((row["completed_clients"], row["failed_clients"]), (1, 1))
                self.assertEqual(row["successful_clients"], 0)
                self.assertIsNone(row["completion_s"]["p50"])

    async def test_timely_start_can_time_out_without_sender_lag(self):
        rec = loadgen.request_record(0, -1, 0, 0, 1)
        rec.update(start_s=1, sent=True, outcome="timed_out")
        row = loadgen.summarize(0, [rec], 1, 2, 0.05, True)
        self.assertFalse(row["sender_limited"])
        self.assertTrue(row["drain_timed_out"])
        self.assertIsNone(row["achieved_ok_per_s"])

    async def test_late_completion_stops_sweep_despite_finished_worker(self):
        # The fake sleep never yields, so the worker finishes before the
        # event loop can process the sweep's 10 ms timer.
        async def stall(conn, path, first, length):
            clock.now += 0.04
            return 206, length

        for rate, scheduled in ((100, 1), (400, 4)):
            clock = FakeClock()
            with (self.subTest(rate=rate), self.load_with_fake_clock(clock),
                  patch.object(loadgen.Conn, "get_range", stall)):
                rows, records = await loadgen.sweep(
                    load_args(rate=[rate, 500], duration_s=0.01, drain_s=0))
                self.assertAlmostEqual(records[0]["end_s"], records[0]["scheduled_s"] + 0.04)
                self.assertEqual(rows[0]["not_started"], scheduled - 1)
                self.assertTrue(rows[0]["drain_timed_out"])
                self.assertIsNone(rows[0]["achieved_ok_per_s"])
                self.assertEqual(rows[0]["ok_206"], 1)
                self.assertEqual(len(rows), 1)

    async def test_service_includes_connection_setup(self):
        clock = FakeClock()

        async def connect(*args, **kwargs):
            clock.now += 1
            reader, writer = streams()

            def respond(request):
                clock.now += 2
                reader.feed_data(b"HTTP/1.1 206 OK\r\nContent-Length: 10\r\n"
                                 b"Content-Range: bytes 0-9/*\r\n\r\n0123456789")

            writer.write = respond
            return reader, writer

        conn = loadgen.Conn("127.0.0.1", 1, None)
        rec = loadgen.request_record(0, -1, 0, 0, 0)
        with (patch.object(loadgen, "time", clock),
              patch.object(asyncio, "open_connection", connect)):
            await loadgen.record_request(conn, "/bin/test", 0, 10, 0, rec)
        row = loadgen.summarize(0, [rec], 1, 2, 0.05, False)
        self.assertEqual(row["service_s"]["p50"], 3)
        self.assertEqual(row["sender_lag_p99_s"], 0)
        with (patch.object(loadgen, "time", clock),
              patch.object(asyncio, "open_connection", connect),
              patch.object(loadgen, "tls_context"), patch.object(loadgen, "check_readiness"),
              redirect_stdout(io.StringIO())):
            # Setup completes before expiry. The submitted request finishes late.
            (row,), _ = await loadgen.fetchers(load_args(wants=1, bin_bytes=10, range_bytes=10,
                                                         max_run_s=2))
        self.assertAlmostEqual(row["service_s"]["p50"], 3)
        self.assertTrue(row["timed_out"])
        self.assertIsNone(row["achieved_ok_per_s"])

    async def test_full_offer_window_includes_idle_time_and_drain(self):
        rec = loadgen.request_record(0, -1, 0, 0, 5)
        rec.update(start_s=5, status=206, outcome="completed")
        for end, span in ((5.001, 10), (12, 12)):
            rec["end_s"] = end
            row = loadgen.summarize(0, [rec], 1, 10, 1, False)
            self.assertAlmostEqual(row["achieved_ok_per_s"], 1 / span)

    def test_percentile_summary_preserves_nearest_ranks_and_empty_samples(self):
        summary = loadgen.percentile_summary
        self.assertEqual(summary(list(range(20, 0, -1))), {"p50": 10, "p95": 19, "p99": 20})
        self.assertEqual(summary([]), {"p50": None, "p95": None, "p99": None})

    def test_limits_match_protocol_table(self):
        checker = runpy.run_path(str(Path(__file__).with_name("check-protocol-constants.py")))
        limits = checker["read_expected"]()["Limit"]
        for name in ("DECLARED_MAX_EXTENT", "MAX_CONNECTIONS"):
            with self.subTest(protocol_limit=name):
                self.assertEqual(getattr(loadgen, name), int(limits[name]))

    def test_fetch_window_adjustments_round_and_clamp(self):
        self.assertEqual(loadgen.decrease_fetch_window(11), 5)
        self.assertEqual(loadgen.decrease_fetch_window(7), 4)
        self.assertEqual(loadgen.decrease_fetch_window(4), 4)
        self.assertEqual(loadgen.grow_fetch_window(30), 31)
        self.assertEqual(loadgen.grow_fetch_window(32), 32)

    async def test_rest_only_between_steps(self):
        sleeps = []
        sleep = asyncio.sleep

        async def record_sleep(delay):
            if delay:
                sleeps.append(delay)
            await sleep(0)

        with self.successful_sweep(), patch.object(asyncio, "sleep", record_sleep):
            rows, _ = await loadgen.sweep(load_args(duration_s=0, rest_s=7))
        self.assertEqual(len(rows), 2)
        self.assertEqual(sleeps, [7])

    async def test_empty_step_waits_before_escalation(self):
        with self.successful_sweep():
            clock = asyncio.get_running_loop().time
            start = clock()
            rows, records = await loadgen.sweep(load_args(rate=[0.01, 0.02], duration_s=0.03))
            self.assertFalse(records)
            self.assertEqual(len(rows), 2)
            self.assertGreaterEqual(clock() - start, 0.059)

    async def test_cleanup_crash_propagates(self):
        async def worker():
            try:
                await asyncio.Future()
            finally:
                raise RuntimeError("cleanup")

        with self.assertRaisesRegex(RuntimeError, "cleanup"):
            await loadgen.wait_for_tasks([asyncio.create_task(worker())], 0.01)

    async def test_worker_crash_preserves_previous_steps(self):
        with (tempfile.TemporaryDirectory() as scratch, patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range",
                           side_effect=[(206, 100)] * 5 + [RuntimeError("worker")]),
              redirect_stdout(io.StringIO())):
            path = Path(scratch) / "steps.json"
            records = Path(scratch) / "records.csv"
            with self.assertRaisesRegex(RuntimeError, "worker"):
                await loadgen.sweep(load_args(json=path, records=records))
            self.assertTrue(path.exists())
            self.assertEqual(len(json.loads(path.read_text())), 1)
            self.assertEqual(len(records.read_text().splitlines()), 5)
            with records.open(newline="", encoding="utf-8") as handle:
                self.assertEqual([r.get("label") for r in csv.DictReader(handle)], ["observed"] * 4)

    async def test_single_flight_per_client(self):
        offsets = []

        async def respond(conn, path, first, length):
            offsets.append(first)
            return 206, length

        # Seed 1 draws 0, 2, 0, 1, 0, 1, 1, 1 from three possible offsets.
        with self.fetchers_with_responder(respond):
            (row,), records = await loadgen.fetchers(load_args(clients=2, wants=8, bin_bytes=102))
        self.assertCountEqual(offsets, [0, 2, 1] * 2)
        for cid in range(2):
            self.assertEqual([offset for rec, offset in zip(records, offsets) if rec["client"] == cid],
                             [0, 2, 1])
        self.assertEqual((row["wants_per_client"], row["total_wants"]), (3, 6))
        self.assertEqual((row["completed_wants"], row["pending_wants"]), (6, 0))
        self.assertEqual(row["successful_clients"], 2)

    async def test_exact_ranges_compare_every_body(self):
        body = bytes(range(9))
        ranges = [loadgen.Want(first, length, hashlib.sha256(body[first:first + length]).hexdigest())
                  for first, length in ((4, 5), (0, 4))]
        asked = []

        async def respond(conn, path, first, length):
            asked.append((first, length))
            conn.hash_body(served[first:first + length])
            return 206, length

        # A wrong byte in either frame must fail that frame for both clients.
        for served, wrong in ((body, 0), (b"x" + body[1:], 2), (body[:8] + b"x", 2)):
            asked.clear()
            with self.subTest(served=served), self.fetchers_with_responder(respond):
                (row,), records = await loadgen.fetchers(
                    load_args(clients=2, bin_bytes=9, range_bytes=5), (ranges, 2))
                self.assertCountEqual(asked, [(4, 5), (0, 4)] * 2)
                self.assertEqual((row["wrong_bodies"], row["failed_reads"]), (wrong, wrong))
                self.assertEqual(row["ok_206"], 4 - wrong)
                self.assertEqual(row["other_errors"], 0)
                self.assertEqual(sum(rec["outcome"] == "wrong_body" for rec in records), wrong)
                self.assertGreater(row["sender_wall_s"], 0)
                self.assertGreater(row["sender_cpu_s"], 0)

    async def test_response_body_is_hashed_as_it_arrives(self):
        conn = loadgen.Conn("127.0.0.1", 1, None)
        conn.reader, conn.writer = streams(FULL)
        conn.body_hash = hashlib.sha256()
        self.assertEqual(await loadgen.one_request(conn, "/bin/test", 4, 3), (206, 3))
        self.assertEqual(conn.body_hash.hexdigest(), hashlib.sha256(b"abc").hexdigest())

    async def test_fetcher_byte_budget_caps_concurrency(self):
        for width, expected in ((4_194_304, 16), (8_388_608, 8), (8_421_385, 8)):
            requests = RequestConcurrency()

            with self.subTest(width=width), self.fetchers_with_responder(requests.respond):
                (row,), _ = await loadgen.fetchers(
                    load_args(bin_bytes=256 * 1024**2, range_bytes=width, wants=32))
                self.assertEqual(requests.peak, expected)
                self.assertEqual(row["completed_wants"], 32)

    async def test_short_fetcher_run_and_connection_setup(self):
        used = []

        async def respond(conn, path, first, length):
            self.assertEqual(path, "/bin/fixture")
            used.append(conn)
            return 206, length

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", respond),
              redirect_stdout(io.StringIO())):
            (row,), records = await loadgen.fetchers(load_args(wants=1, max_run_s=0.1))
            self.assertEqual(len(records), 1)
            self.assertEqual(row["successful_clients"], 1)
            self.assertEqual(row.get("connection_setup"), "cold")
            self.assertEqual(row["label"], "observed")
            self.assertIsNot(used[0], used[1])
            used.clear()
            (step,), _ = await loadgen.sweep(load_args(rate=[20], connections=4))
            self.assertEqual(step.get("connection_setup"), "probe_in_pool")
            self.assertEqual(step["label"], "observed")
            self.assertEqual(len(used), 5)
            self.assertEqual(len(set(used)), 1)

    async def test_fetcher_deadline_blocks_initial_and_retry_attempts(self):
        # Advance only the sender's clock. A late wakeup can exhaust a
        # positive budget before any start or cancellation timer fires.
        for limit, lag, statuses, limited in ((0, 0, [], True), (0.01, 0.02, [], True),
                                              (0.25, 0, [503], False)):
            clock = FakeClock(wakeup_lag=lag)
            with (self.subTest(limit=limit), self.load_with_fake_clock(clock),
                  patch.object(loadgen.Conn, "get_range", side_effect=[(503, 0), (206, 100)])):
                (row,), records = await loadgen.fetchers(load_args(wants=1, max_run_s=limit))
                self.assertEqual([r["status"] for r in records], statuses)
                self.assertTrue(row["timed_out"])
                self.assertEqual((row["pending_wants"], row["successful_clients"]), (1, 0))
                self.assertEqual(row["shed_503"], len(statuses))
                self.assertIsNone(row["achieved_ok_per_s"])
                self.assertEqual(row["sender_errors"], 0)
                self.assertEqual(row["sender_limited"], limited)

    async def test_fetcher_marks_partial_sender_starvation(self):
        clock = FakeClock()
        answered = asyncio.Event()

        async def release_client(delay):
            if clock.now == 0:
                await clock.sleep(delay)
            else:
                await answered.wait()
                clock.now += 0.02  # The second client wakes after the run deadline.

        with (self.load_with_fake_clock(clock, sleep=release_client),
              patch.object(loadgen.Conn, "get_range", successful_response(answered))):
            (row,), records = await loadgen.fetchers(load_args(clients=2, wants=1, max_run_s=0.01))
        self.assertEqual([r["client"] for r in records], [0])
        self.assertEqual(row["successful_clients"], 1)
        self.assertEqual(row["pending_wants"], 1)
        self.assertEqual(row["timed_out_attempts"], 0)
        self.assertTrue(row["sender_limited"])

    async def test_expired_connection_setup_never_writes(self):
        async def connect(*args, **kwargs):
            clock.now += 0.5
            return streams(FULL_AT_ZERO, writes)

        for runner in (loadgen.fetchers, loadgen.sweep):
            writes = []
            clock = FakeClock()
            args = load_args(wants=1, bin_bytes=3, range_bytes=3, max_run_s=0.25,
                             rate=[100], duration_s=0.01, drain_s=0.25)
            with (self.subTest(mode=runner.__name__), self.load_with_fake_clock(clock),
                  patch.object(asyncio, "open_connection", connect)):
                (row,), records = await runner(args)
                self.assertEqual(writes, [])
                self.assertEqual([(r["outcome"], r["sent"]) for r in records],
                                 [("timed_out", False)])
                self.assertIsNone(row["achieved_ok_per_s"])
                if runner is loadgen.fetchers:
                    self.assertEqual(row["pending_wants"], 1)
                    self.assertEqual(row["timed_out_attempts"], 1)
                else:
                    self.assertTrue(row["drain_timed_out"])

    async def test_completion_survives_parent_cancellation(self):
        answered = asyncio.Event()

        async def expire(clients, timeout):
            # Wake before the parent can collect its last completed child.
            await answered.wait()
            await loadgen.cancel_tasks(clients)
            return True

        with (self.fetchers_with_responder(successful_response(answered)),
              patch.object(loadgen, "wait_for_tasks", expire)):
            (row,), records = await asyncio.wait_for(loadgen.fetchers(load_args(wants=1)), 2)
        self.assertTrue(row["timed_out"])
        self.assertEqual(row["completed_wants"], 1)
        self.assertEqual(row["completed_clients"], 1)
        self.assertEqual(row["successful_clients"], 1)
        self.assertEqual(row["completion_s"]["p50"], records[0]["end_s"])

    async def test_429_retries_with_reduced_window(self):
        # Seven successes leave 24 stalled requests plus one retry.
        # A window reduced to 16 and regrown to 23 cannot admit want 32.
        calls = 0

        async def respond(conn, path, first, length):
            nonlocal calls
            calls += 1
            if calls == 1:
                return 206, length
            if calls in (2, 34, 35):
                return 429, 0
            if calls <= 9:
                return 206, length
            await asyncio.Future()

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen, "UNAVAILABLE_RETRY_WAITS_S", ((0.02, 0.02),) * 2),
              patch.object(loadgen.Conn, "get_range", respond), redirect_stdout(io.StringIO())):
            (row,), records = await loadgen.fetchers(load_args(wants=33))
        self.assertEqual([(r["want"], r["attempt"]) for r in records if r["status"] == 429],
                         [(0, 0), (0, 1), (0, 2)])
        self.assertNotIn(32, [r["want"] for r in records])
        self.assertEqual(row["failed_reads"], 1)
        self.assertEqual(row["shed_503"], 0)
        self.assertEqual(row["other_errors"], 3)

    async def test_transport_failure_grows_reduced_window(self):
        await self.check_window_growth(transport=True)

    async def test_authoritative_failure_grows_reduced_window(self):
        await self.check_window_growth(transport=False)

    async def check_window_growth(self, transport):
        # The retry remains asleep. Without growth, 16 remaining tasks
        # fill all 16 slots, preventing admission of want 32.
        calls = 0

        async def get_range(conn, path, first, length):
            nonlocal calls
            calls += 1
            if calls == 1:
                return 206, length
            if calls == 2:
                return 503, 0
            if calls <= 18:
                if transport:
                    raise ConnectionResetError
                return 404, 0
            await asyncio.Future()

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen.Conn, "get_range", get_range),
              redirect_stdout(io.StringIO())):
            (row,), records = await loadgen.fetchers(load_args(wants=33))
        self.assertEqual(row["failed_reads"], 16)
        self.assertIn(32, [r["want"] for r in records])

    async def test_sweep_timeout_records_unfinished_schedule_and_stops(self):
        with self.stalled_requests((206,)) as (started, canceled, closed):
            steps, records = await loadgen.sweep(load_args(drain_s=0.01, lag_budget_s=1))

        self.assertEqual(len(steps), 1, "an unfinished step must stop escalation")
        step = steps[0]
        self.assertEqual(
            {key: step.get(key) for key in ("scheduled", "started", "completed",
                                            "timed_out", "not_started")},
            dict(scheduled=4, started=1, completed=0, timed_out=1, not_started=3),
        )
        self.assertTrue(step["sender_limited"])
        self.assertEqual(step["sent"], 0)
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
                                  "start_s", "end_s", "status", "body_bytes", "outcome", "venue",
                                  "label", "sent"])
                rows = list(reader)
                self.assertEqual([r["label"] for r in rows], ["observed"] * 4)
                self.assertEqual([r["venue"] for r in rows], ["test"] * 4)
                self.assertEqual([r["outcome"] for r in rows],
                                 ["timed_out", "not_started", "not_started", "not_started"])

    async def test_stalled_readiness_probe_is_bounded_and_closed(self):
        for run in (loadgen.sweep, loadgen.fetchers):
            with (self.subTest(run=run.__name__),
                  patch.object(loadgen, "READINESS_TIMEOUT_S", 0.01),
                  self.stalled_requests(()) as (calls, canceled, closed)):
                with self.assertRaisesRegex(SystemExit, "readiness probe timed out"):
                    await asyncio.wait_for(run(load_args(rate=[], clients=0)), 1)
                self.assertEqual(len(calls), 1)
                self.assertEqual(canceled, calls)
                self.assertEqual(set(closed), set(calls))

    async def test_fetcher_timeout_keeps_attempts_and_awaits_child_cleanup(self):
        # The refused want waits past the end of the run.
        with (self.stalled_requests((206, 206, 503), yield_on_cancel=True)
              as (calls, canceled, closed),
              patch.object(loadgen, "UNAVAILABLE_RETRY_WAITS_S", ((1, 1),) * 2)):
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

    async def test_fetcher_counts_a_third_unavailable_as_one_failed_want(self):
        calls = []

        async def get_range(conn, path, first, length):
            calls.append(asyncio.get_running_loop().time())
            return (206, length) if len(calls) == 1 else (503, 0)

        with (patch.object(loadgen, "tls_context"),
              patch.object(loadgen, "UNAVAILABLE_RETRY_WAITS_S", ((0.02, 0.02), (0.05, 0.05))),
              patch.object(loadgen.Conn, "get_range", get_range),
              redirect_stdout(io.StringIO())):
            (summary,), records = await loadgen.fetchers(load_args(wants=1, max_run_s=1))

        self.assertEqual([(r["attempt"], r["status"]) for r in records],
                         [(0, 503), (1, 503), (2, 503)])
        self.assertGreaterEqual(calls[2] - calls[1], 0.02)
        self.assertGreaterEqual(calls[3] - calls[2], 0.05)
        self.assertEqual(summary["failed_reads"], 1)
        self.assertEqual(summary.get("completed_wants"), 1)
        self.assertEqual(summary.get("pending_wants"), 0)
        self.assertEqual(summary.get("completed_clients"), 1)
        self.assertEqual(summary.get("successful_clients"), 0)
        self.assertEqual(summary.get("failed_clients"), 1)
        self.assertFalse(summary.get("timed_out"))
        self.assertEqual(summary["completion_s"], dict(p50=None, p95=None, p99=None))


class ArgumentTests(unittest.TestCase):
    LOAD_TARGET_ARGS = ("--endpoint=https://127.0.0.1:1", "--cacert=unused",
                        "--digest=fixture", "--venue=test")
    BYTE_SLOT_ARGS = ("--wants=32", "--range-bytes=8388608", "--bin-bytes=268435456")

    def test_copied_script_runs_standalone(self):
        # Run the copied CLI in isolation with in-memory HTTP streams for the two reads.
        driver = textwrap.dedent(f"""\
            import asyncio
            import runpy
            import ssl
            import sys
            from types import SimpleNamespace
            from unittest.mock import AsyncMock, patch

            async def connect(*args, **kwargs):
                reader = asyncio.StreamReader()

                def write(_request):
                    reader.feed_data({FULL_AT_ZERO!r})
                    reader.feed_eof()

                writer = SimpleNamespace(write=write, drain=AsyncMock(), close=lambda: None,
                                         wait_closed=AsyncMock())
                return reader, writer

            sys.argv = sys.argv[1:]
            with (patch.object(asyncio, "open_connection", connect),
                  patch.object(ssl, "OPENSSL_VERSION", "OpenSSL 3.5.0"),
                  patch.object(ssl, "create_default_context",
                               return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))):
                runpy.run_path(sys.argv[0], run_name="__main__")
            """)
        with tempfile.TemporaryDirectory() as scratch:
            script = shutil.copyfile(SPEC.origin, Path(scratch) / "fleet-loadgen.py")
            with self.subTest(command="help"):
                proc = subprocess.run([sys.executable, "-I", script, "--help"], cwd=scratch,
                                      capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("fetchers", proc.stdout)
            with self.subTest(command="fetchers"):
                proc = subprocess.run([sys.executable, "-I", "-c", driver, script, "fetchers",
                                       *self.LOAD_TARGET_ARGS, "--clients=1", "--wants=1",
                                       "--bin-bytes=3", "--range-bytes=3"], cwd=scratch,
                                      capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                summary = json.loads(proc.stdout)
                self.assertEqual((summary["successful_clients"], summary["ok_206"]), (1, 1))

    def test_random_ranges_and_output_do_not_change(self):
        asked = []

        async def respond(conn, path, first, length):
            asked.append((first, length))
            return 206, length

        with (tempfile.TemporaryDirectory() as scratch, redirect_stdout(io.StringIO()) as output,
              patch.object(loadgen, "tls_context"), patch.object(loadgen.Conn, "get_range", respond),
              patch.object(loadgen, "check_readiness")):
            records = Path(scratch) / "records"
            self.assertEqual(loadgen.main([
                "fetchers", *self.LOAD_TARGET_ARGS, "--clients=1", "--wants=4",
                "--bin-bytes=1000000", "--records", str(records)]), 0)
            header = records.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(asked, RECORDED_RANGES)
        self.assertEqual(sorted(json.loads(output.getvalue())), RECORDED_SUMMARY_FIELDS)
        self.assertEqual(header, "step,client,want,attempt,scheduled_s,start_s,end_s,status,"
                                 "body_bytes,outcome,venue,label,sent")

    def test_short_forms_of_options_do_not_change(self):
        # Every one of these was unambiguous before --frames existed.
        for short in ("--ra", "--range"):
            with patch.object(loadgen, "fetchers", return_value=([], [])) as fetchers:
                self.assertEqual(loadgen.main([
                    "fetchers", "--e=https://127.0.0.1:1", "--ca=unused", "--d=fixture", "--v=test",
                    "--cl=1", "--w=1", "--s=2", "--m=3", "--bi=100", short, "50"]), 0)
            args = fetchers.call_args[0][0]
            self.assertEqual((args.range_bytes, args.seed, args.max_run_s), (50, 2, 3))

    def test_frames_file_sets_the_batch(self):
        digest = "ab" * 32
        with tempfile.TemporaryDirectory() as scratch:
            ranges = Path(scratch) / "ranges"
            ranges.write_text(f"30 70 {digest}\n10 20 {digest}\n", encoding="ascii")
            with patch.object(loadgen, "fetchers", return_value=([], [])) as fetchers:
                self.assertEqual(self.fetch_frames(ranges), 0)
            (args, (plan, slots)), _ = fetchers.call_args
            self.assertEqual(plan, [(30, 70, digest), (10, 20, digest)])
            self.assertEqual((slots, args.range_bytes, args.wants), (2, 70, 2))

    def fetch_frames(self, ranges, *options):
        return loadgen.main(["fetchers", *self.LOAD_TARGET_ARGS, "--clients=1", "--bin-bytes=100",
                             "--frames", str(ranges), *options])

    def test_bad_frames_are_refused_before_network_work(self):
        digest = "ab" * 32
        good = f"30 70 {digest}\n"
        cases = [(good, ("--wants=1",), "--wants"), (good, ("--seed=1",), "--seed"),
                 (good, ("--range-bytes=70",), "--range-bytes"),
                 (good, ("--first-byte=30",), "--first-byte"),
                 ("", (), "no frames"), (None, (), "No such file"),
                 (good + good, (), "line 2"), (good + f"31 70 {digest}\n", (), "line 2"),
                 (f"0 0 {digest}\n", (), "line 1"), (f"-1 5 {digest}\n", (), "line 1"),
                 ("0 5\n", (), "line 1"), ("0 5 abc\n", (), "line 1"), ("\xe9\n", (), "line 1")]
        for content, options, message in cases:
            error = io.StringIO()
            with (self.subTest(content=content, options=options), tempfile.TemporaryDirectory() as scratch,
                  redirect_stderr(error), self.assertRaises(SystemExit) as refused,
                  patch.object(loadgen, "fetchers", side_effect=AssertionError("started the run"))):
                ranges = Path(scratch) / "ranges"
                if content is not None:
                    ranges.write_text(content, encoding="utf-8")
                self.fetch_frames(ranges, *options)
            self.assertEqual(refused.exception.code, 2)
            self.assertIn("argument --frames:", error.getvalue())
            self.assertIn(message, error.getvalue())

    def test_fetcher_connection_validation_uses_byte_slots_and_distinct_offsets(self):
        for limits in (("--clients=300", *self.BYTE_SLOT_ARGS),
                       ("--clients=1000", "--wants=32", "--range-bytes=100", "--bin-bytes=100")):
            with (self.subTest(limits=limits), patch.object(loadgen, "fetchers", return_value=([], [])),
                  redirect_stderr(io.StringIO()) as error):
                try:
                    self.assertEqual(loadgen.main(["fetchers", *self.LOAD_TARGET_ARGS, *limits]), 0)
                except SystemExit:
                    self.fail(error.getvalue())

    def test_sweep_help_reports_sender_error_stop(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as exit_status:
            loadgen.main(["sweep", "--help"])
        self.assertEqual(exit_status.exception.code, 0)
        self.assertIn("sender_errors", output.getvalue())

    def test_failed_sweep_writes_results_and_returns_failure(self):
        """A successful probe followed by 503s or a stalled drain fails the command."""
        for reply in (503, None, 206):
            async def get_range(conn, path, first, length):
                if reply is None:
                    await asyncio.Future()
                return reply, length if reply == 206 else 0

            with self.subTest(reply=reply), tempfile.TemporaryDirectory() as scratch:
                path = Path(scratch) / "sweep.json"
                with (patch.object(loadgen, "check_readiness"), patch.object(loadgen, "tls_context"),
                      patch.object(loadgen.Conn, "get_range", get_range), redirect_stdout(io.StringIO())):
                    status = loadgen.main(["sweep", *self.LOAD_TARGET_ARGS, "--rate=20",
                                           "--duration-s=0.2", "--drain-s=0.05", "--connections=1",
                                           "--bin-bytes=100", "--range-bytes=100", "--json", str(path)])
                row, = json.loads(path.read_text(encoding="utf-8"))
                self.assertGreater(row["scheduled"], 0)
                self.assertEqual(row["shed_503"], row["scheduled"] if reply == 503 else 0)
                self.assertEqual(row["drain_timed_out"], reply is None)
                self.assertEqual(status, 0 if reply == 206 else 1)

    def test_output_file_errors_preserve_other_outputs(self):
        for bad_option in ("json", "records"):
            with self.subTest(bad_option=bad_option), tempfile.TemporaryDirectory() as scratch:
                valid = Path(scratch) / "result"
                missing = Path(scratch) / "missing" / "result"
                json_path, records_path = (missing, valid) if bad_option == "json" else (valid, missing)
                with (redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error,
                      patch.object(loadgen, "tls_context"),
                      patch.object(loadgen.Conn, "get_range", return_value=(206, 3))):
                    try:
                        status = loadgen.main(["fetchers", *self.LOAD_TARGET_ARGS,
                                               "--clients=1", "--wants=1", "--bin-bytes=3",
                                               "--range-bytes=3", "--json", str(json_path),
                                               "--records", str(records_path)])
                    except OSError as exc:
                        status = exc

                self.assertTrue(valid.is_file(), str(status))
                self.assertEqual(status, 1)
                self.assertIn(f"--{bad_option}", error.getvalue())
                self.assertIn(str(missing), error.getvalue())
                summary = json.loads(output.getvalue())
                self.assertEqual(summary["ok_206"], 1)
                content = valid.read_text(encoding="utf-8")
                if bad_option == "json":
                    row, = csv.DictReader(io.StringIO(content))
                    self.assertEqual(row["status"], "206")
                else:
                    self.assertEqual(json.loads(content), [summary])

    def test_same_output_file_is_refused_before_it_is_opened(self):
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "result"
            link = Path(scratch) / "link"
            link.symlink_to(target)
            hard_link = Path(scratch) / "hard-link"
            for exists in (False, True):
                others = [target, os.path.join(scratch, ".", "result"), link]
                if exists:
                    target.write_text("keep", encoding="utf-8")
                    hard_link.hardlink_to(target)
                    others.append(hard_link)
                for other in others:
                    with self.subTest(exists=exists, other=other):
                        error = io.StringIO()
                        with (redirect_stderr(error), self.assertRaises(SystemExit) as refused,
                              patch.object(loadgen, "load_target",
                                           side_effect=AssertionError("started the run"))):
                            loadgen.main(["fetchers", *self.LOAD_TARGET_ARGS, "--clients=1",
                                          "--bin-bytes=3", "--range-bytes=3",
                                          "--json", str(target), "--records", str(other)])
                        self.assertEqual(refused.exception.code, 2)
                        self.assertIn("argument --records:", error.getvalue())
                        self.assertEqual(target.exists(), exists)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_both_outputs_may_be_the_null_device(self):
        with (patch.object(loadgen, "load_target", side_effect=RuntimeError("started the run")),
              self.assertRaisesRegex(RuntimeError, "started the run")):
            loadgen.main(["fetchers", *self.LOAD_TARGET_ARGS, "--clients=1",
                          "--bin-bytes=3", "--range-bytes=3",
                          "--json", "/dev/null", "--records", "/dev/null"])

    def assert_cacert_usage_error(self, command, option, cafile):
        error = io.StringIO()
        with (redirect_stderr(error), self.assertRaises(SystemExit) as refused,
              patch.object(loadgen.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.0"),
              patch.object(asyncio, "open_connection", side_effect=AssertionError("dialed"))):
            try:
                loadgen.main([command, option, "--endpoint=https://127.0.0.1:1",
                              "--cacert", cafile, "--digest=fixture", "--bin-bytes=118000",
                              "--venue=test"])
            except OSError as exc:
                self.fail(f"CA file error escaped the CLI: {exc}")
        self.assertEqual(refused.exception.code, 2)
        self.assertIn("argument --cacert:", error.getvalue())

    def test_missing_key_exchange_names_the_version_found_and_needed(self):
        needs = ", but GranaryFS accepts only the X25519MLKEM768 key exchange, which needs OpenSSL 3.5 or later"
        for library, found in (
                ("OpenSSL 3.0.13 30 Jan 2024", "OpenSSL 3.0.13"), ("OpenSSL 3.4.9 1 Jan 2026", "OpenSSL 3.4.9"),
                ("OpenSSL/3.0.13", "OpenSSL 3.0.13"), ("LibreSSL 3.9.2", "LibreSSL 3.9.2"),
                ("OpenSSL 3.5.0 8 Apr 2025", None), ("OpenSSL/3.10.1", None), ("OpenSSL 4.0.0 1 Apr 2026", None)):
            with self.subTest(library=library):
                expected = found and f"curl uses {found}{needs}"
                self.assertEqual(loadgen.missing_key_exchange("curl", library), expected)

    def test_old_openssl_is_a_usage_error_before_any_connection(self):
        for command, option in (("sweep", "--rate=1"), ("fetchers", "--clients=1")):
            error = io.StringIO()
            with (self.subTest(command=command), redirect_stderr(error),
                  patch.object(loadgen.ssl, "OPENSSL_VERSION", "OpenSSL 3.0.13 30 Jan 2024"),
                  patch.object(asyncio, "open_connection", side_effect=AssertionError("dialed")),
                  self.assertRaises(SystemExit) as refused):
                loadgen.main([command, option, "--endpoint=https://127.0.0.1:1", "--cacert=unread.pem",
                              "--digest=fixture", "--bin-bytes=118000", "--venue=test"])
            self.assertEqual(refused.exception.code, 2)
            self.assertIn("this Python uses OpenSSL 3.0.13, but GranaryFS accepts only the X25519MLKEM768",
                          error.getvalue())

    def test_invalid_cacert_never_loads_defaults_or_dials(self):
        for cafile in ("", "bad\x00path"):
            with (self.subTest(cafile=cafile),
                  patch.object(loadgen.ssl, "create_default_context",
                               side_effect=AssertionError("loaded invalid CA path"))):
                self.assert_cacert_usage_error("sweep", "--rate=1", cafile)

    def test_missing_cacert_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as scratch:
            missing = str(Path(scratch) / "absent.pem")
            for command, option in (("sweep", "--rate=1"), ("fetchers", "--clients=1")):
                with self.subTest(command=command):
                    self.assert_cacert_usage_error(command, option, missing)

    def test_loopback_endpoint_refusals(self):
        for url in ("https://localhost:443", "https://127.0.0.1:65536", "https://[::1",
                    "https://192.0.2.1:443", "http://127.0.0.1:443", "https://127.0.0.1:0",
                    "https://127.0.0.1:1/path", "https://127.0.0.1:1/?q=1",
                    "https://127.0.0.1:1/#anchor", "https://user@127.0.0.1:1",
                    "https://[::1%25lo0]:443"):
            with self.subTest(url=url), self.assertRaisesRegex(SystemExit, "loopback|endpoint"):
                try:
                    loadgen.loopback_endpoint(url)
                except ValueError as exc:
                    self.fail(f"bad URL escaped validation: {exc}")

    def test_scrape_load_refuses_non_loopback(self):
        with (patch.object(loadgen, "tls_context") as tls,
              self.assertRaisesRegex(SystemExit, "--endpoint.*loopback")):
            loadgen.main(["scrape-load", "--endpoint", "https://192.0.2.1:9843"])
        tls.assert_not_called()

    def test_documented_prometheus_alerts(self):
        """Check the guide's rules against idle, sustained and restarted traffic."""
        promtool = shutil.which("promtool")
        if promtool is None:
            print("Prometheus alert tests skipped because promtool was not found on PATH.", file=sys.stderr)
            self.skipTest("promtool was not found on PATH")
        guide = Path(__file__).resolve().parent.parent / "docs/operating-the-server.md"
        _, marker, block = guide.read_text().partition("<!-- granary-server alert rules -->")
        self.assertTrue(marker)
        _, fence, rest = block.partition("```yaml\n")
        rules, end, _ = rest.partition("```")
        self.assertTrue(fence and end and rules.strip())

        slow = "0x17 0+30x14 0+30x12"
        inputs = [dict(series='granary_server_metrics_incarnation{word="0"}', values="1x45")]
        for operation, requests, fast, failed in (
            ("idle", "0x45", "0x45", "0x45"),
            ("slow", slow, "0x45", "0x45"),
            ("failed", slow, slow, slow),
        ):
            labels = f'operation="{operation}"'
            for limit, values in (("0.1", fast), ("1", requests), ("+Inf", requests)):
                inputs.append(dict(series=f'granary_server_request_duration_seconds_bucket'
                                         f'{{{labels},le="{limit}"}}', values=values))
            for result, values in (("ok", "0x45" if operation == "failed" else requests),
                                   ("failed", failed)):
                inputs.append(dict(series=f'granary_server_requests_total'
                                         f'{{{labels},result="{result}"}}', values=values))

        checks = []
        for minute in (15, 26, 40):
            for operation, alert, summary in (
                ("slow", "GranaryServerSlowRequests", "An operation exceeds the p99 latency limit"),
                ("failed", "GranaryServerFailedRequests", "An operation exceeds the failed-request share limit"),
            ):
                expected = [] if minute == 15 else [
                    dict(exp_labels=dict(operation=operation), exp_annotations=dict(summary=summary))
                ]
                checks.append(dict(eval_time=f"{minute}m", alertname=alert, exp_alerts=expected))

        target = dict(job="granary-server", instance="test")
        down = dict(exp_labels=target, exp_annotations=dict(
            summary="Prometheus has been unable to scrape the exporter for 30 seconds"))
        target_checks = [
            dict(eval_time=f"{second}s", alertname="GranaryServerTargetDown",
                 exp_alerts=[down] if second == 45 else [])
            for second in (15, 30, 45, 60)
        ]

        shared = dict(job="granary-server", instance="127.0.0.1:9843", granary_mode="standalone")
        hosts = []
        for host, family_count, incarnation in (("one", 416, "1x10"), ("two", 415, "1x3 2x6")):
            labels = ",".join(f'{name}="{value}"' for name, value in shared.items())
            labels += f',granary_host="{host}"'
            hosts.extend([
                dict(series=f'up{{{labels}}}', values="1x10"),
                dict(series=f'granary_server_metrics_schema_version{{{labels}}}', values="1x10"),
                dict(series=f'granary_server_metrics_incarnation{{{labels},word="0"}}', values=incarnation),
                dict(series=f'granary_server_limit_refusals_total{{{labels},limit="read_permit"}}',
                     values="0+20x10"),
            ])
            # The catalogue also includes the incarnation and refusal series above.
            hosts.extend(dict(series=f'granary_server_example_{index}{{{labels}}}', values="0x10")
                         for index in range(family_count - 2))
        host_checks = [
            dict(eval_time="7m", alertname="GranaryServerCatalogueIncomplete", exp_alerts=[
                dict(exp_labels=dict(shared, granary_host="two"), exp_annotations=dict(
                    summary="The exporter is reachable but its v1 census differs from the selected mode"))
            ]),
            dict(eval_time="7m", alertname="GranaryServerLimitRefusals", exp_alerts=[
                dict(exp_labels=dict(shared, granary_host="one", limit="read_permit"), exp_annotations=dict(
                    summary="A data or authority limit is repeatedly refusing work"))
            ]),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "rules.yml").write_text(rules)
            (directory / "alerts.yml").write_text(json.dumps(dict(
                rule_files=["rules.yml"],
                evaluation_interval="15s",
                tests=[
                    dict(interval="1m", input_series=inputs, alert_rule_test=checks),
                    dict(interval="15s", alert_rule_test=target_checks, input_series=[
                        dict(series='up{job="granary-server",instance="test"}', values="1 0 0 0 1")
                    ]),
                    dict(interval="1m", alert_rule_test=host_checks, input_series=hosts),
                ],
            )))
            for args in (("check", "rules", "rules.yml"), ("test", "rules", "alerts.yml")):
                result = subprocess.run([promtool, *args], cwd=directory, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_last_offset_is_reachable(self):
        rng = random.Random(1)
        self.assertEqual({loadgen.offsets(rng, 101, 100) for _ in range(20)}, {0, 1})

    def test_bin_frame_finds_the_first_bounded_extent(self):
        """Use the index even when the first frame is too large for this workload."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bin"
            first, second = 118_001, 500
            offset = 14 + 2 * 45
            index = b"".join(b"\0" * 33 + start.to_bytes(8, "big") + size.to_bytes(4, "big")
                             for start, size in ((offset, first), (offset + first, second)))
            packed = b"GRANARY\0\x05\x01\0\0\0\x02" + index + bytes(first + second)
            path.write_bytes(packed)
            self.assertEqual(loadgen.bin_frame(path), (offset + first, second))
            path.write_bytes(packed[:-1])
            with self.assertRaisesRegex(ValueError, "invalid GranaryFS bin index"):
                loadgen.bin_frame(path)

    def test_exact_shield_frame_for_sweep_and_fetchers(self):
        args = load_args(bin_bytes=118, first_byte=17, range_bytes=101)
        self.assertEqual(loadgen.offsets(random.Random(1), 118, 101, 17), 17)
        self.assertEqual(loadgen.fetcher_plan(args), ([loadgen.Want(17, 101, None)], 1))

    def test_invalid_arguments_are_refused_before_network_work(self):
        common = [*self.LOAD_TARGET_ARGS, "--bin-bytes=10000", "--range-bytes=100"]
        cases = [
            ("sweep", common + ["--rate=1"], "--bin-bytes=268435457", "--bin-bytes"),
            ("sweep", common + ["--rate=1", "--bin-bytes=268435456"],
             "--range-bytes=78479384", "--range-bytes"),
            ("fetchers", common + ["--clients=1", "--bin-bytes=268435456"],
             "--range-bytes=8421386", "--range-bytes"),
            ("sweep", common, "--rate=1e100", "--rate"),
            ("sweep", common + ["--duration-s=0", "--connections=1"] + ["--rate=1"] * 1024,
             "--rate=1", "--rate"),
            ("sweep", common + ["--duration-s=0", "--connections=8192"] + ["--rate=1"] * 61,
             "--rate=1", "--rate"),
            ("sweep", common + ["--rate=1"], "--connections=1000000", "--connections"),
            ("fetchers", common, "--clients=1000000", "--clients"),
            ("fetchers", [*self.LOAD_TARGET_ARGS, *self.BYTE_SLOT_ARGS], "--clients=1025", "--clients"),
            ("fetchers", common + ["--clients=1"], "--wants=1000000000", "--wants"),
            ("sweep", common + ["--rate=10"], "--connections=0", "--connections"),
            ("sweep", common + ["--rate=10"], "--lag-budget-s=-1", "--lag-budget-s"),
            ("sweep", common + ["--rate=10"], "--stop-p99-s=nan", "--stop-p99-s"),
            ("sweep", common + ["--rate=10"], "--stop-error-share=1.1", "--stop-error-share"),
            ("sweep", common + ["--rate=10"], "--backend-delay-s=nan", "--backend-delay-s"),
            ("fetchers", common, "--clients=0", "--clients"),
            ("fetchers", common + ["--clients=1"], "--wants=-1", "--wants"),
            ("fetchers", common + ["--clients=1"], "--range-bytes=0", "--range-bytes"),
            ("fetchers", common + ["--clients=1"], "--range-bytes=10001", "--range-bytes"),
            ("sweep", common, "--rate=-1", "--rate"),
            ("sweep", common, "--rate=0", "--rate"),
            ("sweep", common, "--rate=NaN", "--rate"),
            ("sweep", common + ["--rate=10"], "--duration-s=inf", "--duration-s"),
            ("sweep", common + ["--rate=1e-308", "--duration-s=1e308"],
             "--drain-s=1e308", "--drain-s"),
            ("sweep", common + ["--rate=10"], "--drain-s=-1", "--drain-s"),
            ("fetchers", common + ["--clients=1"], "--max-run-s=inf", "--max-run-s"),
            ("delay-proxy", ["--upstream=127.0.0.1:1"], "--delay-s=-1", "--delay-s"),
        ]

        def unexpected(_args, _batch=None):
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
    async def run_proxy(self, exercise, *, upstream="127.0.0.1:9000", delay_s=0, timeout=1):
        async def start_server(handle, host, port, **kwargs):
            self.assertEqual(host, "127.0.0.1")

            async def serve():
                await exercise(handle)
                raise StopAsyncIteration

            server = AsyncMock()
            server.sockets = [SimpleNamespace(getsockname=lambda: (host, 8080))]
            server.serve_forever.side_effect = serve
            return server

        args = SimpleNamespace(upstream=upstream, listen_port=0, delay_s=delay_s)
        with (patch.object(asyncio, "start_server", start_server), redirect_stdout(io.StringIO()),
              self.assertRaises(StopAsyncIteration)):
            await asyncio.wait_for(loadgen.delay_proxy(args), timeout)

    async def relay_once(self, client_streams, **proxy_options):
        async def exercise(handle):
            await handle(*client_streams)

        await self.run_proxy(exercise, **proxy_options)

    async def test_proxy_refusals_before_listen(self):
        with patch.object(asyncio, "start_server", side_effect=AssertionError("listened")):
            for upstream, port in (("localhost:9000", 0), ("127.0.0.1", 0), ("192.0.2.1:9", 0),
                                   ("127.0.0.1:x", 0), ("127.0.0.1:65536", 0), ("127.0.0.1:0", 0),
                                   ("127.0.0.1:1", 70000), ("127.0.0.1:1", -1),
                                   ("[::ffff:192.0.2.1]:9000", 0), ("::1:9000", 0),
                                   ("[::1%25lo0]:9000", 0)):
                with self.subTest(upstream=upstream, port=port), self.assertRaises(SystemExit):
                    try:
                        await loadgen.delay_proxy(SimpleNamespace(upstream=upstream,
                                                  listen_port=port, delay_s=0))
                    except ValueError as exc:
                        self.fail(f"bad upstream escaped validation: {exc}")

    def test_proxy_reports_a_refused_listen_address(self):
        for upstream, port in (("127.0.0.1:9000", 9001), ("[::1]:9000", 9001), ("[::1]:9000", 0)):
            with self.subTest(upstream=upstream, port=port):
                with (patch.object(asyncio, "start_server",
                                   side_effect=OSError(errno.EADDRINUSE, "address already in use")),
                      self.assertRaises(SystemExit) as refused):
                    loadgen.main(["delay-proxy", "--upstream", upstream,
                                  "--listen-port", str(port), "--delay-s", "0.01"])
                message = refused.exception.code
                self.assertIn(f"cannot listen on 127.0.0.1:{port}: ", message)
                self.assertIn("address already in use", message)
                _, hint, command = message.partition("\nTo use any free port, run: ")
                self.assertEqual(bool(hint), port != 0)
                if hint:
                    python, script, *arguments = shlex.split(command)
                    self.assertEqual(python, sys.executable)
                    self.assertTrue(Path(script).samefile(loadgen.__file__))
                    with patch.object(loadgen, "delay_proxy", AsyncMock()) as proxy:
                        self.assertEqual(loadgen.main(arguments), 0)
                    retried = proxy.await_args.args[0]
                    self.assertEqual((retried.upstream, retried.listen_port, retried.delay_s),
                                     (upstream, 0, 0.01))

    async def test_proxy_cannot_forward_to_itself(self):
        for host in ("127.0.0.1", "[::ffff:7f00:1]", "[::ffff:127.0.0.1]"):
            for port in (0, 9000):
                server = AsyncMock()
                server.sockets = [SimpleNamespace(getsockname=lambda: ("127.0.0.1", 9000))]
                args = SimpleNamespace(upstream=f"{host}:9000", listen_port=port, delay_s=0)
                # Older Python versions classify only ::1 as IPv6 loopback.
                with (self.subTest(host=host, port=port),
                      patch.object(ipaddress.IPv6Address, "is_loopback", False),
                      patch.object(asyncio, "start_server", return_value=server) as listen,
                      redirect_stdout(io.StringIO())):
                    with self.assertRaisesRegex(SystemExit, "matches the proxy listener"):
                        await loadgen.delay_proxy(args)
                    server.serve_forever.assert_not_awaited()
                    if port == 0:
                        listen.assert_awaited_once()
                        server.__aexit__.assert_awaited_once()
                    else:
                        listen.assert_not_awaited()

    async def test_proxy_bounds_concurrent_relays(self):
        dials = 0
        release = asyncio.Event()

        async def dial(host, port):
            nonlocal dials
            dials += 1
            await release.wait()
            raise ConnectionRefusedError

        async def exercise(handle):
            tasks = [asyncio.create_task(handle(*streams())) for _ in range(128)]
            try:
                await asyncio.sleep(0)
                self.assertEqual(dials, 128)
                _, extra = streams()
                closed = asyncio.Event()
                extra.close = closed.set
                tasks.append(asyncio.create_task(handle(None, extra)))
                await asyncio.sleep(0)
                self.assertEqual(dials, 128)
                self.assertTrue(closed.is_set())
            finally:
                release.set()
                await asyncio.gather(*tasks)
            await handle(*streams())
            self.assertEqual(dials, 129)

        with patch.object(asyncio, "open_connection", dial):
            await self.run_proxy(exercise)

    async def test_proxy_keeps_slot_until_shutdown_finishes_or_aborts(self):
        for stalled in (False, True):
            closing = asyncio.Event()
            closed = asyncio.Event()
            aborted = asyncio.Event()
            dials = 0

            async def dial(host, port):
                nonlocal dials
                dials += 1
                return streams(b"")

            async def exercise(handle):
                client, writer = streams(b"")
                writer.can_write_eof = lambda: True
                writer.write_eof = lambda: None
                writer.close = closing.set
                writer.wait_closed = closed.wait

                def abort():
                    aborted.set()
                    closed.set()

                writer.transport = SimpleNamespace(abort=abort)
                first = asyncio.create_task(handle(client, writer))
                try:
                    await closing.wait()
                    extra_reader, extra = streams(b"")
                    refused = asyncio.Event()
                    extra.close = refused.set
                    await handle(extra_reader, extra)
                    self.assertTrue(refused.is_set())
                    self.assertEqual(dials, 1)
                    if not stalled:
                        closed.set()
                    await first
                    self.assertEqual(aborted.is_set(), stalled)
                    await handle(*streams(b""))
                    self.assertEqual(dials, 2)
                finally:
                    closed.set()
                    await loadgen.cancel_tasks([first])

            with (self.subTest(stalled=stalled), patch.object(loadgen, "MAX_RELAYS", 1),
                  patch.object(loadgen, "PROXY_CLOSE_TIMEOUT_S", 0.05),
                  patch.object(asyncio, "open_connection", dial)):
                await self.run_proxy(exercise)

    async def test_proxy_half_close_and_response_delay(self):
        clock = FakeClock(cooperative=True)

        client, client_writer = streams()
        client.feed_data(b"request")
        client.feed_eof()
        request, response = [], []
        client_writer.write = lambda data: response.append((clock.now, data))
        client_writer.can_write_eof = lambda: True
        client_writer.write_eof = lambda: response.append(None)
        upstream, upstream_writer = streams()
        upstream_writer.write = lambda data: request.append((clock.now, data))
        upstream_writer.can_write_eof = lambda: True
        upstream_writer.close = upstream.feed_eof

        def respond():
            request.append(None)
            upstream.feed_data(b"reply")
            upstream.feed_eof()

        upstream_writer.write_eof = respond

        with (clock.patched(),
              patch.object(asyncio, "open_connection", return_value=(upstream, upstream_writer))):
            await self.relay_once((client, client_writer), delay_s=0.01)
        self.assertEqual(request, [(0, b"request"), None])
        self.assertEqual(response, [(0.01, b"reply"), None])

    async def test_proxy_delays_upstream_eof_after_the_last_body_chunk(self):
        clock = FakeClock(cooperative=True)
        client, downstream = streams(b"")
        upstream, outgoing = streams()
        upstream.feed_data(b"close-delimited body")
        delivered = []

        def receive(data):
            delivered.append((clock.now, data))
            clock.now = 0.04  # The upstream half-closes 40 ms after the body arrives.
            upstream.feed_eof()

        downstream.write = receive
        downstream.can_write_eof = lambda: True
        downstream.write_eof = lambda: delivered.append((clock.now, b""))
        with (clock.patched(),
              patch.object(asyncio, "open_connection", return_value=(upstream, outgoing))):
            await self.relay_once((client, downstream), delay_s=0.02)

        self.assertEqual(delivered, [(0.02, b"close-delimited body"), (0.06, b"")])

    async def test_proxy_delays_large_burst_once_and_later_bytes_separately(self):
        clock = FakeClock(cooperative=True)

        client, downstream = streams(b"")
        upstream, outgoing = streams()
        burst = b"x" * (8 * 1024**2)
        upstream.feed_data(burst)
        delivered = []

        def receive(data):
            delivered.append((clock.now, len(data)))
            if len(delivered) == 1:
                upstream.feed_data(b"tail")
                upstream.feed_eof()

        downstream.write = receive

        with (clock.patched(),
              patch.object(asyncio, "open_connection", return_value=(upstream, outgoing))):
            await self.relay_once((client, downstream), delay_s=0.02, timeout=2)
        self.assertEqual(sum(size for _, size in delivered), len(burst) + 4)
        self.assertEqual({when for when, _ in delivered[:-1]}, {0.02})
        self.assertEqual(delivered[-1], (0.04, 4))

    async def test_proxy_stalled_relay_cannot_block_another(self):
        stalled = asyncio.Event()
        block = b"x" * 65536

        async def stall():
            stalled.set()
            await asyncio.Future()

        def response():
            reader, writer = streams()
            reader.feed_data(block * 18)
            reader.feed_eof()
            return reader, writer

        async def exercise(handle):
            client, writer = streams(b"")
            writer.drain = stall
            first = asyncio.create_task(handle(client, writer))
            try:
                await stalled.wait()
                second, receiver = streams(b"")
                received = []
                receiver.write = received.append
                await handle(second, receiver)
                self.assertEqual(b"".join(received), block * 18)
            finally:
                await loadgen.cancel_tasks([first])

        with (patch.object(loadgen, "PROXY_BURST_CHUNKS", 1),
              patch.object(asyncio, "open_connection", side_effect=[response(), response()]),
              self.assertWarnsRegex(UserWarning, "delay buffer")):
            await self.run_proxy(exercise, delay_s=0.001)

    async def test_proxy_wakes_other_relay_on_drain_and_cancellation(self):
        # One chunk in delivery, one private slot, one shared slot. Hold
        # both delivery clocks so only the first relay can release space.
        class Source:
            def __init__(self):
                self.reads = asyncio.Queue()
                self.remaining = 3

            async def read(self, size):
                self.reads.put_nowait(None)
                if not self.remaining:
                    await asyncio.Future()
                self.remaining -= 1
                return b"x"

            async def expect_reads(self, count):
                for _ in range(count):
                    await self.reads.get()

        async def hold(delay):
            if not delay:  # streams() yields on writer.drain()
                return
            gate = asyncio.Event()
            gates.put_nowait(gate)
            await gate.wait()

        async def exercise(handle):
            tasks = [asyncio.create_task(handle(*streams(b"")))]
            try:
                first_gate = await gates.get()
                await first.expect_reads(4)  # all three chunks accepted
                tasks.append(asyncio.create_task(handle(*streams(b""))))
                await gates.get()
                await second.expect_reads(3)
                self.assertTrue(second.reads.empty())
                if cancel:
                    await loadgen.cancel_tasks(tasks[:1])
                else:
                    first_gate.set()
                # Second delivery is still held. Its next read requires
                # the shared slot returned by the first relay.
                try:
                    await asyncio.wait_for(second.expect_reads(1), 0.3)
                except asyncio.TimeoutError:
                    self.fail("second relay slept through release of shared capacity")
            finally:
                await loadgen.cancel_tasks(tasks)

        for cancel in (False, True):
            first, second = Source(), Source()
            gates = asyncio.Queue()
            upstreams = [(source, streams()[1]) for source in (first, second)]
            with (self.subTest(cancel=cancel), patch.object(loadgen, "PROXY_BUFFER_CHUNKS", 1),
                  patch.object(loadgen, "PROXY_BURST_CHUNKS", 1),
                  patch.object(asyncio, "sleep", hold),
                  patch.object(asyncio, "open_connection", side_effect=upstreams),
                  self.assertWarnsRegex(UserWarning, "delay buffer")):
                await self.run_proxy(exercise, delay_s=10, timeout=2)

    async def test_proxy_ipv6_upstream(self):
        with patch.object(asyncio, "open_connection", side_effect=ConnectionRefusedError) as dial:
            await self.relay_once(streams(), upstream="[::1]:9000")
        dial.assert_awaited_once_with("::1", 9000)

    async def test_proxy_backpressures_a_stalled_receiver_and_closes_after_write_error(self):
        reads = 0
        reading_canceled = asyncio.Event()
        draining = asyncio.Event()
        fail_write = asyncio.Event()

        class Upstream:
            block = b"x" * 65536

            async def read(self, size):
                nonlocal reads
                reads += 1
                return self.block if reads < 5000 else b""

        class Client:
            async def read(self, size):
                try:
                    await asyncio.Future()
                finally:
                    reading_canceled.set()

        class Writer:
            closed = False

            def write(self, data):
                pass

            async def drain(self):
                draining.set()
                await fail_write.wait()
                raise BrokenPipeError

            def close(self):
                self.closed = True

            async def wait_closed(self):
                pass

        client_writer, upstream_writer = Writer(), Writer()

        with patch.object(asyncio, "open_connection", return_value=(Upstream(), upstream_writer)):
            proxy = asyncio.create_task(self.relay_once((Client(), client_writer),
                                                        delay_s=0.01, timeout=2))
            try:
                with self.assertWarnsRegex(UserWarning, "delay buffer"):
                    await asyncio.wait_for(draining.wait(), 1)
                self.assertGreaterEqual(reads, 128, "allow an 8 MiB burst before delivery")
                self.assertLess(reads, 5000, "a stalled receiver must stop upstream reads")
                fail_write.set()
                await asyncio.wait_for(proxy, 1)
                self.assertTrue(reading_canceled.is_set())
                self.assertTrue(client_writer.closed and upstream_writer.closed)
            finally:
                fail_write.set()
                await loadgen.cancel_tasks([proxy])


if __name__ == "__main__":
    unittest.main()
