#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Bounded loopback load for one granary-server's ranged bin reads (#157).

OBSERVED, on whatever venue runs it: every record carries the venue the
caller names, and a step whose sender fell behind its own schedule is
marked `sender_limited` instead of being reported as server capacity.
Local resource errors also set this flag. Busy sweep workers set it
only if arrivals go unstarted or p99 start lag exceeds the budget.
Fetchers also set it if the run expires before every client starts an attempt.
An on-time sweep start can still hit the drain deadline (drain_timed_out).

Subcommands, standard library only:

- `delay-proxy` relays TCP to an upstream (the lab's MinIO) and holds
  upstream-to-client chunks and EOF for a fixed delay, which adds that
  one-way latency to each backend response when `tc netem` is absent.
  At most 128 relays are active, including during shutdown. Excess
  connections close immediately. Stalled shutdowns abort after one second.
  Each direction queues 16 chunks of up to 64 KiB per relay. Delayed
  responses can borrow another 4,096 chunks (256 MiB) across all relays.
  Saturation warns and backpressures the upstream. In that case later
  bytes can incur extra delay before the proxy reads and timestamps them.
- `sweep` offers an open-loop Poisson load of `GET /bin/<digest>` with
  one `Range` each, in staged steps, and records every scheduled request.
  The sweep stops after any step that misses its drain deadline, has
  even one local resource error (sender_errors), or exceeds the configured
  p99 or error share threshold. It writes the results and exits 1 in
  those cases.
- `scrape-load` drives the dedicated exporter alongside the data load.
  It verifies a scrape every 15 seconds by default. The stalled cell
  sends authorized requests without reading replies and churns TCP at
  no more than ten attempts per second.
- `fetchers` starts N emulated clients at once, each with a window of 32.
  A want's first 429 or 503 halves the window to a floor of 4. A refused
  want is re-polled at most twice, after a random 0.25 to 0.5 s and then
  1 to 2 s. A third refusal ends it as a failed read (fetcher.rs).
  The shed_503 field counts only 503. A 429 counts in other_errors.
  Fetchers speak HTTP/1.1 with one connection per in-flight want. The real
  client offers HTTP/2 and HTTP/1.1 via ALPN and multiplexes streams when
  HTTP/2 is negotiated. TLS setup and connection limits can change how many
  requests reach the shared read permits. All clients replay the same offset
  plan, so simultaneous reads can share a fill.
  With --frames FILE each client instead asks for the frames in FILE,
  in that order. Every line holds an offset, a length and the SHA-256 of
  those bytes. A body with another hash is a wrong_body: a failed read that
  ok_206 leaves out. The summary then also holds wrong_bodies, and the CPU
  and wall time that the sender itself took for the batch. The readiness
  probe asks for the longest length from offset 0.

Fetcher assumptions and limits

Each client replays one batch. --wants counts position draws. The first
occurrence of each offset stands in for a distinct grain ID within that
batch. Want indices and totals count the resulting distinct requests.
The fetcher frame cap applies only to fetchers. Fetchers and fleet-model.py
charge the 64 MiB admission budget using range length capped at 8 MiB
as a proxy for unpacked length. This can admit too many highly compressed
grains or too few incompressible grains. Sweep uses its connection limit.
These are observed HTTP reads without decompression.

Sweep sent counts logical requests whose write drained at least once.
Started includes connection setup. In both modes service_s measures
successful requests from start through body receipt, including any TCP
connect, TLS handshake, reconnect and server queueing. Completed includes
transport errors.
An idle connection lost before the first response byte gets one reconnect.
Transfer-Encoding is unsupported, including chunked error bodies. These
responses count as protocol errors (status 0). Classify 429 and 503 at
the headers. Close without consuming a nonempty or unframed error body
on those statuses, so body_bytes records zero bytes read.
A valid narrowed 206 is a short_read, excluded from successful throughput
and server errors. Fetchers count it as a failed want.
On truncation or timeout, body_bytes records the body bytes consumed so far.

Timed-out runs and local resource failures report a null achieved rate.
Late completions remain in the observed counts and trigger a timeout
even if the event loop finishes the work before processing the timer.
An attempt that expires during connection setup counts as timed out
without sending a new request.
The sweep keeps its probe connection in the pool. Fetchers start cold.
Each connection slot waits for its previous TLS transport to close before
dialing again. Fetchers close the probe before starting worker connections.
The achieved sweep rate includes the whole offer window and any drain.
One run permits up to 8,192 connections and 500,000 records. The sweep
checks both expected and realized arrivals and permits up to 1,024 steps
and 500,000 worker tasks across steps. Fetchers reserve three attempts
per want. Local sender errors are separate from completed and pending
wants. Once all wants terminate, a client with any such error counts
as completed and failed. Only successful clients supply completion_s.
Separate random streams keep arrival times and retry waits independent
of the chosen ranges.
Only loopback endpoints are accepted, and nothing is written outside the
paths the caller names.
"""

import argparse
import asyncio
import csv
from collections import namedtuple
from contextlib import suppress
import errno
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import shlex
import socket
import ssl
import sys
import time
import warnings

# PARALLEL-BY-DESIGN with fleet-model.py so both scripts run standalone.
FETCH_WINDOW = 32  # granary-client/src/fetcher.rs FETCH_WINDOW
FETCH_INFLIGHT_BYTES = 64 * 1024**2  # granary-client/src/fetcher.rs FETCH_INFLIGHT_BYTES
GRAIN_UNPACKED_MAX = 8 * 1024**2  # granary-core/src/manifest/mod.rs GRAIN_UNPACKED_MAX
FRAME_COMP_MAX = 8_421_385  # granary-core/src/binfmt.rs FRAME_COMP_MAX
WINDOW_FLOOR = 4  # granary-client/src/fetcher.rs WINDOW_FLOOR
# The bounds of the random wait before each re-poll: granary-client/src/fetcher.rs retry_delay
UNAVAILABLE_RETRY_WAITS_S = ((0.25, 0.5), (1.0, 2.0))
DECLARED_MAX_EXTENT = 78_479_383  # granary-server/src/admission.rs DECLARED_MAX_EXTENT
MAX_CONNECTIONS = 8192  # granary-net/src/accept.rs MAX_CONNECTIONS

READINESS_TIMEOUT_S = 5.0
PROXY_BUFFER_CHUNKS = 16
PROXY_BURST_CHUNKS = 4096
MAX_RELAYS = 128
PROXY_CLOSE_TIMEOUT_S = 1.0
BIN_MAX_BYTES = 256 * 1024**2  # granary-core/src/binfmt.rs
UNAVAILABLE = (429, 503)
BODY_CHUNK = 64 * 1024
MAX_ERROR_RESPONSE_BYTES = 64 * 1024
MAX_INFORMATIONAL = 8
MAX_RECORDS = 500_000
MAX_STEPS = 1024
SENDER_ERRORS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM,
                 errno.EADDRNOTAVAIL, errno.EADDRINUSE, errno.EAGAIN}
RECORD_FIELDS = ("step", "client", "want", "attempt", "scheduled_s", "start_s",
                 "end_s", "status", "body_bytes", "outcome", "venue", "label", "sent")
RANDOM_RANGE_DEFAULTS = {"range_bytes": 118_000, "first_byte": 0, "wants": 197, "seed": 1}

Want = namedtuple("Want", "first length sha256")  # sha256 is None for a random range.


# PARALLEL-BY-DESIGN with fleet-model.py so both scripts run standalone.
def decrease_fetch_window(window):
    return max(WINDOW_FLOOR, window // 2)


def grow_fetch_window(window):
    return min(FETCH_WINDOW, window + 1)


# PARALLEL-BY-DESIGN with fleet-model.py so both scripts run standalone.
def percentile(values, q):
    """Return the nearest-rank sample value, or None for an empty sample."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(1, math.ceil(q / 100.0 * len(ordered))) - 1]


def percentile_summary(values):
    """Return p50, p95 and p99 in the sample's units, or None for each if empty."""
    return {f"p{q}": percentile(values, q) for q in (50, 95, 99)}


# PARALLEL-BY-DESIGN with fleet-model.py so both scripts run standalone.
def same_file(first, second):
    """Check whether two output paths name one regular file, even before it exists."""
    try:
        return os.path.samefile(first, second) and os.path.isfile(first)
    except OSError:
        pass
    try:
        return os.path.realpath(first) == os.path.realpath(second)
    except OSError:  # The working directory is gone, so opening the file reports it.
        return False


def effective_address(address):
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def loopback_address(authority):
    match = re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[0-9.]+):([0-9]+)", authority)
    if not match:
        raise ValueError
    host = match[1].strip("[]")
    address = ipaddress.ip_address(host)
    port = int(match[2])
    if (not effective_address(address).is_loopback or not 1 <= port <= 65535
            or (address.version == 6) != match[1].startswith("[")):
        raise ValueError
    return host, port


def loopback_endpoint(url):
    scheme, _, authority = url.partition("://")
    if scheme.lower() == "https":
        try:
            return loopback_address(authority.removesuffix("/"))
        except ValueError:
            pass
    raise SystemExit("fleet-loadgen: --endpoint requires https://HOST:PORT with a loopback IP")


def framing_number(digits):
    """Parse validated ASCII digits without converting arbitrarily long integers."""
    significant = digits.lstrip("0") or "0"
    if len(significant) > 20:
        raise ValueError("framing number exceeds u64")
    return int(significant)


class RunExpired(Exception):
    """The run deadline passed before an HTTP write."""


class Conn:
    """One HTTP/1.1 keep-alive connection over TLS."""

    def __init__(self, host, port, context):
        self.host, self.port, self.context = host, port, context
        self.reader = self.writer = None
        self.closing_writer = None
        self.submitted = False
        self.body_bytes = 0
        self.body_hash = None
        self.deadline = math.inf

    async def ensure(self):
        # No pipelining. Bytes already buffered before the next write are
        # unsolicited. StreamReader has no public peek, so reconnect if
        # the implementation does not expose its receive buffer.
        if (self.writer is not None and not self.writer.is_closing()
                and not self.reader.at_eof() and not getattr(self.reader, "_buffer", True)):
            return True
        await self.finish_close()
        self.reader, self.writer = await asyncio.open_connection(
            self.host, self.port, ssl=self.context, server_hostname=self.host)
        return False

    async def read_head(self, prefix):
        head = prefix + await self.reader.readuntil(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        match = re.fullmatch(r"HTTP/1\.1 ([1-5][0-9]{2}) [\t\x20-\x7e\x80-\xff]*", lines[0])
        if not match:
            raise ValueError("invalid HTTP/1.1 status line")
        status = int(match[1])
        headers = {}
        close = False
        for line in lines[1:-2]:
            key, sep, value = line.partition(":")
            if (not sep or not re.fullmatch(r"[!#$%&'*+.^_|~0-9A-Za-z\x60-]+", key)
                    or not re.fullmatch(r"[\t\x20-\x7e\x80-\xff]*", value)):
                raise ValueError("invalid HTTP header")
            key = key.lower()
            if key in ("content-length", "content-range") and key in headers:
                raise ValueError("duplicate framing header")
            if key == "connection":
                close |= any(token.strip().lower() == "close" for token in value.split(","))
            headers[key] = value.strip(" \t")
        return status, headers, close

    async def get_range(self, path, first, length):
        self.body_bytes = 0
        host = f"[{self.host}]" if ":" in self.host else self.host
        request = (f"GET {path} HTTP/1.1\r\nHost: {host}:{self.port}\r\n"
                   f"Range: bytes={first}-{first + length - 1}\r\n\r\n").encode()
        while True:
            reused = await self.ensure()
            if time.monotonic() >= self.deadline:
                self.close()
                raise RunExpired
            try:
                self.writer.write(request)
                await self.writer.drain()
                self.submitted = True
                prefix = await self.reader.readexactly(1)
                break
            except (asyncio.IncompleteReadError, OSError) as exc:
                # Rotation can race reuse. Only replay on a fresh connection
                # before any response bytes, never for partial headers/bodies.
                if not reused or getattr(self.reader, "_buffer", True):
                    raise
                if (not isinstance(exc, (asyncio.IncompleteReadError, ConnectionResetError,
                                         BrokenPipeError, ConnectionAbortedError))
                        and exc.errno != errno.ENOTCONN):
                    raise
                self.close()
        status, headers, close = await self.read_head(prefix)
        interim = 0
        while status < 200:
            interim += 1
            if (status == 101 or interim > MAX_INFORMATIONAL
                    or "content-length" in headers or "transfer-encoding" in headers):
                raise ValueError("unsupported informational response")
            status, headers, closing = await self.read_head(b"")
            close |= closing
        if "transfer-encoding" in headers:
            raise ValueError("unsupported transfer encoding")
        if status in (204, 205, 304):
            # A 304 length describes the selected representation. A 204
            # forbids framing fields entirely. Never wait for content here.
            raw = headers.get("content-length")
            if status == 204 and raw is not None:
                raise ValueError("invalid framing for bodyless response")
            if raw is not None and not re.fullmatch("0+" if status == 205 else "[0-9]+", raw):
                raise ValueError("invalid length for bodyless response")
            self.close()
            return status, 0
        if status != 206 and "content-length" not in headers:
            if status in UNAVAILABLE:
                # Preserve an unframed shed without reusing the connection.
                self.close()
                return status, 0
            # The peer closes the connection to delimit other unframed bodies.
            while self.body_bytes <= MAX_ERROR_RESPONSE_BYTES:
                remaining = MAX_ERROR_RESPONSE_BYTES - self.body_bytes + 1
                chunk = await self.reader.read(min(BODY_CHUNK, remaining))
                if not chunk:
                    self.close()
                    return status, self.body_bytes
                self.body_bytes += len(chunk)
            raise ValueError("oversized error response")
        raw = headers.get("content-length", "")
        if not re.fullmatch("[0-9]+", raw):
            raise ValueError("expected a length-framed response")
        if status in UNAVAILABLE and raw.strip("0"):
            self.close()
            return status, 0
        size = framing_number(raw)
        if status == 206:
            match = re.fullmatch(r"bytes ([0-9]+)-([0-9]+)/\*", headers.get("content-range", ""))
            if (not match or not 0 < size <= length or framing_number(match[1]) != first
                    or framing_number(match[2]) != first + size - 1 or first + size >= 2**64):
                raise ValueError("partial response does not match requested range")
        elif size > MAX_ERROR_RESPONSE_BYTES:
            raise ValueError("oversized error response")
        while self.body_bytes < size:
            remaining = size - self.body_bytes
            chunk = await self.reader.read(min(BODY_CHUNK, remaining))
            if not chunk:
                raise asyncio.IncompleteReadError(b"", remaining)
            self.body_bytes += len(chunk)
            self.hash_body(chunk)
        if close:
            self.close()
        return status, size

    def hash_body(self, chunk):
        if self.body_hash is not None:
            self.body_hash.update(chunk)

    def close(self):
        if self.writer is not None:
            self.writer.close()
            self.closing_writer = self.writer
            self.writer = None

    async def finish_close(self):
        self.close()
        if self.closing_writer is not None:
            # A TLS close can fail once the transport is gone.
            with suppress(OSError):
                await self.closing_writer.wait_closed()
            self.closing_writer = None


async def one_request(conn, path, first, length):
    try:
        return await conn.get_range(path, first, length)
    except asyncio.CancelledError:
        conn.close()
        raise
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
            ValueError, IndexError) as exc:
        conn.close()
        if isinstance(exc, OSError) and exc.errno in SENDER_ERRORS:
            return None, conn.body_bytes
        return 0, conn.body_bytes


async def check_readiness(conn, path, length, first=0):
    try:
        status, size = await asyncio.wait_for(
            one_request(conn, path, first, length), READINESS_TIMEOUT_S)
    except asyncio.TimeoutError:
        raise SystemExit(f"fleet-loadgen: readiness probe timed out after {READINESS_TIMEOUT_S:g}s")
    if status is None:
        raise SystemExit("fleet-loadgen: local resource failure during readiness probe")
    if status != 206:
        raise SystemExit(f"fleet-loadgen: readiness probe answered {status}, not 206")
    if size < length:
        raise SystemExit(f"fleet-loadgen: short readiness response ({size} of {length} bytes)")


async def cancel_tasks(tasks):
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    for task in tasks:
        if not task.cancelled():
            task.result()


async def wait_for_tasks(tasks, timeout=None):
    if not tasks:
        return False
    # Keep cancellation with the owner so a nested task can finish its cleanup.
    try:
        _, pending = await asyncio.wait(
            tasks, timeout=timeout, return_when=asyncio.FIRST_EXCEPTION)
    finally:
        await cancel_tasks(tasks)
    return bool(pending)


def request_record(step, client, want, attempt, scheduled):
    return {"step": step, "client": client, "want": want, "attempt": attempt,
            "scheduled_s": scheduled, "start_s": None, "end_s": None,
            "status": None, "body_bytes": 0, "outcome": "not_started", "sent": False}


async def record_request(conn, path, first, length, origin, record, deadline=math.inf):
    record["start_s"] = time.monotonic() - origin
    conn.deadline = deadline
    conn.submitted = False
    try:
        record["status"], record["body_bytes"] = await one_request(conn, path, first, length)
    except RunExpired:
        record["outcome"] = "timed_out"
        return
    except asyncio.CancelledError:
        record["outcome"] = "timed_out"
        record["body_bytes"] = conn.body_bytes
        raise
    finally:
        record["sent"] = conn.submitted
    record["end_s"] = time.monotonic() - origin
    record["outcome"] = "sender_error" if record["status"] is None else "completed"
    if record["status"] == 206 and record["body_bytes"] < length:
        record["outcome"] = "short_read"


def missing_key_exchange(program="this Python", library=None):
    """Say what PROGRAM needs to connect to GranaryFS over TLS. Return None if its LIBRARY has it.

    GranaryFS accepts only the X25519MLKEM768 key exchange. Python's ssl module cannot look a key
    exchange up by that name, so the version of OpenSSL decides.
    """
    found = (library or ssl.OPENSSL_VERSION).replace("/", " ").split()[:2]
    version = re.match(r"OpenSSL (\d+)\.(\d+)", " ".join(found))
    if version and tuple(map(int, version.groups())) >= (3, 5):
        return None
    return (f"{program} uses {' '.join(found)}, but GranaryFS accepts only the X25519MLKEM768 key "
            "exchange, which needs OpenSSL 3.5 or later")


def tls_context(cafile, *, option="--cacert"):
    """Build the HTTP/1.1 client context with the caller's trust option in errors."""
    if missing := missing_key_exchange():
        raise argparse.ArgumentTypeError(missing)
    if not cafile or "\x00" in cafile:
        raise argparse.ArgumentTypeError(f"argument {option}: expected a nonempty path without NUL")
    try:
        context = ssl.create_default_context(cafile=cafile)
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"argument {option}: {exc}") from exc
    context.set_alpn_protocols(["http/1.1"])
    return context


def load_target(args):
    host, port = loopback_endpoint(args.endpoint)
    context = tls_context(args.cacert)
    return host, port, context, f"/bin/{args.digest}"


def offsets(rng, bin_bytes, range_bytes, first=0):
    return rng.randrange(first, bin_bytes - range_bytes + 1)


def attempt_outcomes(records):
    done = [r for r in records if r["outcome"] in ("completed", "short_read", "wrong_body")]
    ok = [r for r in done if r["status"] == 206 and r["outcome"] == "completed"]
    sender_errors = sum(r["outcome"] == "sender_error" for r in records)
    return done, ok, sender_errors


def attempt_metrics(done, ok, span, rate_unavailable):
    service = [r["end_s"] - r["start_s"] for r in ok]
    return {
        "ok_206": len(ok),
        "short_reads": sum(r["outcome"] == "short_read" for r in done),
        "shed_503": sum(r["status"] == 503 for r in done),
        "other_errors": sum(r["status"] not in (206, 503) for r in done),
        "achieved_ok_per_s": None if rate_unavailable else (len(ok) / span if span > 0 else 0.0),
        "service_s": percentile_summary(service),
    }


def summarize(step, records, offered, duration, lag_budget, drain_timed_out):
    started = [r for r in records if r["start_s"] is not None]
    done, ok, sender_errors = attempt_outcomes(started)
    latency = [r["end_s"] - r["scheduled_s"] for r in ok]
    lag = [r["start_s"] - r["scheduled_s"] for r in started]
    p99_lag = percentile(lag, 99)
    span = max(duration, max((r["end_s"] for r in done), default=0.0))
    return {
        "label": "observed",
        "step": step,
        "offered_per_s": offered,
        "duration_s": duration,
        "sent": sum(r["sent"] for r in started),
        "scheduled": len(records),
        "started": len(started),
        "completed": len(done),
        "timed_out": len(started) - len(done) - sender_errors,
        "not_started": len(records) - len(started),
        "drain_timed_out": drain_timed_out,
        **attempt_metrics(done, ok, span, drain_timed_out or sender_errors),
        "ok_bytes": sum(r["body_bytes"] for r in ok),
        "latency_s": percentile_summary(latency),
        "sender_lag_p99_s": p99_lag,
        "sender_errors": sender_errors,
        "sender_limited": (bool(sender_errors) or len(started) < len(records)
                           or (p99_lag or 0.0) > lag_budget),
    }


class ScheduleFull(Exception):
    """The realized Poisson draw exceeds the in-memory record limit."""


def sweep_step_failed(row, args):
    """Check whether this step crossed a sweep stop threshold."""
    p99 = row["latency_s"]["p99"]
    share = (row["shed_503"] + row["other_errors"]) / max(1, row["completed"])
    return (row["drain_timed_out"] or row["sender_errors"] > 0
            or (p99 is not None and p99 > args.stop_p99_s) or share > args.stop_error_share)


async def sweep(args):
    """Run timed load steps up to the first failed step and return their records."""
    host, port, context, path = load_target(args)
    rng = random.Random(f"offsets:{args.seed}")
    arrivals = random.Random(args.seed)
    conns = [Conn(host, port, context) for _ in range(args.connections)]
    free = list(reversed(conns))  # Prefer the warm probe, then the most recently used.
    steps, records_all = [], []
    deadline_s = args.duration_s + args.drain_s

    def schedule(index, rate, records):
        at = arrivals.expovariate(rate)
        while at < args.duration_s:
            if len(records_all) + len(records) >= MAX_RECORDS:
                raise ScheduleFull(f"fleet-loadgen: exceeded {MAX_RECORDS} records")
            rec = request_record(index, -1, len(records), 0, at)
            records.append(rec)
            yield rec
            at += arrivals.expovariate(rate)

    async def worker(origin, pending):
        for rec in pending:
            await asyncio.sleep(max(0, origin + rec["scheduled_s"] - time.monotonic()))
            if time.monotonic() >= origin + deadline_s:
                return
            conn = free.pop()
            try:
                await record_request(conn, path, offsets(rng, args.bin_bytes, args.range_bytes, args.first_byte),
                                     args.range_bytes, origin, rec, origin + deadline_s)
            finally:
                free.append(conn)

    try:
        await check_readiness(conns[0], path, args.range_bytes, args.first_byte)
        for index, rate in enumerate(args.rate):
            origin = time.monotonic()
            records = []
            pending = schedule(index, rate, records)
            tasks = [asyncio.create_task(worker(origin, pending)) for _ in conns]
            end = origin + args.duration_s
            timed_out = await wait_for_tasks(tasks, max(0, origin + deadline_s - time.monotonic()))
            # A stalled event loop can run workers to completion before the timer.
            timed_out = timed_out or any(
                r["end_s"] is None or r["end_s"] > deadline_s for r in records)
            if timed_out:
                # Recover every unstarted arrival without spawning more work.
                for _ in pending:
                    pass
            await asyncio.sleep(max(0, end - time.monotonic()))
            row = summarize(index, records, rate, args.duration_s, args.lag_budget_s, timed_out)
            row.update({"venue": args.venue, "backend_delay_s": args.backend_delay_s,
                        "connections": args.connections, "connection_setup": "probe_in_pool"})
            steps.append(row)
            records_all.extend(records)
            print(json.dumps(row, sort_keys=True), flush=True)
            if sweep_step_failed(row, args):
                break
            if index + 1 < len(args.rate):
                await asyncio.sleep(args.rest_s)
    except Exception as exc:
        if steps:
            write_outputs(args, steps, records_all)
        if isinstance(exc, ScheduleFull):
            raise SystemExit(str(exc)) from exc
        raise
    finally:
        for conn in conns:
            conn.close()
    return steps, records_all


def fetcher_plan(args):
    rng = random.Random(args.seed)
    firsts = dict.fromkeys(offsets(rng, args.bin_bytes, args.range_bytes, args.first_byte)
                           for _ in range(args.wants))
    return with_slots([Want(first, args.range_bytes, None) for first in firsts], args.range_bytes)


def with_slots(plan, range_bytes):
    # Equal-sized FIFO charges reduce the independent byte gate to a slot cap.
    charge = min(range_bytes, GRAIN_UNPACKED_MAX)
    slots = min(len(plan), FETCH_WINDOW, FETCH_INFLIGHT_BYTES // charge)
    return plan, slots


def load_frames(path, bin_bytes):
    """Read the distinct frames in PATH, one `OFFSET LENGTH SHA256` a line."""
    plan = {}
    try:
        with open(path, encoding="ascii", errors="replace") as lines:
            for number, line in enumerate(lines, 1):
                match = re.fullmatch(r"([0-9]{1,20}) ([0-9]{1,20}) ([0-9a-f]{64})\n?", line)
                want = match and Want(int(match[1]), int(match[2]), match[3])
                if not want or not 0 < want.length <= bin_bytes - want.first or want in plan:
                    raise argparse.ArgumentTypeError(
                        f"argument --frames: line {number} is not a new `OFFSET LENGTH SHA256` "
                        "inside --bin-bytes")
                plan[want] = None
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"argument --frames: {exc}") from exc
    if not plan:
        raise argparse.ArgumentTypeError(f"argument --frames: no frames in {path}")
    return list(plan)


async def fetchers(args, batch=None):
    plan, slots = fetcher_plan(args) if batch is None else batch
    compare = plan[0].sha256 is not None
    host, port, context, path = load_target(args)
    probe = Conn(host, port, context)
    try:
        await check_readiness(probe, path, args.range_bytes, args.first_byte)
    finally:
        probe.close()
    await probe.finish_close()
    clock = time.monotonic
    cpu_started = time.process_time() if compare else None
    records = []
    origin = clock() + 0.2
    deadline = origin + args.max_run_s
    retry_waits = random.Random(f"retries:{args.seed}")
    states = [{"completed_wants": 0, "failed_reads": 0, "sender_errors": 0, "completion_s": None}
              for _ in range(args.clients)]

    async def client(cid, state):
        window = FETCH_WINDOW
        conns = [Conn(host, port, context) for _ in range(slots)]
        free = list(conns)

        async def want(index):
            nonlocal window
            first, length, sha256 = plan[index]
            conn = free.pop()
            try:
                for attempt, wait in enumerate((*UNAVAILABLE_RETRY_WAITS_S, None)):
                    now = clock()
                    if now >= deadline:
                        return
                    rec = request_record(0, cid, index, attempt, now - origin)
                    records.append(rec)
                    if compare:
                        conn.body_hash = hashlib.sha256()
                    await record_request(conn, path, first, length, origin, rec, deadline)
                    if rec["outcome"] == "timed_out":
                        return
                    if rec["status"] not in UNAVAILABLE or wait is None:
                        if (compare and (rec["status"], rec["outcome"]) == (206, "completed")
                                and conn.body_hash.hexdigest() != sha256):
                            rec["outcome"] = "wrong_body"
                        break
                    if attempt == 0:
                        window = decrease_fetch_window(window)
                    await asyncio.sleep(retry_waits.uniform(*wait))
                if rec["outcome"] == "sender_error":
                    state["sender_errors"] += 1
                else:
                    # A transport/protocol failure (0) also grows the window.
                    if rec["status"] not in UNAVAILABLE:
                        window = grow_fetch_window(window)
                    if rec["status"] != 206 or rec["outcome"] != "completed":
                        state["failed_reads"] += 1
                    state["completed_wants"] += 1
                # Account before the parent can be cancelled during collection.
                if state["completed_wants"] + state["sender_errors"] == len(plan):
                    state["completion_s"] = rec["end_s"]
            finally:
                free.append(conn)

        tasks = set()
        next_want = 0
        try:
            await asyncio.sleep(max(0.0, origin - clock()))
            while next_want < len(plan) or tasks:
                if clock() >= deadline:
                    return
                while next_want < len(plan) and len(tasks) < min(window, slots):
                    tasks.add(asyncio.create_task(want(next_want)))
                    next_want += 1
                done, tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                await asyncio.gather(*done)
        finally:
            try:
                await cancel_tasks(tasks)
            finally:
                for conn in conns:
                    conn.close()

    clients = [asyncio.create_task(client(cid, state)) for cid, state in enumerate(states)]
    timed_out = await wait_for_tasks(clients, max(0, deadline - clock()))
    done, ok, sender_errors = attempt_outcomes(records)
    finished = [s for s in states if s["completion_s"] is not None]
    completion = [s["completion_s"] for s in finished
                  if not s["failed_reads"] and not s["sender_errors"]]
    span = max((s["completion_s"] for s in finished), default=0.0)
    timed_out = timed_out or len(finished) < args.clients or span > args.max_run_s
    total_wants = args.clients * len(plan)
    completed_wants = sum(s["completed_wants"] for s in states)
    unstarted_clients = timed_out and len({r["client"] for r in records}) < args.clients
    summary = {
        "label": "observed",
        "venue": args.venue,
        "backend_delay_s": args.backend_delay_s,
        "clients": args.clients,
        "connection_setup": "cold",
        "sender_errors": sender_errors,
        "sender_limited": bool(sender_errors) or unstarted_clients,
        "completed_clients": len(finished),
        "successful_clients": len(completion),
        "failed_clients": len(finished) - len(completion),
        "wants_per_client": len(plan),
        "total_wants": total_wants,
        "completed_wants": completed_wants,
        "pending_wants": total_wants - completed_wants - sender_errors,
        "timed_out": timed_out,
        "range_bytes": args.range_bytes,
        "attempts": len(records),
        "timed_out_attempts": len(records) - len(done) - sender_errors,
        **attempt_metrics(done, ok, span, timed_out or sender_errors),
        "failed_reads": sum(s["failed_reads"] for s in states),
        "clients_with_failed_reads": sum(1 for s in states if s["failed_reads"]),
        "completion_s": percentile_summary(completion),
    }
    if compare:
        summary |= {
            "wrong_bodies": sum(r["outcome"] == "wrong_body" for r in done),
            "sender_cpu_s": time.process_time() - cpu_started,
            "sender_wall_s": clock() - origin,
        }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return [summary], records


async def delay_proxy(args):
    if not 0 <= args.listen_port <= 65535:
        raise SystemExit("fleet-loadgen: --listen-port must be in 0..65535")
    try:
        up_host, up_port = loopback_address(args.upstream)
    except ValueError:
        raise SystemExit("fleet-loadgen: --upstream requires loopback IP:PORT (1..65535)") from None

    address = effective_address(ipaddress.ip_address(up_host))

    def reject_self(port):
        if str(address) == "127.0.0.1" and up_port == port:
            raise SystemExit("fleet-loadgen: --upstream matches the proxy listener")

    reject_self(args.listen_port)
    delay = args.delay_s
    active = 0
    burst_free = PROXY_BURST_CHUNKS
    space = asyncio.Event()  # Any delayed relay can return shared slots.

    async def pump(reader, writer, hold):
        nonlocal burst_free
        queue = asyncio.Queue(maxsize=PROXY_BUFFER_CHUNKS + (PROXY_BURST_CHUNKS if hold else 0))

        async def fill():
            nonlocal burst_free
            while True:
                data = await reader.read(BODY_CHUNK)
                due = time.monotonic() + hold
                # Reserve a small queue for every relay, even when a stalled
                # receiver has borrowed the entire shared burst allowance.
                if hold:
                    while queue.qsize() >= PROXY_BUFFER_CHUNKS and not burst_free:
                        warnings.warn("proxy delay buffer full, observed latency may be inflated")
                        space.clear()
                        await space.wait()
                    if queue.qsize() >= PROXY_BUFFER_CHUNKS:
                        burst_free -= 1
                await queue.put((due, data))
                if not data:
                    return

        async def drain():
            nonlocal burst_free
            while True:
                due, data = await queue.get()
                if hold:
                    if queue.qsize() >= PROXY_BUFFER_CHUNKS:
                        burst_free += 1
                    space.set()
                wait = due - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
            else:
                writer.close()

        try:
            await wait_for_tasks([asyncio.create_task(fill()), asyncio.create_task(drain())])
        finally:
            # A failed writer or cancellation may leave borrowed slots queued.
            borrowed = queue.qsize() - PROXY_BUFFER_CHUNKS
            if borrowed > 0:
                burst_free += borrowed
                space.set()

    async def handle(c_reader, c_writer):
        nonlocal active
        if active >= MAX_RELAYS:
            c_writer.close()
            return
        active += 1
        u_writer = None
        try:
            u_reader, u_writer = await asyncio.open_connection(up_host, up_port)
            await wait_for_tasks([asyncio.create_task(pump(c_reader, u_writer, 0.0)),
                                  asyncio.create_task(pump(u_reader, c_writer, delay))])
        except OSError:
            pass
        finally:
            writers = (c_writer,) if u_writer is None else (c_writer, u_writer)
            for writer in writers:
                writer.close()
            closing = [asyncio.create_task(writer.wait_closed()) for writer in writers]
            try:
                # Keep the close waiters alive so abort can resolve them as
                # soon as the transport has dropped its socket and buffer.
                await asyncio.wait(closing, timeout=PROXY_CLOSE_TIMEOUT_S)
            finally:
                try:
                    for writer, task in zip(writers, closing):
                        if not task.done():
                            writer.transport.abort()
                    for task in closing:
                        with suppress(OSError):
                            await task
                finally:
                    active -= 1

    try:
        server = await asyncio.start_server(handle, "127.0.0.1", args.listen_port,
                                            start_serving=False)
    except OSError as exc:
        message = f"fleet-loadgen: cannot listen on 127.0.0.1:{args.listen_port}: {exc}"
        if args.listen_port:
            retry = [sys.executable, __file__, "delay-proxy", "--upstream", args.upstream,
                     "--delay-s", str(delay)]
            message += f"\nTo use any free port, run: {shlex.join(retry)}"
        raise SystemExit(message) from exc
    async with server:
        port = server.sockets[0].getsockname()[1]
        reject_self(port)  # Port zero lets the OS choose the actual listener.
        print(json.dumps({"delay_proxy": port, "upstream": args.upstream,
                          "delay_s": delay}), flush=True)
        await server.serve_forever()


async def scrape_load(args):
    """Verify authentication before stalled load and log each connection result."""
    host, port = loopback_endpoint(args.endpoint)
    context = tls_context(str(args.credentials_dir / "tls.crt"), option="--credentials-dir")
    with (args.credentials_dir / "token").open("rb") as handle:
        token = handle.read(66).removesuffix(b"\n")
    if not re.fullmatch(rb"[a-f0-9]{64}", token):
        raise argparse.ArgumentTypeError("invalid bearer file: expected 64 lowercase hexadecimal digits")
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    head = (f"GET /metrics HTTP/1.1\r\nHost: {authority}\r\n"
            "Connection: close\r\nAuthorization: Bearer ").encode() + token + b"\r\n\r\n"
    start = time.monotonic()
    ready = False

    async def repeat(kind, interval):
        """Attempt one connection at a time, with no catch-up burst."""
        nonlocal ready
        attempts = 0
        failures = 0
        while (kind == "preflight" and not attempts) or time.monotonic() - start < args.duration_s:
            began = time.monotonic()
            writer = None
            result = "connected"
            try:
                async with asyncio.timeout(6):
                    if kind == "churn":
                        _, writer = await asyncio.open_connection(host, port)
                    else:
                        family = socket.AF_INET6 if ":" in host else socket.AF_INET
                        with socket.socket(family, socket.SOCK_STREAM) as sock:
                            sock.setblocking(False)
                            if kind == "stalled":
                                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                            await asyncio.get_running_loop().sock_connect(sock, (host, port))
                            reader, writer = await asyncio.open_connection(
                                sock=sock.dup(), ssl=context, server_hostname=host)
                        if kind == "stalled":
                            writer.transport.pause_reading()
                        writer.write(head)
                        await writer.drain()
                        if kind == "stalled":
                            result = "request_sent_without_reading"
                        else:
                            conn = Conn(host, port, context)
                            conn.reader = reader
                            status, headers, _ = await conn.read_head(b"")
                            digits = headers.get("content-length", "")
                            if (status != 200 or "transfer-encoding" in headers
                                    or not re.fullmatch("[0-9]+", digits)):
                                raise ValueError("invalid scrape response")
                            length = framing_number(digits)
                            if not 0 < length <= 65_536:
                                raise ValueError("invalid scrape response")
                            body = await reader.readexactly(length)
                            result = ("ok" if b"granary_server_metrics_schema_version 1\n" in body
                                      else "bad_response")
                if kind != "preflight" and not ready and result in ("ok", "request_sent_without_reading"):
                    ready = True
                    print(json.dumps({"scrape_load": "ready"}), flush=True)
                if result == "request_sent_without_reading":
                    print(json.dumps({"scrape_load": "holding"}), flush=True)
                    remaining = args.duration_s - (time.monotonic() - start)
                    await asyncio.sleep(max(0, min(5, remaining)))
            except (OSError, EOFError, asyncio.LimitOverrunError, ValueError) as exc:
                result = type(exc).__name__
            finally:
                if writer is not None:
                    writer.transport.abort()
            ended = time.monotonic()
            print(json.dumps(dict(kind=kind, start_s=began - start, end_s=ended - start,
                                  result=result)), flush=True)
            attempts += 1
            failures += result not in ("ok", "connected", "request_sent_without_reading")
            if kind == "preflight":
                break
            await asyncio.sleep(max(0, min(interval - (ended - began),
                                          args.duration_s - (ended - start))))
        return attempts, failures

    if args.stalled:
        if await repeat("preflight", 0) != (1, 0):
            return 1
        start = time.monotonic()
        churn, *stalls = await asyncio.gather(
            repeat("churn", 0.1), *(repeat("stalled", 5) for _ in range(3)))
        return int(churn[0] == churn[1] or all(attempts == failures for attempts, failures in stalls))
    attempts, failures = await repeat("scrape", 15)
    return int(not attempts or failures > 0)


def write_outputs(args, steps, records):
    status = 0
    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(steps, handle, indent=1, sort_keys=True)
                handle.write("\n")
        except OSError as exc:
            print(f"fleet-loadgen: cannot write --json {args.json!r}: {exc}", file=sys.stderr)
            status = 1
    if args.records:
        try:
            with open(args.records, "w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=RECORD_FIELDS, lineterminator="\n")
                writer.writeheader()
                for rec in records:
                    row = {k: (round(v, 6) if isinstance(v, float) else v) for k, v in rec.items()}
                    row["venue"] = steps[rec["step"]]["venue"]
                    row["label"] = steps[rec["step"]]["label"]
                    writer.writerow(row)
        except OSError as exc:
            print(f"fleet-loadgen: cannot write --records {args.records!r}: {exc}", file=sys.stderr)
            status = 1
    return status


def positive_count(value):
    count = int(value)
    if count <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return count


class SweepRate(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        rates = namespace.rate
        if rates is None:
            rates = namespace.rate = []
        if len(rates) >= MAX_STEPS:
            parser.error(f"argument --rate: maximum {MAX_STEPS} steps")
        rates.append(values)


def positive_rate(value):
    rate = float(value)
    if not math.isfinite(rate) or rate <= 0:
        raise argparse.ArgumentTypeError("expected a finite positive rate")
    return rate


def nonnegative_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds < 0:
        raise argparse.ArgumentTypeError("expected finite nonnegative seconds")
    return seconds


def bin_frame(path):
    """Find the first shareable extent in the seeded bin's v1 index."""
    with path.open("rb") as handle:
        head = handle.read(14)
        count = int.from_bytes(head[10:], "big")
        size = os.fstat(handle.fileno()).st_size
        if (len(head) != 14 or head[:10] != b"GRANARY\0\x05\x01"
                or not 1 <= count <= 65_536 or size > BIN_MAX_BYTES):
            raise ValueError(f"{path} has an invalid GranaryFS bin header")
        offset = 14 + 45 * count
        selected = None
        for _ in range(count):
            entry = handle.read(45)
            start = int.from_bytes(entry[33:41], "big")
            length = int.from_bytes(entry[41:], "big")
            if len(entry) != 45 or start != offset or length <= 9 or start + length > size:
                raise ValueError(f"{path} has an invalid GranaryFS bin index")
            if selected is None and length <= 118_000:
                selected = (start, length)
            offset += length
        if offset != size:
            raise ValueError(f"{path} has an invalid GranaryFS bin length")
        if selected is None:
            raise ValueError(f"{path} has no frame at or below 118,000 bytes")
        return selected


def main(argv=None):
    """Run the selected command and return its exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--endpoint", required=True)
        p.add_argument("--cacert", required=True)
        p.add_argument("--digest", required=True)
        p.add_argument("--bin-bytes", type=positive_count, required=True)
        p.add_argument("--range-bytes", type=positive_count, default=118_000)
        p.add_argument("--first-byte", type=int, default=0,
                       help="first possible byte offset (default: 0)")
        p.add_argument("--seed", type=int, default=1)
        p.add_argument("--venue", required=True)
        p.add_argument("--backend-delay-s", type=nonnegative_seconds, default=0.0)
        p.add_argument("--json")
        p.add_argument("--records")

    s = sub.add_parser("sweep", description=(
        "Stop after a drain timeout, any local resource failure (sender_errors > 0), "
        "or a step above the p99 or error share threshold. Write results and exit 1 on these stops."))
    common(s)
    s.add_argument("--rate", type=positive_rate, action=SweepRate, required=True)
    s.add_argument("--duration-s", type=nonnegative_seconds, default=10.0)
    s.add_argument("--drain-s", type=nonnegative_seconds, default=15.0)
    s.add_argument("--rest-s", type=nonnegative_seconds, default=2.0)
    s.add_argument("--connections", type=positive_count, default=256)
    s.add_argument("--lag-budget-s", type=nonnegative_seconds, default=0.050)
    s.add_argument("--stop-p99-s", type=nonnegative_seconds, default=8.0)
    s.add_argument("--stop-error-share", type=float, default=0.5)

    f = sub.add_parser("fetchers")
    common(f)
    f.add_argument("--clients", type=positive_count, required=True)
    f.add_argument("--wants", type=positive_count)
    f.add_argument("--frames", metavar="FILE")
    f.add_argument("--max-run-s", type=nonnegative_seconds, default=300.0)
    # Unset, so that --frames can refuse a value that the caller gave.
    f.set_defaults(**dict.fromkeys(RANDOM_RANGE_DEFAULTS))

    d = sub.add_parser("delay-proxy")
    d.add_argument("--upstream", required=True)
    d.add_argument("--listen-port", type=int, default=0)
    d.add_argument("--delay-s", type=nonnegative_seconds, required=True)

    m = sub.add_parser("scrape-load", description="Drive the loopback metrics listener during a benchmark.")
    m.add_argument("--endpoint", default="https://127.0.0.1:9843")
    m.add_argument("--credentials-dir", type=Path, default=Path("target/tmp/metrics-bench/metrics"))
    m.add_argument("--duration-s", type=nonnegative_seconds, default=120)
    m.add_argument("--stalled", action="store_true")

    b = sub.add_parser("bin-frame", description="Print the first benchmark frame's offset and length.")
    b.add_argument("bin", nargs="?", type=Path, default=Path("target/tmp/metrics-bench/bin"))

    args = parser.parse_args(argv)
    if args.command == "delay-proxy":
        asyncio.run(delay_proxy(args))
        return 0
    if args.command == "scrape-load":
        if args.duration_s <= 0:
            parser.error("argument --duration-s: must be positive")
        try:
            return asyncio.run(scrape_load(args))
        except (OSError, argparse.ArgumentTypeError) as exc:
            parser.error(str(exc))
    if args.command == "bin-frame":
        try:
            print(*bin_frame(args.bin))
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        return 0
    if args.bin_bytes > BIN_MAX_BYTES:
        parser.error(f"argument --bin-bytes: maximum {BIN_MAX_BYTES}")
    exact = None
    if args.command == "fetchers":
        given = [name for name in RANDOM_RANGE_DEFAULTS if getattr(args, name) is not None]
        for name in RANDOM_RANGE_DEFAULTS.keys() - given:
            setattr(args, name, RANDOM_RANGE_DEFAULTS[name])
        if args.frames is not None:
            if given:
                option = given[0].replace("_", "-")
                parser.error(f"argument --frames: not allowed with --{option}")
            try:
                exact = load_frames(args.frames, args.bin_bytes)
            except argparse.ArgumentTypeError as exc:
                parser.error(str(exc))
            args.range_bytes, args.wants = max(want.length for want in exact), len(exact)
    if args.range_bytes > DECLARED_MAX_EXTENT:
        parser.error(f"argument --range-bytes: maximum {DECLARED_MAX_EXTENT}")
    if args.range_bytes > args.bin_bytes:
        parser.error("argument --range-bytes: exceeds --bin-bytes")
    if not 0 <= args.first_byte <= args.bin_bytes - args.range_bytes:
        parser.error("argument --first-byte: must leave room for --range-bytes before --bin-bytes")
    if args.json and args.records and same_file(args.json, args.records):
        parser.error("argument --records: names the same file as --json")
    if args.command == "sweep":
        if not math.isfinite(args.duration_s + args.drain_s):
            parser.error("argument --drain-s: sum with --duration-s must be finite")
        if not 0 <= args.stop_error_share <= 1:
            parser.error("argument --stop-error-share: expected a fraction in [0, 1]")
        if args.connections > MAX_CONNECTIONS:
            parser.error(f"argument --connections: maximum {MAX_CONNECTIONS}")
        if len(args.rate) * args.connections > MAX_RECORDS:
            parser.error(f"argument --rate: exceeds {MAX_RECORDS} workers across steps")
        if sum(args.rate) * args.duration_s > MAX_RECORDS:
            parser.error(f"argument --rate: expected schedule exceeds {MAX_RECORDS} records")
    else:
        if args.range_bytes > FRAME_COMP_MAX:
            parser.error(f"argument --range-bytes: fetcher maximum {FRAME_COMP_MAX}")
        if args.clients > MAX_CONNECTIONS:
            parser.error(f"argument --clients: exceeds {MAX_CONNECTIONS} connections")
        if args.clients * args.wants * (len(UNAVAILABLE_RETRY_WAITS_S) + 1) > MAX_RECORDS:
            parser.error(f"argument --wants: retries could exceed {MAX_RECORDS} records")
        plan, slots = with_slots(exact, args.range_bytes) if exact else fetcher_plan(args)
        if args.clients * slots > MAX_CONNECTIONS:
            parser.error(f"argument --clients: exceeds {MAX_CONNECTIONS} connections")
    try:
        if args.command == "sweep":
            steps, records = asyncio.run(sweep(args))
        else:
            steps, records = asyncio.run(fetchers(args, (plan, slots)))
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    status = write_outputs(args, steps, records)
    return status or int(args.command == "sweep" and sweep_step_failed(steps[-1], args))


if __name__ == "__main__":
    sys.exit(main())
