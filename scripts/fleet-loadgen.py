#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Bounded loopback load for one granary-server's ranged bin reads (#157).

OBSERVED, on whatever venue runs it: every record carries the venue the
caller names, and a step whose sender fell behind its own schedule is
marked `sender_limited` instead of being reported as server capacity.

Three subcommands, standard library only:

- `delay-proxy` relays TCP to an upstream (the lab's MinIO) and holds
  every upstream-to-client chunk for a fixed delay, which adds that
  one-way latency to each backend response when `tc netem` is absent.
- `sweep` offers an open-loop Poisson load of `GET /bin/<digest>` with
  one `Range` each, in staged steps, and records every scheduled request.
  The sweep stops at a step's drain deadline if work is unfinished, or
  once p99 or the error share exceeds its configured threshold.
- `fetchers` starts N emulated clients at once, each with the fetcher's
  window of 32, halving to 4 on a 503, one re-poll after 500 ms and a
  second 503 surfacing as a failed read (granary-client/src/fetcher.rs).
  It speaks HTTP/1.1 with one connection per in-flight want, where the
  real client multiplexes HTTP/2 streams; the server's read permits see
  the same concurrency either way.

Timed-out runs retain their records and report a null achieved rate.
Only loopback endpoints are accepted, and nothing is written outside the
paths the caller names.
"""

import argparse
import asyncio
import csv
import ipaddress
import json
import math
import random
import ssl
import sys
import time
from urllib.parse import urlsplit

FETCH_WINDOW = 32
WINDOW_FLOOR = 4
UNAVAILABLE_RETRY_DELAY_S = 0.5
READINESS_TIMEOUT_S = 5.0
PROXY_BUFFER_CHUNKS = 16
RECORD_FIELDS = ("step", "client", "want", "attempt", "scheduled_s", "start_s",
                 "end_s", "status", "body_bytes", "outcome")


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(1, math.ceil(q / 100.0 * len(ordered))) - 1]


def loopback_endpoint(url):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or not parts.port:
        raise SystemExit(f"fleet-loadgen: endpoint must be https://HOST:PORT: {url!r}")
    if not ipaddress.ip_address(parts.hostname).is_loopback:
        raise SystemExit("fleet-loadgen: only loopback endpoints are accepted")
    return parts.hostname, parts.port


class Conn:
    """One HTTP/1.1 keep-alive connection over TLS."""

    def __init__(self, host, port, context):
        self.host, self.port, self.context = host, port, context
        self.reader = self.writer = None

    async def ensure(self):
        if self.writer is None or self.writer.is_closing():
            self.reader, self.writer = await asyncio.open_connection(
                self.host, self.port, ssl=self.context, server_hostname=self.host)

    async def get_range(self, path, first, length):
        await self.ensure()
        request = (f"GET {path} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
                   f"Range: bytes={first}-{first + length - 1}\r\n\r\n").encode()
        self.writer.write(request)
        await self.writer.drain()
        head = await self.reader.readuntil(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        size = int(headers.get("content-length", "0"))
        if size:
            await self.reader.readexactly(size)
        if headers.get("connection", "").lower() == "close":
            self.close()
        return status, size

    def close(self):
        if self.writer is not None:
            self.writer.close()
            self.writer = None


async def one_request(conn, path, first, length):
    try:
        return await conn.get_range(path, first, length)
    except asyncio.CancelledError:
        conn.close()
        raise
    except (OSError, asyncio.IncompleteReadError, ssl.SSLError, ValueError, IndexError):
        conn.close()
        return 0, 0


async def check_readiness(conn, path, length):
    try:
        status, _ = await asyncio.wait_for(
            one_request(conn, path, 0, length), READINESS_TIMEOUT_S)
    except asyncio.TimeoutError:
        raise SystemExit(f"fleet-loadgen: readiness probe timed out after {READINESS_TIMEOUT_S:g}s")
    if status != 206:
        raise SystemExit(f"fleet-loadgen: readiness probe answered {status}, not 206")


async def cancel_tasks(tasks):
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def wait_for_tasks(tasks, timeout=None):
    if not tasks:
        return False
    # Keep cancellation with the owner so a nested task can finish its cleanup.
    try:
        done, pending = await asyncio.wait(
            tasks, timeout=timeout, return_when=asyncio.FIRST_EXCEPTION)
    finally:
        await cancel_tasks(tasks)
    for task in done:
        task.result()
    return bool(pending)


def request_record(step, client, want, attempt, scheduled):
    return {"step": step, "client": client, "want": want, "attempt": attempt,
            "scheduled_s": scheduled, "start_s": None, "end_s": None,
            "status": None, "body_bytes": 0, "outcome": "not_started"}


async def record_request(conn, path, first, length, origin, record):
    record["start_s"] = time.monotonic() - origin
    try:
        record["status"], record["body_bytes"] = await one_request(conn, path, first, length)
    except asyncio.CancelledError:
        record["outcome"] = "timed_out"
        raise
    record["end_s"] = time.monotonic() - origin
    record["outcome"] = "completed"


def tls_context(cafile):
    context = ssl.create_default_context(cafile=cafile)
    context.set_alpn_protocols(["http/1.1"])
    return context


def offsets(rng, bin_bytes, range_bytes):
    return rng.randrange(0, max(1, bin_bytes - range_bytes))


def summarize(step, records, offered, duration, lag_budget, drain_timed_out):
    started = [r for r in records if r["start_s"] is not None]
    done = [r for r in started if r["end_s"] is not None]
    ok = [r for r in done if r["status"] == 206]
    shed = sum(1 for r in done if r["status"] == 503)
    other = sum(1 for r in done if r["status"] not in (206, 503))
    latency = [r["end_s"] - r["scheduled_s"] for r in ok]
    service = [r["end_s"] - r["start_s"] for r in ok]
    lag = [r["start_s"] - r["scheduled_s"] for r in started]
    span = max((r["end_s"] for r in done), default=0.0) - min(
        (r["scheduled_s"] for r in done), default=0.0)
    return {
        "label": "observed",
        "step": step,
        "offered_per_s": offered,
        "duration_s": duration,
        "sent": len(started),
        "scheduled": len(records),
        "started": len(started),
        "completed": len(done),
        "timed_out": len(started) - len(done),
        "not_started": len(records) - len(started),
        "drain_timed_out": drain_timed_out,
        "ok_206": len(ok),
        "shed_503": shed,
        "other_errors": other,
        "achieved_ok_per_s": None if drain_timed_out else (len(ok) / span if span > 0 else 0.0),
        "ok_bytes": sum(r["body_bytes"] for r in ok),
        "latency_s": {f"p{q}": percentile(latency, q) for q in (50, 95, 99)},
        "service_s": {f"p{q}": percentile(service, q) for q in (50, 95, 99)},
        "sender_lag_p99_s": percentile(lag, 99),
        "sender_limited": (percentile(lag, 99) or 0.0) > lag_budget,
    }


async def sweep(args):
    host, port = loopback_endpoint(args.endpoint)
    context = tls_context(args.cacert)
    path = f"/bin/{args.digest}"
    rng = random.Random(args.seed)
    pool = asyncio.Queue()
    conns = [Conn(host, port, context) for _ in range(args.connections)]
    for conn in conns:
        pool.put_nowait(conn)
    steps, records_all = [], []

    async def fire(origin, rec):
        delay = origin + rec["scheduled_s"] - time.monotonic()
        if delay > 0:
            await asyncio.sleep(delay)
        conn = await pool.get()
        try:
            await record_request(conn, path, offsets(rng, args.bin_bytes, args.range_bytes),
                                 args.range_bytes, origin, rec)
        finally:
            pool.put_nowait(conn)

    try:
        await check_readiness(conns[0], path, args.range_bytes)
        for index, rate in enumerate(args.rate):
            origin = time.monotonic()
            records = []
            at = rng.expovariate(rate)
            while at < args.duration_s:
                records.append(request_record(index, -1, len(records), 0, at))
                at += rng.expovariate(rate)

            tasks = [asyncio.create_task(fire(origin, rec)) for rec in records]
            timed_out = await wait_for_tasks(tasks, args.duration_s + args.drain_s)
            row = summarize(index, records, rate, args.duration_s, args.lag_budget_s, timed_out)
            row.update({"venue": args.venue, "backend_delay_s": args.backend_delay_s,
                        "connections": args.connections})
            steps.append(row)
            records_all.extend(records)
            print(json.dumps(row, sort_keys=True), flush=True)
            p99 = row["latency_s"]["p99"]
            share = (row["shed_503"] + row["other_errors"]) / max(1, row["completed"])
            if (timed_out or (p99 is not None and p99 > args.stop_p99_s)
                    or share > args.stop_error_share):
                break
            await asyncio.sleep(args.rest_s)
    finally:
        for conn in conns:
            conn.close()
    return steps, records_all


async def fetchers(args):
    host, port = loopback_endpoint(args.endpoint)
    context = tls_context(args.cacert)
    path = f"/bin/{args.digest}"
    rng = random.Random(args.seed)
    probe = Conn(host, port, context)
    try:
        await check_readiness(probe, path, args.range_bytes)
    finally:
        probe.close()
    clock = time.monotonic
    records = []
    plan = [offsets(rng, args.bin_bytes, args.range_bytes) for _ in range(args.wants)]
    origin = clock() + 0.2
    states = [{"completed_wants": 0, "failed_reads": 0, "completion_s": None}
              for _ in range(args.clients)]

    async def client(cid, state):
        window = FETCH_WINDOW
        conns = [Conn(host, port, context) for _ in range(FETCH_WINDOW)]
        free = list(conns)

        async def want(index):
            nonlocal window
            conn = free.pop()
            try:
                for attempt in range(2):
                    rec = request_record(0, cid, index, attempt, clock() - origin)
                    records.append(rec)
                    await record_request(conn, path, plan[index], args.range_bytes, origin, rec)
                    if rec["status"] != 503 or attempt == 1:
                        break
                    window = max(WINDOW_FLOOR, window // 2)
                    await asyncio.sleep(UNAVAILABLE_RETRY_DELAY_S)
                if rec["status"] == 206:
                    window = min(FETCH_WINDOW, window + 1)
                else:
                    state["failed_reads"] += 1
                state["completed_wants"] += 1
            finally:
                free.append(conn)

        tasks = set()
        next_want = 0
        try:
            await asyncio.sleep(max(0.0, origin - clock()))
            while next_want < args.wants or tasks:
                while next_want < args.wants and len(tasks) < window:
                    tasks.add(asyncio.create_task(want(next_want)))
                    next_want += 1
                done, tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                await asyncio.gather(*done)
            state["completion_s"] = clock() - origin
        finally:
            await cancel_tasks(tasks)
            for conn in conns:
                conn.close()

    clients = [asyncio.create_task(client(cid, state)) for cid, state in enumerate(states)]
    timed_out = await wait_for_tasks(clients, args.max_run_s)
    done = [r for r in records if r["outcome"] == "completed"]
    ok = [r for r in done if r["status"] == 206]
    finished = [s for s in states if s["completion_s"] is not None]
    completion = [s["completion_s"] for s in finished if not s["failed_reads"]]
    span = max((s["completion_s"] for s in finished), default=0.0)
    total_wants = args.clients * args.wants
    completed_wants = sum(s["completed_wants"] for s in states)
    summary = {
        "label": "observed",
        "venue": args.venue,
        "backend_delay_s": args.backend_delay_s,
        "clients": args.clients,
        "completed_clients": len(finished),
        "successful_clients": len(completion),
        "failed_clients": len(finished) - len(completion),
        "wants_per_client": args.wants,
        "total_wants": total_wants,
        "completed_wants": completed_wants,
        "pending_wants": total_wants - completed_wants,
        "timed_out": timed_out,
        "range_bytes": args.range_bytes,
        "attempts": len(records),
        "timed_out_attempts": len(records) - len(done),
        "ok_206": len(ok),
        "shed_503": sum(1 for r in done if r["status"] == 503),
        "other_errors": sum(1 for r in done if r["status"] not in (206, 503)),
        "failed_reads": sum(s["failed_reads"] for s in states),
        "clients_with_failed_reads": sum(1 for s in states if s["failed_reads"]),
        "completion_s": {f"p{q}": percentile(completion, q) for q in (50, 95, 99)},
        "achieved_ok_per_s": None if timed_out else (len(ok) / span if span > 0 else 0.0),
        "service_s": {f"p{q}": percentile([r["end_s"] - r["start_s"] for r in ok], q)
                      for q in (50, 95, 99)},
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return [summary], records


async def delay_proxy(args):
    up_host, up_port = args.upstream.rsplit(":", 1)
    if not ipaddress.ip_address(up_host).is_loopback:
        raise SystemExit("fleet-loadgen: the proxy relays to loopback only")
    delay = args.delay_s

    async def pump(reader, writer, hold):
        queue = asyncio.Queue(maxsize=PROXY_BUFFER_CHUNKS)

        async def fill():
            while True:
                data = await reader.read(65536)
                await queue.put((time.monotonic() + hold, data))
                if not data:
                    return

        async def drain():
            while True:
                due, data = await queue.get()
                if not data:
                    break
                wait = due - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                writer.write(data)
                await writer.drain()
            writer.close()

        await wait_for_tasks([asyncio.create_task(fill()), asyncio.create_task(drain())])

    async def handle(c_reader, c_writer):
        u_writer = None
        try:
            u_reader, u_writer = await asyncio.open_connection(up_host, int(up_port))
            await wait_for_tasks([asyncio.create_task(pump(c_reader, u_writer, 0.0)),
                                  asyncio.create_task(pump(u_reader, c_writer, delay))])
        except OSError:
            pass
        finally:
            c_writer.close()
            if u_writer is not None:
                u_writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", args.listen_port)
    print(json.dumps({"delay_proxy": server.sockets[0].getsockname()[1],
                      "upstream": args.upstream, "delay_s": delay}), flush=True)
    async with server:
        await server.serve_forever()


def write_outputs(args, steps, records):
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(steps, handle, indent=1, sort_keys=True)
            handle.write("\n")
    if args.records:
        with open(args.records, "w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=RECORD_FIELDS, lineterminator="\n")
            writer.writeheader()
            for rec in records:
                writer.writerow({k: (round(v, 6) if isinstance(v, float) else v)
                                 for k, v in rec.items()})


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--endpoint", required=True)
        p.add_argument("--cacert", required=True)
        p.add_argument("--digest", required=True)
        p.add_argument("--bin-bytes", type=int, required=True)
        p.add_argument("--range-bytes", type=int, default=118_000)
        p.add_argument("--seed", type=int, default=1)
        p.add_argument("--venue", required=True)
        p.add_argument("--backend-delay-s", type=float, default=0.0)
        p.add_argument("--json")
        p.add_argument("--records")

    s = sub.add_parser("sweep")
    common(s)
    s.add_argument("--rate", type=positive_rate, action="append", required=True)
    s.add_argument("--duration-s", type=nonnegative_seconds, default=10.0)
    s.add_argument("--drain-s", type=nonnegative_seconds, default=15.0)
    s.add_argument("--rest-s", type=nonnegative_seconds, default=2.0)
    s.add_argument("--connections", type=int, default=256)
    s.add_argument("--lag-budget-s", type=float, default=0.050)
    s.add_argument("--stop-p99-s", type=float, default=8.0)
    s.add_argument("--stop-error-share", type=float, default=0.5)

    f = sub.add_parser("fetchers")
    common(f)
    f.add_argument("--clients", type=int, required=True)
    f.add_argument("--wants", type=int, default=197)
    f.add_argument("--max-run-s", type=nonnegative_seconds, default=300.0)

    d = sub.add_parser("delay-proxy")
    d.add_argument("--upstream", required=True)
    d.add_argument("--listen-port", type=int, default=0)
    d.add_argument("--delay-s", type=nonnegative_seconds, required=True)

    args = parser.parse_args(argv)
    if args.command == "delay-proxy":
        asyncio.run(delay_proxy(args))
        return 0
    runner = sweep if args.command == "sweep" else fetchers
    steps, records = asyncio.run(runner(args))
    write_outputs(args, steps, records)
    return 0


if __name__ == "__main__":
    sys.exit(main())
