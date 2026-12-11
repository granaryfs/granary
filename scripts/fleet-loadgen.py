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
  one `Range` each, in staged steps, and records every request. A step
  stops at its duration; the sweep stops early once a step's p99
  exceeds `--stop-p99-s` or its error share exceeds `--stop-error-share`.
- `fetchers` starts N emulated clients at once, each with the fetcher's
  window of 32, halving to 4 on a 503, one re-poll after 500 ms and a
  second 503 surfacing as a failed read (granary-client/src/fetcher.rs).
  It speaks HTTP/1.1 with one connection per in-flight want, where the
  real client multiplexes HTTP/2 streams; the server's read permits see
  the same concurrency either way.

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
RECORD_FIELDS = ("step", "client", "want", "attempt", "scheduled_s", "start_s",
                 "end_s", "status", "body_bytes")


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
    except (OSError, asyncio.IncompleteReadError, ssl.SSLError, ValueError, IndexError):
        conn.close()
        return 0, 0


def tls_context(cafile):
    context = ssl.create_default_context(cafile=cafile)
    context.set_alpn_protocols(["http/1.1"])
    return context


def offsets(rng, bin_bytes, range_bytes):
    return rng.randrange(0, max(1, bin_bytes - range_bytes))


def summarize(step, records, offered, duration, lag_budget):
    done = [r for r in records if r["end_s"] is not None]
    ok = [r for r in done if r["status"] == 206]
    shed = sum(1 for r in done if r["status"] == 503)
    other = sum(1 for r in done if r["status"] not in (206, 503))
    latency = [r["end_s"] - r["scheduled_s"] for r in ok]
    service = [r["end_s"] - r["start_s"] for r in ok]
    lag = [r["start_s"] - r["scheduled_s"] for r in done]
    span = max((r["end_s"] for r in done), default=0.0) - min(
        (r["scheduled_s"] for r in done), default=0.0)
    return {
        "label": "observed",
        "step": step,
        "offered_per_s": offered,
        "duration_s": duration,
        "sent": len(records),
        "completed": len(done),
        "ok_206": len(ok),
        "shed_503": shed,
        "other_errors": other,
        "achieved_ok_per_s": len(ok) / span if span > 0 else 0.0,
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
    status, _ = await one_request(conns[0], path, 0, args.range_bytes)
    if status != 206:
        raise SystemExit(f"fleet-loadgen: readiness probe answered {status}, not 206")
    steps, records_all = [], []
    clock = time.monotonic
    for index, rate in enumerate(args.rate):
        records = []
        origin = clock()
        schedule, t = [], 0.0
        while True:
            t += rng.expovariate(rate)
            if t >= args.duration_s:
                break
            schedule.append(t)

        async def fire(at, rec):
            delay = origin + at - clock()
            if delay > 0:
                await asyncio.sleep(delay)
            conn = await pool.get()
            rec["start_s"] = clock() - origin
            rec["status"], rec["body_bytes"] = await one_request(
                conn, path, offsets(rng, args.bin_bytes, args.range_bytes), args.range_bytes)
            rec["end_s"] = clock() - origin
            pool.put_nowait(conn)

        tasks = []
        for n, at in enumerate(schedule):
            rec = {"step": index, "client": -1, "want": n, "attempt": 0,
                   "scheduled_s": at, "start_s": None, "end_s": None,
                   "status": None, "body_bytes": 0}
            records.append(rec)
            tasks.append(asyncio.create_task(fire(at, rec)))
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), args.duration_s + args.drain_s)
        except asyncio.TimeoutError:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for conn in conns:
                conn.close()
            while not pool.empty():
                pool.get_nowait()
            for conn in conns:
                pool.put_nowait(conn)
        row = summarize(index, records, rate, args.duration_s, args.lag_budget_s)
        row.update({"venue": args.venue, "backend_delay_s": args.backend_delay_s,
                    "connections": args.connections})
        steps.append(row)
        records_all.extend(records)
        print(json.dumps(row, sort_keys=True), flush=True)
        p99 = row["latency_s"]["p99"]
        share = (row["shed_503"] + row["other_errors"]) / max(1, row["completed"])
        if (p99 is not None and p99 > args.stop_p99_s) or share > args.stop_error_share:
            break
        await asyncio.sleep(args.rest_s)
    for conn in conns:
        conn.close()
    return steps, records_all


async def fetchers(args):
    host, port = loopback_endpoint(args.endpoint)
    context = tls_context(args.cacert)
    path = f"/bin/{args.digest}"
    rng = random.Random(args.seed)
    probe = Conn(host, port, context)
    status, _ = await one_request(probe, path, 0, args.range_bytes)
    probe.close()
    if status != 206:
        raise SystemExit(f"fleet-loadgen: readiness probe answered {status}, not 206")
    clock = time.monotonic
    records = []
    plan = [offsets(rng, args.bin_bytes, args.range_bytes) for _ in range(args.wants)]
    origin = clock() + 0.2

    async def client(cid):
        state = {"window": FETCH_WINDOW, "inflight": 0, "failed": 0}
        wake = asyncio.Event()
        conns = [Conn(host, port, context) for _ in range(FETCH_WINDOW)]
        free = list(conns)
        pending = list(range(args.wants))
        first_done = [None]
        await asyncio.sleep(max(0.0, origin - clock()))

        async def want(index):
            conn = free.pop()
            attempt = 0
            while True:
                rec = {"step": 0, "client": cid, "want": index, "attempt": attempt,
                       "scheduled_s": clock() - origin, "start_s": None,
                       "end_s": None, "status": None, "body_bytes": 0}
                rec["start_s"] = rec["scheduled_s"]
                records.append(rec)
                rec["status"], rec["body_bytes"] = await one_request(
                    conn, path, plan[index], args.range_bytes)
                rec["end_s"] = clock() - origin
                if rec["status"] == 503 and attempt == 0:
                    state["window"] = max(WINDOW_FLOOR, state["window"] // 2)
                    attempt = 1
                    await asyncio.sleep(UNAVAILABLE_RETRY_DELAY_S)
                    continue
                break
            if rec["status"] == 206:
                state["window"] = min(FETCH_WINDOW, state["window"] + 1)
                if first_done[0] is None:
                    first_done[0] = rec["end_s"]
            else:
                state["failed"] += 1
            free.append(conn)
            state["inflight"] -= 1
            wake.set()

        tasks = []
        while pending or state["inflight"]:
            while pending and state["inflight"] < state["window"]:
                state["inflight"] += 1
                tasks.append(asyncio.create_task(want(pending.pop(0))))
            wake.clear()
            if pending or state["inflight"]:
                await wake.wait()
        await asyncio.gather(*tasks)
        for conn in conns:
            conn.close()
        return {"client": cid, "failed_reads": state["failed"],
                "completion_s": clock() - origin, "first_data_s": first_done[0]}

    results = await asyncio.wait_for(
        asyncio.gather(*(client(c) for c in range(args.clients))), args.max_run_s)
    ok = [r for r in records if r["status"] == 206]
    completion = [r["completion_s"] for r in results]
    summary = {
        "label": "observed",
        "venue": args.venue,
        "backend_delay_s": args.backend_delay_s,
        "clients": args.clients,
        "wants_per_client": args.wants,
        "range_bytes": args.range_bytes,
        "attempts": len(records),
        "ok_206": len(ok),
        "shed_503": sum(1 for r in records if r["status"] == 503),
        "other_errors": sum(1 for r in records if r["status"] not in (206, 503)),
        "failed_reads": sum(r["failed_reads"] for r in results),
        "clients_with_failed_reads": sum(1 for r in results if r["failed_reads"]),
        "completion_s": {f"p{q}": percentile(completion, q) for q in (50, 95, 99)},
        "achieved_ok_per_s": len(ok) / max(completion) if completion else 0.0,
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
        queue = asyncio.Queue()

        async def drain():
            while True:
                due, data = await queue.get()
                if data is None:
                    break
                wait = due - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                writer.write(data)
                await writer.drain()
            writer.close()

        task = asyncio.create_task(drain())
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                queue.put_nowait((time.monotonic() + hold, data))
        except OSError:
            pass
        queue.put_nowait((0.0, None))
        await asyncio.gather(task, return_exceptions=True)

    async def handle(c_reader, c_writer):
        try:
            u_reader, u_writer = await asyncio.open_connection(up_host, int(up_port))
        except OSError:
            c_writer.close()
            return
        await asyncio.gather(pump(c_reader, u_writer, 0.0),
                             pump(u_reader, c_writer, delay), return_exceptions=True)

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
    s.add_argument("--rate", type=float, action="append", required=True)
    s.add_argument("--duration-s", type=float, default=10.0)
    s.add_argument("--drain-s", type=float, default=15.0)
    s.add_argument("--rest-s", type=float, default=2.0)
    s.add_argument("--connections", type=int, default=256)
    s.add_argument("--lag-budget-s", type=float, default=0.050)
    s.add_argument("--stop-p99-s", type=float, default=8.0)
    s.add_argument("--stop-error-share", type=float, default=0.5)

    f = sub.add_parser("fetchers")
    common(f)
    f.add_argument("--clients", type=int, required=True)
    f.add_argument("--wants", type=int, default=197)
    f.add_argument("--max-run-s", type=float, default=300.0)

    d = sub.add_parser("delay-proxy")
    d.add_argument("--upstream", required=True)
    d.add_argument("--listen-port", type=int, default=0)
    d.add_argument("--delay-s", type=float, required=True)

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
