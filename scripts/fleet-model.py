#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Seeded discrete-event model of a Granary read fleet (#157, #153).

MODELED, NOT MEASURED. Every output row carries `"label": "modeled"`.
The model replays a fleet's demand against the read path's documented
limits at the pinned source and reports work at four layers: client,
site cache, Granary and backend. It answers which limit a fleet meets
first under a stated hypothesis; it does not say how fast any real
deployment is. Calibrate `backend_latency_s` and the per-read service
time from an observed run (`fleet-loadgen.py`) before quoting a number.

Server limits it carries, from the pinned source:
- 8 read permits per process, shared by GET bin and GET meta
  (crates/granary-server/src/adapter.rs `READ_PERMITS`); a read that
  waits past 5 s for a permit is shed with 503 (`VERIFY_PERMIT_MAX_WAIT`,
  the shared `permit_wait`). GET root, max-seq and hint take no permit.
- 8,192 connections per process and 100 HTTP/2 streams per connection
  (crates/granary-net/src/accept.rs).
- Client fetch window 32, multiplicative decrease to a floor of 4 on a
  shed, +1 per completion, one re-poll 500 ms after a shed
  (crates/granary-client/src/fetcher.rs).

No wall clock and no ambient entropy: the seed and every parameter are
inputs, and the same inputs give byte-identical JSON.

Use `successful`, `terminal_failed` and `pending_at_horizon` for client
outcomes (their sum is `active`). These replace `completed`, which counted
failed terminal clients, `with_failed_reads`, and `incomplete_at_horizon`.
Both client latency distributions sample successful clients only. First
data means a successful workload range, including a local hit.

`permit_reads_offered` replaces `permitted_reads_total` and counts attempts
arriving for a permit, including retries. Offered attempts are admitted,
still queued or shed at the horizon. Admitted attempts are completed or
still in service at the horizon. The nominal capacity and offered fluid
drain estimate use the configured range size and backend service time.
`peak_completed_permit_reads_per_s` counts service completions in the
busiest one-second bucket, before delivery to the client. The backend's
`peak_started_requests_per_s` counts requests as they start. The nominal
installed head-poll rate is a configured estimate.

Transport results are conditional if connection or stream demand exceeds
the documented limits. The model assumes an open connection per active
client and per site cache, spread evenly across processes, and counts
streams from arrival at Granary through response delivery. It applies
the read-permit policy independently of those transport limits.
"""

import argparse
from collections import OrderedDict
import csv
import heapq
import io
import json
import math
import random
import sys

READ_PERMITS = 8
PERMIT_WAIT_S = 5.0
MAX_CONNECTIONS = 8192
H2_MAX_CONCURRENT_STREAMS = 100
FETCH_WINDOW = 32
WINDOW_FLOOR = 4
UNAVAILABLE_RETRY_DELAY_S = 0.5
DECLARED_MAX_EXTENT = 78_479_383
READ_TRANSIENT_PEAK_BYTES = 3 * DECLARED_MAX_EXTENT

# One cold zlib build from #157: 197 file GETs plus 6 mount GETs and
# about 24.05 MB of response bodies (#153). The mount mix below is an
# assumption that keeps the published count of six.
MOUNT_OPS = ("hint", "max_seq", "root", "meta", "meta", "meta")
TRACE_KINDS = {"max_seq": "max_seq", "get_root": "root",
               "get_meta": "meta", "get_bin_range": "data"}

DEFAULTS = {
    "seed": 1,
    "installed_clients": 10_000,
    "arrival_fraction": 1.0,
    "sites": 20,
    "granary_processes": 1,
    "release": "sync",
    "release_window_s": 1.0,
    "data_reads_per_client": 197,
    "range_bytes": 118_000,
    "meta_bytes": 64_000,
    "content": "common",
    "range_pool": 20_000,
    "client_warm_fraction": 0.0,
    "site_cache": "none",
    "site_cache_bytes": 8 * 1024**3,
    "policy_per_hit": True,
    "shield": False,
    "outage_sites": 0,
    "cohorts": 1,
    "cohort_offset_s": 60.0,
    "cohort_overlap": 0.5,
    # Share of each client's ranges that are new in this release; the
    # rest are local hits with probability client_warm_fraction.
    "change_fraction": 1.0,
    "wan_rtt_s": 0.020,
    "site_rtt_s": 0.001,
    "policy_rtt_s": 0.020,
    "backend_latency_s": 0.020,
    "backend_list_latency_s": 0.050,
    "backend_bytes_per_s": 200e6,
    "wan_bytes_per_s": 50e6,
    "site_bytes_per_s": 500e6,
    "granary_overhead_s": 0.0002,
    "head_poll_s": 60.0,
    "overfetch": 1.0,
    "horizon_s": 3600.0,
    # False skips the synthetic or recorded mount preamble.
    "mount": True,
    # Path of a per-client request trace to replay instead of the
    # synthetic 6 + 197 mix (schema granary.nix-closure-trace/0 from
    # lane Nix C); every active client replays the same sequence.
    "trace": "",
}

SCENARIOS = {
    "normal": {"release": "poisson", "release_window_s": 3600.0,
               "arrival_fraction": 0.10, "client_warm_fraction": 0.9,
               "change_fraction": 0.0},
    "sync-release": {"release": "sync"},
    "jitter-300s": {"release": "uniform", "release_window_s": 300.0},
    "jitter-900s": {"release": "uniform", "release_window_s": 900.0},
    "site-outage-restart": {"release": "sync", "outage_sites": 2,
                            "client_warm_fraction": 0.9,
                            "change_fraction": 0.0, "site_cache": "retain"},
    "sparse-independent": {"content": "sparse", "range_pool": 50_000,
                           "release": "uniform", "release_window_s": 300.0,
                           "site_cache": "retain"},
    "hot-common": {"content": "common", "release": "uniform",
                   "release_window_s": 300.0, "site_cache": "retain"},
    "mixture-change": {"release": "sync", "client_warm_fraction": 1.0,
                       "change_fraction": 0.2},
    "sync-release-site-retain": {"release": "sync", "site_cache": "retain"},
    "sync-release-4-processes": {"release": "sync", "granary_processes": 4},
    "overlapping-cohorts": {"release": "uniform", "release_window_s": 300.0,
                            "cohorts": 2, "cohort_offset_s": 120.0,
                            "cohort_overlap": 0.5},
}

LAYERS = ("client", "site", "granary", "backend")


def percentile(values, q):
    """Nearest-rank percentile; None for an empty sample."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100.0 * len(ordered)))
    return ordered[rank - 1]


def new_counters():
    return {
        "head_checks": 0,
        "discovery_lists": 0,
        "root_reads": 0,
        "meta_gets": 0,
        "data_gets": 0,
        "retries": 0,
        "shed_503": 0,
        "failed": 0,
        "hits": 0,
        "coalesced": 0,
        "policy_calls": 0,
        "response_body_bytes": 0,
        "useful_bytes": 0,
    }


class Op:
    __slots__ = ("client", "kind", "permit", "backend", "key", "size",
                 "attempt", "site_fill", "waiters", "enqueued", "useful")

    def __init__(self, client, kind, permit, backend, key, size, useful):
        self.client = client
        self.kind = kind
        self.permit = permit
        self.backend = backend
        self.key = key
        self.size = size
        self.useful = useful
        self.attempt = 0
        self.site_fill = False
        self.waiters = None
        self.enqueued = 0.0

    @property
    def granary_connection(self):
        if self.site_fill:
            return ("site", self.client.site)
        return ("client", self.client.cid)


class Client:
    __slots__ = ("cid", "site", "start", "wants", "pending_workload", "inflight",
                 "window", "done_at", "first_data_at", "errors", "outstanding")

    def __init__(self, cid, site, start, preamble, workload):
        self.cid = cid
        self.site = site
        self.start = start
        self.wants = preamble
        self.pending_workload = workload  # Becomes None when the preamble finishes.
        self.inflight = 0
        self.window = FETCH_WINDOW
        self.done_at = None
        self.first_data_at = None
        self.errors = 0
        self.outstanding = len(preamble)


class SiteCache:
    __slots__ = ("retained", "bytes", "capacity", "inflight", "admit")

    def __init__(self, capacity, admit):
        self.retained = OrderedDict()
        self.bytes = 0
        self.capacity = capacity
        self.inflight = {}
        self.admit = admit

    def insert(self, key, size):
        if not self.admit or key in self.retained:
            return
        self.retained[key] = size
        self.bytes += size
        while self.bytes > self.capacity and self.retained:
            _, old = self.retained.popitem(last=False)
            self.bytes -= old


class Fleet:
    """One seeded run. `run()` returns the JSON-ready result."""

    def __init__(self, params):
        self.p = dict(DEFAULTS)
        unknown = set(params) - set(DEFAULTS)
        if unknown:
            raise ValueError(f"unknown parameters: {sorted(unknown)}")
        self.p.update(params)
        self.rng = random.Random(self.p["seed"])
        self.events = []
        self.seq = 0
        self.now = 0.0
        self.counters = {layer: new_counters() for layer in LAYERS}
        self.permits_free = READ_PERMITS * self.p["granary_processes"]
        self.queue = []
        self.queue_head = 0
        self.deadline_armed = None
        self.permit_admissions = 0
        self.permit_waits = []
        self.peak_queue = 0
        self.peak_permits_busy = 0
        self.resp_bytes_inflight = 0
        self.peak_resp_bytes = 0
        self.streams_at_granary = 0
        self.peak_streams_at_granary = 0
        self.streams_by_connection = {}
        self.peak_streams_per_connection = 0
        self.granary_conns = set()
        self.peak_granary_conns = 0
        self.permit_completions_per_second = {}
        self.backend_starts_per_second = {}
        self.shield = {} if self.p["shield"] else None
        mode = self.p["site_cache"]
        if mode not in ("none", "retain", "degraded"):
            raise ValueError(f"site_cache must be none, retain or degraded: {mode}")
        self.sites = None
        if mode != "none":
            self.sites = [SiteCache(self.p["site_cache_bytes"], mode == "retain")
                          for _ in range(self.p["sites"])]
        self.clients = []

    # -- event plumbing -------------------------------------------------
    def at(self, when, fn, *args):
        self.seq += 1
        heapq.heappush(self.events, (when, self.seq, fn, args))

    def bump(self, table, amount=1):
        second = int(self.now)
        table[second] = table.get(second, 0) + amount

    # -- demand ---------------------------------------------------------
    def range_keys(self, cohort):
        """The data keys one client of `cohort` wants."""
        p = self.p
        n = p["data_reads_per_client"]
        if p["content"] == "common":
            base = [("c", i) for i in range(n)]
            if cohort == 0:
                return base
            shared = int(round(n * p["cohort_overlap"]))
            return base[:shared] + [(f"c{cohort}", i) for i in range(shared, n)]
        if p["content"] == "sparse":
            pool = p["range_pool"]
            return [("s", self.rng.randrange(pool)) for _ in range(n)]
        raise ValueError(f"content must be common or sparse: {p['content']}")

    def start_time(self, cohort):
        p = self.p
        base = cohort * p["cohort_offset_s"]
        if p["release"] == "sync":
            return base + self.rng.uniform(0.0, min(1.0, p["release_window_s"]))
        if p["release"] == "uniform":
            return base + self.rng.uniform(0.0, p["release_window_s"])
        if p["release"] == "poisson":
            return base + self.rng.uniform(0.0, p["release_window_s"])
        raise ValueError(f"release must be sync, uniform or poisson: {p['release']}")

    def load_trace(self):
        """Keep recorded operations, sizes and order within each phase."""
        with open(self.p["trace"], encoding="utf-8") as handle:
            requests = json.load(handle)["origin_requests"]
        phases = []
        for phase in ("mount_preamble", "first_run"):
            wants = []
            for index, record in enumerate(requests[phase]):
                op = record["op"]
                if op not in TRACE_KINDS:
                    raise ValueError(f"trace op not modelled: {op}")
                wants.append(((phase, index), False, int(record["bytes"]), TRACE_KINDS[op]))
            phases.append(wants)
        return phases

    def build_clients(self):
        p = self.p
        if p["trace"]:
            preamble, trace_wants = self.load_trace()
        else:
            preamble = [((kind, index), False, p["meta_bytes"] if kind == "meta" else 64, kind)
                        for index, kind in enumerate(MOUNT_OPS)]
        if not p["mount"]:
            preamble = []
        installed = p["installed_clients"]
        sites = max(1, p["sites"])
        active = int(round(installed * p["arrival_fraction"]))
        if p["outage_sites"]:
            per_site = installed // sites
            active = min(installed, per_site * p["outage_sites"])
        for cid in range(active):
            site = cid % sites if not p["outage_sites"] else cid % p["outage_sites"]
            cohort = cid % max(1, p["cohorts"])
            keys = self.range_keys(cohort)
            changed = max(0, min(len(keys), int(round(len(keys) * p["change_fraction"]))))
            wants = []
            for index, key in enumerate(keys):
                local = self.rng.random() < p["client_warm_fraction"] and index >= changed
                if p["change_fraction"] < 1.0 and index < changed:
                    local = False
                    key = ("new",) + key
                wants.append((key, local, p["range_bytes"], "data"))
            if p["trace"]:
                wants = list(trace_wants)
            client = Client(cid, site, self.start_time(cohort), list(preamble), wants)
            self.clients.append(client)
            self.at(client.start, self.client_start, client)

    # -- client ---------------------------------------------------------
    def client_start(self, client):
        self.granary_conn_open(client)
        self.pump(client)

    def granary_conn_open(self, client):
        # Head, discovery and root reads stay authoritative and go to
        # Granary directly, so every active client holds a connection
        # there; a site cache adds one connection per site for its fills.
        keys = [("client", client.cid)]
        if self.sites is not None:
            keys.append(("site", client.site))
        for key in keys:
            self.granary_conns.add(key)
        self.peak_granary_conns = max(self.peak_granary_conns, len(self.granary_conns))

    def pump(self, client):
        if client.outstanding == 0 and client.pending_workload is not None:
            client.wants = client.pending_workload
            client.pending_workload = None
            client.outstanding = len(client.wants)
        # Synthetic mount is sequential. In a trace, window metadata and
        # ranges within each phase and run discovery and root in order.
        synthetic_mount = client.pending_workload is not None and not self.p["trace"]
        window = 1 if synthetic_mount else client.window
        while client.wants and client.inflight < window:
            key, local, useful, kind = client.wants[0]
            permit = kind in ("meta", "data")
            if not permit and client.inflight:
                break
            client.wants.pop(0)
            if local:
                self.counters["client"]["hits"] += 1
                self.want_done(client, kind)
                continue
            size = int(useful * self.p["overfetch"]) if permit and not synthetic_mount else useful
            backend = "LIST" if kind == "max_seq" else "GET"
            op = Op(client, kind, permit, backend, key, size, useful)
            client.inflight += 1
            self.client_send(op)
            if not permit:
                break
        if client.outstanding == 0:
            client.done_at = self.now

    def client_send(self, op):
        if op.client.done_at is not None:
            return
        c = self.counters["client"]
        self.count_kind(c, op)
        if op.attempt:
            c["retries"] += 1
        if self.sites is not None and op.kind in ("meta", "data"):
            self.at(self.now + self.p["site_rtt_s"] / 2, self.site_arrive, op)
        else:
            self.at(self.now + self.p["wan_rtt_s"] / 2, self.granary_arrive, op)

    def count_kind(self, table, op):
        if op.kind == "hint":
            table["head_checks"] += 1
        elif op.kind == "max_seq":
            table["discovery_lists"] += 1
        elif op.kind == "root":
            table["root_reads"] += 1
        elif op.kind == "meta":
            table["meta_gets"] += 1
        else:
            table["data_gets"] += 1

    def client_response(self, op, ok):
        client = op.client
        c = self.counters["client"]
        if ok:
            c["response_body_bytes"] += op.size
            c["useful_bytes"] += op.useful
        else:
            c["shed_503"] += 1
            if op.attempt:
                c["failed"] += 1
        if client.done_at is not None:
            # A terminal mount failure can leave other preamble reads in flight.
            return
        if not ok and op.attempt == 0:
            # A want's FIRST shed halves the window; its second surfaces
            # with neither a halving nor growth (fetcher.rs module doc).
            client.window = max(WINDOW_FLOOR, client.window // 2)
            op.attempt = 1
            self.at(self.now + UNAVAILABLE_RETRY_DELAY_S, self.client_send, op)
            return
        client.inflight -= 1
        if ok:
            client.window = min(FETCH_WINDOW, client.window + 1)
            self.want_done(client, op.kind)
        else:
            client.errors += 1
            client.outstanding -= 1
            if client.pending_workload is not None:
                client.done_at = self.now
                return
        self.pump(client)

    def want_done(self, client, kind):
        client.outstanding -= 1
        if kind == "data" and client.pending_workload is None and client.first_data_at is None:
            client.first_data_at = self.now

    # -- site cache -----------------------------------------------------
    def site_arrive(self, op):
        site = self.sites[op.client.site]
        s = self.counters["site"]
        self.count_kind(s, op)
        p = self.p
        key = op.key
        if key in site.retained:
            site.retained.move_to_end(key)
            s["hits"] += 1
            delay = p["site_rtt_s"] / 2 + op.size / p["site_bytes_per_s"]
            if p["policy_per_hit"]:
                s["policy_calls"] += 1
                delay += p["policy_rtt_s"]
            s["response_body_bytes"] += op.size
            self.at(self.now + delay, self.client_response, op, True)
            return
        fill = site.inflight.get(key)
        if fill is not None:
            s["coalesced"] += 1
            fill.waiters.append(op)
            return
        fill = Op(op.client, op.kind, op.permit, op.backend, key, op.size, op.useful)
        fill.site_fill = True
        fill.waiters = [op]
        site.inflight[key] = fill
        self.at(self.now + p["wan_rtt_s"] / 2, self.granary_arrive, fill)

    def site_fill_done(self, fill, ok):
        site = self.sites[fill.client.site]
        site.inflight.pop(fill.key, None)
        s = self.counters["site"]
        if ok:
            site.insert(fill.key, fill.size)
        else:
            s["shed_503"] += 1
        for waiter in fill.waiters:
            delay = self.p["site_rtt_s"] / 2
            if ok:
                delay += waiter.size / self.p["site_bytes_per_s"]
                s["response_body_bytes"] += waiter.size
            self.at(self.now + delay, self.client_response, waiter, ok)

    # -- Granary --------------------------------------------------------
    def granary_arrive(self, op):
        g = self.counters["granary"]
        self.count_kind(g, op)
        if op.attempt and not op.site_fill:
            g["retries"] += 1
        self.streams_at_granary += 1
        self.peak_streams_at_granary = max(self.peak_streams_at_granary,
                                           self.streams_at_granary)
        connection = op.granary_connection
        streams = self.streams_by_connection.get(connection, 0) + 1
        self.streams_by_connection[connection] = streams
        self.peak_streams_per_connection = max(self.peak_streams_per_connection, streams)
        if not op.permit:
            self.at(self.now + self.backend_time(op), self.granary_served, op, False)
            return
        if self.permits_free > 0:
            self.admit_permit_read(op, 0.0)
            return
        op.enqueued = self.now
        self.queue.append(op)
        depth = len(self.queue) - self.queue_head
        self.peak_queue = max(self.peak_queue, depth)
        self.arm_deadline()

    def admit_permit_read(self, op, wait):
        self.permits_free -= 1
        self.permit_admissions += 1
        busy = READ_PERMITS * self.p["granary_processes"] - self.permits_free
        self.peak_permits_busy = max(self.peak_permits_busy, busy)
        self.permit_waits.append(wait)
        self.at(self.now + self.backend_time(op), self.granary_served, op, True)

    def arm_deadline(self):
        if self.queue_head >= len(self.queue):
            self.deadline_armed = None
            return
        head = self.queue[self.queue_head]
        if self.deadline_armed is not head:
            self.deadline_armed = head
            self.at(head.enqueued + PERMIT_WAIT_S, self.deadline_fire, head)

    def deadline_fire(self, head):
        if self.deadline_armed is not head:
            return
        self.deadline_armed = None
        while self.queue_head < len(self.queue):
            op = self.queue[self.queue_head]
            if op.enqueued + PERMIT_WAIT_S > self.now:
                break
            self.queue_head += 1
            self.counters["granary"]["shed_503"] += 1
            self.permit_waits.append(PERMIT_WAIT_S)
            self.reply(op, False)
        self.compact_queue()
        self.arm_deadline()

    def compact_queue(self):
        if self.queue_head > 4096 and self.queue_head * 2 > len(self.queue):
            del self.queue[:self.queue_head]
            self.queue_head = 0

    def backend_time(self, op):
        p = self.p
        b = self.counters["backend"]
        if self.shield is not None and op.kind == "data" and op.key in self.shield:
            b["hits"] += 1
            return p["granary_overhead_s"] + op.size / p["site_bytes_per_s"]
        if op.backend == "LIST":
            b["discovery_lists"] += 1
            self.bump(self.backend_starts_per_second)
            return p["granary_overhead_s"] + p["backend_list_latency_s"]
        self.count_kind(b, op)
        b["response_body_bytes"] += op.size
        self.bump(self.backend_starts_per_second)
        if self.shield is not None and op.kind == "data":
            self.shield[op.key] = True
        return (p["granary_overhead_s"] + p["backend_latency_s"]
                + op.size / p["backend_bytes_per_s"])

    def granary_served(self, op, permitted):
        if permitted:
            self.permits_free += 1
            self.bump(self.permit_completions_per_second)
            self.release_permit()
        g = self.counters["granary"]
        g["response_body_bytes"] += op.size
        g["useful_bytes"] += op.useful
        self.resp_bytes_inflight += op.size
        self.peak_resp_bytes = max(self.peak_resp_bytes, self.resp_bytes_inflight)
        delay = self.p["wan_rtt_s"] / 2 + op.size / self.p["wan_bytes_per_s"]
        self.at(self.now + delay, self.granary_delivered, op)

    def release_permit(self):
        while self.permits_free > 0 and self.queue_head < len(self.queue):
            op = self.queue[self.queue_head]
            self.queue_head += 1
            self.admit_permit_read(op, self.now - op.enqueued)
        self.compact_queue()
        self.arm_deadline()

    def granary_delivered(self, op):
        self.resp_bytes_inflight -= op.size
        self.deliver(op, True)

    def reply(self, op, ok):
        self.at(self.now + self.p["wan_rtt_s"] / 2, self.deliver, op, ok)

    def deliver(self, op, ok):
        self.streams_at_granary -= 1
        connection = op.granary_connection
        self.streams_by_connection[connection] -= 1
        if self.streams_by_connection[connection] == 0:
            del self.streams_by_connection[connection]
        if op.site_fill:
            self.site_fill_done(op, ok)
        else:
            self.client_response(op, ok)

    # -- run ------------------------------------------------------------
    def run(self):
        self.build_clients()
        horizon = self.p["horizon_s"]
        events = 0
        while self.events:
            when, _, fn, args = heapq.heappop(self.events)
            if when > horizon:
                break
            self.now = when
            fn(*args)
            events += 1
        return self.result(events)

    def result(self, events):
        p = self.p
        successful = [c for c in self.clients if c.done_at is not None and not c.errors]
        done = [c.done_at - c.start for c in successful]
        first = [c.first_data_at - c.start for c in successful if c.first_data_at is not None]
        pending = sum(c.done_at is None for c in self.clients)
        failed = len(self.clients) - len(successful) - pending
        capacity = READ_PERMITS * p["granary_processes"]
        service = (p["granary_overhead_s"] + p["backend_latency_s"]
                   + p["range_bytes"] * p["overfetch"] / p["backend_bytes_per_s"])
        granary = self.counters["granary"]
        offered = granary["meta_gets"] + granary["data_gets"]
        installed = p["installed_clients"]
        conns_per_process = math.ceil(self.peak_granary_conns / max(1, p["granary_processes"]))
        connections_over_limit = conns_per_process > MAX_CONNECTIONS
        streams_over_limit = self.peak_streams_per_connection > H2_MAX_CONCURRENT_STREAMS
        return {
            "label": "modeled",
            "model": "fleet-model.py",
            "transport_status": ("conditional" if connections_over_limit or streams_over_limit
                                 else "within_modeled_limits"),
            "params": p,
            "events": events,
            "clients": {
                "active": len(self.clients),
                "successful": len(successful),
                "terminal_failed": failed,
                "pending_at_horizon": pending,
                "completion_s": {f"p{q}": percentile(done, q) for q in (50, 95, 99)},
                "first_data_s": {f"p{q}": percentile(first, q) for q in (50, 95, 99)},
            },
            "layers": self.counters,
            "granary": {
                "read_permits": capacity,
                "nominal_permit_capacity_reads_per_s": capacity / service,
                "peak_completed_permit_reads_per_s": max(
                    self.permit_completions_per_second.values(), default=0),
                "peak_permit_queue": self.peak_queue,
                "peak_permits_busy": self.peak_permits_busy,
                "permit_wait_s": {f"p{q}": percentile(self.permit_waits, q)
                                  for q in (50, 95, 99)},
                "permit_reads_offered": offered,
                "permit_reads_admitted": self.permit_admissions,
                "permit_reads_completed": sum(self.permit_completions_per_second.values()),
                "permit_reads_queued_at_horizon": len(self.queue) - self.queue_head,
                "permit_reads_in_service_at_horizon": capacity - self.permits_free,
                "permit_reads_shed": granary["shed_503"],
                "nominal_offered_permit_drain_s": offered * service / capacity,
                "peak_concurrent_streams": self.peak_streams_at_granary,
                "peak_streams_per_connection": self.peak_streams_per_connection,
                "h2_stream_limit_per_connection": H2_MAX_CONCURRENT_STREAMS,
                "streams_over_limit": streams_over_limit,
                "peak_connections_per_process": conns_per_process,
                "connection_limit_per_process": MAX_CONNECTIONS,
                "connections_over_limit": connections_over_limit,
                "peak_response_bytes_in_flight": self.peak_resp_bytes,
                "permitted_transient_ceiling_bytes": capacity * READ_TRANSIENT_PEAK_BYTES,
                "nominal_head_polls_per_s_installed": installed / p["head_poll_s"],
            },
            "backend": {
                "peak_started_requests_per_s": max(
                    self.backend_starts_per_second.values(), default=0),
            },
        }


def summary_row(name, result):
    """Flatten the client outcome, permit and transport fields for CSV."""
    layers = result["layers"]
    g = result["granary"]
    c = result["clients"]
    p = result["params"]
    return {
        "label": result["label"],
        "scenario": name,
        "transport_status": result["transport_status"],
        "arrival_fraction": p["arrival_fraction"],
        "site_cache": p["site_cache"],
        "granary_processes": p["granary_processes"],
        "backend_latency_s": p["backend_latency_s"],
        "active_clients": c["active"],
        "successful_clients": c["successful"],
        "terminal_failed_clients": c["terminal_failed"],
        "pending_clients_at_horizon": c["pending_at_horizon"],
        "completion_p50_s": c["completion_s"]["p50"],
        "completion_p95_s": c["completion_s"]["p95"],
        "completion_p99_s": c["completion_s"]["p99"],
        "client_gets": layers["client"]["meta_gets"] + layers["client"]["data_gets"],
        "client_retries": layers["client"]["retries"],
        "site_hits": layers["site"]["hits"],
        "site_coalesced": layers["site"]["coalesced"],
        "policy_calls": layers["site"]["policy_calls"],
        "granary_permit_reads_offered": g["permit_reads_offered"],
        "granary_permit_reads_admitted": g["permit_reads_admitted"],
        "granary_permit_reads_completed": g["permit_reads_completed"],
        "granary_permit_reads_queued_at_horizon": g["permit_reads_queued_at_horizon"],
        "granary_permit_reads_in_service_at_horizon": g["permit_reads_in_service_at_horizon"],
        "granary_permit_reads_shed": g["permit_reads_shed"],
        "granary_peak_completed_permit_reads_per_s": g["peak_completed_permit_reads_per_s"],
        "nominal_permit_capacity_reads_per_s": round(g["nominal_permit_capacity_reads_per_s"], 1),
        "permit_wait_p99_s": g["permit_wait_s"]["p99"],
        "peak_permit_queue": g["peak_permit_queue"],
        "peak_conns_per_process": g["peak_connections_per_process"],
        "connections_over_limit": g["connections_over_limit"],
        "peak_streams_per_connection": g["peak_streams_per_connection"],
        "streams_over_limit": g["streams_over_limit"],
        "peak_resp_bytes_in_flight": g["peak_response_bytes_in_flight"],
        "backend_gets": layers["backend"]["meta_gets"] + layers["backend"]["data_gets"],
        "backend_lists": layers["backend"]["discovery_lists"],
        "backend_bytes": layers["backend"]["response_body_bytes"],
        "backend_peak_started_requests_per_s": result["backend"]["peak_started_requests_per_s"],
    }


def rounded(value):
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, dict):
        return {k: rounded(v) for k, v in value.items()}
    if isinstance(value, list):
        return [rounded(v) for v in value]
    return value


def run_named(name, overrides):
    params = dict(SCENARIOS.get(name, {}))
    params.update(overrides)
    return rounded(Fleet(params).run())


def sweep_rows(overrides):
    """Synchronized release across arrival fractions, three hypotheses."""
    rows = []
    hypotheses = (
        ("direct", {"site_cache": "none"}),
        ("site-retain", {"site_cache": "retain"}),
        ("site-degraded", {"site_cache": "degraded"}),
    )
    for fraction in (0.01, 0.05, 0.10, 0.25, 0.50, 1.0):
        for label, extra in hypotheses:
            params = {"release": "sync", "arrival_fraction": fraction}
            params.update(extra)
            params.update(overrides)
            result = rounded(Fleet(params).run())
            rows.append((f"sweep-{label}-{fraction}", result))
    return rows


def write_csv(rows, stream):
    if not rows:
        return
    fields = list(summary_row(*rows[0]).keys())
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for name, result in rows:
        writer.writerow(summary_row(name, result))


def parse_overrides(pairs):
    overrides = {}
    for pair in pairs:
        key, sep, raw = pair.partition("=")
        if not sep or key not in DEFAULTS:
            raise SystemExit(f"fleet-model: bad --set {pair!r}; known: {sorted(DEFAULTS)}")
        kind = type(DEFAULTS[key])
        if kind is bool:
            value = raw.lower() in ("1", "true", "yes")
        elif kind is int:
            value = int(raw)
        elif kind is float:
            value = float(raw)
        else:
            value = raw
        overrides[key] = value
    return overrides


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scenario", action="append", default=[],
                        help="named scenario (repeatable); 'all' runs every one")
    parser.add_argument("--sweep", action="store_true",
                        help="arrival-fraction sweep for a synchronized release")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                        help="override a model parameter for every run")
    parser.add_argument("--json", metavar="PATH", help="write every result as JSON")
    parser.add_argument("--csv", metavar="PATH", help="write one summary row per run")
    parser.add_argument("--list", action="store_true", help="print scenarios and defaults")
    args = parser.parse_args(argv)
    if args.list:
        json.dump({"scenarios": SCENARIOS, "defaults": DEFAULTS}, sys.stdout,
                  indent=2, sort_keys=True)
        print()
        return 0
    overrides = parse_overrides(args.set)
    names = []
    for name in args.scenario:
        names.extend(SCENARIOS if name == "all" else [name])
    for name in names:
        if name not in SCENARIOS:
            raise SystemExit(f"fleet-model: unknown scenario {name!r}")
    rows = [(name, run_named(name, overrides)) for name in names]
    if args.sweep:
        rows.extend(sweep_rows(overrides))
    if not rows:
        parser.error("give --scenario, --sweep or --list")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump({name: result for name, result in rows}, handle, indent=1,
                      sort_keys=True)
            handle.write("\n")
    buffer = io.StringIO()
    write_csv(rows, buffer)
    if args.csv:
        with open(args.csv, "w", encoding="utf-8") as handle:
            handle.write(buffer.getvalue())
    sys.stdout.write(buffer.getvalue())
    return 0


if __name__ == "__main__":
    sys.exit(main())
