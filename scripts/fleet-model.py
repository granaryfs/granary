#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Seeded discrete-event model of a GranaryFS read fleet (#157, #153).

MODELED, NOT MEASURED. Every output row carries `"label": "modeled"`.
The model replays a fleet's demand against the read path's documented
limits at the pinned source and reports work at four layers: client,
site cache, GranaryFS and backend. It answers which limit a fleet meets
first under a stated hypothesis; it does not say how fast any real
deployment is. Check projections against observed runs before quoting a
number. Load-generator service_s includes connection setup, TLS and
queueing. Calibrate backend_latency_s from separate origin timings.

Server limits it carries, from the pinned source:
- 8 read permits per process, shared by GET bin and GET meta
  (crates/granary-server/src/adapter.rs `READ_PERMITS`); a read that
  waits past 5 s for a permit is shed with 503 (`VERIFY_PERMIT_MAX_WAIT`,
  the shared `permit_wait`). GET root, max-seq and hint take no permit.
- 8,192 connections per process and 100 HTTP/2 streams per connection
  (crates/granary-net/src/accept.rs).
- Client fetch window 32, halving to a floor of 4 on a want's first shed
  and at most two re-polls, after a random 0.25 to 0.5 s and then 1 to
  2 s. Non-shed metadata and range completions grow the window by one, up
  to 32 (crates/granary-client/src/fetcher.rs).

Assumptions and approximations

- The projection enforces the permit count and queue timeout, fetch
  window and retry rules above. A permit released at a queued read's
  deadline can admit that read. Byte admission uses the proxy below.
- Synthetic cold mounts use a fixed sequence of max-seq discovery,
  root, index, table, one shard, sheaf and one manifest range. Extra
  shards, tree nodes or ancestry can increase real work and latency.
  Warm mounts may do less. Metadata uses meta_bytes per object and
  the manifest contributes one range_bytes read to data_gets.
- Synthetic cohorts share all four metadata keys and the manifest range.
  cohort_overlap controls only common workload ranges. For releases with
  different mount objects this can overstate hits and understate origin GETs.
- Mount traces run one operation at a time through the first failure.
  This preserves dependencies but can overstate latency and understate
  concurrency with manifest prefetch. Neither mode enforces the 256 MiB
  cumulative metadata budget. Traces lack entry counts and decoded node
  sizes, so a projected mount can succeed where the client would stop.
- Trace discovery assumes a cold mount. Warm hint revalidation (304)
  is unsupported. Omitting a required root fetch after a negative probe
  can make a partial trace appear to fail before metadata reads.
- After the preamble each client can issue up to 32 concurrent reads.
  Mounted file callbacks normally fetch one grain at a time, or an
  opt-in pair. Batching can understate completion time and overstate
  concurrent streams, permit pressure and sheds.
- Client-side decompression, integrity verification and cache insertion
  take zero modeled time. The Rust fetcher does this work before freeing
  fetch capacity, so the projection can understate completion latency
  and bring forward subsequent permit demand.
- Each WAN, site and backend transfer gets its full configured rate
  independently. HTTP/2 receive windows (2 MiB per stream and 64 MiB per
  connection) do not pace delivery here. Shared links or window updates
  can increase latency and keep more streams and response bytes in flight.
- The model warns when concurrent payload bytes on one process exceed
  15/16 of the server's 1 GiB owned read-body budget, the part that bin
  ranges and metadata may use. Payload sizes exclude spare
  buffer capacity. Omitting memory admission can overstate successes and
  understate 503 sheds and retries.
- Initial TCP and TLS setup takes zero modeled time, which can understate
  cold-client latency and bring forward the first permit demand. Connections
  stay open for the run. Ignoring the five-minute lifetime can understate
  reconnect delays and retries and overstate success on long transfers.
- Site retention uses a per-site byte limit and LRU eviction. Shield
  extent, fill and waiter limits apply, but unlimited shield retention
  can overstate hits and understate origin traffic.
- The S3 dispatch and client seam deadlines are warning thresholds only.
  Excluding those timeouts can overstate successes and understate retries.
- Synchronized release draws uniformly within each cohort over at most
  one second, or release_window_s when smaller. Relative to simultaneous
  arrivals this can understate burst queueing and sheds. A configured
  window above one second can overstate them relative to a release spread
  over the full window. Set the window to zero to release a cohort at once.
- Event times use integer nanoseconds. Arrivals, duration components and
  the horizon are rounded to the nearest nanosecond. Events at the horizon
  are included. One-second buckets include their opening boundary.
- Events at one timestamp run in a fixed order: completed shield fills are
  published first, then other events run in the order they were scheduled,
  and permit-queue deadlines run last. A read arriving as a successful fill
  completes therefore sees the retained range, whatever the WAN RTT.
- Local cache hits consume zero modeled service time and add no bytes to
  the client layer's response_body_bytes or useful_bytes. This can
  understate warm-client latency and bytes served to the application.

The seed and parameters determine every draw. Poisson releases condition
on the configured active count, giving uniform times within the window.
Fetch admission uses a 64 MiB FIFO budget. Each metadata want reserves
16 MiB. range_bytes and trace requested_bytes are compressed frame
widths (comp_len) including a nine-byte header and a nonempty payload.
In the absence of unpacked lengths, admission uses that width capped
at the 8 MiB grain limit. This proxy can undercharge highly compressed
grains and overcharge incompressible ones. The projection assumes valid
unpacked lengths. No single valid grain or metadata want can exceed
the whole budget, so malformed unpacked-length refusals are excluded.
Sparse draws are input positions. Each client admits only the first
occurrence of each key in its batch. Overfetch is a sensitivity case
where a frame-sized want issues a larger wire request. It scales the
seam deadline and transferred bytes, leaving the FIFO charge unchanged.
The projection releases FIFO bytes when a want completes at the client.
The Rust streaming fetcher can keep completed bytes charged until ordered
emission. A slow earlier read can therefore hold back later admissions
longer in Rust, while the projection can overstate permit pressure.
Outage runs take the first N round-robin sites, then apply arrival_fraction
to their population. Each run allows 100,000 active clients and 2,100,000
wants including the mount phase. Trace input is limited to 8 MiB.

Use `successful`, `terminal_failed` and `pending_at_horizon` for client
outcomes (their sum is `active`).
Both client latency distributions sample successful clients only. First
data means a successful workload range, including a local hit.

`peak_permit_queue` and `peak_permits_busy` are fleet-wide totals sampled
after every event at a timestamp has run, so a read that arrives as
another releases its permit at the same instant does not count as queued
or as a second busy permit.
`permit_reads_offered` counts attempts
arriving for a permit, including retries. Offered attempts are admitted,
still queued or shed at the horizon. Admitted attempts are completed or
still in service at the horizon. The nominal capacity and offered fluid
drain estimate use the configured range size and backend service time.
`peak_completed_permit_reads_per_s` counts service completions in the
busiest one-second bucket, before delivery to the client. The backend's
`peak_started_requests_per_s` counts logical requests in the busiest
one-second bucket at backend service start, after GranaryFS overhead.
Each max-seq counts as one logical LIST at every layer it visits, even
though the client uses HTTP GET. CSV client_lists and backend_lists
report those calls separately. LIST costs backend_list_latency_s regardless
of pagination. Backend response_body_bytes and CSV backend_bytes count
GET payloads only. Listing traffic is excluded. The backend layer's
hits and coalesced counters describe work absorbed by the GranaryFS shield.
The nominal installed head-poll rate uses the surviving installed population
in outage runs, before applying arrival_fraction.

Transport results are conditional if connection or stream demand exceeds
the documented limits. The model opens a connection when each client arrives
and a site-cache connection on that site's first client arrival if caching is
enabled. Clients scheduled beyond the horizon open neither. Connections are
assigned by index modulo process count. Streams count from arrival at GranaryFS
through response delivery. The model applies the read-permit policy
independently of those transport limits.

Each site has its own site_cache_bytes capacity.
With `policy_per_hit`, a retained site hit or successful coalesced waiter
pays one policy round trip at release. The leader's authorization is
included in its upstream request. The optional per-process shield retains
exact successful data fills. It assumes sufficient retention entries,
bytes and memory budget for the working set. Requests exceeding
shield_max_extent, shield_max_fills or shield_max_waiters_per_fill
pass through to the origin. These three defaults follow the loopback
fixture. Its retention caps of 64 entries and 1 MiB are excluded.
Sharing follows the default unverified shield: any request with the same
key and wire extent shares a fill or a retained range. A shield built with
build_verified shares only exact frames in its authenticated release and
sends any other range, including an overfetched one, to the origin
(granary-store shield.rs `ShieldedStore::shielded_range`). For verified
shields the projection can therefore undercount origin traffic: eight
simultaneous identical reads with overfetch=2 make one backend GET here
and eight there.
The projection assumes ordinary owned delivery. A successful fill is
published when the origin returns. The leader, each coalesced waiter and
each retained hit hold their permits through independent copies at
site_bytes_per_s. Per-request GranaryFS overhead can overlap a wait for
publication. Only the remaining overhead adds to copy or fallback latency.
Copies do not contend for bandwidth.
Optional pinned delivery is outside this projection.

The synthetic mount uses a 320-byte v1 root for a five-byte volume
at sequence one with the current 58-byte chunker spec and one Ed25519
signature. Trace roots with status 200 must fit the v1 encoded size
bounds of 259 to 707 bytes. Contents and signatures are assumed valid.
The first_run workload shares one fetch window. Metadata and range
requests can overlap because traces lack batch identifiers.
Trace ranges use phase and index as identity. Missing status means 206.
Ranges replay 206, 404 and 500. A 404 with error_token unknown-target
fails at admission before any permit or backend work. A 404 with
not-found or no token models a store miss. Other 404 tokens are rejected.
Trace positions cannot link 429 or 503 attempts to retries. Live GranaryFS
refusals are expected to be empty. Replay accepts recorded error bodies
(at most 64 KiB), including for unknown-target, and counts those bytes
only downstream from GranaryFS. Store errors pay origin latency with zero payload.
Missing requested_bytes means a full range for 206 and the configured
range_bytes for errors. A request larger than a 206 body models a short read,
successful at the server but terminal at the fetcher. Only full successful
ranges incur overfetch. Non-range records default to 200. An explicit
empty 404 for read_hint, max_seq, get_root or get_meta models GranaryFS absence.
Origin traces without error_token are assumed to carry not-found for
these misses. Any other supplied token is refused. A missing hint can
fall through to discovery. An empty max-seq, required root or metadata
object during mount counts as terminal_failed. A metadata 404 also counts
as a failed store read. Nonempty metadata is assumed decodable. Empty
first_run metadata is a failed client read even with status 200. A root
miss followed by another root or max-seq denotes a probe or rediscovery.
In first_run the trace supplies the remaining workload after an empty read.
Short and failed ranges bypass site sharing. A shield waiter on either
kind of fill makes an independent origin read after the fill completes.

Backend service has no dispatch timeout, as for the in-memory store.
The S3 store's 30 s deadline and resulting 503s are outside this model.
The client seam deadline (45 s plus whole seconds at 64 KiB/s of
requested extent or operation cap, http_store.rs) is also omitted.
Both omissions warn when crossed. Modeled dispatch includes GranaryFS
overhead, shield waits, fallback reads and shield copies. It excludes
permit queueing and WAN delivery. A slow call can still succeed here.

`peak_response_bytes_in_flight` counts fleet-wide payloads from service completion
through simulated WAN delivery, including each copy sent to a waiter.
Server memory admission is outside the model. Owned bodies charge
capacity until drop. Pinned deliveries charge the shield once until
the last pin drops and use zero owned body budget.
"""

import argparse
from collections import OrderedDict, defaultdict, deque
import csv
from decimal import Decimal
import heapq
import io
import json
import math
import os
import random
import sys
import warnings

# PARALLEL-BY-DESIGN with fleet-loadgen.py so both scripts run standalone.
FETCH_WINDOW = 32  # granary-client/src/fetcher.rs FETCH_WINDOW
FETCH_INFLIGHT_BYTES = 64 * 1024**2  # granary-client/src/fetcher.rs FETCH_INFLIGHT_BYTES
GRAIN_UNPACKED_MAX = 8 * 1024**2  # granary-core/src/manifest/mod.rs GRAIN_UNPACKED_MAX
FRAME_COMP_MAX = 8_421_385  # granary-core/src/binfmt.rs FRAME_COMP_MAX
WINDOW_FLOOR = 4  # granary-client/src/fetcher.rs WINDOW_FLOOR
# The bounds of the random wait before each re-poll: granary-client/src/fetcher.rs retry_delay
UNAVAILABLE_RETRY_WAITS_S = ((0.25, 0.5), (1.0, 2.0))
DECLARED_MAX_EXTENT = 78_479_383  # granary-server/src/admission.rs DECLARED_MAX_EXTENT
MAX_CONNECTIONS = 8192  # granary-net/src/accept.rs MAX_CONNECTIONS

MAX_ACTIVE_CLIENTS = 100_000
MAX_WANTS = 2_100_000
MAX_TRACE_BYTES = 8 * 1024**2
NS_PER_S = 1_000_000_000
FRAME_HEADER_LEN = 9  # granary-core/src/binfmt.rs
ROOT_MAX_BYTES = 64 * 1024  # granary-core/src/root.rs ROOT_MAX_BYTES
# root.rs v1 has a 159..508 byte signed prefix, one count byte
# and one or two 99-byte Ed25519 slots. The seam keeps its 64 KiB cap.
ROOT_V1_MIN_BYTES = 259
ROOT_V1_MAX_BYTES = 707
SYNTHETIC_ROOT_BYTES = 320  # granary-core/src/root.rs, v1 layout
ERROR_BODY_MAX_BYTES = 64 * 1024
READ_PERMITS = 8
# Bin ranges, metadata and intent readbacks get 15/16 of the 1 GiB budget.
BULK_READ_BUDGET_BYTES = 1024**3 * 15 // 16  # granary-server/src/adapter.rs ReadBudget
PERMIT_WAIT_S = 5
PERMIT_WAIT_NS = PERMIT_WAIT_S * NS_PER_S
H2_MAX_CONCURRENT_STREAMS = 100  # granary-net/src/accept.rs H2_MAX_CONCURRENT_STREAMS
META_MAX_BYTES = 16 * 1024**2  # granary-store/src/bounds.rs META_MAX_BYTES
SEQ_KEY_DIGITS = 20  # granary-core/src/rootstore.rs SEQ_KEY_DIGITS
SEAM_TRANSFER_BYTES = {"meta": META_MAX_BYTES, "root": ROOT_MAX_BYTES,
                       "max_seq": 0, "hint": SEQ_KEY_DIGITS}
# Shipped bin ranges charge each piece while collecting it. Metadata sets
# the largest uncharged vector estimate per permit (see adapter.rs READ_PERMITS).
READ_VECTOR_TRANSIENT_PEAK_BYTES = 3 * META_MAX_BYTES
STORE_DISPATCH_DEADLINE_S = 30  # granary-server/src/config.rs STORE_DISPATCH_DEADLINE
# Order of events at one timestamp. Fill publication comes first so a
# same-instant arrival sees the retained range. Releases run before
# deadlines so a permit freed at a queued read's deadline can admit it.
FILL_PUBLICATION_EVENT = 0
ORDINARY_EVENT = 1
PERMIT_DEADLINE_EVENT = 2

# One discovery LIST and six GETs before the 197 file reads from #157.
# The four meta reads represent index, table, shard and sheaf.
MOUNT_OPS = ("max_seq", "root", "meta", "meta", "meta", "meta", "data")
TRACE_KINDS = {"read_hint": "hint", "max_seq": "max_seq", "get_root": "root",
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
    "shield_max_extent": DECLARED_MAX_EXTENT,
    "shield_max_fills": 64,
    "shield_max_waiters_per_fill": 64,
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
    # synthetic 7 + 197 mix (schema granary.nix-closure-trace/0).
    # Every active client replays the same sequence.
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
                            "cohort_overlap": 0.5, "site_cache": "retain"},
}

LAYERS = ("client", "site", "granary", "backend")


def validate_params(p):
    positive = {"sites", "granary_processes", "cohorts", "range_pool", "range_bytes",
                "meta_bytes", "head_poll_s", "backend_bytes_per_s", "wan_bytes_per_s",
                "site_bytes_per_s"}
    for key, value in p.items():
        if key == "seed" or not isinstance(value, (float, int)):
            continue
        if not math.isfinite(value) or value < 0 or (key in positive and value == 0):
            raise ValueError(f"invalid {key}: {value}")
        if (key.endswith("_fraction") or key == "cohort_overlap") and value > 1:
            raise ValueError(f"{key} must be in [0, 1]")
    if p["outage_sites"] > p["sites"]:
        raise ValueError("outage_sites exceeds sites")
    if p["overfetch"] < 1:
        raise ValueError("overfetch must be at least 1")
    if p["content"] not in ("common", "sparse"):
        raise ValueError("content must be common or sparse")
    if p["release"] not in ("sync", "uniform", "poisson"):
        raise ValueError("release must be sync, uniform or poisson")
    if p["site_cache"] not in ("none", "retain", "degraded"):
        raise ValueError(f"site_cache must be none, retain or degraded: {p['site_cache']}")
    if not p["trace"] and p["mount"] and p["meta_bytes"] > META_MAX_BYTES:
        raise ValueError("meta_bytes exceeds metadata limit")
    # Trace runs also report capacity for the nominal configured range.
    range_size(p["range_bytes"], p["overfetch"])


def range_size(requested, overfetch):
    if requested <= FRAME_HEADER_LEN:
        raise ValueError("range must exceed the compressed frame header")
    if requested > FRAME_COMP_MAX:
        raise ValueError("range exceeds fetcher frame limit")
    if overfetch == 1:
        return requested
    # Avoid dropping a byte on integral products such as 100000 * 1.15.
    scaled = requested * Decimal(str(overfetch))
    if not scaled.is_finite() or scaled >= DECLARED_MAX_EXTENT + 1:
        raise ValueError("range exceeds server extent limit")
    return int(scaled)


def nanoseconds(amount, per_second=1):
    """Round a nonnegative quantity divided by its rate to integer nanoseconds."""
    units, unit_scale = amount.as_integer_ratio()
    rate, rate_scale = per_second.as_integer_ratio()
    divisor = unit_scale * rate
    return (units * rate_scale * NS_PER_S + divisor // 2) // divisor


# PARALLEL-BY-DESIGN with fleet-loadgen.py so both scripts run standalone.
def decrease_fetch_window(window):
    return max(WINDOW_FLOOR, window // 2)


def grow_fetch_window(window):
    return min(FETCH_WINDOW, window + 1)


# PARALLEL-BY-DESIGN with fleet-loadgen.py so both scripts run standalone.
def percentile(values, q):
    """Return the nearest-rank sample value, or None for an empty sample."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(1, math.ceil(q / 100.0 * len(ordered))) - 1]


def percentile_summary(values):
    """Return p50, p95 and p99 in the sample's units, or None for each if empty."""
    return {f"p{q}": percentile(values, q) for q in (50, 95, 99)}


# PARALLEL-BY-DESIGN with fleet-loadgen.py so both scripts run standalone.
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


def time_percentiles(values):
    """Convert nearest-rank sample values from nanoseconds to seconds, preserving None."""
    return {key: None if value is None else value / NS_PER_S
            for key, value in percentile_summary(values).items()}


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
                 "attempt", "site_fill", "waiters", "enqueued", "dispatch_start", "useful")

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

    @property
    def granary_connection(self):
        if self.site_fill:
            return ("site", self.client.site)
        return ("client", self.client.cid)


class Client:
    __slots__ = ("cid", "site", "start", "wants", "pending_workload", "inflight",
                 "window", "done_at", "first_data_at", "errors", "outstanding",
                 "inflight_bytes")

    def __init__(self, cid, site, start, preamble, workload):
        self.cid = cid
        self.site = site
        self.start = start
        self.wants = preamble
        self.pending_workload = workload  # Becomes None when the preamble finishes.
        self.inflight = 0
        self.inflight_bytes = 0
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
        if not self.admit or size > self.capacity or key in self.retained:
            return
        self.retained[key] = size
        self.bytes += size
        while self.bytes > self.capacity and self.retained:
            _, old = self.retained.popitem(last=False)
            self.bytes -= old


class Process:
    """Permit queue and optional range sharing local to one server."""
    def __init__(self):
        self.busy = 0
        self.queue = deque()
        self.retained = set()
        self.fills = {}


class Fleet:
    """One seeded run. Internal timestamps and durations use nanoseconds."""

    def __init__(self, params):
        self.p = dict(DEFAULTS)
        unknown = set(params) - set(DEFAULTS)
        if unknown:
            raise ValueError(f"unknown parameters: {sorted(unknown)}")
        self.p.update(params)
        validate_params(self.p)
        self.horizon_ns = nanoseconds(self.p["horizon_s"])
        self.cohort_offset_ns = nanoseconds(self.p["cohort_offset_s"])
        self.wan_half_rtt_ns = nanoseconds(self.p["wan_rtt_s"], 2)
        self.site_half_rtt_ns = nanoseconds(self.p["site_rtt_s"], 2)
        self.policy_rtt_ns = nanoseconds(self.p["policy_rtt_s"])
        self.granary_overhead_ns = nanoseconds(self.p["granary_overhead_s"])
        self.backend_latency_ns = nanoseconds(self.p["backend_latency_s"])
        self.backend_list_latency_ns = nanoseconds(self.p["backend_list_latency_s"])
        self.requested_bytes = {}
        self.failed_reads = set()
        self.refused_ranges = set()
        self.rng = random.Random(self.p["seed"])
        self.retry_rng = random.Random(f"retries:{self.p['seed']}")
        self.events = []
        self.seq = 0
        self.now = 0
        self.counters = {layer: new_counters() for layer in LAYERS}
        self.processes = defaultdict(Process)
        self.busy = 0
        self.queued = 0
        self.permit_offers = 0
        self.permit_admissions = 0
        self.permit_waits = []
        self.peak_queue = 0
        self.peak_permits_busy = 0
        self.resp_bytes_inflight = 0
        self.resp_bytes_by_process = defaultdict(int)
        self.response_starts = set()
        self.body_budget_warned = False
        self.peak_resp_bytes = 0
        self.streams_at_granary = 0
        self.peak_streams_at_granary = 0
        self.streams_by_connection = {}
        self.peak_streams_per_connection = 0
        self.granary_conns = set()
        self.connections_per_process = defaultdict(int)
        self.seam_deadlines = {}
        self.permit_completions_per_second = {}
        self.backend_starts_per_second = {}
        mode = self.p["site_cache"]
        self.sites = None
        if mode != "none":
            capacity = self.p["site_cache_bytes"]
            self.sites = defaultdict(lambda: SiteCache(capacity, mode == "retain"))
        self.clients = []

    # -- event plumbing -------------------------------------------------
    def at(self, when, fn, *args, rank=ORDINARY_EVENT):
        self.seq += 1
        heapq.heappush(self.events, (when, rank, self.seq, fn, args))

    def bump(self, table):
        second = self.now // NS_PER_S
        table[second] = table.get(second, 0) + 1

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
        return [("s", self.rng.randrange(p["range_pool"])) for _ in range(n)]

    def start_time(self, cohort):
        p = self.p
        window = p["release_window_s"]
        if p["release"] == "sync":
            window = min(1.0, window)
        return cohort * self.cohort_offset_ns + nanoseconds(self.rng.uniform(0.0, window))

    def load_trace(self):
        """Keep recorded operations, sizes and order within each phase."""
        try:
            with open(self.p["trace"], "rb") as handle:
                raw = handle.read(MAX_TRACE_BYTES + 1)
            if len(raw) > MAX_TRACE_BYTES:
                raise ValueError("trace exceeds input byte budget")
            trace = json.loads(raw.decode("utf-8"))
        except (OSError, RecursionError) as exc:
            raise ValueError(f"cannot read trace: {exc}") from exc
        if not isinstance(trace, dict) or not isinstance(trace.get("origin_requests"), dict):
            raise ValueError("trace requires origin_requests")
        requests = trace["origin_requests"]
        phases = []
        for phase in ("mount_preamble", "first_run"):
            if not isinstance(requests.get(phase), list):
                raise ValueError(f"trace requires a list for {phase}")
            wants = []
            for index, record in enumerate(requests[phase]):
                if not isinstance(record, dict):
                    raise ValueError(f"expected a trace record at {phase}[{index}]")
                op = record.get("op")
                if not isinstance(op, str) or op not in TRACE_KINDS:
                    raise ValueError(f"trace op not modelled: {op}")
                key = (phase, index)
                size = record.get("bytes")
                status = record.get("status", 206 if op == "get_bin_range" else 200)
                if type(size) is not int or size < 0:
                    raise ValueError("invalid trace body length")
                if type(status) is not int or not 100 <= status <= 599:
                    raise ValueError(f"invalid {op} status")
                if op == "get_bin_range":
                    if status in (429, 503):
                        raise ValueError(f"cannot replay {status} without retry identity")
                    if status not in (206, 404, 500):
                        raise ValueError(f"unsupported {op} status: {status}")
                    default = size if status == 206 else self.p["range_bytes"]
                    requested = record.get("requested_bytes", default)
                    if type(requested) is not int or requested <= 0:
                        raise ValueError("invalid trace requested_bytes")
                    if status != 206:
                        range_size(requested, 1)
                        if size > ERROR_BODY_MAX_BYTES:
                            raise ValueError("oversized range error body")
                        if status == 404:
                            token = record.get("error_token", "not-found")
                            if token == "unknown-target":
                                self.refused_ranges.add(key)
                            elif token != "not-found":
                                raise ValueError("unsupported range 404 error_token")
                        self.failed_reads.add(key)
                    elif not 0 < size <= requested:
                        raise ValueError("invalid trace range length")
                    else:
                        range_size(requested, self.p["overfetch"] if size == requested else 1)
                    self.requested_bytes[key] = requested
                elif status == 404:
                    if size or record.get("error_token", "not-found") != "not-found":
                        raise ValueError(f"invalid {op} absence response")
                    if op == "get_meta":
                        self.failed_reads.add(key)
                elif status != 200:
                    raise ValueError(f"unsupported {op} status: {status}")
                elif op in ("max_seq", "read_hint") and size != SEQ_KEY_DIGITS:
                    raise ValueError(f"{op} requires exactly {SEQ_KEY_DIGITS} bytes")
                elif op == "get_root" and not ROOT_V1_MIN_BYTES <= size <= ROOT_V1_MAX_BYTES:
                    raise ValueError("invalid v1 get_root trace length")
                elif op == "get_meta" and size > META_MAX_BYTES:
                    raise ValueError(f"oversized {op} trace response")
                wants.append((key, False, size, TRACE_KINDS[op]))
            phases.append(wants)
        return phases

    def build_clients(self):
        p = self.p
        if p["trace"]:
            preamble, trace_wants = self.load_trace()
            workload_size = len(trace_wants)
        else:
            sizes = {"meta": p["meta_bytes"], "root": SYNTHETIC_ROOT_BYTES,
                     "data": p["range_bytes"], "max_seq": SEQ_KEY_DIGITS}
            preamble = [((kind, index), False, sizes[kind], kind)
                        for index, kind in enumerate(MOUNT_OPS)]
            workload_size = p["data_reads_per_client"]
        if not p["mount"]:
            preamble = []
        elif p["trace"] and any(kind in ("meta", "data") for _, _, _, kind in preamble):
            warnings.warn("trace projection excludes the cumulative 256 MiB mount metadata budget")
        installed = p["installed_clients"]
        sites = p["sites"]
        if p["outage_sites"]:
            per_site, remainder = divmod(installed, sites)
            sites = p["outage_sites"]
            installed = per_site * sites + min(remainder, sites)
        active = round(installed * p["arrival_fraction"])
        if active > MAX_ACTIVE_CLIENTS or active * (len(preamble) + workload_size) > MAX_WANTS:
            raise ValueError(f"run exceeds budget of {MAX_ACTIVE_CLIENTS} clients or {MAX_WANTS} wants")
        # Cycle through every wave. Rotate after a full joint cycle so
        # common factors don't permanently bind sites to subsets of waves.
        cycle = math.lcm(sites, p["cohorts"])
        rotations = math.gcd(sites, p["cohorts"])
        for cid in range(active):
            site = cid % sites
            cohort = (cid + (cid // cycle) % rotations) % p["cohorts"]
            wants = trace_wants if p["trace"] else self.synthetic_wants(cohort)
            client = Client(cid, site, self.start_time(cohort), deque(preamble), deque(wants))
            self.clients.append(client)
            self.at(client.start, self.client_start, client)
        return installed

    def synthetic_wants(self, cohort):
        p = self.p
        keys = self.range_keys(cohort)
        changed = round(len(keys) * p["change_fraction"])
        wants = []
        seen = set()
        for index, key in enumerate(keys):
            local = self.rng.random() < p["client_warm_fraction"] and index >= changed
            if p["change_fraction"] < 1.0 and index < changed:
                key = ("new",) + key
            if p["content"] == "sparse":
                if key in seen:
                    continue
                seen.add(key)
            wants.append((key, local, p["range_bytes"], "data"))
        return wants

    # -- client ---------------------------------------------------------
    def client_start(self, client):
        self.granary_conn_open(client)
        self.pump(client)

    def granary_conn_open(self, client):
        # Head, discovery and root reads stay authoritative and go to
        # GranaryFS directly, so each arriving client opens a connection there.
        # A cached site's first client also opens the site's fill connection.
        keys = [("client", client.cid)]
        if self.sites is not None:
            keys.append(("site", client.site))
        for key in keys:
            if key not in self.granary_conns:
                self.granary_conns.add(key)
                self.connections_per_process[self.process_index(key)] += 1

    def process_index(self, connection):
        kind, index = connection
        if kind == "site":
            index += len(self.clients)
        return index % self.p["granary_processes"]

    def admission_bytes(self, op):
        if op.kind == "data":
            return min(self.requested_bytes.get(op.key, op.useful), GRAIN_UNPACKED_MAX)
        return META_MAX_BYTES if op.kind == "meta" else op.useful

    def pump(self, client):
        if client.pending_workload is not None and client.errors:
            client.done_at = self.now
            return
        if client.outstanding == 0 and client.pending_workload is not None:
            client.wants = client.pending_workload
            client.pending_workload = None
            client.outstanding = len(client.wants)
        window = 1 if client.pending_workload is not None else client.window
        while client.wants and client.inflight < window:
            key, local, useful, kind = client.wants[0]
            permit = kind in ("meta", "data")
            if not permit and client.inflight:
                break
            backend = "LIST" if kind == "max_seq" else "GET"
            op = Op(client, kind, permit, backend, key, useful, useful)
            if kind == "data" and self.exact_success(op):
                op.size = range_size(useful, self.p["overfetch"])
            charge = self.admission_bytes(op)
            # Defensive against a future profile change that would stall
            # the FIFO even when empty. Today's valid wants always fit alone.
            if charge > FETCH_INFLIGHT_BYTES:
                raise ValueError("want exceeds fetch byte budget")
            if client.inflight_bytes + charge > FETCH_INFLIGHT_BYTES:
                break
            client.wants.popleft()
            if local:
                self.counters["client"]["hits"] += 1
                self.want_done(client, kind)
                continue
            client.inflight_bytes += charge
            client.inflight += 1
            self.client_send(op)
            if not permit:
                break
        if client.outstanding == 0:
            client.done_at = self.now

    def wire_extent(self, op):
        return op.size if self.exact_success(op) else self.requested_bytes[op.key]

    def client_send(self, op):
        # http_store.rs scales each attempt separately, excluding retry sleep.
        if op.kind == "data":
            transfer = self.wire_extent(op)
        else:
            transfer = SEAM_TRANSFER_BYTES[op.kind]
        self.seam_deadlines[op] = self.now + (45 + transfer // 65_536) * NS_PER_S
        self.count_kind(self.counters["client"], op)
        if self.sites is not None and op.kind in ("meta", "data"):
            self.at(self.now + self.site_half_rtt_ns, self.site_arrive, op)
        else:
            self.at(self.now + self.wan_half_rtt_ns, self.granary_arrive, op)

    def count_kind(self, table, op):
        table["retries"] += op.attempt > 0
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

    def count_body(self, table, op, *, at_client=False, at_origin=False):
        table["response_body_bytes"] += self.origin_size(op) if at_origin else op.size
        if op.key in self.failed_reads or (at_client and not self.exact_success(op)):
            table["failed"] += 1
        else:
            table["useful_bytes"] += op.useful

    def exact_success(self, op):
        """Only complete, successful fills satisfy the fetcher or allow sharing."""
        return (op.key not in self.failed_reads
                and self.requested_bytes.get(op.key, op.useful) == op.useful)

    @staticmethod
    def empty_read_stops_mount(op):
        # An empty discovery result can leave the mount without a head.
        if op.client.pending_workload is None or op.size:
            return False
        if op.kind == "root":
            # Another root or LIST signals a probe or rediscovery.
            remaining = op.client.wants
            return not remaining or remaining[0][3] not in ("root", "max_seq")
        return op.kind == "max_seq"

    @staticmethod
    def warn_seam_deadline():
        warnings.warn("client size-scaled seam deadline excluded from this projection")

    def client_response(self, op, ok):
        if self.now >= self.seam_deadlines.pop(op):
            self.warn_seam_deadline()
        client = op.client
        c = self.counters["client"]
        empty_meta = op.kind == "meta" and not op.size
        if ok:
            self.count_body(c, op, at_client=True)
            if empty_meta and client.pending_workload is None and op.key not in self.failed_reads:
                c["failed"] += 1
        else:
            c["shed_503"] += 1
            # A want's FIRST shed halves the window; its last surfaces
            # with neither a halving nor growth (fetcher.rs module doc).
            if op.attempt == 0:
                client.window = decrease_fetch_window(client.window)
            if op.attempt < len(UNAVAILABLE_RETRY_WAITS_S):
                wait = self.retry_rng.uniform(*UNAVAILABLE_RETRY_WAITS_S[op.attempt])
                op.attempt += 1
                self.at(self.now + nanoseconds(wait), self.client_send, op)
                return
            c["failed"] += 1
        client.inflight -= 1
        client.inflight_bytes -= self.admission_bytes(op)
        if ok and op.permit:
            client.window = grow_fetch_window(client.window)
        if ok and self.exact_success(op) and not (empty_meta or self.empty_read_stops_mount(op)):
            self.want_done(client, op.kind)
        else:
            client.errors += 1
            client.outstanding -= 1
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
        key = op.key
        if key in site.retained:
            site.retained.move_to_end(key)
            s["hits"] += 1
            self.site_reply(op, True, shared=True)
            return
        fill = site.inflight.get(key)
        if fill is not None:
            s["coalesced"] += 1
            fill.waiters.append(op)
            return
        fill = Op(op.client, op.kind, op.permit, op.backend, key, op.size, op.useful)
        fill.attempt = op.attempt
        fill.site_fill = True
        fill.waiters = [op]
        if self.exact_success(fill):
            site.inflight[key] = fill
        self.at(self.now + self.wan_half_rtt_ns, self.granary_arrive, fill)

    def site_fill_done(self, fill, ok):
        site = self.sites[fill.client.site]
        site.inflight.pop(fill.key, None)
        if ok and self.exact_success(fill):
            site.insert(fill.key, fill.size)
        for index, waiter in enumerate(fill.waiters):
            self.site_reply(waiter, ok, shared=index > 0)

    def site_reply(self, op, ok, shared):
        s = self.counters["site"]
        if ok and shared and self.p["policy_per_hit"]:
            s["policy_calls"] += 1
            self.at(self.now + self.policy_rtt_ns, self.site_reply, op, ok, False)
            return
        delay = self.site_half_rtt_ns
        if ok:
            delay += nanoseconds(op.size, self.p["site_bytes_per_s"])
            self.count_body(s, op)
        else:
            s["shed_503"] += 1
        self.at(self.now + delay, self.client_response, op, ok)

    # -- GranaryFS --------------------------------------------------------
    def granary_arrive(self, op):
        self.count_kind(self.counters["granary"], op)
        self.streams_at_granary += 1
        self.peak_streams_at_granary = max(self.peak_streams_at_granary,
                                           self.streams_at_granary)
        connection = op.granary_connection
        streams = self.streams_by_connection.get(connection, 0) + 1
        self.streams_by_connection[connection] = streams
        self.peak_streams_per_connection = max(self.peak_streams_per_connection, streams)
        if op.key in self.refused_ranges:
            # Target grammar is checked before the read permit queue.
            self.granary_served(op, None)
            return
        if not op.permit:
            op.dispatch_start = self.now
            self.start_backend(op)
            return
        self.permit_offers += 1
        process = self.processes[self.process_index(connection)]
        op.enqueued = self.now
        if process.busy < READ_PERMITS:
            self.admit_permit_read(process, op)
            return
        process.queue.append(op)
        self.queued += 1
        if len(process.queue) == 1:
            self.arm_deadline(process)

    def arm_deadline(self, process):
        if process.queue:
            head = process.queue[0]
            self.at(head.enqueued + PERMIT_WAIT_NS, self.deadline_fire, process, head,
                    rank=PERMIT_DEADLINE_EVENT)

    def deadline_fire(self, process, head):
        if not process.queue or process.queue[0] is not head:
            return
        while process.queue and process.queue[0].enqueued + PERMIT_WAIT_NS <= self.now:
            op = process.queue.popleft()
            self.queued -= 1
            self.counters["granary"]["shed_503"] += 1
            self.permit_waits.append(PERMIT_WAIT_NS)
            self.at(self.now + self.wan_half_rtt_ns, self.deliver, op, False)
        self.arm_deadline(process)

    def admit_permit_read(self, process, op):
        process.busy += 1
        self.busy += 1
        self.permit_admissions += 1
        self.permit_waits.append(self.now - op.enqueued)
        op.dispatch_start = self.now
        if not self.p["shield"] or op.kind != "data":
            self.start_backend(op, process)
            return
        extent = self.wire_extent(op)
        key = (op.key, extent)
        if extent > self.p["shield_max_extent"]:
            self.start_backend(op, process)
        elif key in process.retained:
            self.counters["backend"]["hits"] += 1
            self.shield_copy(op, process)
        elif key in process.fills:
            waiters = process.fills[key]
            if len(waiters) >= self.p["shield_max_waiters_per_fill"]:
                self.start_backend(op, process)
            else:
                waiters.append(op)
        elif len(process.fills) >= self.p["shield_max_fills"]:
            self.start_backend(op, process)
        else:
            process.fills[key] = []
            self.start_backend(op, process, key)

    def dispatch_times(self, op, delay):
        # Waiting for a shield fill can cover some or all of this request's
        # overhead, whether the waiter copies the result or falls back.
        start = max(self.now, op.dispatch_start + self.granary_overhead_ns)
        end = start + delay
        deadline = op.dispatch_start + STORE_DISPATCH_DEADLINE_S * NS_PER_S
        if self.now < deadline <= min(end, self.horizon_ns):
            warnings.warn(f"S3 dispatch deadline ({STORE_DISPATCH_DEADLINE_S} s) "
                          "excluded from this projection")
        return start, end

    def shield_copy(self, op, process):
        _, end = self.dispatch_times(op, nanoseconds(op.size, self.p["site_bytes_per_s"]))
        self.at(end, self.granary_served, op, process)

    def origin_size(self, op):
        return 0 if op.key in self.failed_reads else op.size

    def start_backend(self, op, process=None, fill_key=None):
        p = self.p
        if op.backend == "LIST":
            delay = self.backend_list_latency_ns
        else:
            delay = self.backend_latency_ns + nanoseconds(self.origin_size(op), p["backend_bytes_per_s"])
        start, end = self.dispatch_times(op, delay)
        if start == self.now:
            self.backend_started(op)
        else:
            self.at(start, self.backend_started, op)
        rank = ORDINARY_EVENT if fill_key is None else FILL_PUBLICATION_EVENT
        self.at(end, self.backend_done, op, process, fill_key, rank=rank)

    def backend_started(self, op):
        self.count_kind(self.counters["backend"], op)
        self.bump(self.backend_starts_per_second)

    def backend_done(self, op, process, fill_key):
        b = self.counters["backend"]
        if op.backend != "LIST":
            self.count_body(b, op, at_origin=True)
        if fill_key is not None:
            waiters = process.fills.pop(fill_key)
            if self.exact_success(op):
                process.retained.add(fill_key)
                b["coalesced"] += len(waiters)
                # The fill already paid dispatch overhead. Publish before copying.
                for waiter in waiters:
                    self.shield_copy(waiter, process)
                self.shield_copy(op, process)
                return
            # A short or failed response belongs to the leader alone.
            for waiter in waiters:
                self.start_backend(waiter, process)
        self.granary_served(op, process)

    def granary_served(self, op, process):
        if process is not None:
            process.busy -= 1
            self.busy -= 1
            self.bump(self.permit_completions_per_second)
            if process.queue:
                self.queued -= 1
                self.admit_permit_read(process, process.queue.popleft())
                self.arm_deadline(process)
        g = self.counters["granary"]
        self.count_body(g, op)
        self.resp_bytes_inflight += op.size
        index = self.process_index(op.granary_connection)
        self.resp_bytes_by_process[index] += op.size
        if op.size:
            self.response_starts.add(index)
        delay = self.wan_half_rtt_ns + nanoseconds(op.size, self.p["wan_bytes_per_s"])
        self.at(self.now + delay, self.granary_delivered, op, index)

    def granary_delivered(self, op, index):
        self.resp_bytes_inflight -= op.size
        self.resp_bytes_by_process[index] -= op.size
        self.deliver(op, True)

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
    def sample_instant_peaks(self):
        # Every event at this timestamp has run, so a read queued by an
        # arrival and admitted by a same-instant release is not counted.
        self.peak_queue = max(self.peak_queue, self.queued)
        self.peak_permits_busy = max(self.peak_permits_busy, self.busy)
        if self.response_starts:
            self.sample_response_bytes()

    def sample_response_bytes(self):
        # Only processes that started a response could exceed their previous
        # usage. Sample after same-time deliveries have released their bytes.
        self.peak_resp_bytes = max(self.peak_resp_bytes, self.resp_bytes_inflight)
        if not self.body_budget_warned and any(
            self.resp_bytes_by_process[index] > BULK_READ_BUDGET_BYTES
            for index in self.response_starts
        ):
            warnings.warn("projected payloads in flight exceed 15/16 of the 1 GiB owned body "
                          "budget on one process, so the projection may undercount 503 sheds")
            self.body_budget_warned = True
        self.response_starts.clear()

    def run(self):
        installed = self.build_clients()
        if self.p["shield"]:
            warnings.warn("shield projection assumes sufficient retention and memory, "
                          "ignoring the loopback limits of 64 entries and 1 MiB")
        horizon = self.horizon_ns
        events = 0
        while self.events:
            when, _, _, fn, args = heapq.heappop(self.events)
            if when > horizon:
                break
            self.now = when
            fn(*args)
            events += 1
            if not self.events or self.events[0][0] != when:
                self.sample_instant_peaks()
        if any(deadline <= horizon for deadline in self.seam_deadlines.values()):
            self.warn_seam_deadline()
        return self.result(events, installed)

    def result(self, events, installed):
        p = self.p
        successful = [c for c in self.clients if c.done_at is not None and not c.errors]
        done = [c.done_at - c.start for c in successful]
        first = [c.first_data_at - c.start for c in successful if c.first_data_at is not None]
        pending = sum(c.done_at is None for c in self.clients)
        failed = len(self.clients) - len(successful) - pending
        capacity = READ_PERMITS * p["granary_processes"]
        service = (p["granary_overhead_s"] + p["backend_latency_s"]
                   + range_size(p["range_bytes"], p["overfetch"]) / p["backend_bytes_per_s"])
        granary = self.counters["granary"]
        offered = self.permit_offers
        if not math.isfinite(service) or service <= 0:
            raise ValueError("invalid nominal service time")
        rate = capacity / service
        drain = offered * service / capacity
        polls = installed / p["head_poll_s"]
        if not all(map(math.isfinite, (rate, drain, polls))):
            raise ValueError("non-finite nominal projection")
        conns_per_process = max(self.connections_per_process.values(), default=0)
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
                "completion_s": time_percentiles(done),
                "first_data_s": time_percentiles(first),
            },
            "layers": self.counters,
            "granary": {
                "read_permits": capacity,
                "nominal_permit_capacity_reads_per_s": rate,
                "peak_completed_permit_reads_per_s": max(
                    self.permit_completions_per_second.values(), default=0),
                "peak_permit_queue": self.peak_queue,
                "peak_permits_busy": self.peak_permits_busy,
                "permit_wait_s": time_percentiles(self.permit_waits),
                "permit_reads_offered": offered,
                "permit_reads_admitted": self.permit_admissions,
                "permit_reads_completed": sum(self.permit_completions_per_second.values()),
                "permit_reads_queued_at_horizon": self.queued,
                "permit_reads_in_service_at_horizon": self.busy,
                "permit_reads_shed": granary["shed_503"],
                "nominal_offered_permit_drain_s": drain,
                "peak_concurrent_streams": self.peak_streams_at_granary,
                "peak_streams_per_connection": self.peak_streams_per_connection,
                "h2_stream_limit_per_connection": H2_MAX_CONCURRENT_STREAMS,
                "streams_over_limit": streams_over_limit,
                "peak_connections_per_process": conns_per_process,
                "connection_limit_per_process": MAX_CONNECTIONS,
                "connections_over_limit": connections_over_limit,
                "peak_response_bytes_in_flight": self.peak_resp_bytes,
                "permitted_transient_ceiling_bytes": capacity * READ_VECTOR_TRANSIENT_PEAK_BYTES,
                "nominal_head_polls_per_s_installed": polls,
            },
            "backend": {
                "accounting": "GET payload bytes, logical LIST operations",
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
    gets = ("head_checks", "root_reads", "meta_gets", "data_gets")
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
        "client_gets": sum(layers["client"][k] for k in gets),
        "client_lists": layers["client"]["discovery_lists"],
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
        "backend_gets": sum(layers["backend"][k] for k in gets),
        "backend_lists": layers["backend"]["discovery_lists"],
        "backend_bytes": layers["backend"]["response_body_bytes"],
        "backend_peak_started_requests_per_s": result["backend"]["peak_started_requests_per_s"],
        "backend_accounting": result["backend"]["accounting"],
    }


def rounded(value):
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, dict):
        return {k: v if k == "params" else rounded(v) for k, v in value.items()}
    return value


def run_projection(base, overrides):
    params = dict(base)
    params.update(overrides)
    return rounded(Fleet(params).run())


def run_named(name, overrides):
    return run_projection(SCENARIOS.get(name, {}), overrides)


def sweep_rows(overrides):
    """Synchronized release across arrival fractions, three hypotheses."""
    conflicts = {"arrival_fraction", "release", "site_cache"}.intersection(overrides)
    if conflicts:
        raise ValueError(f"cannot override sweep parameters: {sorted(conflicts)}")
    rows = []
    hypotheses = (
        ("direct", "none"),
        ("site-retain", "retain"),
        ("site-degraded", "degraded"),
    )
    for fraction in (0.01, 0.05, 0.10, 0.25, 0.50, 1.0):
        for label, cache in hypotheses:
            params = {"release": "sync", "arrival_fraction": fraction, "site_cache": cache}
            result = run_projection(params, overrides)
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
            raise ValueError(f"bad --set {pair!r}; known: {sorted(DEFAULTS)}")
        kind = type(DEFAULTS[key])
        if kind is bool:
            if raw.lower() not in ("1", "true", "yes", "0", "false", "no"):
                raise ValueError(f"invalid boolean for {key}: {raw}")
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
                        help="distinct named scenarios (repeatable). 'all' runs every one")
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
    names = []
    for name in args.scenario:
        names.extend(SCENARIOS if name == "all" else [name])
    for name in names:
        if name not in SCENARIOS:
            parser.error(f"unknown scenario {name!r}")
    if len(set(names)) != len(names):
        parser.error("duplicate scenario selection")
    if args.json and args.csv and same_file(args.json, args.csv):
        parser.error("argument --csv: names the same file as --json")
    try:
        overrides = parse_overrides(args.set)
        rows = [(name, run_named(name, overrides)) for name in names]
        if args.sweep:
            rows.extend(sweep_rows(overrides))
    except (ValueError, OverflowError) as exc:
        parser.error(str(exc))
    if not rows:
        parser.error("give --scenario, --sweep or --list")
    status = 0
    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump({name: result for name, result in rows}, handle, indent=1,
                          sort_keys=True, allow_nan=False)
                handle.write("\n")
        except OSError as exc:
            print(f"fleet-model: cannot write --json {args.json!r}: {exc}", file=sys.stderr)
            status = 1
    buffer = io.StringIO()
    write_csv(rows, buffer)
    if args.csv:
        try:
            with open(args.csv, "w", encoding="utf-8") as handle:
                handle.write(buffer.getvalue())
        except OSError as exc:
            print(f"fleet-model: cannot write --csv {args.csv!r}: {exc}", file=sys.stderr)
            status = 1
    sys.stdout.write(buffer.getvalue())
    return status


if __name__ == "__main__":
    sys.exit(main())
