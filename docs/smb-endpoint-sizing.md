<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sizing a read-only SMB endpoint

**Status** · Draft sizing note for issue #225. Every figure below is an
estimate unless it quotes a constant. No benchmark was run for this note.
Line numbers refer to main at `1ab45bc9`. Rows that cite items by name refer to
the current tree.

This note estimates what a read-only SMB endpoint would need to serve one
verified, signed snapshot through the GranaryFS read path. It covers
connections, open handles, metadata, reads, memory and cache per client.
It describes current limits and proposes how to measure request rates (M3).

It does not compare reusable SMB servers, choose a route or estimate
implementation time. Those need the survey and probe that #225 asks for.

## The read path an endpoint would reuse

A read-only mount serves the publication it selects at startup until
unmount (`docs/operating-a-mount.md:897-900`). This note assumes the
`--root-key` mode that verifies the publisher's signature
(`crates/granary-client/src/mount.rs:40-61`).

The snapshot preamble loads and checks metadata at startup. The directory
tree stays in memory. The mount fetches chunks of file data (grains) on
demand. The binmap locates each ID by bin and byte range. Each shard
holds the mappings for one hash prefix (`crates/granary-core/src/binmap.rs:6-18`).

| Bound | Value | Where |
| --- | --- | --- |
| Read workers | 4 FUSE request workers and 8 download workers per ordinary read-only Linux CLI mount. Writable mounts and touching-range benchmark mounts use 1 FUSE worker and no download pool. | `read_only_session_config`, `writable_session_config`, `ReadPool::new`, `READ_DOWNLOAD_WORKERS` |
| Grain fetch interface | `Snapshot::read_at` calls synchronous `GrainFetch::grain` through `&mut self`. Each pooled pass uses its own `ReadFetch`, which calls shared `ReadContent::fetch_grain` through `&self`. | `Snapshot::read_at`, `ReadFetch::grain`, `ReadContent::fetch_grain` |
| FUSE adapter lock | One gate protects adapter state, including inodes, handles and the backend slot. The pool has a separate queue lock, and the session shares a separate content cache mutex with the pool. | `GranaryFs::resolve_open_file`, `ReadQueue::line`, `MountSession::clone_read_content` |
| Lock duration | `dispatch_read` pins the open file under the adapter gate and releases it before the pool probes local content or queues the miss. The content cache lock covers local cache operations and download bookkeeping. Network waits and verification of downloaded grains run outside it. The touching-range benchmark and writable snapshot fallback keep the adapter gate through `read_at` in `read_bytes`. Writable object reads use `read_handle_bytes`. | `GranaryFs::dispatch_read`, `GranaryFs::resolve_open_file`, `ReadQueue::read`, `ReadContent::fetch_grain` (client `Content`), `GranaryFs::read_bytes`, `MountSession::content` |
| Fetch order | One grain at a time per read by default. The touching-range experiment can fetch two grains in one request if their compressed ranges meet in the same bin and fit the pair limits. | `Snapshot::read_at`, `TouchingPair::new`, `Fetcher::fetch_touching` |
| Session runtime | One current-thread Tokio runtime per session | `open_with_cache` in `crates/granary-client/src/mount.rs` |
| Largest read | 16 MiB. Larger requests fail. | `READ_MAX_BYTES`, `Snapshot::read_at` |
| Grains per read | 4,096 | `READ_MAX_GRAINS` |
| Grain size (chunker) | 128 KiB minimum setting, 256 KiB target average, 2 MiB maximum. Smaller files can yield smaller grains. | `crates/granary-core/src/thresh.rs:22-29`, `crates/granary-core/src/thresh.rs:110-116` |
| Grain size (v1 format) | 8 MiB ceiling | `crates/granary-core/src/manifest/mod.rs:51` |
| Name length | 255 bytes | `crates/granary-core/src/manifest/name.rs:9` |
| Directory node fan-out | 256 entries per leaf, 256 children per interior node | `crates/granary-core/src/manifest/mod.rs:34-36` |
| Grain references per file | Up to 128 fit in the directory entry. Longer lists need separate structure nodes. | `crates/granary-core/src/manifest/mod.rs:37-42` |
| Resident structure | All reachable directory nodes for the life of the mount | `crates/granary-client/src/resolve.rs:1933-1960`, `crates/granary-client/src/mount.rs:2024-2040`, `crates/granary-vfs/src/snapshot.rs:34-37` |
| Snapshot preamble | 256 MiB total, including metadata bytes, 128 bytes per binmap entry and 512 per retained structure node | `crates/granary-client/src/resolve/budget.rs:40-55`, `crates/granary-client/src/resolve/budget.rs:151-161` |
| Open handles | No configured cap on concurrent opens. The `u64` counter never reuses numbers and refuses opens on exhaustion. | `crates/granary-vfs/src/handle.rs:37-40`, `crates/granary-vfs/src/handle.rs:64-71` |
| Resident inodes | No configured count cap. `FORGET` can reclaim non-root inodes with no lookups or open handles left. | `crates/granary-vfs/src/inode.rs:20-33`, `crates/granary-vfs/src/inode.rs:278-293` |
| Disk cache quota | 10 GiB default, least recently used eviction | `crates/granary-cli/src/main.rs:819`, `crates/granary-cli/src/attach.rs:3002`, `crates/granary-client/src/cache.rs:1059-1065` |
| Free-space reserve | Larger of 1 GiB and 5% of capacity. Use 5% alone at 1 GiB or less. | `crates/granary-client/src/cache.rs:82-86`, `crates/granary-client/src/cache/space.rs:147-154` |
| Cache writer | One writer lock per cache directory | `crates/granary-client/src/cache.rs:2064-2073` |
| Verified grains kept in RAM | Read-only mounts can keep up to 8 grains totalling at most 4 MiB after the free-space check refuses a disk insert | `crates/granary-client/src/mount/ram.rs:9-10`, `crates/granary-client/src/mount/ram.rs:60-74` |
| Connect timeout | 10 s | `crates/granary-client/src/http_store.rs:200` |
| Bin read deadline | 45 s plus one second per whole 64 KiB of compressed data requested | `crates/granary-client/src/http_store.rs:266`, `crates/granary-client/src/http_store.rs:289-291`, `crates/granary-client/src/http_store.rs:328`, `crates/granary-client/src/http_store.rs:1733-1744` |
| Transport retry | At most one within the same deadline | `crates/granary-client/src/http_store.rs:956-967` |
| Single-grain re-poll after HTTP `429` or `503` | At most two new calls, after a random 0.25 to 0.5 s and then 1 to 2 s, each with its own deadline | `unmapped` in `crates/granary-client/src/http_store.rs`; `UNAVAILABLE_RETRIES`, `retry_delay` and `observe_response` in `crates/granary-client/src/fetcher.rs` |
| Client connection pool | One idle connection per host, HTTP/2 or HTTP/1.1 | `crates/granary-client/src/http_store.rs:785-790`, `crates/granary-client/src/http_store.rs:858-866` |
| Server read permits | 8 shared by bin range reads, metadata reads and the enrollment lookup of writers checking their registered intent | `READ_PERMITS` in `crates/granary-server/src/adapter.rs` |
| Server read body budget | 1 GiB, of which bin ranges, metadata and intent readbacks may use 15/16 | `READ_BODY_BUDGET_BYTES` and `ReadBudget` in `crates/granary-server/src/adapter.rs` |
| Server connections | 8,192 slots by default. The five-minute lifetime starts after TLS. Graceful rotation starts 75 s before expiry. | `crates/granary-net/src/accept.rs:53`, `crates/granary-net/src/accept.rs:130-134`, `crates/granary-net/src/accept.rs:420-425`, `crates/granary-net/src/accept.rs:683-726` |
| HTTP/2 streams per connection | 100 | `crates/granary-net/src/accept.rs:208` |
| Per-principal controls | Reads bypass them | `crates/granary-server/src/controls.rs:23-30` |

An ordinary read-only CLI mount uses four FUSE workers and eight download
workers. FUSE workers serve local cache hits, lookups and listings while the
download workers handle cache misses. A read that joins an active download on
its first pass can wait without a worker. A resumed read can occupy a download
worker while joining another active download. Local disk calls hold the cache
lock and can delay other content reads while they run.

## Inputs

The model combines code constants with workload assumptions. The proposed
measurements would test those assumptions.

| Input | Symbol | Value used | Basis |
| --- | --- | --- | --- |
| Clients on one endpoint | C | 1, 2 and 32 | Assume one for the owner-only fixture in #240 and one per caller in #244 (two callers). The stress case matches the largest reader count in #217. |
| Bytes per SMB read request | R | 1 MiB | Assumption. Measure with M3. |
| Chunker target average | G | 256 KiB | `crates/granary-core/src/thresh.rs:27` |
| Chunker maximum | Gmax | 2 MiB | `crates/granary-core/src/thresh.rs:29` |
| Entries in the published tree | E | 800,000 | Assumption, to match a large software tree. Measure with M4. |
| Files and subdirectories | F, D | 720,000 and 80,000 | Assume nine files per directory on average. |
| Name length | N | 20 bytes | Assumption. |
| Grains per file | g | 1.25 | Assumed mean across all files. Measure it on the fixture. |
| Structure nodes | S | About 80,000 | Assume one leaf per directory including the root, rounding to 80,000. No directory exceeds 256 entries and no file exceeds 128 grains. |
| Bins in the volume | — | 4,000 | Assumption. |
| Compressed grain size | — | Equal to the grain | Approximation for incompressible data. See Memory per client for format limits. |

## Connections

Assume one logon per client and one SMB TCP connection per logon until
M1 checks the target build. That gives one connection for the owner-only
case and two for the shared case.

For a serial reader talking to one GranaryFS server, assume about one
active upstream connection. The HTTP pool limits idle connections to one
per host. This setting imposes no limit on active connections
(`crates/granary-client/src/http_store.rs:862`). The pilot estimate is
well below the server default of 8,192 slots
(`crates/granary-net/src/accept.rs:53`, `crates/granary-net/src/accept.rs:885`).

## Open handles

Each VFS handle uses a `u64` key and a `(u64, HandleKind)` value in a
`BTreeMap` (`crates/granary-vfs/src/handle.rs:37-40`). Allow about 64 bytes
per handle with map overhead. At 10,000 open handles per client that is
640,000 bytes per client. SMB session, tree, open and lease state would
add to that figure.

M2 would inform per-session and per-endpoint limits on opens.

## Metadata requests

The snapshot keeps the validated nodes in memory
(`crates/granary-vfs/src/snapshot.rs:14-27`, `crates/granary-vfs/src/snapshot.rs:34-37`).
On that basis, the model counts no store calls for lookups, listings or
attributes after open. M3 would measure request rates. M4 would track
memory from startup.

The snapshot preamble excludes the root fetch and any ancestor walk
(`crates/granary-client/src/resolve.rs:1824-1843`). Its running charge
has three parts (`crates/granary-client/src/resolve/budget.rs:151-161`).

- Actual bytes for the binmap index, bin table, shards, head sheaf and
  admitted manifest structure nodes
  (`crates/granary-client/src/resolve/budget.rs:75-79`). The preamble
  fetches the head sheaf, the commit record, once
  (`crates/granary-client/src/resolve.rs:1909-1921`).
- 128 bytes per binmap entry. This counts mapped IDs across all shards
  (`crates/granary-client/src/resolve.rs:1882-1907`).
- 512 bytes per retained structure node
  (`crates/granary-client/src/resolve/budget.rs:45-55`).

Before fetching the index, table, each shard or head sheaf, the reader
checks that 16 MiB remains in the 256 MiB budget. It then adds the actual
byte count (`crates/granary-store/src/bounds.rs:102`,
`crates/granary-client/src/resolve.rs:2190-2192`,
`crates/granary-client/src/resolve/budget.rs:116-120`).

The reader can prefetch nodes it expects to need during the tree walk.
Prefetched nodes and reservations for pending fetches share a separate
64 MiB pool. By default, with a writable cache, each prefetch reserves
the larger of 64 KiB and the compressed frame length. Without this
estimate, each prefetch reserves the full node limit
(`crates/granary-client/src/mount.rs:104-120`,
`crates/granary-client/src/resolve/structure.rs:215-219`,
`crates/granary-client/src/resolve/structure.rs:648-671`,
`crates/granary-client/src/resolve/structure.rs:793-811`).
A verified node that expands beyond its reservation skips the pool
but can save a later network fetch through the disk cache
(`crates/granary-client/src/fetcher.rs:531-540`).

Each structure node needs 6,422,542 + 512 = 6,423,054 bytes of headroom
in the preamble budget. The reader charges the actual encoded length
plus 512 bytes
(`crates/granary-core/src/manifest/mod.rs:85-88`,
`crates/granary-client/src/resolve/budget.rs:169-186`). It checks before
a demand fetch or when the walk takes a node from the pool
(`crates/granary-client/src/resolve/structure.rs:136-153`).

Assume the binmap covers only this revision and every grain reference
and structure node has a distinct ID. The estimates use rounded counts.

- 720,000 × 1.25 = 900,000 grains plus 80,000 nodes, or 980,000 entries.
- Entry charge of 980,000 × 128 = 125,440,000 bytes, about 119.6 MiB.
- Shard payloads of 980,000 × 49 = 48,020,000 bytes, about 45.8 MiB.
  Each shard also has a 14-byte header
  (`crates/granary-core/src/binmap.rs:27-33`,
  `crates/granary-core/src/binmap.rs:98-102`).
- Node charge of 80,000 × 512 = 40,960,000 bytes, about 39.1 MiB.
- Directory leaves with a 14-byte header each. A file entry averages
  1 + 20 + 1 + 8 + 4 + 1.25 × 37 = 80.25 bytes. A directory entry takes
  1 + 20 + 1 + 33 = 55 bytes (`crates/granary-core/src/manifest/node.rs:132-135`,
  `crates/granary-core/src/manifest/node.rs:191-211`,
  `crates/granary-core/src/manifest/node.rs:234-265`). Together these take
  720,000 × 80.25 + 80,000 × 55 + 80,000 × 14 = 63,300,000 bytes,
  about 60.4 MiB.
- A bin table of 14 + 4,000 × 32 = 128,014 bytes
  (`crates/granary-core/src/binmap.rs:30-31`).

The subtotal of 277,848,000 bytes (about 265 MiB) includes the 128,000-byte
bin table payload. It omits the table header, shard headers, index and
head sheaf. It already exceeds 268,435,456 bytes.
Under these assumptions the reader refuses the open with
`MetadataBudgetExceeded`.

Shared content changes the result. The publisher emits each ID at most
once (`crates/granary-client/src/publish.rs:940-954`,
`crates/granary-client/src/publish.rs:1025-1029`). The reader rejects a
duplicate binmap entry (`crates/granary-client/src/resolve.rs:1900-1906`).
Repeated references still take space in the leaves but add no shard entries.

The subtotal averages 277,848,000 / 800,000 = 347.31 bytes per tree entry.
Allowing headroom for the last node gives a rough crossover near
(268,435,456 − 6,423,054) / 347.31 ≈ 754,000 entries. Admission depends
on the binmap, including any older objects, the tree layout and the size
of the last node. #218 and M4 would test the model.

The memory table assumes one pinned root with one shared immutable
snapshot and one retained binmap. These are separate structures
(`crates/granary-client/src/resolve.rs:1962-1973`,
`crates/granary-client/src/mount.rs:2024-2040`). Separate sessions or
generations can add memory.

## Read requests

For a full 1 MiB read with uniform 256 KiB grains, a grain-aligned
request touches four grains. Starting inside a grain raises that to five.
With uniform 128 KiB grains the counts are eight and nine. Each VFS call
must fit two limits. Requests over 16 MiB fail with `ReadTooLarge`.
Plans spanning more than 4,096 grains fail with `ReadTooFragmented`
(`crates/granary-vfs/src/read.rs:487-504`,
`crates/granary-vfs/src/read.rs:92-104`).

On an ordinary read-only Linux CLI mount, `dispatch_read` starts a local
pass through the pool's `ReadQueue::read`. The client implementation of
`ReadContent::fetch_grain` checks retained RAM grains, then the disk cache
when no download is active for that grain. The pool queues an unfinished
read. A download worker replays the read and joins active downloads or
fetches misses from the server one grain at a time.

Each bin range call gets a deadline based on the requested compressed
extent (`crates/granary-client/src/fetcher.rs:460-469`,
`crates/granary-client/src/http_store.rs:1733-1744`). The calculation
counts whole 64 KiB units (`crates/granary-client/src/http_store.rs:289-291`).

- Below 64 KiB the budget is 45 s.
- At 128 KiB (2:1 compression for G) it is 45 + 2 = 47 s.
- At 256 KiB it is 45 + 4 = 49 s.
- At 2 MiB it is 45 + 32 = 77 s.

On the single-grain path, an HTTP `429` or `503` triggers at most two
re-polls: one after a random 0.25 to 0.5 s, and one after a random 1 to 2 s.
Each new call gets a fresh deadline
(`unmapped` in `crates/granary-client/src/http_store.rs`; `retry_delay` and
`observe_response` in `crates/granary-client/src/fetcher.rs`). For a 256 KiB
extent, the three call budgets and the longest delays total 49 + 0.5 + 49 + 2 + 49 = 149.5 s.

Consider a 1 MiB read spanning five cold grains of that size.

- Five first-call successes near their deadlines use nearly 5 × 49 = 245 s.
- If the first two calls of each grain return `503` near their deadlines and
  the third succeeds near its deadline, the budgets sum to 5 × 149.5 = 747.5 s.
- If an HTTP call times out, the grain fails and the read stops
  (`crates/granary-vfs/src/read.rs:516-519`). That call has 49 s.
  A second call that times out ends at most 0.5 + 49 = 49.5 s after the first
  `503`, and a third one at most 2 + 49 = 51 s after the second `503`.

The HTTP deadline ends when `get_bin_range` returns
(`crates/granary-client/src/http_store.rs:1733-1781`).
The fetcher then decodes and verifies the grain. The read-only mount rechecks
the hash and requires an exact length match before inserting or sharing it
(`fetch_probed_grain` in `crates/granary-client/src/mount.rs`). The cache lock
covers local disk operations such as probing, staging, eviction and insertion
(`crates/granary-client/src/cache.rs:1220-1269`). The network request and
verification run outside that lock.
The 747.5 s example therefore gives no ceiling on total read time.

Writers can check the state they registered with the authority (intent
readback). Read-only mounts skip this check but share permits and the
response body budget with it (`docs/operating-a-mount.md:152-159`,
`crates/granary-server/src/adapter.rs:3025-3032`). A ninth range request
can wait up to 5 s for a permit. Queue timeout or drain yields `503`
(`crates/granary-server/src/adapter.rs:498`,
`crates/granary-server/src/adapter.rs:3053-3075`).

Once a read gets a permit, the server gives S3 dispatch 30 s. The memory store
has no dispatch deadline (`crates/granary-server/src/config.rs:119-126`,
`crates/granary-server/src/config.rs:209-215`,
`crates/granary-server/src/config.rs:255-258`). Even one stalled S3 read
can yield `503` before the endpoint times out
(`crates/granary-server/src/adapter.rs:3084-3093`,
`crates/granary-server/src/adapter/tests.rs:3956-3984`).
If the read body budget cannot cover the response, the server also
returns `503`. Otherwise it releases the permit before sending the body
(`crates/granary-server/src/adapter.rs:3121-3128`,
`crates/granary-server/src/wire.rs:1437-1441`). M3 would count the
observed statuses.

## Memory per client

For a cold read on the default path, count three buffers. The VFS
allocates the output before fetching. The fetcher holds the compressed
frame while the codec fills a buffer sized from the frame header
(`crates/granary-vfs/src/read.rs:502-519`,
`crates/granary-client/src/fetcher.rs:574-594`,
`crates/granary-store/src/codec.rs:202-206`,
`crates/granary-store/src/codec.rs:258-272`).

For incompressible data, approximate the frame length by the grain
length, ignoring header and compression overhead. At the chunker maximum
the three buffers total about R + 2 × Gmax.

- A 1 MiB request gives 1 + 2 + 2 = 5 MiB.
- At the 16 MiB read limit the sum is 16 + 2 + 2 = 20 MiB.
  With an 8 MiB format grain it rises to about 32 MiB.

Before fetching, the fetcher rejects compressed extents above 8,421,385
bytes (9-byte header plus 8 MiB plus 32 KiB)
(`crates/granary-core/src/binfmt.rs:60-75`,
`crates/granary-client/src/fetcher.rs:651-668`). HTTP checks the returned
range and body length (`crates/granary-client/src/http_store.rs:1745-1769`).
The codec checks the frame and sizes its output up to 8 MiB before
the fetcher rejects data longer than the manifest declares
(`crates/granary-store/src/codec.rs:236-272`,
`crates/granary-client/src/fetcher.rs:517-540`).

At both format limits the lengths sum to R + 8,421,385 + 8,388,608 bytes.
For R = 1 MiB that is 17,858,569 bytes, about 17.0 MiB. The touching-range
experiment can hold two grains at once. It defaults off but a read-only
CLI mount can enable it for benchmarks (`benchmark_touching_pairs` and
`MountSession::enable_benchmark_touching_pairs`).

The pool can serve multiple reads per ordinary read-only mount. The table
models one active read per client with all C clients reading at once. It adds
buffer lengths to the shared preamble's 256 MiB accounting ceiling. The
last node needs 6,423,054 bytes free before admission, so the prior charge
can be at most 262,012,402 bytes. A smaller final node leaves room unused
(`crates/granary-client/src/resolve/budget.rs:169-186`).

| C | Read buffers at 5 MiB each | Shared metadata ceiling | Illustrative sum | Sum at both frame limits (about 17.0 MiB per read) |
| --- | --- | --- | --- | --- |
| 1 | 5 MiB | 256 MiB | 261 MiB | 273 MiB |
| 2 | 10 MiB | 256 MiB | 266 MiB | 290 MiB |
| 32 | 160 MiB | 256 MiB | 416 MiB | 801 MiB |

The last column uses unrounded byte counts before rounding to MiB.
The modelled 800,000-entry tree exceeds the open budget with distinct IDs
(see Metadata requests). The sums omit read plans, retained RAM grains,
spare buffer capacity, codec and transport state, allocator overhead,
SMB state and the process baseline. M4 would capture peak resident
memory (RSS) including startup.

## Cache per client

The assumed `--root-key` mount must save a freshness floor, the highest
sequence it has accepted, to reject older roots on discovery
(`crates/granary-client/src/mount.rs:1482-1505`). If another process
holds the writer lock, the cache opens in degraded (read-only) mode.
This mount refuses that mode, so concurrent `--root-key` mounts need
separate cache directories (`crates/granary-client/src/cache.rs:2084-2091`,
`crates/granary-client/src/mount.rs:1248-1261`).

For a single-cache estimate, assume one reader and one cache in the
operator's trust domain (`crates/granary-client/src/cache.rs:47-53`).
Under that assumption the default 10 GiB disk quota stays fixed however
many clients connect (`crates/granary-cli/src/main.rs:819`).

The cache reserves 5% of capacity, with a 1 GiB floor only on filesystems
larger than 1 GiB (`crates/granary-client/src/cache/space.rs:147-154`,
`crates/granary-client/src/cache/space/tests.rs:26-50`).

- 100 GiB leaves a 5 GiB reserve.
- 10 GiB raises the 0.5 GiB reserve to 1 GiB.
- 512 MiB leaves about 25.6 MiB in reserve.

One cache saves space by reusing verified bytes across callers but must
keep caller-specific results separate. Per-caller caches ease isolation
but may duplicate data. For protected reads, #237 requires authorization
even on cache hits. #242 covers caller binding and cache isolation,
and #243 tests isolation on Linux before the shared SMB proof in #244.
The choice and cost of per-caller caches remain open.

## Measurements that would confirm the estimates

Use isolated, disposable signed fixtures for these proposed measurements.
Keep signing-only tests owner-only as #240 requires. Record the Windows
build, endpoint build and GranaryFS commit with each result.

- **M1 connections.** During a cold copy, run `Get-SmbConnection` and
  `Get-SmbMultichannelConnection` on the client. On the endpoint host, run
  `ss -tn state established '( sport = :445 )'` and count connections per
  client address.
- **M2 open handles.** Compare `NumOpens` from `Get-SmbConnection` with the
  endpoint's open-handle count during the workload. Record both peaks.
- **M3 request sizes and rates.** Capture a signing-only session with
  `tshark -i <iface> -f 'tcp port 445' -w smb.pcapng`. Extract read sizes with
  `tshark -r smb.pcapng -Y 'smb2.cmd == 8 && smb2.flags.response == 0' -T fields -e smb2.read_length`.
  For a count of matching frames per second, try
  `tshark -r smb.pcapng -q -z io,stat,1,'smb2.cmd == 8 && smb2.flags.response == 0'`.
  For request rates, count individual decoded requests in each compound
  message and exclude TCP retransmissions. Use command 5 for create,
  14 for query-directory and 16 for query-info.
- **M3 on the server.** Enable INFO for the adapter and group `served` events
  for `get_bin_range` by second and status
  (`crates/granary-server/src/admission.rs:425`,
  `crates/granary-server/src/adapter.rs:2786-2794`). The adapter sets the
  operation before queuing, so include permit refusals
  (`crates/granary-server/src/adapter.rs:2904-2907`,
  `crates/granary-server/src/adapter.rs:3067-3074`).
  It logs a rendered response after `answer` returns and before sending
  the body (`crates/granary-server/src/adapter.rs:2591-2608`,
  `crates/granary-server/src/adapter.rs:2653-2654`). A 2xx status alone
  cannot confirm delivery. Abandoned requests can leave no event
  (`crates/granary-server/src/adapter.rs:171-176`). Across a complete run,
  observed responses give a lower bound on matching arrivals. This bound
  does not hold per second because responses can follow earlier arrivals.

  The stderr sink prefixes a drop count to the next line it can queue
  (`crates/granary-server/src/main.rs:366-374`,
  `crates/granary-server/src/sink.rs:130-147`). It gives no timestamps for
  the missing lines. Mark affected response counts as incomplete.
- **M4 memory.** Record peak resident memory from startup with
  `/usr/bin/time -v` or `VmHWM` in `/proc/<pid>/status`, at C = 1 and C = 2.
  Record the fixture's entry count and mean grains per file.
- **M5 cache.** Record `du -sb <cache-dir>` before and after a cold copy
  and a warm repeat.
- **M6 stall.** For one SMB client's cold read, delay the GranaryFS
  server's HTTP response past the endpoint's deadline. Time how long
  a second SMB client's warm read waits.

A suitable workload is a cold `robocopy <unc> <local> /E` of the fixture
tree, a warm repeat, and `Get-ChildItem -File -Recurse <unc> | Get-FileHash`.

## Dependencies

**Inputs to sizing and the route decision**

- **#224** tests Windows routing and containment. Its results inform the
  route decision in #225. The address, port and reconnect path affect M1.
- **#217** tests concurrency and **#218** measures metadata scale and
  overlapping generations. Both inform the FUSE-free reader in **#233**.
  How many workers can serve requests? Which fetches can overlap?
  Can one client cancel a pending network read independently?

**Work that follows feasibility**

- **#240** integrates the signed endpoint, binds trees and opens to the
  verified session and records protocol scope. M1 and M2 would inform
  connection and handle limits.
- **#241** uses that endpoint to check Kerberos binding on connect and
  reconnect. For protected or shared use it also requires encrypted
  SMB 3.1.1 with an approved AES-GCM cipher on connect and reconnect.
  Unencrypted trees and dialect or cipher downgrades must fail.
  Sessions and encryption add to the connection cost.

## Not covered

- Comparing reusable SMB servers for maintenance, licensing, verified
  caller identity and integration with the signed reader.
- Sizing a new endpoint if reusable options fail the pilot gates.
- The signed read probe, minimum protocol scope and gaps in session and
  tree lifetime, cancellation, reconnect, resource limits and Windows name
  handling, including the 255-byte name limit.
- The scope for Kerberos and enforced SMB 3.1.1 encryption, the route
  decision and the implementation estimate that #225 calls for.
