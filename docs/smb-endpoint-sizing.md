<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sizing a read-only SMB endpoint

**Status** · Draft sizing note for issue #225. Every figure below is an
estimate unless it quotes a constant. No benchmark was run for this note.
Line numbers refer to main at `e1553998`.

This note sizes the resources that a read-only SMB endpoint would need to
serve one verified signed snapshot through the existing GranaryFS read
path. It covers connections, open handles, the cost of metadata and read
requests, memory and cache per client. Request rates are measured, not
estimated (M3). It lists the bounds the read path
already enforces, the measurements that would confirm the estimates, and
the dependencies on #224 and #240.

It does not compare reusable SMB servers, choose a route or estimate
implementation time. Those need the survey and probe that #225 asks for.

## The read path an endpoint would reuse

A read-only mount today resolves one signed root at startup and serves it
for the life of the mount. The verified directory structure stays in
memory, and file bytes are fetched on demand, one grain at a time.

| Bound | Value | Where |
| --- | --- | --- |
| FUSE request workers | 1. "The mount serves one request at a time." | `crates/granary-fuse/src/options.rs:74-77` |
| Grain fetch interface | Synchronous, takes `&mut self` | `crates/granary-vfs/src/source.rs:39-44`, `crates/granary-vfs/src/source.rs:55` |
| Session lock | One mutex around backend, inodes and handles | `crates/granary-fuse/src/filesystem.rs:103` |
| Read held under that lock | The whole fetch runs inside `with_inner` | `crates/granary-fuse/src/filesystem.rs:1053-1074` |
| Grains per read | Fetched one after another | `crates/granary-vfs/src/read.rs:507-520` |
| Demand fetch | One grain per call (`fetch_one`) | `crates/granary-client/src/mount.rs:484` |
| Session runtime | One current-thread Tokio runtime per session | `crates/granary-client/src/mount.rs:1263` |
| Largest read | 16 MiB, refused rather than shortened | `crates/granary-vfs/src/read.rs:56`, `crates/granary-vfs/src/read.rs:489-493` |
| Grains per read | 4,096 | `crates/granary-vfs/src/read.rs:33` |
| Grain size (chunker) | 128 KiB minimum, 256 KiB average, 2 MiB maximum | `crates/granary-core/src/thresh.rs:23-29` |
| Grain size (v1 format) | 8 MiB ceiling | `crates/granary-core/src/manifest/mod.rs:51` |
| Name length | 255 bytes | `crates/granary-core/src/manifest/name.rs:9` |
| Directory node fan-out | 256 entries per leaf, 256 children per interior node | `crates/granary-core/src/manifest/mod.rs:34-36` |
| Resident structure | Every reachable directory node, for the life of the mount | `crates/granary-vfs/src/snapshot.rs:34-37`, `crates/granary-client/src/mount.rs:2024-2040` |
| Metadata budget at open | 256 MiB, charging fetched metadata bytes, 128 bytes per binmap entry and 512 per structure node | `crates/granary-client/src/resolve/budget.rs:40-55`, `crates/granary-client/src/resolve/budget.rs:151-161` |
| Open handles | No count limit; numbers grow and are never reused | `crates/granary-vfs/src/handle.rs:37-40`, `crates/granary-vfs/src/handle.rs:66-71` |
| Inodes | No residency limit | `crates/granary-vfs/src/inode.rs:20-33` |
| Disk cache quota | 10 GiB default, least recently used eviction | `crates/granary-cli/src/main.rs:819`, `crates/granary-cli/src/attach.rs:2914`, `crates/granary-client/src/cache.rs:1042-1048` |
| Free-space reserve | Larger of 1 GiB and 5% of capacity; 5% alone at 1 GiB of capacity or less | `crates/granary-client/src/cache/space.rs:147-154` |
| Cache writer | One writer lock per cache directory | `crates/granary-client/src/cache.rs:2068-2077` |
| RAM fallback for verified grains | 8 entries, 4 MiB | `crates/granary-client/src/mount/ram.rs:9-10` |
| Connect timeout | 10 s | `crates/granary-client/src/http_store.rs:200` |
| Per-call deadline | 45 s plus one second per 64 KiB transferred; a bin read counts its compressed extent | `crates/granary-client/src/http_store.rs:266`, `crates/granary-client/src/http_store.rs:289-291`, `crates/granary-client/src/http_store.rs:328`, `crates/granary-client/src/http_store.rs:1733` |
| Retries | At most one, inside the same deadline | `crates/granary-client/src/http_store.rs:955-968` |
| Re-poll after a `503` | One new call after 500 ms, with its own deadline | `crates/granary-client/src/fetcher.rs:147-149`, `crates/granary-client/src/fetcher.rs:436-450`, `crates/granary-client/src/fetcher.rs:1387-1402` |
| Client connection pool | One idle connection per host, HTTP/2 or HTTP/1.1 | `crates/granary-client/src/http_store.rs:786-790`, `crates/granary-client/src/http_store.rs:857-866` |
| Server read permits | 8 per process, shared by bin and metadata reads; up to 5 s wait, then `503` | `crates/granary-server/src/adapter.rs:622`, `crates/granary-server/src/adapter.rs:498`, `crates/granary-server/src/adapter.rs:3063-3085`, `crates/granary-server/src/adapter.rs:3643-3647` |
| Server read body budget | 1 GiB | `crates/granary-server/src/adapter.rs:551` |
| Server connections | 8,192, each rotated after 5 minutes | `crates/granary-net/src/accept.rs:53`, `crates/granary-net/src/accept.rs:130` |
| HTTP/2 streams per connection | 100 | `crates/granary-net/src/accept.rs:208` |
| Per-principal controls | Reads bypass them | `crates/granary-server/src/controls.rs:23-30` |

Two facts shape the rest of this note. Metadata needs no store call once
the snapshot is built, because every reachable node is resident. And one
session serves one read at a time, holding its lock across the network
wait.

## Inputs

The estimates use these inputs. Each one is an assumption until the
measurements below replace it.

| Input | Symbol | Value used | Basis |
| --- | --- | --- | --- |
| Clients on one endpoint | C | 1, 2 and 32 | 1 for owner-only #240, 2 for shared #244, 32 to match the largest reader count in #217 |
| Bytes per SMB read request | R | 1 MiB | Assumption. Measure with M3. |
| Average grain | G | 256 KiB | `crates/granary-core/src/thresh.rs:27` |
| Largest grain | Gmax | 2 MiB | `crates/granary-core/src/thresh.rs:29` |
| Entries in the published tree | E | 800,000 | Assumption, to match a large software tree. Measure with M4. |
| Files and directories in it | F, D | 720,000 and 80,000 | Assumption: nine files per directory. |
| Name length | N | 20 bytes | Assumption. |
| Grains per file | g | 1.25 | Assumption: most files are below one average grain. |
| Structure nodes | S | 80,000 | Assumption: one leaf per directory, no directory over 256 entries, no file over 128 grains. |
| Bins in the volume | — | 4,000 | Assumption. |
| Compressed grain size | — | Equal to the grain | Assumption: an honest workload of incompressible data. A malformed frame can be larger (see Memory per client). |

## Connections

Toward the client, an endpoint would hold SMB connections. The number per
client logon is not known for the target build. Assume one TCP connection
per logon until M1 measures it. The pilot then needs 1 connection for #240
and 2 for #244.

Toward the GranaryFS server, the endpoint would use the existing HTTP
store. Its pool keeps one idle connection per host
(`crates/granary-client/src/http_store.rs:862`). One reader session
therefore needs about one upstream connection. The server allows 8,192
connections (`crates/granary-net/src/accept.rs:53`), so upstream
connections are not the limit at pilot scale.

## Open handles

The handle table has no count limit
(`crates/granary-vfs/src/handle.rs:37-40`). Each entry is a `u64` key and a
`(u64, HandleKind)` value in a `BTreeMap`. Estimate about 64 bytes per open
handle with map overhead. At 10,000 open handles per client that is
640,000 bytes per client. The SMB state per open (session, tree, lease)
would come on top and is not sized here.

An endpoint therefore needs its own per-session and per-endpoint limit on
opens. The value should come from M2.

## Metadata requests

Lookups, listings and attributes are answered from the resident snapshot.
They make no store call after open
(`crates/granary-vfs/src/snapshot.rs:34-37`). Their rate is bounded by CPU
and by the session lock, not by the network. This section estimates the
cost at open; M3 measures the request rate.

One resolve keeps one running charge with three terms
(`crates/granary-client/src/resolve/budget.rs:151-161`):

- The bytes of every metadata object it fetched: binmap index, bin table,
  binmap shards, the sheaf and manifest structure nodes
  (`crates/granary-client/src/resolve/budget.rs:75-79`,
  `crates/granary-client/src/resolve.rs:2190-2192`). The sheaf is the
  commit record, fetched once, not a second object
  (`crates/granary-core/src/sheaf.rs:6`,
  `crates/granary-client/src/resolve.rs:1909-1921`).
- 128 bytes per binmap entry. The count grows by each decoded shard's
  entry count (`crates/granary-client/src/resolve.rs:1882-1907`), so it
  counts every grain and structure node the volume's binmap maps, not tree
  entries.
- 512 bytes per retained structure node
  (`crates/granary-client/src/resolve/budget.rs:184-186`).

Before each metadata object fetch, the charge plus 16 MiB must fit in
256 MiB (`crates/granary-client/src/resolve/budget.rs:116-120`). A
structure node is charged 6,422,542 + 512 bytes when it enters the
snapshot (`crates/granary-client/src/resolve/budget.rs:169-176`). A node
fetched on demand is charged before its fetch
(`crates/granary-client/src/resolve/structure.rs:601-602`). A node fetched
speculatively goes first to a separate 64 MiB pool and is charged only
when it is promoted from it
(`crates/granary-client/src/resolve/structure.rs:250-256`,
`crates/granary-client/src/resolve/structure.rs:286-288`,
`crates/granary-client/src/resolve/structure.rs:655`,
`crates/granary-client/src/resolve/structure.rs:811-849`,
`crates/granary-client/src/resolve/structure.rs:858-864`).

With the inputs above, a binmap that maps only this revision's objects,
and no shared content, so that every grain reference and every structure
node is a distinct content ID:

- Binmap entries: 720,000 × 1.25 = 900,000 grains, plus 80,000 structure
  nodes, is 980,000.
- Entry charge: 980,000 × 128 = 125,440,000 bytes, about 119.6 MiB.
- Shard bytes: 980,000 × 49 = 48,020,000 bytes, about 45.8 MiB. A shard
  entry is 49 bytes (`crates/granary-core/src/binmap.rs:98`).
- Structure node charge: 80,000 × 512 = 40,960,000 bytes, about 39.1 MiB.
- Structure node bytes: a file entry is 1 + 20 + 1 + 8 + 4 + 1.25 × 37 =
  80.25 bytes, a directory entry 1 + 20 + 1 + 33 = 55 bytes, and each node
  has a 14-byte header (`crates/granary-core/src/manifest/node.rs:132-135`,
  `crates/granary-core/src/manifest/node.rs:194-222`,
  `crates/granary-core/src/manifest/node.rs:234-262`). 720,000 × 80.25 +
  80,000 × 55 + 80,000 × 14 = 63,300,000 bytes, about 60.4 MiB.
- Bin table: 4,000 × 32 = 128,000 bytes. The index and the sheaf are
  small and left out.
- Total: 277,848,000 bytes, about 265 MiB. That is over the
  268,435,456-byte budget, so under these assumptions the open is refused
  with `MetadataBudgetExceeded`.

The no-sharing assumption matters. The binmap holds one entry per distinct
ID and refuses a repeated one
(`crates/granary-client/src/resolve.rs:1882-1906`), and the publisher
emits each ID once however many files reference it
(`crates/granary-client/src/publish.rs:925-939`,
`crates/granary-client/src/publish.rs:1010-1014`). Files that share
content therefore add grain references but no binmap entries or shard
bytes, so 900,000 is the most grain entries this tree can need.

That is about 277,848,000 / 800,000 = 347 bytes per tree entry. The last
structure node needs 6,423,054 bytes of headroom, so the largest tree that
opens under the same assumptions has about (268,435,456 − 6,423,054) / 347
= 755,000 entries. Objects of older revisions still in the binmap raise
the entry count and lower that figure. #218 and M4 replace these
assumptions.

The budget is a policy figure, not a resident-memory guarantee
(`crates/granary-client/src/resolve/budget.rs:45-55`). Every client of one
endpoint can share one snapshot of one pinned root. The metadata memory
then does not grow with C.

## Read requests

This section estimates the cost of one read; M3 measures the request
rate.

One SMB read of R bytes touches about R / G grains, plus one if it starts
inside a grain. For R = 1 MiB and G = 256 KiB that is 4 + 1 = 5 grains. At
the 128 KiB minimum grain it is 8 + 1 = 9 grains. A read above 16 MiB must
be split by the endpoint, because the reader refuses it
(`crates/granary-vfs/src/read.rs:489-493`).

Warm grains come from the local disk cache. Cold grains are fetched one at
a time while the session lock is held. With one session shared by all
clients, every client waits behind the current fetch.

The per-call deadline bounds one call, not the read. A bin read's deadline
is set from the compressed extent it asks for, not the grain's size
(`crates/granary-client/src/http_store.rs:1733`), with floor division
(`crates/granary-client/src/http_store.rs:289-291`):

- Average grain, incompressible: 45 + 262,144 / 65,536 = 49 s. At 2:1
  compression it is 45 + 131,072 / 65,536 = 47 s, and any extent under
  64 KiB gets 45 s.
- Largest grain, incompressible: 45 + 2,097,152 / 65,536 = 77 s.

A `503` does not end a grain's fetch. The first one waits 500 ms and
makes a new call with a new deadline
(`crates/granary-client/src/fetcher.rs:436-450`,
`crates/granary-client/src/fetcher.rs:479-486`,
`crates/granary-client/src/fetcher.rs:1387-1402`). A call that runs out its
deadline fails the grain, and the read stops there
(`crates/granary-vfs/src/read.rs:516-519`). So the HTTP deadlines and the
backoff of one grain add up to at most 49 + 0.5 + 49 = 98.5 s. A `503`
that arrives just inside the first deadline leaves 0.5 + 49 = 49.5 s of
nominal wait from that response.

These are HTTP time budgets, not a limit on how long the lock is held.
The lock is taken around the whole read
(`crates/granary-fuse/src/filesystem.rs:803-809`,
`crates/granary-fuse/src/filesystem.rs:1053-1072`), while each deadline
ends when `get_bin_range` returns
(`crates/granary-client/src/http_store.rs:1733-1781`). After that, still
under the lock, the fetcher decompresses and hashes the grain and inserts
it into the disk cache synchronously, with staging, eviction and a rename
(`crates/granary-client/src/fetcher.rs:574-594`,
`crates/granary-client/src/cache.rs:1203-1252`). No deadline covers that
work.

For a 1 MiB read of 5 incompressible average grains, the HTTP time alone
is:

- Each grain answers just inside its deadline: 5 × 49 = 245 s.
- Each grain first gets a `503` just inside its deadline, then answers
  just inside the second one: 5 × 98.5 = 492.5 s.
- The origin stops answering: the first call that runs out fails the read,
  49 s after it started, or 49.5 s after a `503` that came just inside the
  first deadline.

So one read that succeeds can hold the lock for 492.5 s of HTTP time plus
five verifications and five cache inserts, and every other client on that
session waits for all of it. 492.5 s is the sum of the time budgets in
this example, not a ceiling on the hold. This is the main sizing
risk. A shared endpoint should not put several SMB clients behind one
current session. It needs the bounded workers and independent
cancellation that #217 is qualifying, and the FUSE-free reader from #233.

On the server, 8 read permits bound concurrent store reads per process,
and bin reads and metadata reads share them
(`crates/granary-server/src/adapter.rs:622`,
`crates/granary-server/src/adapter.rs:3643-3647`). A request that finds no
free permit waits up to 5 s. If one frees in that time it proceeds, and
the timeout or a drain answers `503`
(`crates/granary-server/src/adapter.rs:498`,
`crates/granary-server/src/adapter.rs:3063-3085`). Those are the queue's
exits, not the only `503`s. After a request holds a permit, its store
dispatch has a 30 s deadline, and a dispatch that runs past it answers
`503` (`crates/granary-server/src/adapter.rs:3094-3103`,
`crates/granary-server/src/adapter.rs:3583-3609`,
`crates/granary-server/src/config.rs:125`). A response body the read
budget cannot charge is also shed with `503`
(`crates/granary-server/src/adapter.rs:3131-3138`,
`crates/granary-server/src/wire.rs:1421-1425`). A charged response
returns its permit before its body is sent
(`crates/granary-server/src/adapter.rs:3131-3134`). So a ninth cold session
is not refused for being ninth. But a client can see `503` from a single
stalled range request while every other permit is free
(`crates/granary-server/src/adapter/tests.rs:3890-3918`), from a full read
budget, or when all 8 permits stay busy for 5 s. The client then re-polls
once after 500 ms (`crates/granary-client/src/fetcher.rs:149`). M3 counts
how often this happens.

## Memory per client

A cold read holds its output buffer, the compressed frame of the grain it
is fetching, and that grain once decoded
(`crates/granary-vfs/src/read.rs:502-519`,
`crates/granary-client/src/fetcher.rs:517`,
`crates/granary-client/src/fetcher.rs:574-594`). The frame stays alive
until decompression returns into a buffer exactly as wide as the grain's
declared length (`crates/granary-store/src/codec.rs:202-206`,
`crates/granary-store/src/codec.rs:258-272`). With an incompressible
grain the frame is about as large as the grain, so one in-flight SMB read
needs about R + 2 × Gmax:

- R = 1 MiB: 1 + 2 + 2 = 5 MiB per in-flight read.
- R at the 16 MiB ceiling: 16 + 2 + 2 = 20 MiB. With an 8 MiB format grain
  it is 16 + 8 + 8 = 32 MiB.

The frame header and zstd block overhead add a little more and are rounded
away.

These figures use the workload approximation of the inputs, a compressed
extent as long as the grain. They are not the worst case for malformed
input. The fetcher refuses a compressed extent only above the format's own
cap of 8,421,385 bytes, a 9-byte header plus 8 MiB plus 32 KiB
(`crates/granary-core/src/binfmt.rs:60-75`,
`crates/granary-client/src/fetcher.rs:651-668`). The codec allocates its
output from the frame header's declared length, up to 8 MiB, before the
fetcher compares the decoded size with the manifest
(`crates/granary-store/src/codec.rs:236-261`,
`crates/granary-client/src/fetcher.rs:517-540`). So a malformed frame can
make one in-flight read hold R + 8,421,385 + 8,388,608 bytes: at R = 1 MiB
that is 17,858,569 bytes, about 17.0 MiB. The merged read that holds two grains at once is a benchmark switch,
off in mounts (`crates/granary-client/src/mount.rs:570-573`,
`crates/granary-client/src/mount.rs:1764`).

With today's single lock only one read is in flight per session. The
largest snapshot charge an open admits is the whole budget. The last node
is admitted when the charge before it is at most 268,435,456 − 6,423,054 =
262,012,402 bytes. Its actual bytes and 512 are then added, so a node of
the largest size brings the charge to 268,435,456 bytes, 256 MiB
(`crates/granary-client/src/resolve/budget.rs:169-186`,
`crates/granary-client/src/resolve/structure.rs:601-602`,
`crates/granary-client/src/resolve/structure.rs:644`). If each client had
one read in flight:

| C | In-flight reads at 5 MiB | Shared snapshot charge, at most | Total estimate | Total if every frame is malformed (17.0 MiB per read) |
| --- | --- | --- | --- | --- |
| 1 | 5 MiB | 256 MiB | 261 MiB | 273 MiB |
| 2 | 10 MiB | 256 MiB | 266 MiB | 290 MiB |
| 32 | 160 MiB | 256 MiB | 416 MiB | 801 MiB |

The E = 800,000 tree of the inputs does not open (see Metadata requests),
so the table uses that ceiling instead. These totals exclude SMB session,
tree and open state, TLS state and the process baseline. M4 measures the
whole.

## Cache per client

The disk cache is one directory per reader with one writer lock
(`crates/granary-client/src/cache.rs:2068-2077`). Its default quota is
10 GiB (`crates/granary-cli/src/main.rs:819`). The cache has no per-user
separation. It belongs to the operator's trust domain
(`crates/granary-client/src/cache.rs:47-53`).

For an owner-only endpoint, one cache per pinned root is enough. The cache
then does not grow with C. The reserve on the cache filesystem is the
larger of 1 GiB and 5% of capacity. At 1 GiB of capacity or less it is 5%
alone, because a 1 GiB floor would refuse every write there
(`crates/granary-client/src/cache/space.rs:147-154`,
`crates/granary-client/src/cache/space/tests.rs:26-50`):

- 100 GiB filesystem: 100 / 20 = 5 GiB reserve.
- 10 GiB filesystem: 10 / 20 = 0.5 GiB, raised to 1 GiB.
- 512 MiB filesystem: 512 / 20 = 25.6 MiB, not raised.

A shared endpoint with per-caller rights needs a cache decision that #242
and #243 own. This note does not size per-caller caches.

## Measurements that would confirm the estimates

Run these on disposable signed fixtures only, as #224 and #240 require.
Record the Windows build, the endpoint build and the GranaryFS commit with
each result.

- **M1 connections:** during a cold copy, run `Get-SmbConnection` and
  `Get-SmbMultichannelConnection` on the client. On the endpoint host, run
  `ss -tn state established '( sport = :445 )'` and count rows per client
  address.
- **M2 open handles:** read `NumOpens` from `Get-SmbConnection` while the
  workload runs, and the endpoint's own open-handle count. Record the peak.
- **M3 request sizes and rates:** capture a signing-only session with
  `tshark -i <iface> -f 'tcp port 445' -w smb.pcapng`. Then list read sizes
  with `tshark -r smb.pcapng -Y 'smb2.cmd == 8' -T fields -e smb2.read_length`.
  For reads per second, run
  `tshark -r smb.pcapng -q -z io,stat,1,'smb2.cmd == 8 && smb2.flags.response == 0'`,
  which prints one count per one-second interval. Use command 5 for
  create, 14 for query-directory and 16 for query-info.
- **M3 on the server:** count `served` events with operation
  `get_bin_range` per second from their timestamps
  (`crates/granary-server/src/adapter.rs:2805-2813`). A `served` event is
  logged after `answer` returns
  (`crates/granary-server/src/adapter.rs:2619-2636`,
  `crates/granary-server/src/adapter.rs:2672-2673`), so this counts
  rendered responses by when they finished, not bin requests by when they
  arrived. A request whose peer goes away before it is answered logs no
  `served` event (`crates/granary-server/src/adapter.rs:171-176`), so the
  count is a lower bound on incoming requests. Count those with a 2xx
  status as successful reads. The operation is set before the permit
  wait, so a `503` also logs a `served` event with that operation
  (`crates/granary-server/src/adapter.rs:2924-2927`,
  `crates/granary-server/src/adapter.rs:3077-3084`). The production stderr
  sink drops lines under backpressure and reports how many in a
  `[lossy log sink: N line(s) dropped under backpressure]` notice that it
  puts in front of the next line it manages to queue
  (`crates/granary-server/src/main.rs:366-374`,
  `crates/granary-server/src/sink.rs:130-147`). The notice does not say
  when the lines were lost, only that it was after the previous line that
  got through. Treat every window in that span as a lower bound.
- **M4 memory:** record the endpoint's peak resident memory with
  `/usr/bin/time -v` or `VmHWM` in `/proc/<pid>/status`, at C = 1 and C = 2,
  for a tree with a known E.
- **M5 cache:** record `du -sb <cache-dir>` before and after a cold copy
  and a warm repeat.
- **M6 stall:** delay the origin past the per-call deadline for one client
  and time how long a second client's warm read waits.

A suitable workload is a cold `robocopy <unc> <local> /E` of the fixture
tree, a warm repeat, and `Get-ChildItem -Recurse <unc> | Get-FileHash`.

## Dependencies

- **#224:** routing and containment on the target Windows build decide the
  listening address, port and reconnect path. Occupied ports, restart and
  removal there affect the connection figures above.
- **#240:** the implementation binds trees and opens to the verified
  session and records the implemented protocol scope. Its handle and
  connection limits should use M1 and M2.
- **#233 and #217:** the endpoint needs a FUSE-free reader with bounded
  workers and independent cancellation. Without them, one stalled fetch
  holds every client on a session.
- **#218:** the measured metadata scale replaces the estimate built on E and the other tree inputs.
- **#241:** Kerberos binding and enforced SMB 3.1.1 encryption change the
  per-connection cost. They are outside this note.

## Not covered

- The comparison of reusable SMB servers for maintenance, licensing and
  caller identity.
- The route decision and the implementation estimate, which need the
  probe evidence #225 asks for.
- Windows name handling against the 255-byte name limit, and the scope for
  Kerberos and SMB 3.1.1 encryption.
