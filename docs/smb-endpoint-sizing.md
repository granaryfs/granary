<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sizing a read-only SMB endpoint

**Status** · Draft sizing note for issue #225. Every figure below is an
estimate unless it quotes a constant. No benchmark was run for this note.
Line numbers refer to main at `e1553998`.

This note sizes the resources that a read-only SMB endpoint would need to
serve one verified signed snapshot through the existing GranaryFS read
path. It covers connections, open handles, metadata and read request
rates, memory and cache per client. It lists the bounds the read path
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
| Metadata budget at open | 256 MiB, charging 128 bytes per entry and 512 per node | `crates/granary-client/src/resolve/budget.rs:40-55` |
| Open handles | No count limit; numbers grow and are never reused | `crates/granary-vfs/src/handle.rs:37-40`, `crates/granary-vfs/src/handle.rs:66-71` |
| Inodes | No residency limit | `crates/granary-vfs/src/inode.rs:20-33` |
| Disk cache quota | 10 GiB default, least recently used eviction | `crates/granary-cli/src/main.rs:819`, `crates/granary-cli/src/attach.rs:2914`, `crates/granary-client/src/cache.rs:1042-1048` |
| Free-space reserve | Larger of 1 GiB and 5% of capacity | `crates/granary-client/src/cache/space.rs:147-154` |
| Cache writer | One writer lock per cache directory | `crates/granary-client/src/cache.rs:2068-2077` |
| RAM fallback for verified grains | 8 entries, 4 MiB | `crates/granary-client/src/mount/ram.rs:9-10` |
| Connect timeout | 10 s | `crates/granary-client/src/http_store.rs:200` |
| Per-call deadline | 45 s plus one second per 64 KiB transferred | `crates/granary-client/src/http_store.rs:266`, `crates/granary-client/src/http_store.rs:289-291`, `crates/granary-client/src/http_store.rs:328` |
| Retries | At most one, inside the same deadline | `crates/granary-client/src/http_store.rs:955-968` |
| Re-poll after a `503` | One, after 500 ms | `crates/granary-client/src/fetcher.rs:147-149` |
| Client connection pool | One idle connection per host, HTTP/2 or HTTP/1.1 | `crates/granary-client/src/http_store.rs:786-790`, `crates/granary-client/src/http_store.rs:857-866` |
| Server read permits | 8 per process, 5 s wait, then `503` | `crates/granary-server/src/adapter.rs:622`, `crates/granary-server/src/adapter.rs:498`, `crates/granary-server/src/adapter.rs:3060-3084` |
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

## Metadata request rate

Lookups, listings and attributes are answered from the resident snapshot.
They make no store call after open
(`crates/granary-vfs/src/snapshot.rs:34-37`). Their rate is bounded by CPU
and by the session lock, not by the network.

The cost is paid at open. The metadata budget charges 128 bytes per entry
(`crates/granary-client/src/resolve/budget.rs:43`). For E = 800,000:

- Entry charge: 800,000 × 128 = 102,400,000 bytes, about 98 MiB.
- Leaf nodes: at least 800,000 / 256 = 3,125, charged 3,125 × 512 =
  1,600,000 bytes, about 1.5 MiB.
- Total charge: about 100 MiB of the 256 MiB budget. The budget is a
  policy figure, not a resident-memory guarantee
  (`crates/granary-client/src/resolve/budget.rs:45-55`).

Every client of one endpoint can share one snapshot of one pinned root.
The metadata memory then does not grow with C.

## Read request rate

One SMB read of R bytes touches about R / G grains, plus one if it starts
inside a grain. For R = 1 MiB and G = 256 KiB that is 4 + 1 = 5 grains. At
the 128 KiB minimum grain it is 8 + 1 = 9 grains. A read above 16 MiB must
be split by the endpoint, because the reader refuses it
(`crates/granary-vfs/src/read.rs:489-493`).

Warm grains come from the local disk cache. Cold grains are fetched one at
a time while the session lock is held. With one session shared by all
clients, every client waits behind the current fetch.

The per-call deadline bounds one fetch, not the queue. The deadline is
45 s plus one second per 64 KiB:

- Average grain: 45 + 262,144 / 65,536 = 49 s.
- Largest grain: 45 + 2,097,152 / 65,536 = 77 s.

A stalled 1 MiB read of 5 average grains can therefore hold the lock for
up to 5 × 49 = 245 s. Every other client on that session waits for that
time. This is the main sizing risk. A shared endpoint should not put
several SMB clients behind one current session. It needs the bounded
workers and independent cancellation that #217 is qualifying, and the
FUSE-free reader from #233.

On the server, 8 read permits bound concurrent bin reads per process. A
ninth waits up to 5 s and then gets a `503`
(`crates/granary-server/src/adapter.rs:622`,
`crates/granary-server/src/adapter.rs:498`). With one fetch in flight per
session, more than 8 concurrently cold sessions on one server would start
to see `503` answers. The client re-polls once after 500 ms
(`crates/granary-client/src/fetcher.rs:149`).

## Memory per client

A read allocates its output buffer and one grain at a time
(`crates/granary-vfs/src/read.rs:502-520`). One in-flight SMB read
therefore needs about R + Gmax:

- R = 1 MiB: 1 + 2 = 3 MiB per in-flight read.
- R at the 16 MiB ceiling: 16 + 2 = 18 MiB. With an 8 MiB format grain it
  is 24 MiB.

With today's single lock only one read is in flight per session. If each
client had one read in flight:

| C | In-flight reads at 3 MiB | Shared snapshot charge (E = 800,000) | Total estimate |
| --- | --- | --- | --- |
| 1 | 3 MiB | 100 MiB | 103 MiB |
| 2 | 6 MiB | 100 MiB | 106 MiB |
| 32 | 96 MiB | 100 MiB | 196 MiB |

These totals exclude SMB session, tree and open state, TLS state and the
process baseline. M4 measures the whole.

## Cache per client

The disk cache is one directory per reader with one writer lock
(`crates/granary-client/src/cache.rs:2068-2077`). Its default quota is
10 GiB (`crates/granary-cli/src/main.rs:819`). The cache has no per-user
separation. It belongs to the operator's trust domain
(`crates/granary-client/src/cache.rs:47-53`).

For an owner-only endpoint, one cache per pinned root is enough. The cache
then does not grow with C. The reserve on the cache filesystem is the
larger of 1 GiB and 5% of capacity:

- 100 GiB filesystem: 100 / 20 = 5 GiB reserve.
- 10 GiB filesystem: 10 / 20 = 0.5 GiB, raised to 1 GiB.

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
  with `tshark -r smb.pcapng -Y 'smb2.cmd == 8' -T fields -e smb2.read_length`
  and count create, query-directory and query-info commands per second.
  Count GranaryFS bin reads from the server's `served` events
  (`crates/granary-server/src/adapter.rs:2805-2813`).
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
- **#218:** the measured metadata scale replaces the E-based estimate.
- **#241:** Kerberos binding and enforced SMB 3.1.1 encryption change the
  per-connection cost. They are outside this note.

## Not covered

- The comparison of reusable SMB servers for maintenance, licensing and
  caller identity.
- The route decision and the implementation estimate, which need the
  probe evidence #225 asks for.
- Windows name handling against the 255-byte name limit, and the scope for
  Kerberos and SMB 3.1.1 encryption.
