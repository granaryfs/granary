# Read-only mount capability and metadata scale profile

This page records what was measured for the Linux read-only mount: how
long a cold open of a published revision takes as the tree grows, how
much memory `gran mount` used, and which kinds of program ran from the
mount. These are observations on one machine and a handful of generated
trees, not guaranteed limits. A different tree shape, name length,
network or kernel can give other numbers.

Everything here was measured on December 17, 2026 at commit `930bfd7f`, in
a cloud container with 4 vCPUs (Intel Xeon, 2.30 GHz), 15 GiB of memory
and Linux 6.18 on x86_64, running as root with `/dev/fuse` available. It
was not a lab host.

## Cold open as the tree grows

Before a mount serves its first request it resolves the root and fetches
and checks the revision's binmap, its sheaf and its whole manifest tree
structure. The ignored `metadata_scale_sweep` test in
`crates/granary-client/tests/metadata_scale.rs` publishes a generated
tree into an in-process store and opens it with
`PublishedRevision::open`, without HTTP, TLS, FUSE or the kernel. That
open reads the same objects as `MountSession::open` but schedules them
differently: it is given the sequence number, uses no cache and turns the
startup manifest prefetch off, while a mount asks the server for the
newest sequence number, reads through its cache and prefetches the
manifest by default. The prefetch changes how many rounds the walk takes,
not which objects it reads, so the store call counts below hold for a
mount (the real mount below confirms them), but the delayed open times
describe the sweep's cacheless reader, not a mount under the same delay.
The sweep can hold every store call for a fixed delay to stand in for a
round trip; that delay is emulated on one thread, not real network
latency.

Every tree below has 600-byte files, 10 files in each folder and 10
folders in each top-level folder unless the row says otherwise. Each tree
was the first revision of its volume.

| Tree | Files | Store calls during open | Open, no delay | Open, 2 ms per call | Open, 20 ms per call |
| --- | --- | --- | --- | --- | --- |
| 10 top-level folders | 1,000 | 116 | 1 ms | 88 ms | 0.6 s |
| 100 top-level folders | 10,000 | 1,106 | 12 ms | 0.66 s | 4.4 s |
| 300 top-level folders | 30,000 | 3,309 | 45 ms | 2.0 s | 13 s |
| 1,000 top-level folders | 100,000 | 11,017 | 0.24 s | 6.6 s | 43 s |
| 3,000 top-level folders | 300,000 | 33,033 | 1.6 s | 21 s | 130 s |
| 8,000 top-level folders | 800,000 | 88,101 | 9.0 s | not run | 352 s |
| 3 levels of 10 folders, 1 file in each bottom folder | 10,000 | 11,116 | 75 ms | 7.0 s | 47 s |
| 100 top-level folders of 100 files, no subfolders | 10,000 | 106 | 7 ms | 86 ms | 0.54 s |
| 1 top-level folder, 4 folders of 2,500 files | 10,000 | 51 | 7 ms | 53 ms | 0.33 s |

What the rows show:

- Store calls during open are one for the root, three for the binmap
  index, bin table and sheaf, one per binmap shard, and one per manifest
  structure node. A folder with up to 256 entries is one node. A larger
  folder is split into leaves of at most 256 entries, as even as
  possible, under interior nodes of at most 256 children, so a folder of
  n entries is ceil(n / 256) leaves plus one interior node up to 65,536
  entries. A fresh binmap has one entry per distinct ID in the union of
  file data grains and manifest structure nodes. Each sweep file fits in
  one grain; the probe's 8 MiB blob spans multiple grains. On a full
  build with E total entries, the publisher chooses the smallest
  permitted prefix width b for which integer division of 49 × E by 2^b
  gives at most 1 MiB. It respects the existing and configured minimum
  widths and uses at most 12 bits even if the target is unmet. Partial
  builds retain the existing width. Entries are routed to the 2^b shards
  by digest prefix, so individual shards can exceed the 1 MiB target;
  the encoded shard cap is 8 MiB. The 4- and 64-shard rows set minimum
  widths of 2 and 6 bits. Sweep totals reconcile as 4 + shards +
  structure nodes, and the mount rows below as 3 + shards for metadata
  objects and shards.
- So the file count changes the calls through folders, through folders
  of more than 256 entries, and through shards: 10,000 files cost 51
  calls in four folders of 2,500 and 11,116 calls in a deep tree of
  one-file folders, and the 800,000-file tree needs 64 shards.
- At most 9 or 10 calls were in flight at once in every delayed row, so
  with a per-call delay the open time grows with the calls. At 20 ms per
  call, the 100,000-file tree took 43 seconds. Subtracting the undelayed
  wall time and dividing by 20 ms gives about 2,145 delay equivalents, or
  about 5 calls per equivalent. This is a wall-time estimate, which
  includes any extra timer and execution overhead, not a count of
  scheduling rounds.
- Splitting the binmap into 4 or 64 shards (10,000 files) added 3 or 63
  calls and raised the open at 20 ms per call from 4.4 s to 4.5 s and
  5.7 s.
- 90% duplicate file contents (10,000 files) halved the bytes fetched
  but not the calls, and 40,000-byte files instead of 600-byte files
  changed neither; the open reads structure, not file contents.
- The 800,000-file tree's 88,101 calls are 1 root, 3 metadata objects,
  64 shards, 33 nodes for the top folder of 8,000 entries (32 leaves and
  one interior node), 8,000 top-level folders and 80,000 folders below
  them. It opened in 9.0 s with no delay. At 20 ms per call it took
  352 s; the same calculation gives about 17,100 delay equivalents,
  again about 5 calls per equivalent.
- The 800,000-file tree opened under the 256 MiB metadata budget that
  `gran mount`, `gran cat` and Explore share. A larger tree of the same
  shape can be refused by that budget before it opens.

This model gives the measured call count for every row:

| Tree | Structure nodes | Shards | Predicted calls | Measured calls |
| --- | --- | --- | --- | --- |
| 1,000 files | 111 | 1 | 116 | 116 |
| 10,000 files | 1,101 | 1 | 1,106 | 1,106 |
| 30,000 files (top folder 300 entries: 2 leaves, 1 interior) | 3,303 | 2 | 3,309 | 3,309 |
| 100,000 files (top folder 1,000 entries: 4 leaves, 1 interior) | 11,005 | 8 | 11,017 | 11,017 |
| 300,000 files (top folder 3,000 entries: 12 leaves, 1 interior) | 33,013 | 16 | 33,033 | 33,033 |
| 800,000 files (top folder 8,000 entries: 32 leaves, 1 interior) | 88,033 | 64 | 88,101 | 88,101 |
| 3 levels of 10 folders | 11,111 | 1 | 11,116 | 11,116 |
| 100 folders of 100 files | 101 | 1 | 106 | 106 |
| 4 folders of 2,500 files (each 10 leaves, 1 interior) | 46 | 1 | 51 | 51 |
| 10,000 files, 90% duplicate contents | 1,101 | 1 | 1,106 | 1,106 |
| 10,000 files, 4 shards | 1,101 | 4 | 1,109 | 1,109 |
| 10,000 files, 64 shards | 1,101 | 64 | 1,169 | 1,169 |
| 10,000 files of 40,000 bytes | 1,101 | 1 | 1,106 | 1,106 |

The sweep also reports a change in resident memory around the open. It
read under 0.3 MiB for every row, which is not a useful measure of the
reader's memory, so peak memory was measured on a real mount instead.

To repeat the 100,000-file row:

```sh
env -u GRANARY_SCALE_SOURCE \
  GRANARY_SCALE_ROWS='n100k,1000,1,10,10,600,0,0' \
  GRANARY_SCALE_DELAY_MS=20 GRANARY_SCALE_SPLIT=0 \
  cargo test --release --locked -p granary-client --test metadata_scale -- \
  --ignored --nocapture --exact metadata_scale_sweep
```

Each row is `name,groups,depth,branch,files_per_dir,file_bytes,dup_permille,prefix_bits`.
The other rows used `n1k,10,1,10,10,600,0,0`, `n10k,100,1,10,10,600,0,0`,
`n30k,300,1,10,10,600,0,0`, `n300k,3000,1,10,10,600,0,0`,
`n800k,8000,1,10,10,600,0,0`, `deep3-10k,10,3,10,1,600,0,0`,
`deep0-10k,100,0,1,100,600,0,0`, `wide-10k,1,1,4,2500,600,0,0`,
`dup90-10k,100,1,10,10,600,900,0`, `shards4-10k,100,1,10,10,600,0,2`,
`shards64-10k,100,1,10,10,600,0,6` and `bins-10k-big,100,1,10,10,40000,0,0`,
each in its own process. Every run reports the open both with no delay
and with `GRANARY_SCALE_DELAY_MS`, which was 2 and then 20.

## A real mount

`scripts/mount-capability-probe.sh` starts `granary-server` on
127.0.0.1 with a memory store, publishes a small tree with
`gran publish`, mounts it read-only with `gran mount --root-key`, runs the
checks below and then mounts it a second time. It fails if any check
fails, if `gran mount` does not exit 0 after SIGTERM, or if a mount is
left behind. `GRANARY_PROBE_FILES=N` adds N small files, 100 to a folder,
to the published tree. Run it as root from the repository, after
`cargo build --release --locked -p granary-cli -p granary-server`:

```sh
GRANARY_PROBE_FILES=100000 scripts/mount-capability-probe.sh target/release
```

Every check passed with 6, 10,006, 100,006 and 300,006 published files:

| Check | Result |
| --- | --- |
| Run an ELF that loads a shared library by `$ORIGIN` rpath | ran |
| Run the same ELF through the dynamic loader named in its program header | ran |
| `dlopen` the shared library from Python's `ctypes` | loaded |
| Import a Python C extension | imported |
| Run a class from a JVM class path and a jar with `java -jar` | ran |
| `mmap` an 8 MiB file and hash the mapping | matched the published bytes |
| Create a file | refused with `EROFS` (errno 30) |

The mount options were `ro,nosuid,nodev,relatime`.

The probe then published a second revision of the same volume, with
different contents for the 8 MiB file and one new file, while another
process held the file open and mapped:

| After the second publication | Result |
| --- | --- |
| Read through the held descriptor | first revision |
| Read through the held mapping | first revision |
| A new open of the same path | first revision |
| The new file | not found (`ENOENT`) |
| After unmounting and mounting again | second revision, the new file readable, and the ELF still ran |

A read-only mount keeps serving the revision it resolved when it
started, so it does not pick up later publications; see
[re-mount a read-only publication](operating-a-mount.md#re-mount-a-read-only-publication). Mounting again is how a
reader moves to a new revision.

Time from launching `gran mount` until the mount appeared in
`/proc/self/mountinfo`, and the process's peak resident memory (`VmHWM`):

| Published files | Mount ready, first mount | Mount ready, second mount | Peak RSS, first mount | Peak RSS, second mount |
| --- | --- | --- | --- | --- |
| 6 | 54 ms | 57 ms | 18.7 MiB | 17.4 MiB |
| 10,006 | 90 ms | 90 ms | 20.9 MiB | 21.4 MiB |
| 100,006 | 428 ms | 458 ms | 41.3 MiB | 43.9 MiB |
| 300,006 | 1,159 ms | 2,967 ms | 85.5 MiB | 92.7 MiB |

The probe looks for the mount by starting a Python process for each look,
so these times have a resolution of tens of milliseconds. Differences of
that size between them are not meaningful.

Peak RSS covers the startup open and the checks, which read only the
probe's few files. At 300,006 files the second mount, which opens the
second revision, took more than twice as long as the first; the cause was
not investigated. The server ran on the same host, so these times
include HTTP and TLS but almost no network delay. The mounts used the
default startup manifest prefetch: the probe unsets
`GRANARY_NO_MANIFEST_PREFETCH` for each mount, so a caller's opt-out
cannot turn it off. The second mount reused the first mount's cache
directory.

The probe also prints the mount's own startup counters, which count the
objects the open asked for whether or not the cache had them. On the
first mount they match the call model from the sweep, with the mount's
two requests for the newest sequence number and the root in place of
the sweep's one root call. The probe tree has 5 folders besides `tree/`,
and `tree/` holds one folder per 100 files, so it is split once it has
more than 256 entries:

| Published files | Structure nodes, predicted | Structure nodes requested | Shards, predicted | Metadata objects and shards, predicted | Requested |
| --- | --- | --- | --- | --- | --- |
| 6 | 6 | 6 | 1 | 4 | 4 |
| 10,006 | 107 | 107 | 1 | 4 | 4 |
| 100,006 | 1,011 (`tree/` is 4 leaves and 1 interior) | 1,011 | 8 | 11 | 11 |
| 300,006 | 3,019 (`tree/` is 12 leaves and 1 interior) | 3,019 | 16 | 19 | 19 |

The second mount asked for the same counts, and the cache already held
all but 6 to 20 of them.

## Not measured

- Overlapping retained generations: the sweep opens one revision of a
  fresh volume, and the probe publishes only two revisions.
- Real network latency: the container had no `tc` netem, so latency was
  only the sweep's emulated per-call delay.
- A writable mount picking up other writers' commits, which this page
  does not cover.
- setuid programs (the mount is `nosuid`), arm64, and userspaces other
  than the container's glibc, CPython 3 and OpenJDK.

No unsupported case was found among the checks above.
