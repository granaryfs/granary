<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Internal verified reader: inventory

**Status** · Draft inventory for #233. Line numbers refer to main at
`1ab45bc9`. This note proposes no interface.

## Scope

GranaryFS plans an internal reader for native adapters. It would verify a
snapshot pin, look up directory entries and read exact byte ranges
(`README.md:128-131`). Issue #233 calls for a build without FUSE and a
consumer that exercises the interface. Root generation, cancellation and
trust decisions must be explicit at the adapter boundary. The published
contract must cover limits, key custody, live handles and held generations.

The checks in #233 cover returned bytes, refusal of corrupt or missing
objects, independent cancellation, mixed cold and warm reads, isolation of
held generations and key custody boundaries.

What can a reader reuse today, and which parts bring in FUSE?

## Crate boundaries today

- **`granary-vfs`** has one direct dependency, `granary-core`
  (`crates/granary-vfs/Cargo.toml:14-15`). Outside tests, `no_std` limits
  direct use of `std`, but `granary-core` still links it
  (`crates/granary-vfs/src/lib.rs:17-27`, `:38`).
- **`granary-fuse`** depends on `granary-vfs` and `fuser`
  (`crates/granary-fuse/Cargo.toml:14-17`). Its `MountBackend` extends
  `GrainFetch` (`crates/granary-fuse/src/source.rs:343-348`).
- **`granary-client`** depends on both `granary-vfs` and `granary-fuse`.
  The latter brings in `fuser` (`crates/granary-client/Cargo.toml:33-39`,
  `:142-145`). The `MountOptions` comment incorrectly credits the CLI
  with adding the client's dependency on `granary-fuse`
  (`crates/granary-client/src/mount.rs:76-82`).
- **`granary-cli`** directly depends on all three crates and `fuser`
  (`crates/granary-cli/Cargo.toml:28-39`). **`granary-server`** lists
  `granary-vfs` as a dev-dependency
  (`crates/granary-server/Cargo.toml:140`, `:193`).

The tables track crate dependencies. Code marked “through `granary-client`”
can run without a mount.

## Inventory by need

### 1. Snapshot pin

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| `PublishedRevision::open` at an explicit sequence | `crates/granary-client/src/published.rs:243-294` | Yes, through `granary-client` |
| Resolve the requested root | `crates/granary-client/src/resolve.rs:1806-1822` | Yes, through `granary-client` |
| Validate the binmap, sheaf and manifest tree | `crates/granary-client/src/resolve.rs:1824-1834`, `:1921-1960` | Yes, through `granary-client` |
| Build a snapshot and read its manifest ID | `crates/granary-vfs/src/snapshot.rs:709-716`, `:879-881` | No |
| Mount snapshot with `FUSE_SERVE_LIMITS` | `crates/granary-client/src/mount.rs:2024-2040` | Yes |

`PublishedRevision` is the revision browser used by `gran explore`
(`crates/granary-cli/src/command/explore/revision.rs:49-62`).
It runs without a mount or cache but uses grain helpers from the client's
`mount` module (`crates/granary-client/src/published.rs:43-50`).
The browser blocks on its own current-thread Tokio runtime, which complicates
use in async adapters (`crates/granary-client/src/published.rs:56-62`, `:252-265`).

The browser checks that each reachable grain has a binmap entry.
At sequence 1 it also checks that the sheaf has no parent
(`crates/granary-client/src/resolve.rs:2353-2361`). It neither walks
ancestry nor applies a freshness floor
(`crates/granary-client/src/published.rs:8-19`).

The resolver charges metadata against a 256 MiB budget. This accounting
model sets no ceiling on peak memory
(`crates/granary-client/src/resolve/budget.rs:31-55`).

`ServeLimits` controls which symlink targets a snapshot admits
(`crates/granary-vfs/src/snapshot.rs:97-122`). The format allows 4,096
bytes (`crates/granary-core/src/manifest/name.rs:10-11`). The FUSE adapter admits
4,095 (`crates/granary-fuse/src/lib.rs:110`, `:134-140`). The browser
uses `ServeLimits::UNBOUNDED` because it sends no `readlink` reply
(`crates/granary-client/src/published.rs:295-305`).

### 2. Lookup and listing

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| `Snapshot::lookup` without inode counts | `crates/granary-vfs/src/snapshot.rs:767-811` | No |
| Stream entries from a cursor through a callback | `crates/granary-vfs/src/snapshot.rs:813-875` | No |
| Attributes and symlink targets | `crates/granary-vfs/src/attr.rs:70`, `:104-115` | No |
| Register and forget kernel lookups | `crates/granary-vfs/src/inode.rs:133-145`, `:278-293` | No |
| Resolve an inode to path, parent node and kind | `crates/granary-vfs/src/inode.rs:38-44`, `:172-176` | No |
| Find both directory and parent | `crates/granary-vfs/src/listing.rs:32-48` | No |
| `PublishedRevision::list` pages | `crates/granary-client/src/published.rs:324-369` | Yes, through `granary-client` |

`Snapshot::readdir` uses the caller's parent ID for `..`. For a non-root
directory, `dir_and_parent` looks up the directory's own node in the
parent returned by `InodeTable::resolve`. The root is its own parent.
The browser skips both `.` and `..`.

### 3. Byte ranges

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| `Snapshot::read_plan` for inline or spilled grain lists | `crates/granary-vfs/src/read.rs:443-471` | No |
| `Snapshot::read_at` by offset and size | `crates/granary-vfs/src/read.rs:473-525` | No |
| Synchronous `GrainFetch` and optional `grain_pair` | `crates/granary-vfs/src/source.rs:39-72` | No |
| Shared binmap lookup and checked fetch | `crates/granary-client/src/mount.rs:421-488`, `:493-518` | Yes, through `granary-client` |
| Read-only mount cache and retained RAM grains | `crates/granary-client/src/mount.rs:1916-1949` | Yes |
| Cache-free preview source | `crates/granary-client/src/published.rs:520-532` | Yes, through `granary-client` |
| Writable reads through bound objects | `crates/granary-fuse/src/filesystem/write.rs:210-249` | Yes |
| Reader errors | `crates/granary-vfs/src/snapshot.rs:288-303` | No |
| Reader errors to errno | `crates/granary-fuse/src/errno.rs:31-42` | Yes |

A plan allows up to 4,096 grain contributions. `read_at` refuses requests
above 16 MiB (`crates/granary-vfs/src/read.rs:33-56`, `:92-99`). It
borrows the source mutably and returns an owned buffer clipped at EOF.
The source verifies each grain ID. The engine checks the exact length
again before copying (`crates/granary-vfs/src/read.rs:414-438`).

`grain_pair` can supply two successive contributions. A benchmark-only
environment switch lets the read-only CLI mount merge touching ranges
(`crates/granary-cli/src/attach.rs:3014-3021`). The merged
request gets a third of the first read's network budget. If it fails, the
separate reads and their retries share what remains
(`crates/granary-client/src/mount.rs:563-573`).

The browser shows at most the first 64 KiB. `plan_preview` sums the
mapped compressed lengths without making a request
(`crates/granary-client/src/published.rs:53-54`, `:372-398`).

The fetcher distinguishes corruption from a missing remote object
(`crates/granary-client/src/fetcher.rs:314-347`,
`crates/granary-core/src/rootstore.rs:233-234`). The shared fetch helper
turns the error into a message. `read_at` reduces source failures to
`ReaderError::GrainUnavailable`. The browser saves the message in
`BrowseError::Grain` (`crates/granary-client/src/published.rs:444-452`,
`:506-516`). FUSE maps `ReaderError::NotFound` to `ENOENT` and every
other reader error to `EIO`. Writable reads have a separate error path
(`crates/granary-client/src/writable_start.rs:1208-1250`).

### 4. Cancellation

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| Preview flag checks | `crates/granary-client/src/published.rs:400-426`, `:506-512` | Yes, through `granary-client` |
| Read-only request and fetch | `crates/granary-fuse/src/filesystem.rs:1594-1613`, `:1053-1073` | Yes |
| Sync cancellation to `EINTR` | `crates/granary-fuse/src/source.rs:78-84` | Yes |
| Callback outcome classification for `EINTR` | `crates/granary-fuse/src/callback.rs:175-182` | Yes |

The preview checks before lookup, before each grain fetch and after the
read. A fetch in progress runs to completion. If a check sees the flag,
`BrowseError::Cancelled` takes precedence over bytes or errors.

Read-only FUSE reads take no cancellation input. Neither `granary-fuse`
nor `granary-vfs` handles `FUSE_INTERRUPT`. Classifying `EINTR` as
`Cancelled` only reports an outcome.

### 5. Live handles

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| Open, match and release handles | `crates/granary-vfs/src/handle.rs:66-115` | No |
| Take and drop inode holds | `crates/granary-vfs/src/inode.rs:329-349` | No |
| Open read-only files and directories | `crates/granary-fuse/src/filesystem.rs:938-947`, `:1033-1044` | Yes |
| Release a live handle | `crates/granary-fuse/src/filesystem.rs:1086-1110` | Yes |
| Mount state and mutex | `crates/granary-fuse/src/filesystem.rs:77-83`, `:803-810` | Yes |
| One FUSE worker | `crates/granary-fuse/src/options.rs:74-76` | Yes |

A live handle pairs a table entry with an inode hold. The hold keeps the
inode resident after its lookup count reaches zero
(`crates/granary-vfs/src/inode.rs:46-51`). Read-only file open takes the
hold first. Directory open checks both tables for capacity, registers
the handle, then takes the hold. `HandleTable::matches` checks handle,
inode and kind. Release drops the hold only for a live handle of the
requested kind.

Read-only fetches hold the mount mutex. Writable reads can take ownership
of the state and prepare immutable objects outside the mutex
(`crates/granary-fuse/src/filesystem/write.rs:225-242`).

### 6. Held generations

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| Mount-wide generation stamp shared by all inodes | `crates/granary-vfs/src/inode.rs:192-201` | No |
| Read-only CLI mount sets the generation stamp from wall-clock seconds | `crates/granary-cli/src/attach.rs:3040-3048` | Yes |
| Publication identity from `info()` | `crates/granary-client/src/published.rs:80-91`, `:287-294`, `:318-322` | Yes, through `granary-client` |

Two mounts started in the same second can share a generation stamp.
`PublishedRevision` owns one immutable snapshot
(`crates/granary-client/src/published.rs:56-67`,
`crates/granary-vfs/src/snapshot.rs:34-36`). Its sequence and stored root
ID identify the publication.

The writable mount retains enough of the outgoing view for open handles
to keep reading replaced files (`crates/granary-client/src/writable_start/sync.rs:2176-2195`,
`crates/granary-client/src/writable_store/content.rs:53-61`).
The #132 pilot would let new traversals through `latest` pick up a newer
publication while existing traversals stay pinned (`README.md:67-74`).
How should a portable reader retain and limit complete snapshots?

### 7. Trust decisions

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| Keyed and unkeyed root checks | `crates/granary-client/src/resolve.rs:1012-1018`, `:1044-1056` | Yes, through `granary-client` |
| Trust one public key | `crates/granary-client/src/resolve.rs:981-1002` | Yes, through `granary-client` |
| Select exactly one mount trust mode | `crates/granary-client/src/mount.rs:1609-1657` | Yes |

Both verifiers decode the root and check volume and sequence. Only a
keyed verifier checks the signature. Unkeyed browsing gives integrity
only. After open, callers can inspect `info().signature_checked` and
compare `info().root_id` with an expected root ID. The mount's
`--manifest-root` mode checks the manifest ID before loading the tree
(`crates/granary-client/src/mount.rs:1354-1389`).

Issue #236 asks what signed root, publisher trust, rollback floors and pin
evidence a protected reader needs, including after publisher key rotation
or a restore.

### 8. Key custody

| Part | Where | Depends on FUSE today? |
| --- | --- | --- |
| Optional client TLS credential | `crates/granary-client/src/http_store.rs:680-710` | Yes, through `granary-client` |
| `open_private_key` owner and mode checks | `crates/granary-client/src/custody.rs:54-78` | Yes, through `granary-client` |

Root signature verification uses a public key. Client TLS authentication uses a
separate private key. `open_private_key` requires the specified owner UID
and no group or other permission bits. It requires a regular file with
exactly one link and refuses a symlink at the final path component
(`crates/granary-client/src/fsguard.rs:281-304`, `:407-425`).

On macOS the check rejects ACL `ALLOW` entries and inspection failures.
It treats `ENOENT` from ACL lookup as no ACL
(`crates/granary-client/src/custody.rs:336-351`, `:408-458`).
The non-Apple helper skips ACL inspection (`crates/granary-client/src/custody.rs:498-516`).
Linux mode bits reflect the POSIX ACL mask but can miss NFSv4 grants
(`crates/granary-client/src/custody.rs:26-29`).

## What waits on #217 and #218

Issue #233 needs evidence from both issues on concurrency and held generations.

- **#217** requires bounds on workers, queues and cache memory so a blocked
  cold read leaves cached reads and metadata responsive on the same mount.
  How can immutable read planning stay separate from shared cache access
  and network waits? With 1, 8 and 32 readers, can each request cancel
  independently and do held generations stay isolated?
- **#218** calls for startup times and peak resident memory for the Linux
  read-only mount across tree shapes, file counts, network delays and
  overlapping generations.
  It also asks which workloads keep reading correctly as generations change.
  The `metadata_scale` harness samples process-wide resident memory before
  and after the browser opens a revision on Linux
  (`crates/granary-client/tests/metadata_scale.rs:688-724`).
- **Not waiting.** Lookup, listing, range planning and handle tables
  already live in `granary-vfs`. Checked fetches, verifier selection and
  key custody can run without mounting but still depend on FUSE through
  `granary-client`.

## Gaps an extraction would close

Issue #233 leaves these design choices open.

1. How should the reader build without FUSE?
   - A separate reader crate could keep FUSE out of its dependencies.
     Shared helpers would need to move or become accessible across crates.
   - An optional FUSE feature in `granary-client` could keep helpers in place.
     Mount code would need feature guards and both builds would need checks.
2. Which `ServeLimits` bound fits each adapter's symlink replies?
3. Should adapters get distinct errors for missing and corrupt objects?
4. Can one request cancel its network wait while other reads continue?
5. How many complete snapshots may a reader retain?
6. How should adapters get the pinned sequence and root ID separately
   from the generation stamp?
7. How should a Linux reader that holds a private client credential
   handle NFSv4 ACL grants?

## Not covered

- This inventory leaves interface and implementation choices open.
- It draws on source and manifests and reports no build, test or
  benchmark results.
- Native adapter integration is outside this inventory.
