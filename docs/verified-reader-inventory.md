<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Internal verified reader: inventory

**Status** · Draft inventory for issue #233. It lists what a FUSE-free
reader would need from existing code and which parts wait on #217 and
#218. It proposes no interface. Line numbers refer to main at
`e1553998`.

## Scope

Issue #233 asks for an internal reader for a verified snapshot pin,
directory lookup and byte ranges that native adapters can use without
FUSE. Root generation, cancellation and trust decisions must stay explicit
at the adapter boundary. Consumers must know how to handle key custody,
live handles and held generations.

This note answers one question: for each of those needs, what code exists
today, where, and is it FUSE-free?

## Crate boundaries today

- **granary-vfs is FUSE-free.** Its only dependency is granary-core
  (`crates/granary-vfs/Cargo.toml:14-15`). It builds `no_std` outside
  tests (`crates/granary-vfs/src/lib.rs:38`). It exports the snapshot,
  inode table, handle table, listing helper, read limits and the
  `GrainFetch` source trait (`crates/granary-vfs/src/lib.rs:50-59`).
- **granary-fuse is the FUSE adapter.** It depends on `fuser`
  (`crates/granary-fuse/Cargo.toml:15`). Its `MountBackend` trait is what
  the adapter is generic over, and it extends `GrainFetch`
  (`crates/granary-fuse/src/source.rs:343-352`).
- **granary-client links granary-fuse.** It has a path dependency on
  granary-fuse (`crates/granary-client/Cargo.toml:33-35`) and no direct
  `fuser` edge (`crates/granary-client/Cargo.toml:142-147`). So any
  reader built inside granary-client today still pulls `fuser` into its
  package closure.
- **A doc comment disagrees.** `MountOptions` says the CLI adds the
  granary-client to granary-fuse edge, not this crate
  (`crates/granary-client/src/mount.rs:64-95`). The manifest shows this
  crate adds it (`crates/granary-client/Cargo.toml:35`). The reader work
  should settle which is meant.

## Inventory by need

### 1. Snapshot pin

| Part | Where | FUSE-free |
| --- | --- | --- |
| Resolve one root at an explicit seq; check its signature only under a keyed verifier | `crates/granary-client/src/published.rs:243-260` | Yes, but in granary-client |
| Signature check or decode only, by verifier | `crates/granary-client/src/resolve.rs:1044-1056` | Yes |
| Root and manifest checks it runs | `crates/granary-client/src/published.rs:4-24` | Yes |
| Build a `Snapshot` from the resolved tree | `crates/granary-vfs/src/snapshot.rs:709-710` | Yes |
| Name the pinned manifest | `crates/granary-vfs/src/snapshot.rs:879-880` | Yes |
| Mount's own snapshot build | `crates/granary-client/src/mount.rs:2024-2040` | No: takes `FUSE_SERVE_LIMITS` |
| FUSE serve limits | `crates/granary-fuse/src/lib.rs:131-137` | No |

`PublishedRevision` is today's closest FUSE-free reader. It opens one
named seq with no cache, under a keyed or unkeyed verifier, and does not
walk ancestry (`crates/granary-client/src/published.rs:4-24`). Only a
keyed verifier checks the root's signature. An unkeyed verifier's
`check_head` decodes the root and checks its volume and seq, with no
signature check (`crates/granary-client/src/resolve.rs:1050-1055`).
`RevisionInfo::signature_checked` records which of the two ran
(`crates/granary-client/src/published.rs:88-91`, `:287-294`). A snapshot
is immutable for the life of its owner
(`crates/granary-vfs/src/snapshot.rs:30-36`).

The mount's snapshot names `FUSE_SERVE_LIMITS` directly, on the stated
ground that every mount goes through the same adapter
(`crates/granary-client/src/mount.rs:2024-2040`). A native adapter would
need its own `ServeLimits` value.

### 2. Lookup and listing

| Part | Where | FUSE-free |
| --- | --- | --- |
| Name lookup in a directory | `crates/granary-vfs/src/snapshot.rs:767-768` | Yes |
| Directory pages | `crates/granary-vfs/src/snapshot.rs:819-820` | Yes |
| Inode lookup with counts | `crates/granary-vfs/src/inode.rs:133-134` | Yes |
| Inode to path, parent directory node and kind | `crates/granary-vfs/src/inode.rs:172-176` | Yes |
| Forget | `crates/granary-vfs/src/inode.rs:280-281` | Yes |
| Directory and parent pair | `crates/granary-vfs/src/listing.rs:32-33` | Yes |
| Paged listing for a published revision | `crates/granary-client/src/published.rs:336-337` | Yes |

`InodeTable::resolve` returns the node of the directory the entry lives
in, which is the entry's parent for every inode but the root
(`crates/granary-vfs/src/inode.rs:38-44`, `:172-176`). Listing a non-root
directory takes one more lookup in that parent to reach the directory's
own node, which `dir_and_parent` does
(`crates/granary-vfs/src/listing.rs:37-48`).

Inode and forget semantics follow the kernel's lookup counts. A native
adapter that has no such counts can use `Snapshot::lookup` and
`Snapshot::readdir` directly.

### 3. Byte ranges

| Part | Where | FUSE-free |
| --- | --- | --- |
| Read plan for a range | `crates/granary-vfs/src/read.rs:450-451` | Yes |
| Read a range into a buffer | `crates/granary-vfs/src/read.rs:479-480` | Yes |
| Grain source trait | `crates/granary-vfs/src/source.rs:44-72` | Yes |
| Hash and exact length check per grain | `crates/granary-client/src/mount.rs:493-518` | Yes |
| Mount's grain source | `crates/granary-client/src/mount.rs:579-582` | Yes, but bound to `MountSession` |
| Published reader's cache-free source | `crates/granary-client/src/published.rs:493-531` | Yes |
| Reader errors | `crates/granary-vfs/src/snapshot.rs:288-300` | Yes |
| Errors to errno | `crates/granary-fuse/src/errno.rs:31-42` | No |

`GrainFetch::grain` takes `&mut self`
(`crates/granary-vfs/src/source.rs:44-56`), so one source serves one read
at a time. Every grain is checked against its id and declared length
before use (`crates/granary-client/src/mount.rs:493-518`). The FUSE
adapter maps `NotFound` to `ENOENT` and every other reader error to `EIO`
(`crates/granary-fuse/src/errno.rs:31-42`). A native adapter needs its own
mapping, and corrupt and missing objects both arrive as
`GrainUnavailable` today.

### 4. Cancellation

| Part | Where | FUSE-free |
| --- | --- | --- |
| Preview with a cancel flag | `crates/granary-client/src/published.rs:415-416` | Yes |
| Cancel checked before each grain | `crates/granary-client/src/published.rs:507-512` | Yes |
| Sync-path cancel to `EINTR` | `crates/granary-fuse/src/source.rs:78-84` | No |
| `EINTR` from a callback to cancel | `crates/granary-fuse/src/callback.rs:175-182` | No |

Only the published reader's preview takes a cancel flag, and it checks it
between grains. No FUSE `INTERRUPT` handling exists in granary-fuse or
granary-vfs (`grep -rni interrupt crates/granary-fuse/src
crates/granary-vfs/src` finds none). Cancellation of a read already waiting
on the network is not available on main. Per-request cancellation is in
#217's scope.

### 5. Live handles

| Part | Where | FUSE-free |
| --- | --- | --- |
| Open a handle | `crates/granary-vfs/src/handle.rs:66-67` | Yes |
| Release a handle | `crates/granary-vfs/src/handle.rs:108-109` | Yes |
| Hold an inode for an open handle | `crates/granary-vfs/src/inode.rs:329-336` | Yes |
| Drop that hold | `crates/granary-vfs/src/inode.rs:339-349` | Yes |
| Pair the two holds | `crates/granary-fuse/src/filesystem.rs:942-945`, `:1088-1105` | No |
| Adapter state behind one mutex | `crates/granary-fuse/src/filesystem.rs:103` | No |
| One FUSE worker thread | `crates/granary-fuse/src/options.rs:76` | No |

The handle table is FUSE-free. An open handle takes two holds: an entry
in the handle table and a handle count on the inode, which keeps the
inode resident after its lookup count reaches zero
(`crates/granary-vfs/src/inode.rs:49-51`). The FUSE adapter takes the
inode hold before the handle (`crates/granary-fuse/src/filesystem.rs:942-945`)
and drops it only when `HandleTable::release` returns an inode
(`crates/granary-fuse/src/filesystem.rs:1088-1105`), so a duplicate or
wrong-kind release changes nothing
(`crates/granary-vfs/src/handle.rs:100-107`). A native adapter has to keep
that pairing. The serialisation that makes both tables safe to share today
also lives in the adapter: one mutex around the mount state and one worker
thread.

### 6. Held generations

| Part | Where | FUSE-free |
| --- | --- | --- |
| Inode table generation field | `crates/granary-vfs/src/inode.rs:27` | Yes |
| Set at construction | `crates/granary-vfs/src/inode.rs:97` | Yes |
| Read back | `crates/granary-vfs/src/inode.rs:199` | Yes |
| Read-only CLI mount's stamp, from wall-clock seconds | `crates/granary-cli/src/attach.rs:2952-2960` | No: CLI |
| Published revision's seq and stored root id | `crates/granary-client/src/published.rs:80-85`, `:287-294` | Yes |
| Read them back | `crates/granary-client/src/published.rs:320-322` | Yes |

Two different numbers go by "generation". The inode table carries one
stamp for every inode it hands out, for the kernel. It is not the root
generation the scope asks for: the read-only CLI mount sets it from
wall-clock seconds, so two mounts started in the same second share it
(`crates/granary-cli/src/attach.rs:2952-2960`). The root generation is the
revision a reader serves. The published reader exposes it as
`RevisionInfo`'s seq and stored root id, as two separate fields
(`crates/granary-client/src/published.rs:80-85`, `:287-294`, `:320-322`).
Nothing on main holds two
snapshots at once in one reader. Held generations, and their bound, arrive
with #132. #217 and #218 own the evidence for them.

### 7. Trust decisions

| Part | Where | FUSE-free |
| --- | --- | --- |
| Verifier, keyed or unkeyed | `crates/granary-client/src/resolve.rs:919-920` | Yes |
| One trusted key | `crates/granary-client/src/resolve.rs:984-990` | Yes |
| Mount trust gate | `crates/granary-client/src/mount.rs:1609-1657` | Yes, but in `MountSession::open` |

`PublishedRevision::open` takes the verifier as an argument
(`crates/granary-client/src/published.rs:243-260`), so the trust decision
is already the caller's. Floors are not applied there. The options for
floors and publisher trust are in #236.

### 8. Key custody

| Part | Where | FUSE-free |
| --- | --- | --- |
| Open a private key file with owner and mode checks | `crates/granary-client/src/custody.rs:54-60` | Yes |

A reader that only verifies roots needs public keys only. Private key
custody matters when the reader also holds a client credential for the
server. The custody check refuses a symlink, a file with more than one
link, another owner and any group or other mode bits
(`crates/granary-client/src/custody.rs:50-78`). It refuses a granting ACL
on macOS only. Off Apple the ACL check returns `Ok` without looking
(`crates/granary-client/src/custody.rs:498-516`). Linux POSIX.1e ACLs show
in the group mode bits, but an `NFSv4` ACL presented by a Linux client
does not, and the module leaves that grant uncovered
(`crates/granary-client/src/custody.rs:26-29`).

## What waits on #217 and #218

- **#217** (open). Separating read planning from cache coordination and
  network waits, per-request cancellation, held-generation isolation, and
  1, 8 and 32 reader runs. Parts 3, 4, 5 and 6 above depend on it. Today
  `GrainFetch::grain` takes `&mut self`
  (`crates/granary-vfs/src/source.rs:44-56`) and the adapter serialises on
  one mutex (`crates/granary-fuse/src/filesystem.rs:103`).
- **#218** (open). Metadata scale and peak memory across tree shapes and
  overlapping retained generations. Part 1 (snapshot build cost) and part
  6 (how many generations a reader may hold) depend on it.
- **Not waiting.** Lookup and listing (part 2), the per-grain check (part
  3), the verifier argument (part 7) and key custody (part 8) exist and are
  FUSE-free today.

## Gaps an extraction would close

1. A crate home that does not link granary-fuse, or a feature that drops
   that edge from granary-client.
2. A `ServeLimits` value for native adapters, in place of
   `FUSE_SERVE_LIMITS`.
3. An error mapping that keeps corrupt and missing objects apart.
4. Cancellation that reaches a read waiting on the network.
5. A stated rule for how many generations one reader may hold.
6. A root generation that native adapters can read, kept apart from the
   inode table's mount stamp.
7. A custody rule for `NFSv4` ACL grants on Linux, if the reader holds a
   private client credential.

## Not covered

- No interface is proposed. The brief asks for an inventory.
- No build was run. The FUSE-free claims rest on the manifests and the
  `no_std` attribute cited above.
- Native integration through the qualified portable reader is outside
  this note.
