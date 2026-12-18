<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Binding native callers to authority admission

**Status** · Draft: options for maintainer decision. This paper picks no
option. It is input to issue #242. Line numbers refer to main at
`e1553998`.

## Problem

A native read reaches GranaryFS through an operating system adapter: a
FUSE mount on Linux, an SMB endpoint for Windows, or a later macOS route.
For protected reads, the authority must know which person asked for each
read. That includes reads the kernel issues later, reads through a handle
opened earlier, and reads after a reconnect.

Issue #242 sets one rule: the mount owner's session alone cannot authorize
a second caller. This paper lays out ways to carry the caller from the
operating system to authority admission, and the evidence that would
decide between them.

## What the code does today

Reads are anonymous. Authentication exists only for writes and for intent
readback.

- The server binds one identity per TLS connection, right after the
  handshake (`crates/granary-net/src/accept.rs:664-676`). It is either
  anonymous or a verified client key digest
  (`crates/granary-net/src/identity.rs:35-41`). A client without a
  certificate still connects (`crates/granary-net/src/tls.rs:255-264`).
- Session resumption is off, so every connection does a full handshake
  (`crates/granary-net/src/tls.rs:303-311`). A connection lives at most 5
  minutes (`crates/granary-net/src/accept.rs:130`).
- The enrollment set is looked up on every authenticated request, with no
  cached answer. A revocation is seen by the next request on every
  connection (`crates/granary-server/src/principal.rs:7-15`).
- Reads other than intent readback skip that lookup and the per-principal
  controls (`crates/granary-server/src/principal.rs:28-29`,
  `crates/granary-server/src/adapter.rs:10-14`).
- The `served` log event carries no principal
  (`crates/granary-server/src/adapter.rs:2805-2813`). The only
  per-request principal record is a debug event that runs while a debug
  grant is in effect (`crates/granary-server/src/diagnostics.rs:887-906`).

On the client, a read-only mount has no credential at all.

- `gran mount` builds an anonymous store for read-only mounts
  (`crates/granary-cli/src/attach.rs:2872`). Client certificate operands
  are refused without `--writable`
  (`crates/granary-cli/src/attach.rs:675-688`).
- A store's credential belongs to the store. It sits in the TLS
  configuration of every connection the store makes, but is presented
  only when the server asks for it with a `CertificateRequest`
  (`crates/granary-client/src/http_store.rs:680-687`,
  `crates/granary-net/src/tls.rs:370-377`). A server with no authority
  configured uses `ClientAuth::None` and sends no request
  (`crates/granary-server/src/main.rs:389-402`,
  `crates/granary-net/src/tls.rs:198-205`,
  `crates/granary-net/src/tls.rs:249-255`), so the client connects to it
  without presenting the credential.
- FUSE callbacks ignore the request's caller, for example `lookup`, `open`
  and `read` (`crates/granary-fuse/src/filesystem.rs:1544`,
  `crates/granary-fuse/src/filesystem.rs:1586`,
  `crates/granary-fuse/src/filesystem.rs:1594-1596`).
- The FUSE request header carries only uid, gid and pid. The kernel does
  not call the daemon for cached dentries or memory-mapped pages
  (`crates/granary-fuse/src/options.rs:37-51`). The mount therefore relies
  on `default_permissions` and synthesized mode bits
  (`crates/granary-fuse/src/filesystem.rs:1324-1337`).
- Read-only mounts tell the kernel to keep file and directory caches
  (`crates/granary-fuse/src/filesystem.rs:370-377`) and give entries a
  60-second TTL (`crates/granary-fuse/src/filesystem.rs:65`).
- Every attribute shows one uid and gid chosen at mount time
  (`crates/granary-vfs/src/snapshot.rs:83-95`).
- `allow_other` lets any local user read the mount, and it requires
  `--root-key` (`crates/granary-fuse/src/options.rs:56-60`,
  `crates/granary-client/src/mount.rs:1627-1646`).
- One disk cache serves the whole mount, in the operator's trust domain
  (`crates/granary-client/src/cache.rs:47-53`).
- One session lock covers reads, lookups and handle changes
  (`crates/granary-fuse/src/filesystem.rs:103`). A read-only mount answers
  `statfs` and extended-attribute queries without it
  (`crates/granary-fuse/src/filesystem.rs:1382-1384`,
  `crates/granary-fuse/src/filesystem.rs:452-487`).
- Separately, the mount runs one FUSE callback worker, so it serves one
  request at a time (`crates/granary-fuse/src/options.rs:74-77`).
- The grain fetch interface has no caller parameter
  (`crates/granary-vfs/src/source.rs:55`).
- Besides the disk cache, a read-only mount keeps up to 8 verified grains
  (4 MiB) in memory when the disk cache refuses them for space, and serves
  later reads of those grains from memory with no caller check
  (`crates/granary-client/src/mount/ram.rs:9-10`,
  `crates/granary-client/src/mount/ram.rs:38-69`,
  `crates/granary-client/src/mount.rs:1933-1948`).

## Constraints

- The authority's checks are defined elsewhere. #237 binds each check to
  the enrolled principal, verified path, pin, policy revision and range.
  #235 defines the rights. #236 defines the trusted root and floors. This
  paper only decides how the principal reaches those checks.
- The adapter-facing reader comes from #233. Its interface has no caller
  today (`crates/granary-vfs/src/source.rs:55`).
- Revocation must refuse the next protected admission, even on a reused
  session, and meet two separate five-second ceilings for in-flight
  delivery and cache access (#238).
- Credentials map to principals as #228 defines. mTLS stays the default
  method (#228).
- The Linux proof (#243) comes before shared SMB (#244). Shared macOS needs
  its own evidence (#227).

## Option A: a verified session per caller

The adapter keeps a separate authenticated session for each caller. On
Linux, a per-user helper holds that user's own enrolled credential. The
mount daemon routes each request, by the caller it observed, to that
caller's helper over a local socket whose peer it checks. Each helper
connects to the server as its own principal. On SMB, the caller's SMB
session is the per-caller session, as #240 and #244 already require.

Strengths:

- Admission uses the existing per-request enrollment lookup
  (`crates/granary-server/src/principal.rs:84-96`) with the caller's own
  principal. Revocation and audit follow without a new trust relation.
- The mount owner's session never stands in for another caller.

Costs and risks:

- Each user needs an enrolled credential and key custody on the host (#230).
- Reads the kernel serves from its page cache, and memory-mapped pages,
  never reach the daemon (`crates/granary-fuse/src/options.rs:44-46`). A second
  caller can read pages the first caller warmed, unless the adapter turns
  off kernel caching for protected files or the mode bits already deny
  it. Turning caching off would change `mmap` behaviour and cold-read cost,
  which needs measurement.
- The daemon serves one request at a time today
  (`crates/granary-fuse/src/options.rs:74-77`). One caller's slow cold
  read would delay every other caller until #217 lands.
- A uid is not a person in every setting. User namespaces, containers and
  shared service accounts need a stated rule.

## Option B: a host session that asserts each caller

The adapter keeps one authenticated session as a host principal. Each
request carries the caller it serves, for example a principal resolved
from the uid through local enrollment. The authority admits the request
only when the host principal may act for that caller and the caller holds
the right.

Strengths:

- One connection and one credential per host. No per-user key custody.
- The authority still checks the caller's own rights, so the host session
  alone does not authorize a second caller.

Costs and risks:

- #242 asks to bind the caller to "a verified per-user session or
  helper". This option departs from that wording. It is listed so the
  decision to keep or drop it is recorded.
- It adds a new trust relation: the authority must trust the host to name
  callers truthfully. A compromised host can act for any caller it is
  allowed to name. This is a weaker attribution than option A.
- It needs a new request field and a rule for which hosts may assert which
  callers. Nothing like it exists today; the TLS identity is the only
  identity a request carries (`crates/granary-net/src/identity.rs:35-41`).
- The kernel cache and single-worker limits of option A apply the same way.

## Option C: one owner-only mount per caller

There is no shared mount. Each caller gets their own owner-only mount
(`crates/granary-fuse/src/options.rs:56-60`) of the same pinned root, with
their own credential, cache and kernel cache. A request on a mount always
belongs to its owner.

Strengths:

- It reuses the existing owner-only boundary. Attribution of delayed and
  memory-mapped reads holds by construction, because the kernel keeps
  each mount's caches apart.
- It needs no caller routing in the daemon.

Costs and risks:

- It answers #242 with a no-go for a shared mount rather than a binding
  for one. #243 and #244 test callers on the same mount.
- Each mount holds its own verified structure and cache, and each runs
  its own open under the metadata budget
  (`crates/granary-client/src/mount.rs:1382-1395`). The budget charges the
  metadata bytes fetched, 128 bytes per binmap entry (every grain and
  structure node the binmap maps, not tree entries) and 512 bytes per
  structure node, against 256 MiB
  (`crates/granary-client/src/resolve.rs:1882-1907`,
  `crates/granary-client/src/resolve/budget.rs:151-161`). As an estimate,
  assume a tree of 800,000 entries with 720,000 files of 1.25 grains on
  average, 80,000 directories of one leaf node each and 20-byte names,
  with no shared content, so every grain reference is a distinct mapped
  content ID. The binmap refuses a repeated ID
  (`crates/granary-client/src/resolve.rs:1882-1906`), a reference only
  needs its ID to be mapped
  (`crates/granary-client/src/resolve.rs:2393-2405`), and repeated
  references are valid (`crates/granary-vfs/src/read/tests.rs:246-264`).
  Shared content adds references but no entries, so this is the most such
  a tree needs. That is 980,000 binmap entries: 125,440,000 bytes of entry charge,
  48,020,000 bytes of shards, 40,960,000 bytes of node charge and about
  63,300,000 bytes of node data, about 277,848,000 bytes in all. That is
  over the 268,435,456-byte budget, so such a tree does not open. The
  largest charge an open admits is about 262,000,000 bytes (250 MiB), a
  tree of about 755,000 entries under the same assumptions. Ten callers
  would then charge up to 10 × 250 = 2,500 MiB on one host, before caches.
  The SMB sizing note for #225 shows the arithmetic.
- Each caller still needs an enrolled credential, as in option A.

## Route by route

| Route | Natural binding | Note |
| --- | --- | --- |
| Linux FUSE | A or C | B needs a host assertion field. Page cache and `mmap` attribution need evidence on the target kernel. |
| Windows SMB | A, through the per-caller SMB session | #240, #241 and #244 already bind trees and opens to a verified Kerberos session. |
| macOS NFS | A, through per-user Kerberos | #227 asks whether the server can tell both users apart during deferred reads. |
| macOS FSKit | C until proven otherwise | #234 is owner-only. #226 tests whether the extension can authenticate to a per-user helper. |

## Test matrix

Run every row with two callers on one mount, with opposite grants, on
disposable fixtures. "Refuse" means a typed refusal and no bytes.

| Case | Expected for a correct binding |
| --- | --- |
| Lookup, list and stat by the denied caller | Refuse, or hide the entry, for that caller only |
| Cold read by the allowed caller, then the same file by the denied caller | Second read refused, including from warm disk and kernel caches |
| Cold read by the allowed caller while the disk cache is below its free-space reserve, then the same file by the denied caller | Second read refused, including from the in-memory fallback (`crates/granary-client/src/mount/tests/ram.rs:188-235` shows such grains served from memory) |
| Two cold reads by the allowed caller that fill the in-memory fallback past 8 grains, then the denied caller | Refused for grains still held and for grains evicted and fetched again |
| `mmap` by the allowed caller, then a fault by the denied caller | The denied caller gets the typed refusal and no bytes. A page the kernel serves without calling the daemon fails the case: the read path has no caller to check (`crates/granary-fuse/src/filesystem.rs:1053-1067`, `crates/granary-client/src/mount.rs:1933-1945`). A fault that reaches the daemon and fails to fetch a grain also returns no bytes, as `EIO` with no authorization decision, and fails the case too (`crates/granary-vfs/src/read.rs:507-519`, `crates/granary-fuse/src/errno.rs:31-41`) |
| Kernel read-ahead and delayed reads | Attributed to the caller whose read caused them |
| A handle opened by one caller and passed to the other | Every read through the handle is admitted for the caller who makes it, or refused, tested both ways. A read admitted on the opener's rights alone fails the case, because then the mount owner's session authorizes the second caller. Today the read callback ignores the request's caller and reads by inode and handle only (`crates/granary-fuse/src/filesystem.rs:1594-1609`, `crates/granary-fuse/src/filesystem/write.rs:203-211`, `crates/granary-fuse/src/filesystem/write.rs:248`) |
| Revoke the allowed caller, then a new read by that caller on the same session | The next protected admission is refused. Today a read on the same connection is still served after a revoke (`crates/granary-server/src/principal/tests.rs:602-623`) |
| Revoke the allowed caller during a read in flight, and with its file warm in each cache | In-flight delivery and cached access stop within #238's two five-second ceilings; the other caller unaffected |
| Stale session after expiry or a server restart | Refuse until a fresh verified session exists |
| Reconnect after a network break | The same caller is re-verified before any read |
| Audit | Each admitted and refused read names the caller and scope |
| Attribution cannot be established | Refuse and record why. The route is a no-go until fixed. |

## Evidence that would decide

- Whether the target Linux kernel lets a FUSE daemon attribute read-ahead
  and `mmap` faults to the right caller, or keeps those pages apart. This
  decides whether options A and B can share a mount at all, or only C can.
- Measured memory and cache per mount from #218 and the #225 sizing.
  This sets the real cost of option C.
- Whether per-user credentials and helpers are acceptable to operate,
  from #230. This decides between A and B.
- Revocation timing under each option against #238.
- For shared macOS: the server-observed identities of two users during
  deferred and memory-mapped reads, and `sec=krb5p` with refused fallback
  (#227); and whether an FSKit extension can authenticate a per-user
  helper (#226).

## Open questions

1. Is a host principal that asserts callers (option B) acceptable for any
   route, or only where the host is the authority's own endpoint?
2. Should a read through a handle passed between users be checked
   against the current caller's rights, or refused? Keeping the opener's
   rights alone is ruled out by #242's rule that the mount owner's session
   cannot authorize a second caller.
3. What is the rule for user namespaces and containers that share a uid?
4. May protected files keep kernel caching when the mode bits already
   deny other callers, or must caching be off for them?
5. Is a no-go for a shared FUSE mount, with option C as the Linux route,
   an acceptable outcome for #243?
