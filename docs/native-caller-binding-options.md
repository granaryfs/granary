<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Binding native callers to authority admission

**Status** · Draft for maintainer decision on #242. This paper picks no
option. Line numbers refer to main at `1ab45bc9`.

## Problem

How can GranaryFS tell whose rights to check for a protected read?
The caller may use a Linux FUSE mount, a Windows SMB endpoint or a future
macOS adapter. The kernel may request data later. A caller may also read
through an existing handle or resume after a reconnect.

The mount owner's session alone must never authorize a second caller.
This paper compares ways to carry the caller's identity from the operating
system to the authority. Each must also account for data the kernel can
deliver without contacting the authority.

## What the code does today

Ordinary reads skip enrollment even when TLS verified the client.
With an authority configured, writes and intent readback require an
enrolled principal (`crates/granary-server/src/principal.rs:28-29`).
Intent readback lists the roots currently registered by that principal's writers
(`crates/granary-server/src/authority/intent.rs:150-163`).

- After the TLS handshake, the server binds one identity to the
  connection. It is anonymous or a verified client public key digest
  (`crates/granary-net/src/accept.rs:664-676`,
  `crates/granary-net/src/identity.rs:35-41`).
- With enrollment enabled, the server requests a certificate but accepts
  a client without one. Without an authority it requests no certificate
  (`crates/granary-server/src/main.rs:390-402`,
  `crates/granary-net/src/tls.rs:198-205`).
- The enrolled server and the GranaryFS HTTP client disable TLS resumption
  (`crates/granary-net/src/tls.rs:305-313`,
  `crates/granary-net/src/tls.rs:394-401`).
- The default five-minute connection limit starts after TLS and ALPN
  admission (`crates/granary-net/src/accept.rs:130`,
  `crates/granary-net/src/accept.rs:417-425`,
  `crates/granary-net/src/accept.rs:699-727`).
- Each lookup of a verified digest needs a refresh that began after
  the lookup arrived. The next lookup sees a completed revocation even
  on an existing connection. If refresh fails, admission fails
  (`crates/granary-server/src/principal.rs:7-22`,
  `crates/granary-server/src/enrollment/reader.rs:439-461`).
- The `served` event omits the principal
  (`crates/granary-server/src/adapter.rs:2786-2794`). Scoped capture logs
  selected requests for diagnosis. Its output limits can drop events,
  so it cannot guarantee a complete audit trail
  (`crates/granary-server/src/diagnostics.rs:268-290`).
  Its `request_authenticated` event includes the principal and operation,
  plus the volume when known (`crates/granary-server/src/diagnostics.rs:887-907`).

On Linux, callers share the mount's view of the snapshot.

- Read-only `gran mount` pins the server but configures no TLS client
  certificate (`crates/granary-cli/src/attach.rs:2960`,
  `crates/granary-client/src/http_store.rs:672-677`). Client certificate
  options require `--writable` (`crates/granary-cli/src/attach.rs:676-689`).
  A configured store uses the same credential for all connections and
  presents it only on request (`crates/granary-client/src/http_store.rs:680-687`,
  `crates/granary-net/src/tls.rs:370-380`).
- GranaryFS uses `fuser` 0.18.0 (`Cargo.lock:615-616`). Its FUSE header
  gives a UID, GID and PID but lacks supplementary groups.
  Neither the header nor the `READ` arguments separately identify
  the mapping owner or the process that triggered deferred work.
  The `lookup`, `open` and `read` callbacks ignore the request identity
  (`crates/granary-fuse/src/filesystem.rs:1544-1549`,
  `crates/granary-fuse/src/filesystem.rs:1586-1612`).
- On read-only mounts, reads ignore the handle and use inode, offset
  and size. On writable mounts, reads use the handle to find the open
  and reject reads from write-only handles
  (`crates/granary-fuse/src/filesystem/write.rs:203-248`).
- GranaryFS sets `default_permissions` and selects owner access unless
  `allow_other` is set (`crates/granary-fuse/src/options.rs:52-60`).
  In `fuser`, `RequestWithSender::dispatch_req` exempts `READ` from its
  userspace owner UID check. The kernel applies `allow_other` separately
  (see `SessionACL::to_mount_option`).
- The mount supplies mode bits and one UID and GID for all snapshot
  entries (`crates/granary-vfs/src/attr.rs:47-56`,
  `crates/granary-vfs/src/snapshot.rs:83-95`). On a read-only mount,
  `allow_other` lets local users who can reach the mountpoint read the
  whole snapshot (`docs/operating-a-mount.md:800-803`). The client
  requires `--root-key` for either `allow_other` or `allow_root`
  (`crates/granary-client/src/mount.rs:1635-1646`).
- Read-only opens request file and directory caching. Entries have a
  one-minute TTL (`crates/granary-fuse/src/filesystem.rs:363-377`,
  `crates/granary-fuse/src/filesystem.rs:65`). A cached lookup or page
  access can finish without a callback. A fault on an uncached file
  page can trigger a FUSE `READ`.
- One worker dispatches callbacks per mount
  (`crates/granary-fuse/src/options.rs:74-77`).
- The mount uses a disk cache in the operator's trust domain
  (`crates/granary-client/src/cache.rs:47-53`). If the free-space
  watermark blocks an insert, including when the space query fails,
  the mount can retain up to eight verified grains in RAM, with at most
  4 MiB of decoded data (`docs/operating-a-mount.md:811-815`).
  A hit returns the grain without checking the caller
  (`crates/granary-client/src/mount.rs:1910-1948`).

**Metadata budget per Linux mount**

Each mount resolves the whole tree at startup under its own 256 MiB
budget (`crates/granary-client/src/mount.rs:1382-1395`,
`crates/granary-client/src/resolve.rs:1933-1960`). The resolver counts
metadata bytes plus 128 bytes per binmap entry and 512 bytes per retained
manifest structure node (`crates/granary-client/src/resolve/budget.rs:31-55`).

Assume 720,000 files averaging 1.25 inline grain references, 80,000
subdirectories, one leaf per directory and 20-byte names. With distinct
content IDs, 900,000 data grains and 80,000 leaves give 980,000 binmap
entries before counting the root.

| Estimated charge | Bytes |
| --- | ---: |
| Binmap entries at 128 bytes each | 125,440,000 |
| Shard records at 49 bytes each (`crates/granary-core/src/binmap.rs:95-111`) | 48,020,000 |
| Leaf overhead at 512 bytes each | 40,960,000 |
| Encoded leaves, including names, payloads and framing | 63,300,000 |
| Subtotal | 277,720,000 |

The leaf estimate counts 34 bytes per file plus 37 per grain reference,
55 per subdirectory and 14 per leaf (`crates/granary-core/src/manifest/node.rs:132-135`,
`crates/granary-core/src/manifest/node.rs:191-211`,
`crates/granary-core/src/manifest/node.rs:256-264`).

The subtotal alone exceeds 268,435,456 bytes. With today's resolver,
this tree would fail to mount under A, B or C, even for one caller.
The budget does not predict peak memory use.

## Constraints

- Issue #242 requires a verified per-user session or helper. The binding
  must cover delayed reads, reused handles and reconnects.
- Issue #237 requires authorization on every fetch, including prefetch,
  shared cache hits and callers waiting on the same read. Check the
  enrolled principal, verified path, pin, policy revision and exact range.
  Rights (#235) and trust in the root and floors (#236) are separate.
- The adapter needs a verified reader (#233). Today's grain fetch
  takes no caller (`crates/granary-vfs/src/source.rs:55`).
- Every new protected operation needs an online check. There is no
  offline grace. A local revocation must block the next protected
  admission even on a reused session (#238).
- After revocation or a policy change removes access, #238 sets two
  independent limits. In-flight delivery must stop within five seconds.
  Access to warm or mapped data must also stop within five seconds.
  Waiting for the one-minute entry TTL alone cannot meet that deadline.
  Both Linux and SMB need separate evidence for each limit (#243, #244).
- This comparison assumes mutual TLS by default and a mapping from
  verified credentials to principals (#228).
- The roadmap puts shared Linux qualification before shared Windows
  use. Shared macOS needs its own evidence
  (`README.md:149-153`, #243, #244, #227).

## Option A: a verified session per caller

The adapter keeps a separate authenticated session for each caller.
On Linux, each user's helper holds their enrolled credential. The daemon
identifies the caller, selects the helper and checks its peer on a local
socket. The helper connects as that user's principal. On Windows, a
verified SMB session could serve the same purpose.

Strengths

- Protected reads could reuse the fresh enrollment lookup for the
  caller's verified credential
  (`crates/granary-server/src/principal.rs:84-96`).
- Each caller authenticates directly to the authority.

Costs and risks

- On Linux, each user needs an enrolled credential and safe key storage.
- The host must start and restart helpers, authenticate local socket
  peers and maintain separate TLS connections.
- A caller may read pages another caller warmed. Mode bits can block a
  new open, but a child can inherit a mapping. Test how bypassing the
  page cache affects `mmap` and read cost on the target kernel.
- A cold read can hold the single FUSE worker and delay other callbacks
  on that mount. Check whether #217 changes this limit.
- User namespaces and shared accounts can make a UID ambiguous.

## Option B: a host session that asserts each caller

The adapter authenticates as a host principal. For each request it
verifies the local caller and names that caller to the authority.
The authority checks both the host's permission to act for the caller
and the caller's right to read.

Strengths

- One host credential can serve many callers across reconnects.
- The authority can check each caller's rights without requiring each
  user to hold a client key for that authority.

Costs and risks

- B as described has no verified per-user session or helper. Accepting
  a host assertion alone would require revising #242.
- The authority trusts the host to name callers truthfully. A compromised
  host could act for anyone it may represent.
- Today the server resolves the principal from the TLS identity carried
  on the request (`crates/granary-net/src/identity.rs:142-144`,
  `crates/granary-server/src/principal.rs:84-96`). Delegation needs a
  field for the asserted caller and rules for which hosts may name whom.
- As in A, a Linux UID alone may fail to identify the caller across
  namespaces or on a shared account. Both options face the same kernel
  cache and worker limits.

## Option C: one owner-only mount per caller

Give each caller a separate owner-only mount of the same pinned root,
with its own credential and caches. Read-only `gran mount` would need
support for client credentials.

Strengths

- Separate FUSE mounts can isolate cached pages and directory entries
  while letting each owner use caching and `mmap`.
- The daemon can attribute delayed reads to one principal per mount
  if it can enforce the owner boundary on existing opens and mappings.

Costs and risks

- Separate mounts cannot prove shared access on one mount (#243).
  Use distinct mountpoints, or separate mount namespaces for a common path.
- Each caller needs an enrolled credential, as in A.
- A and B resolve the tree once per shared mount. C repeats startup
  work, metadata charges and cache allocations for each caller.
- Separate disk caches can duplicate storage and cold fetches.
- Each affected mount must cut off access to cached and mapped data
  on revocation, even for its owner.
- Test whether a second caller can use a passed or inherited descriptor
  or an inherited mapping.

## Route by route

These are candidates for evaluation. For each route, refuse requests
that lack a verified caller. Rule out the route if it cannot enforce
that refusal (#242).

| Route | Bindings to evaluate | Evidence needed |
| --- | --- | --- |
| Linux FUSE | A and B on one mount. C on separate mounts. | Check caller identity, cache isolation, passed handles and mappings on the target kernel. |
| Windows SMB | A with a verified Kerberos session per caller. | Bind trees and opens to the session (#240). For protected or shared use, require SMB 3.1.1 encryption with an approved AES-GCM cipher. Recheck identity and refuse downgrade on reconnect (#241, #244). |
| macOS NFS | A with per-user Kerberos. | Which identities does the server see for deferred and mapped reads (#227)? |
| macOS FSKit | C for owner-only use (#234). | Can the extension authenticate to a per-user helper (#226)? Shared use needs separate evidence. |

## Test matrix

Use disposable fixtures and two callers with opposite grants. Test A
and B on one shared mount. For C, use separate mounts and try the other
caller's mount and existing opens. A denied caller must receive no
protected bytes. Require a typed authorization refusal where the route
exposes one. For mappings, record both the decision and what the process
observed.

| Case | Expected for a correct binding |
| --- | --- |
| Lookup, list and stat by the denied caller | Refuse or hide the entry for that caller only. |
| Allowed caller reads cold data, then denied caller reads the same file | Refuse the second read. Test warm disk and kernel caches separately. |
| Disk insert refused at the free-space watermark | Confirm a RAM hit for the allowed caller, then refuse the denied caller. |
| Allowed caller reads enough distinct grains to force RAM eviction | Confirm eviction in the fixture (`crates/granary-client/src/mount/tests/ram.rs:188-235`). Refuse the denied caller for both a resident grain and an evicted grain. |
| Cold, warm, existing and inherited mappings | Record whether `mmap` succeeded and whether access triggered a FUSE `READ`. Check for access without a callback. Neither `EIO` nor `SIGBUS` alone proves an authorization refusal. |
| Kernel read-ahead and delayed reads | Identify the caller for each protected delivery. Refuse if attribution fails. |
| Pass a handle in each direction, with cold and warm data | Check the recipient's rights on each protected read or refuse it. The opener's rights alone never suffice, whoever owns the mount. |
| Revoke locally, then read on the same session | Refuse the next protected admission even if the read starts within five seconds. |
| Revoke or change policy with open handles | Test credential, group, ACL and publisher changes (#238). From each change that removes access, time the two cases below separately. Keep the unaffected caller reading. |
| Read in flight | Stop further delivery within five seconds. |
| Warm caches and existing mappings | Stop access within five seconds, including access without a callback. |
| Authority unavailable | Refuse new protected operations even on a warm cache hit or reused session. Allow zero offline grace (#238, #243). |
| Session expires or server restarts | Refuse stale sessions until verification succeeds again. |
| Reconnect after a network break | Verify the same caller before resuming reads. |
| Audit | Record scope, outcome and the verified caller when known for each read. |
| Attribution fails | Refuse, record the caller as unknown and give the reason. |

## Evidence that would decide

- Use Linux read-ahead, mapping, cache and descriptor tests to assess
  shared access under A and B and owner isolation under C.
- Issue #218 calls for mount startup and peak resident memory figures.
  To estimate C's extra cost, also compare startup, peak memory and
  cache use for one mount and several concurrent mounts of the same tree.
- Compare the cost of operating per-user helpers and credentials with
  the cost of verifying callers on the host.
- Check each option against #238 on revocation, policy change, outage
  and restore. Verify that restore preserves revocations and retired
  identities.
- For shared macOS, compare the identities the server sees for two
  users during deferred and mapped reads. Verify that NFS requires
  `sec=krb5p` and refuses fallback (#227). Check whether an FSKit
  extension can authenticate to a per-user helper (#226).

## Open questions

1. Is a host principal that asserts callers (option B) acceptable for any
   route, or only where the host is the authority's own endpoint?
2. Which routes can check the current caller on a passed handle? How
   can each route refuse a read when it cannot identify the caller?
3. What is the rule for user namespaces and containers that share a UID?
4. When can protected files keep kernel caching while enforcing caller
   rights on new opens, existing descriptors and mappings?
5. Is a no-go for a shared FUSE mount, with option C as the Linux route,
   an acceptable outcome for #243?
