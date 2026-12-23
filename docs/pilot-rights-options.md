<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Pilot rights and membership

**Status** · Draft for a maintainer decision on #235. This paper picks no
option. Line numbers refer to main at `1ab45bc9`.

## Problem

The GranaryFS pilot needs a small rights and group model for signed,
read-only software distribution (#235). The authority manages access.
The design must define four rights, inheritance, deny precedence and
when policy and membership changes take effect. It must also record
service limits and how operators change policy.

## What the code has today

- **Principals.** Enrollment maps a client key digest to an active
  principal and its tenant label. The v1 format has no groups. It holds
  up to 16,384 principals and 16,384 credentials
  (`crates/granary-core/src/enrollment.rs:14-26`). A principal ID is
  16 opaque bytes. Minting excludes every ID in the current set, active
  or retired (`crates/granary-core/src/enrollment.rs:666-685`). If the
  file is lost, a fresh set cannot check for collisions with those IDs
  (`docs/operating-enrollment.md:208-213`).
- **Where the set lives.** One `ENROLLMENT` file sits in a directory
  with no group or other access (`crates/granary-server/src/enrollment.rs:7-11`,
  `crates/granary-server/src/protected_dir.rs:9-13`). Enrollment commands
  publish by rename. Readers see the whole old or new file
  (`crates/granary-server/src/enrollment/verbs.rs:6-10`).
- **When a change takes effect.** A lookup uses a refresh begun after
  it arrived. If the lookup starts after an enrollment command succeeds,
  a successful refresh sees the change. The reader can reuse the decoded
  set if the file identity matches. A timeout returns `unavailable(stalled)`
  after 2 s (`crates/granary-server/src/enrollment/reader.rs:14-31`,
  `crates/granary-server/src/enrollment/reader.rs:48-50`).
- **Read access.** Only the intent read, `GET {base}/volume/{volume}/intent`,
  requires an enrolled principal. Other reads are anonymous and skip enrollment
  (`crates/granary-server/src/principal.rs:28-29`,
  `crates/granary-server/src/adapter.rs:2962-3015`).
- **Write admission.** With the authority enabled, the server checks
  enrollment and applies per-principal limits. The gate has no per-volume
  principal grant. Servers without an authority skip this gate
  (`crates/granary-server/src/adapter.rs:3185-3225`).
- **What a read names.** A byte-range read is `GET {base}/bin/{digest}`.
  It names a content digest and a range, but no volume and no path
  (`crates/granary-server/src/admission.rs:247-259`). A metadata read
  names a volume and a grain ID, but no path
  (`crates/granary-server/src/admission.rs:267-273`). The grain ID
  identifies the metadata by hash algorithm and digest
  (`crates/granary-core/src/hash.rs:62`).
- **Publisher.** Each authority volume trusts up to eight publisher keys
  (`crates/granary-server/src/config.rs:414-415`). Publication checks the
  candidate's volume and signatures. At least one signature must name a
  trusted key for that volume. Every such signature must verify
  (`crates/granary-server/src/authority/submission.rs:291-308`,
  `crates/granary-store/src/crypto/root_check.rs:166-169`). The server
  refuses direct root writes to authority volumes
  (`crates/granary-server/src/adapter.rs:3209-3213`).
- **A scoped precedent.** An expiring `DEBUG-GRANT` beside `ENROLLMENT`
  controls diagnostic capture only (`docs/operating-debug-grants.md:9-11`,
  `docs/operating-debug-grants.md:172-179`).

## Constraints

- Enforce one publisher. Apply protected access before independent writers
  share a volume or anyone uses non-disposable external data (#235).
- Publish a rights matrix and evidence from two enrolled principals with
  opposite grants, including stale or missing membership and changes
  during a session (#235).
- Use verified credentials and current enrollment to identify a stable,
  server-created principal for each protected request (#228).
- Check every fetch, including prefetch, shared cache hits and each
  request waiting on the same origin read. Bind checks to the enrolled
  principal, verified path, pin, policy revision and requested range.
  Scope filtered results and cursors to the caller (#237).
- After a local revoke, refuse the next protected admission even on a
  reused session. New protected operations require online checks.
  Protected operations have no offline grace (#238).
- After revocation or a policy change removes access, further in-flight
  delivery and warm or mapped cache access must each stop within five
  seconds. Check the two limits separately.
  Report connection and upstream identity freshness bounds separately (#238).
- Define a versioned enrollment format for method-qualified identities
  and preserve v1 decoding and behavior (#231).

A pin fixes which verified snapshot a read uses (#236). Metadata and
range requests both lack a path. Every option must link each fetch to
the verified path in that snapshot (#237).

## The four rights

These names are used in every option below.

| Right | Allows |
| --- | --- |
| traverse | Resolve a name inside a directory and pass through it |
| list | Read a directory's entries |
| metadata | Read an entry's attributes and symlink target |
| data | Read a file's bytes |

## Option A: volume grants only

A grant gives a subject (a principal or group) all four rights on a
volume. A debug grant can pair a principal with a volume but cannot
name a group (`crates/granary-core/src/debug_grant.rs:242-254`).

- **Strengths.** A checks grants at volume scope and skips rights checks
  on path prefixes. Metadata requests already name the volume.
- **Costs.** A has no inheritance or deny and cannot separate the four
  rights. Partial access requires splitting content across volumes.
  The authority must establish the volume for every range read.
  A digest alone cannot distinguish volumes that share content.

## Option B: path grants, allow only

A grant names a subject, a volume, a path prefix and a subset of the four
rights. A grant on a directory applies to everything below it. Rights are
the union of every matching grant. Absence of a grant means no access, so
there is no explicit deny.

- **Strengths.** B separates the four rights. Adding a grant cannot take
  access away.
- **Costs.** Excluding one subtree requires grants on each permitted
  sibling. To reach them, the caller needs traverse on the parent.
  The excluded subtree inherits it too. Both metadata and range reads require
  checking grants along the verified path.

## Option C: path grants with deny

As option B, plus deny entries. A deny that matches overrides any allow,
at any depth. The effective right is the allows along the path, minus the
denies along the path.

- **Strengths.** C supports four distinct rights, inheritance and deny
  precedence. A deny can exclude a subtree directly.
- **Costs.** C checks allows and denies along the verified path for both
  metadata and range reads. Operators can misread an allow below a deny
  for the same right. It has no effect. Filtering a directory
  listing adds a check per entry.

A variant of C uses "nearest entry wins" in place of "deny always wins".
It is easier to express exceptions but harder to audit, because a lower
allow can undo a higher deny.

## Where groups and policy live

Enrollment v1 is frozen (`docs/operating-enrollment.md:97-101`).

| Choice | How | Trade-off |
| --- | --- | --- |
| S1: groups with grants | Publish membership and grants together by renaming one versioned policy file beside `ENROLLMENT`. | Both change atomically without migrating enrollment. Retirement can leave stale group members in the policy file. |
| S2: groups with identities | Migrate `ENROLLMENT` to include membership and keep grants in a policy file. | Identity and membership change together. A joint membership and grant update takes two renames, so readers could see half the change. |

Both need a consistent pair of revisions at each admission. Under either
choice, edits would wait for one another on the enrollment directory
lock, as debug-grant edits do today
(`docs/operating-enrollment.md:93-95`). Under S2, group edits also
rewrite `ENROLLMENT`. Enrollment must refuse any downgrade or restore
that would lose revocations or retired identities (#231).

Putting grants in the new enrollment format too would give one atomic
update at the cost of a wider migration, and every grant edit would
rewrite `ENROLLMENT`.

Checks bind to the policy revision (#237). Audit records must identify
the actor and scope (#238). Whether to log enrollment and policy
revisions too is open.

## When a change takes effect

| Choice | How | Trade-off |
| --- | --- | --- |
| E1: every admission | Refresh enrollment, membership and grants after each request arrives. | Each decision reflects completed changes. Refresh adds work per admission and a policy change can shift entries between pages. |
| E2: pinned per operation | Keep the starting revisions for a listing or reads through one handle (a reference to an open file). | Pages stay stable while access holds. Keeping old revisions costs space and still requires online checks. |

For both choices this paper proposes refusing the next affected admission
after a policy or membership change removes access. This goes beyond #238.
E2 would check current rights alongside the starting revisions and stop
a listing if its remaining entries are no longer allowed (question 6).

Under either choice, return unavailable if required membership or
policy data is missing, stale, unreadable or oversized. Only active
principals qualify. A principal in no groups can still use direct grants.

Consider direct and group entries together for each right. A and B
require a matching allow. In C, “deny always wins” subtracts all matching
denies from the combined allows. “Nearest entry wins” considers only
matches at the deepest applicable prefix. A deny could break ties there.
Without a matching allow there is no access.

## Rights matrix to publish

The published matrix should name the right each operation needs.

| Operation | Option A | Options B and C |
| --- | --- | --- |
| Lookup of a name | volume grant | traverse on every ancestor |
| Directory listing | volume grant | traverse on ancestors, list on the directory, plus any child filter in C |
| Attributes, symlink target | volume grant | traverse on ancestors, metadata on the entry |
| Byte-range read | volume grant | traverse on ancestors, data on the file |
| `max-seq`, root by sequence, hint | to decide | to decide |
| Volume status (`GET {base}/volume/{volume}/status`) | to decide | to decide |

One possible C filter hides a child's name if an explicit deny wins for
metadata on that child.

Intent readback is a writer control outside this read-only matrix
(`crates/granary-server/src/admission.rs:225-230`).

For question 1, consider what each response reveals.

- `max-seq` gives the highest stored root sequence, if any
  (`crates/granary-core/src/rootstore.rs:597-599`).
- A hint gives an advisory head sequence that can be stale
  (`crates/granary-core/src/rootstore.rs:65-72`).
- A root read gives the root bytes for the requested sequence
  (`crates/granary-server/src/handlers.rs:795-805`).
- Volume status is anonymous today (`crates/granary-server/src/adapter/status.rs:4-5`).
  It gives the log epoch and may reveal an open decision's position and
  candidate ID, the verified head sequence and root ID, and the next
  candidate sequence (`crates/granary-core/src/authority_answer.rs:23-41`,
  `crates/granary-core/src/authority_answer.rs:80-87`).

## Evidence with two principals

Use two enrolled principals, P1 and P2, on disposable fixtures. Record
each result with the revisions used.

1. For A, grant the volume to P1 alone. Try all four operations as both
   principals. For B and C, vary each right independently and test the
   corresponding operations as both principals.
2. Let P1 warm the cache. Check that P2 cannot read the same range
   without a grant.
3. With P1's handle open, revoke the credential locally and check refusal
   at the next protected admission on the same session (#238). In a
   separate run, remove the membership granting access and test the
   proposed first-admission rule. Check both five-second limits separately
   in each run.
4. For each storage choice, make each required file missing, stale,
   unreadable or oversized in turn. Expect protected reads to return
   unavailable.
5. After retirement, inspect the policy and verify that the grant is
   gone or evaluates to no rights (question 4). A retired principal
   cannot hold a credential (`docs/operating-enrollment.md:128`).
6. Change policy between pages of one directory listing (#237).
7. For C, test a deny above an allow and the reverse.

## Service limits to set

- Maximum grants per volume and per policy file, and policy file size in bytes.
- Maximum groups and members per group.
- Maximum path components per check. The manifest format leaves directory
  nesting unbounded. Its 16-level limit applies to each directory B-tree
  and each grain-list tree (`crates/granary-core/src/manifest/mod.rs:43-44`,
  `crates/granary-client/src/resolve/emission.rs:780-791`). Each entry
  name is at most 255 bytes (`crates/granary-core/src/manifest/name.rs:8-9`).
- Policy refresh deadline.

## Operator procedure

The proposed procedure follows the enrollment commands for each file.
Lock the directory before reading. Write and sync a temporary file,
rename it into place and sync the directory before releasing the lock
(`crates/granary-server/src/enrollment/verbs.rs:12-34`).

Show revisions before and after each change. For S2, specify how to
finish or recover a two-file update without admitting a mixed pair.
Confirm with one allowed read and one refusal.

## Evidence that would decide

- Whether pilot workloads (#183) need separate rights or path grants
  (B or C), or one volume per audience is enough (A).
- Whether a pilot policy needs to deny access within a granted tree (C)
  or grants on permitted paths suffice (B).
- The cost of binding metadata and ranges to verified paths under #237.
  B and C also evaluate rights along those paths. A checks volume grants.
- A new enrollment format under #231 could change S2's migration cost.
  Compare migration costs and the work to keep revisions consistent
  under S1 and S2.

## Open questions

1. For each of `max-seq`, root, hint and volume status, who may read it?
   Anonymous callers, any enrolled principal or only callers with a grant?
2. Should the publisher's principal also need a per-volume write grant
   alongside enrollment, per-principal limits and signature checks?
3. Should a tenant label scope grants? Today it forms part of the
   publication submission identity, the operation key and the identity
   recorded in the log (`crates/granary-server/src/authority/submission.rs:91-99`,
   `crates/granary-server/src/authority/state.rs:113-123`,
   `crates/granary-core/src/authlog/codec.rs:147-152`).
4. Is a retired principal's grant removed automatically or left inert?
5. Does a group grant need an expiry, as debug grants have?
6. Under E2, does every admission check current revisions as well as
   the pinned ones, or is E2 dropped in favour of E1?
