<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Pilot rights and membership

**Status** · Draft: options for maintainer decision. This paper picks no
option. It is input to issue #235. Line numbers refer to main at
`e1553998`.

## Problem

Protected volume reads need a small rights model that the authority
enforces. Issue #235 asks for an access control and group model for signed
read-only software distribution, with one enforced publisher. It must
cover traverse, list, metadata and data rights, inheritance, deny
precedence, and how policy and membership revisions take effect. It must
also record service limits and the operator procedure for a change.

This paper sets out the choices and what would decide between them.

## What the code has today

- **Principals.** The enrollment set maps a client key digest to a
  principal and a tenant label. A principal is 16 opaque bytes
  (`crates/granary-core/src/enrollment.rs:218-220`) and is either active
  or retired. A retired id is never minted again
  (`crates/granary-core/src/enrollment.rs:404-411`). The set holds at most
  16,384 principals and 16,384 credentials
  (`crates/granary-core/src/enrollment.rs:52-56`). Its v1 layout has no
  group field (`crates/granary-core/src/enrollment.rs:12-29`).
- **Where the set lives.** One `ENROLLMENT` file in an owner-only
  directory (`crates/granary-server/src/enrollment.rs:58`). Changes are
  published only by rename, so a reader sees one whole file
  (`crates/granary-server/src/enrollment/verbs.rs:4-10`).
- **When a change takes effect.** A lookup uses only a refresh that began
  after the lookup arrived, so a lookup after a change sees it. A lookup
  waits at most 2 s and then answers unavailable
  (`crates/granary-server/src/enrollment/reader.rs:22-31`,
  `crates/granary-server/src/enrollment/reader.rs:50`).
- **No read rights.** Reads are served anonymously, with no enrollment
  lookup, with one exception
  (`crates/granary-server/src/principal.rs:28-29`). The intent control
  read, `GET {base}/volume/{volume}/intent`, resolves the enrolled
  principal before it answers
  (`crates/granary-server/src/adapter.rs:2979-3025`). Writes check
  enrollment and per-principal controls, but no per-volume grant. Any
  enrolled principal passes the same checks on any authority volume
  (`crates/granary-server/src/adapter.rs:3194-3234`).
- **What a read names.** A byte-range read is `GET {base}/bin/{digest}`.
  It names a content digest and a range, but no volume and no path
  (`crates/granary-server/src/admission.rs:245-257`). A metadata read
  names a volume and a grain id, but no path
  (`crates/granary-server/src/admission.rs:265-271`).
- **Publisher.** Each authority volume trusts up to 8 publisher keys
  (`crates/granary-server/src/config.rs:398`). Direct root writes to an
  authority volume are refused
  (`crates/granary-server/src/adapter.rs:3218-3222`).
- **A scoped precedent.** Debug grants are a separate versioned file
  beside `ENROLLMENT`. Their scope is a principal, a volume, or both, with
  no wildcards (`crates/granary-core/src/debug_grant.rs:242-254`,
  `docs/operating-debug-grants.md:50-53`). A replacement may only narrow
  (`docs/operating-debug-grants.md:104-111`). Grants scope diagnostics
  only and grant no access.

## Constraints

- One enforced publisher for the pilot (#235).
- Rights attach to stable enrolled principals. Credentials map to
  principals as #228 defines.
- Checks run on every fetch, including prefetch, shared cache hits and
  requests that wait on the same origin read. Each check is bound to the
  principal, verified path, pin, policy revision and range (#237).
- After a revoke or a policy change, the next protected admission refuses,
  and further delivery and cache access stop within two separate
  five-second ceilings. There is no offline grace (#238).
- Any persistent format change needs a version decision. Enrollment
  formats are versioned under #231.
- The model must be small enough to test fully with two principals.

Because a range read names no path, data rights on paths need a way to
bind each range to the path that justifies it. That binding is #237's
design. This paper only notes which rights models make it harder.

## The four rights

These names are used in every option below.

| Right | Allows |
| --- | --- |
| traverse | Resolve a name inside a directory and pass through it |
| list | Read a directory's entries |
| metadata | Read an entry's attributes and symlink target |
| data | Read a file's bytes |

## Option A: volume grants only

A grant names a subject (a principal or a group) and a volume. It gives
all four rights on the whole volume. There are no paths, no inheritance
and no deny. This is the debug grant's scope shape, applied to access.

- **Strengths:** the smallest model. Evaluation is one set lookup. The
  test matrix is small.
- **Grant scope and fetch evidence are separate.** A volume grant decides
  whether a principal may read the volume at all. It does not remove the
  per-fetch evidence the constraints above require: each fetch is still
  bound to a verified path, pin, policy revision and range (#237). Option A
  makes the rights check cheaper, not the binding.
- **Costs:** it does not separate the four rights or support deny, which
  #235 asks for. A deployment that needs partial access must split content
  across volumes. Content shared between volumes still needs a rule for
  which volume a range read counts against.

## Option B: path grants, allow only

A grant names a subject, a volume, a path prefix and a subset of the four
rights. A grant on a directory applies to everything below it. Rights are
the union of every matching grant. Absence of a grant means no access, so
there is no explicit deny.

- **Strengths:** separates the four rights. Adding a grant only adds access,
  and removing one only removes it, so a change is easy to reason about.
  Evaluation along a path is a union of at most one lookup per path
  component.
- **Costs:** it cannot express "this tree except one subtree" without a
  separate grant on each sibling. Even sibling grants do not work for
  traverse: a principal must traverse the parent directory to reach the
  siblings, and a traverse grant on the parent applies to everything below
  it, including the excepted subtree. The exception can only be expressed
  if traverse does not inherit (each directory on a path needs its own
  traverse grant), or with an explicit deny as in option C. #235 asks for
  deny precedence, which this option replaces with deny-by-absence. Every
  range read must be bound to a path.

## Option C: path grants with deny

As option B, plus deny entries. A deny that matches overrides any allow,
at any depth. The effective right is the allows along the path, minus the
denies along the path.

- **Strengths:** meets every element #235 names, including deny
  precedence. Expresses exceptions directly.
- **Costs:** the largest test matrix. An allow lower in the tree under a
  deny higher up has no effect, which operators can misread. Filtered
  listings and their cursors (#237) must apply denies per entry. Every
  range read must be bound to a path.

A variant of C uses "nearest entry wins" in place of "deny always wins".
It is easier to express exceptions but harder to audit, because a lower
allow can undo a higher deny.

## Where groups and policy live

Each rights option needs a decision on storage.

| Choice | How | Trade-off |
| --- | --- | --- |
| S1: a new policy file | Grants and group membership in one versioned file beside `ENROLLMENT`, published by rename like it | No change to the enrollment format. Two files must be read together, and a grant can name a principal that enrollment has retired. |
| S2: groups in enrollment, grants in a policy file | Membership becomes part of a versioned enrollment format | Ties membership to the #231 format work. One file answers who someone is and which groups they are in. |

Either choice needs a revision number that each admission records, so a
check and its audit record can name the policy it used (#237).

## When a change takes effect

| Choice | How | Trade-off |
| --- | --- | --- |
| E1: every admission | Each check uses a policy refresh that began after the request arrived, as enrollment lookups do today | Meets the next-admission rule directly. Adds one refresh wait per request, bounded at 2 s today for enrollment. |
| E2: pinned per operation | A directory listing, or a read through one handle, keeps the revision it started with, within the five-second ceilings | Gives stable listing pages. Needs a bound on how long a pinned revision may serve after a change. As stated, it conflicts with the next-admission rule above (#238): a read admitted after a revoke would still use the older revision. |

E2 meets the constraints only if every admission also checks the current
revision and refuses when the pinned revision granted something the
current one does not. The pin then fixes only which entries and cursor a
listing uses, not whether the principal may still read. Whether that extra
check is acceptable, or E2 is dropped, is open question 6.

Missing or stale membership has to refuse in either choice. A principal
gets the union of its direct grants and the grants of its groups; a
principal with neither gets no rights. A grant to a retired principal
grants nothing. An
unreadable or oversized policy answers unavailable, as enrollment does,
and refuses protected reads.

## Rights matrix to publish

Whichever option is chosen, the published matrix should give, for each
operation, the right it needs:

| Operation | Option A | Options B and C |
| --- | --- | --- |
| Lookup of a name | volume grant | traverse on every ancestor |
| Directory listing | volume grant | traverse on ancestors, list on the directory |
| Attributes, symlink target | volume grant | traverse on ancestors, metadata on the entry |
| Byte-range read | volume grant | traverse on ancestors, data on the file |
| Head reads (`max-seq`, root, hint) | to decide | to decide |
| Volume status (`GET /volume/{volume}/status`) | to decide | to decide |

Volume status answers anonymously today. It returns the volume's epoch,
its head sequence and root id, and its next sequence
(`crates/granary-server/src/adapter.rs:2929-2935`,
`crates/granary-server/src/adapter/status.rs:27-35`,
`crates/granary-server/src/authority/observation.rs:43-53`), so it reveals
what the head reads reveal.

## Evidence with two principals

Use two enrolled principals, P1 and P2, with opposite grants on disposable
fixtures. Record each result with the policy revision.

1. Each of the four rights granted to P1 and not P2, checked per
   operation in the matrix.
2. P1 reads warm content that P2 is denied; P2's read of the same range is
   refused.
3. Membership removed while P1 has a session and an open handle. The next
   admission refuses, within #238's ceilings.
4. Group file missing, unreadable or oversized: protected reads refuse as
   unavailable.
5. A grant naming a retired principal grants nothing.
6. Policy changed between two pages of one directory listing (#237).
7. For option C: a deny above an allow, and the reverse.

## Service limits to set

These are open values, not proposals:

- most grants per volume and per file;
- most groups and members per group;
- most path components a check walks. Read-only trees have no path depth
  limit today; the 16-level bound applies inside one directory's B-tree
  (`crates/granary-core/src/manifest/mod.rs:44`), and each name is at most
  255 bytes (`crates/granary-core/src/manifest/name.rs:9`);
- refresh deadline, if not the 2 s enrollment figure.

## Operator procedure

Each option needs local verbs like the enrollment verbs: change under a
lock, write a temporary file, sync, rename and sync the directory
(`crates/granary-server/src/enrollment/verbs.rs:4-10`). The procedure to
document is: show the current revision, apply one change, show the new
revision, and confirm with a refused and an allowed read.

## Evidence that would decide

- Whether pilot workloads (#183) need per-path rights at all, or one
  volume per audience is enough. This decides A against B and C.
- Whether any pilot policy needs an exception inside a granted tree. This
  decides B against C.
- The design for binding a range read to a path in #237, and its cost.
  Every option needs it for fetch evidence. B and C also evaluate rights
  along that path; A checks one volume grant.
- Whether #231 will change the enrollment format anyway. This decides S1
  against S2.

## Open questions

1. Are head reads (`max-seq`, root and hint) and volume status protected,
   or may any enrolled principal learn that a volume exists and its latest
   sequence?
2. Does the one enforced publisher also need a write right in this model,
   or do the publisher keys alone stay the write control?
3. Should a tenant label scope grants? Today it only scopes operation keys
   (`crates/granary-server/src/authority/state.rs:112-121`).
4. Is a retired principal's grant removed automatically or left inert?
5. Does a group grant need an expiry, as debug grants have?
6. Under E2, does every admission check the current revision as well as
   the pinned one, or is E2 dropped in favour of E1?
