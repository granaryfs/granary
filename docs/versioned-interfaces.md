<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Versioned interfaces

**Status** · Design note for
[#262](https://github.com/granaryfs/granary/issues/262). Direction only; no
milestone owns this note. Line references point to `main` at `930bfd7f`.
Each interface and each item under Decided direction below is marked
decided, provisional or proposed; the follow-ups are marked exploratory.
The maintainer's 2026-12-17 decisions are recorded in this note under
Decided mechanics; #262 does not yet record them. The Milestone 22 effects
they leave open stay judgment where marked. A change that falsifies a
statement here updates this note in the same change.

## Interfaces

Interfaces cross a process, trust or format boundary and may change.
Membership is decided: an interface joins this note iff (a) an implementer
outside this repository is expected to produce or consume it across a
process, trust or format boundary, and GranaryFS versions it and documents
the compatibility and refusal behaviour for producers and consumers, or
(b) it is a durable cross-upgrade or provider-modularity seam with its own
milestoned compatibility qualification. Internal formats keep their own
version checks and stay out (the house pattern under Current
implementation); adapter-native formats stay with their adapters, because
each adapter owns its names, media types, release roots and trust policy
(`docs/artifact-add-on-plan.md:27-31`). Decided.

The members are the artifact add-on receipt contract (criterion a,
provisional), which the selector and catalog naming rules join when the
schema is stabilized, and the sign-in credential interface (criterion b),
under which the v1→v2 enrollment format-change qualification
([#231](https://github.com/granaryfs/granary/issues/231),
[Milestone 18](https://github.com/granaryfs/granary/milestone/18)) is
tracked while enrollment format v1 itself stays under Current
implementation. The optional read-only resolver joins under (a) only if it
is built, and the `gran publish --json` publication report joins under (a)
once its consumer skew behaviour is documented. The pinned mount report
line is an explicit candidate (section 4). The enrollment set (format v1)
and connection cards stay under Current implementation; the server wire
types stay internal (section 4). Decided. Each member and candidate is
listed below with its status and its public sources.

### 1. Artifact add-on receipt contract — provisional

A format adapter stages and validates its native format out of process with
its own configuration and credentials, and owns its names, media types,
release roots and trust policy (`docs/artifact-add-on-plan.md:20,27-31`).
In the pilot, a selector points to an immutable receipt by ID. The receipt
records the adapter identity and the pinned GranaryFS publication, and
readers reject unsupported versions and unknown required rules before
admission (`addons/artifact-distribution/contract/receipt-v1.md:13-37`).
The plan also proposes including the delivery format and the native
delivery reference (`docs/artifact-add-on-plan.md:42-59`). The receipt
description sits outside the gateway crate so an independent adapter can
use it without linking the gateway (`docs/artifact-add-on-layout.md:55-59`).

The contract is provisional
(`addons/artifact-distribution/contract/receipt-v1.md:37`;
`addons/artifact-distribution/README.md:90-91`), and the plan is a local
proposal (`docs/artifact-add-on-plan.md:6`). Stock Nix and APT clients
passed the local native-client check (`docs/artifact-add-on-plan.md:92-100`).
The plan treats the receipt as working configuration until the
second-format test passes (`docs/artifact-add-on-plan.md:76-77`), and keeps
the contract provisional while independent adapter deployments and version
skew are qualified (`docs/artifact-add-on-plan.md:256-261`).
[Milestone 11](https://github.com/granaryfs/granary/milestone/11), Pilot
opt-in Linux artifact distribution, tracks qualification of the installed
pilot (`README.md:87-91`). The read performance roadmap points to the plan
for artifact distribution (`docs/read-performance-roadmap.md:56-59`).

Remaining gaps before the contract is declared supported: the second-format
test of the shared fields, version skew tested in both directions before
independent upgrades, and the documented machine-readable publication and
verified-view inputs and outputs each adapter uses
(`docs/artifact-add-on-plan.md:234-247`). Before the pilot is declared
supported, an independent reviewer checks the final commit and another
checks the combined evidence (`docs/artifact-add-on-plan.md:198-199`). The
shared field set, the reserved adapter-metadata rule, the naming rules,
the trust model and the versioning mechanics are decided (Decided mechanics
1 and 2); the second-format and skew tests remain the qualification.

### 2. Optional read-only resolver — proposed, not built

No independent consumer has demonstrated a need for name-based discovery.
The add-on plan's unchecked step "Decide whether to expose an API" asks
whether independent clients need to discover a release by name
(`docs/artifact-add-on-plan.md:248-254`);
nothing on `main` implements a resolver, and no open milestone names one.
Build the resolver only after that need is shown. Two requirements apply
before it is declared supported: two independent consumers must verify
compatibility, and the resolver must refuse unknown required features. If
built, it will return the concrete delivery reference and only the
metadata the caller may see. Qualification requires tests that verify
compatibility with previous and current versions, verify refusal of
unknown required features and unsupported formats, and check how the
resolver handles expired receipts and stale selector caches. Keep package
signing and uploads in the existing format-specific and GranaryFS
interfaces until an operational gap justifies an API of their own
(`docs/artifact-add-on-plan.md:252-254`). This note introduces no resolver
implementation.

#### The artifact catalog's write side — decided read-only remotely, for now

The artifact catalog's write side stays read-only remotely, for now:
receipt registration and selector promotion have no remote API, and
GranaryFS volume publication stays `gran publish` over the authority path.
Receipts are authored locally from the publication report (section 4,
`crates/granary-cli/src/publication_report.rs:284-372`), which the Nix
publisher already projects into its own `report.json`'s `receipt_fields` —
volume, sequence, publisher, root, evidence — though only the sequence
and root come from the report's landed completion: `volume` and
`publisher` are supplied by configuration, and `evidence` is the closure
plan's descriptor ID
(`crates/granary-artifact-distribution/src/bin/granary-artifact-nix-release/main.rs:321-325,602-609`;
`crates/granary-artifact-distribution/src/nix_release/gran_publish.rs:333-338`)
— and first-party pilot tooling under
[Milestone 11](https://github.com/granaryfs/granary/milestone/11) will
make that report the one way to author a receipt, with id, scope, adapter,
adapter version, origin, expiry, publisher, evidence and any required
rules supplied by explicit flags, configuration or the adapter's own
plan; today no product tool authors a receipt, only the
lab scripts (`scripts/artifact-gateway-lab.py:489-502`). The prerequisite
is the Nix publisher's move to authority mode with an enrolled client
certificate (`--client-cert`, `--client-key`,
`crates/granary-cli/src/command.rs:83-93`): it publishes today through
`--publish-mode legacy-server`, which authenticates no writer — the
publisher still requires and passes TLS server pins, checked against the
server's SPKI
(`crates/granary-artifact-distribution/src/nix_release/gran_publish.rs:148-161,291-302`;
`crates/granary-net/src/pin.rs:259-275`) — and is trusted-network only
(`docs/operating-the-server.md:39-49`), and that migration both makes the
publishing boundary authenticated end to end and later gates the
legacy-server mode's retirement. Registration and selection stay local
operations on the catalog host
(`crates/granary-artifact-distribution/src/bin/granary-artifact-admin/selector.rs:11-77`).
If an independent consumer or a multi-gateway deployment files a remote
publishing gap, the designed answer is the catalog as a signed GranaryFS
volume: promotion becomes a `gran publish` of a new catalog version over
the authority path, and each gateway reads a pinned, signed catalog
publication (a gateway pinned mount today, or the
[Milestone 20](https://github.com/granaryfs/granary/milestone/20) portable
verified reader); it must replace the file catalog, not run beside it. A
narrow remote register-and-promote endpoint is the fallback if that design
is rejected. A delegated sign-and-upload service is rejected on custody
grounds: the signing seed is a file the publishing client holds and checks
(`crates/granary-artifact-distribution/src/nix_release/gran_publish.rs:298-304`).
Decided.

### 3. Sign-in credential interface — direction and mechanics decided

GranaryFS implements certificate enrollment. For a request that requires an
enrolled principal, GranaryFS looks up the digest of the verified client
certificate's public key, and each enrollment entry binds that digest to a
principal and tenant (`docs/operating-enrollment.md:6-9,170-176`). Writable
publication through the authority needs an enrolled TLS client certificate
(`README.md:207-211`). The remaining sign-in work is filed:
[Milestone 17](https://github.com/granaryfs/granary/milestone/17), Enrolled
authentication, holds [#228](https://github.com/granaryfs/granary/issues/228),
[#229](https://github.com/granaryfs/granary/issues/229) (the method-choice
issue) and [#230](https://github.com/granaryfs/granary/issues/230);
[Milestone 18](https://github.com/granaryfs/granary/milestone/18),
Enrollment and support versioning, holds
[#231](https://github.com/granaryfs/granary/issues/231);
[Milestone 19](https://github.com/granaryfs/granary/milestone/19), First
OIDC login, holds [#232](https://github.com/granaryfs/granary/issues/232);
and [Milestone 23](https://github.com/granaryfs/granary/milestone/23),
Managed Kerberos SMB and owner-only Windows, tracks
[#240](https://github.com/granaryfs/granary/issues/240) and
[#241](https://github.com/granaryfs/granary/issues/241). Provider
selection, the credential interface and the group model are decided in
this note (Decided mechanics 3), superseding #262, which lists them as
pending; their qualification stays with Milestones
17, 18, 19, 22 and 23, with Milestone 22 qualifying the authority-managed
ACLs and groups (`README.md:137-140`). Provider replaceability is
promised only after a migration between two independently configured
real providers has been rehearsed.

### 4. Publication report — decided candidate; joins once consumer skew is documented

`gran publish --json` emits one final report object for every route,
carrying `schema_version` 1 and, when the outcome is `landed`, the
completion's sequence and signed root (`id`), and its manifest root when
it decodes (it may be null) — a successful exit
alone does not establish a completion: `abandon` succeeds with outcome
`abandoned` and no completion, and only `outcome == "landed"` proves a
publication, as the Nix reader checks
(`crates/granary-cli/src/publication_report.rs:284-372`, the version at
`:320`; the nullable manifest root at
`crates/granary-cli/src/publication_report.rs:150,157-161`;
`crates/granary-cli/src/publication.rs:301-335`;
`crates/granary-cli/src/publication_report.rs:28,250,353-354`;
`crates/granary-artifact-distribution/src/nix_release/gran_publish.rs:441-457`;
documented at `docs/client-publication-configuration.md:229-247`).
Third-party publishers integrate against `gran publish` and this report,
not the raw wire protocol: the server's HTTP resources and their versioned
media types (`application/vnd.granary.*.v1`,
`crates/granary-server/src/wire.rs:426-434,500-521`) stay internal, and a
documented wire protocol is reconsidered only when a concrete gran-less
consumer exists — no open issue names one. The report joins under
criterion (a) once its consumer skew behaviour is documented; documenting
that skew behaviour is the condition for joining. The pinned mount report
line (`gran mount: pinned volume=… seq=… root=…`, parsed by `check_report`,
`crates/granary-artifact-distribution/src/mount.rs:23-59`) is an explicit
candidate that must gain a version before it can join; it carries none
today (`crates/granary-artifact-distribution/src/mount.rs:30-38`). The Nix
publisher already parses the report and writes its own `report.json` with
a `receipt_fields` object
(`crates/granary-artifact-distribution/src/nix_release/gran_publish.rs:320-325`;
`crates/granary-artifact-distribution/src/bin/granary-artifact-nix-release/main.rs:543-612`).
Decided.

## Decided direction

1. **Narrow, versioned interfaces.** GranaryFS uses narrow, versioned
   interfaces. It does not build a plugin platform, a generic extension
   mechanism or a universal policy language. Decided.

2. **Rust for the core and the first-party adapters.** The existing crates
   are Rust and build with Cargo (`README.md:288-293`); the artifact
   distribution pilot is a Rust Cargo package
   (`crates/granary-artifact-distribution/Cargo.toml:4-6`). The first
   sign-in adapters will be built into GranaryFS in Rust behind a small
   credential interface and selected through configuration. Provider I/O
   and vendor SDKs stay in the adapters, outside `granary-core` and
   `granary-vfs`. Decided.

3. **No runtime Rust plugins.** Rust has no stable ABI, so a drop-in Rust
   library is not a supported extension path. Decided.

4. **Third-party adapters cross a process boundary.** They may use any
   implementation language and must use an authenticated, versioned
   process boundary. At the artifact boundary, they exchange the release
   receipt and the native delivery reference. Decided.

5. **The purity gates hold.** They refuse I/O and Tokio in `granary-core`
   and constrain the `granary-vfs` dependencies (`scripts/README.md:18,24`;
   `deny.core.toml:11-24`). Decided.

6. **Client certificates stay the API default.** GranaryFS will qualify one
   human OIDC provider with sender-constrained tokens and managed Kerberos
   for SMB, and will map verified credentials to stable enrolled GranaryFS
   principals (Milestones 17, 19 and 23). Decided.

7. **Provider replaceability is earned.** It is promised only after a
   migration between two independently configured real providers has been
   rehearsed. Decided; no claim is made today.

8. **The third-party publishing boundary is `gran` and its report**
   (section 4). Decided.

9. **No remote write API for the artifact catalog, for now.** Receipt
   registration and selector promotion have no remote API; GranaryFS
   volume publication stays `gran publish` over the authority path
   (section 2). Decided.

## Why there is no plugin platform

No filed need on `main` or in an open milestone asks for more than Decided
directions 1, 3 and 4: every extension need is, or is decided to be, served
by an in-tree adapter, a configuration-selected adapter, or that boundary.
The out-of-process pattern is exercised today only by first-party
components — the `gran addon` dispatch, a hard-coded one-entry name match
(`crates/granary-cli/src/command/addon.rs:17-24`), the publish-time receipt
seam (member 1), and the Caddy `forward_auth` callout to the gateway
(`packaging/artifact-distribution/Caddyfile.release:9-10`), where GranaryFS
is the callee of the operator's edge. In the owner's judgment, an
in-process host would add a runtime to the trusted computing base, move
per-call budgets and crash attribution onto the host, and press ecosystem
compatibility expectations onto a young contract — amending Decided
direction 1 and 4 (3 as well for a Rust ABI) — with no third-party demand
filed. Decided.

If admission policy ever outgrows the gateway's static credential check
(`crates/granary-artifact-distribution/src/bin/granary-artifact-gateway/policy.rs:12-69`)
— or server-side policy after
[Milestone 22](https://github.com/granaryfs/granary/milestone/22)'s
protected-read qualification — the escalation order is fixed. First,
operator-side composition at the TLS edge, which changes no GranaryFS
interface. Second, a versioned out-of-process callout or external policy
decision point that replaces the static check — one admission path — and
ships today's credential allowlist as its first-party default; it is
fielded only when at least three independent parties file admission-logic
needs the static check cannot express and edge composition cannot express
either. Third, a narrow expression dialect, shipped only after the callout
has run on a release that passed the pilot's support gates
(`docs/artifact-add-on-plan.md:198-199`) and has operated long enough to
measure, and either a p99 callout latency above a threshold the owner sets
in advance (none is set, so this arm cannot fire today), an availability
failure attributable to the callout helper, or three independent
deployments needing custom logic without operating a second service, and
only with an owner-recorded scoping that the dialect stays inside Decided
direction 1. Fourth, a WASM host, only if the shipped dialect is
insufficient and Decided direction 1 and 4 are amended first. Throughout,
"independent" means separate organizations with no shared author or
maintainer of the extension logic, and "filed" means an issue naming a
concrete failing case and a deployment; any replacement carries a
versioned refuse-unknown contract with two-direction skew tests and two
independent reviews. Sign-in, storage and mount surfaces stay first-party
until their recorded revisit triggers fire (sign-in: three independent
organizations needing a method not expressible across the boundary;
storage: three independent deployments; mount: no trigger, only an owner
amendment).
A filed compliance requirement that keys never exist on disk in plaintext
is answered first by an out-of-process signer or an exec credential helper
(direction 4), or an in-tree keychain adapter (direction 2). Decided.

## Out of scope

A plugin marketplace, a runtime Rust ABI, a universal policy language and
a generic extension mechanism. Qualification of a second sign-in provider
belongs in a follow-up.

Platform-internal mount seams are also outside this note, although #262
does not list them; they keep their own interfaces. This covers the
native-mount work in
[Milestone 16](https://github.com/granaryfs/granary/milestone/16) (Native
mount feasibility) and
[Milestone 21](https://github.com/granaryfs/granary/milestone/21)
(Owner-only macOS FSKit), and the owner-only Windows work in
[Milestone 23](https://github.com/granaryfs/granary/milestone/23) (Managed
Kerberos SMB and owner-only Windows). The FUSE adapter already has its
own internal backend seam (`MountBackend`,
`crates/granary-fuse/src/source.rs:343-358`).

## Exploratory follow-ups

Python package delivery and OCI pulls are exploratory follow-ups with no
milestone. The plan already names a possible OCI pull adapter that requires
its own protocol qualification (`docs/artifact-add-on-plan.md:38`).

## Current implementation

**Release receipt v1.** The `Receipt` value carries an envelope `version`
and `required` rule names
(`crates/granary-artifact-distribution/src/receipt.rs:11-26`).
`Receipt::parse` refuses any envelope version other than 1 and any
required-rule set other than the empty set or the single rule `audience`
(`crates/granary-artifact-distribution/src/receipt.rs:33-46`). The
contract records the 0.1.0/0.2.0 reader compatibility: 0.2.0 accepts old
receipts, 0.1.0 refuses the new required rule, and both refuse unsupported
envelope versions and rules before admission
(`addons/artifact-distribution/contract/receipt-v1.md:26-30`). The plan
requires versioning the receipt format from the first pilot, with an older
reader refusing unknown required features or a version it cannot
interpret before routing a request (`docs/artifact-add-on-plan.md:57-59`).
The `granary-artifact-distribution` crate has four executables; the Nix
publisher, one of the four, builds only with the `nix-release` feature
(`docs/artifact-add-on-layout.md:63-65,98-99`;
`crates/granary-artifact-distribution/Cargo.toml:46-48`). The Nix and APT
adapters are documented under `addons/artifact-distribution/adapters/nix/`
and `addons/artifact-distribution/adapters/apt/`.

**Receipt to mount.** The view supervisor reaches GranaryFS only through
the existing mount interface. It mounts the receipt's pinned volume at the
receipt's sequence (`gran mount` with `--seq`,
`crates/granary-artifact-distribution/src/bin/granary-artifact-view/service.rs:122-140`)
and admits the view only when the mount report's volume, sequence and
signed root match the receipt (`check_report`,
`crates/granary-artifact-distribution/src/mount.rs:23-59`, called at
`crates/granary-artifact-distribution/src/bin/granary-artifact-view/service.rs:219-225`).
No separate snapshot-selection interface exists.

**Enrollment set, format v1.** The enrollment set uses a fixed big-endian
layout with a `version` u16 of 1 and a credential `kind` byte whose only
defined value is client SPKI (`crates/granary-core/src/enrollment.rs:11-29`).
`decode_credentials` refuses every other kind
(`SetDecodeError::InvalidCredentialKind`,
`crates/granary-core/src/enrollment.rs:930-932`). The set is keyed by
client-SPKI digest.

**Connection identity.** `ConnectionIdentity` is `Anonymous` or
`Verified(ClientSpkiDigest)`: a digest of the end entity certificate's
public key — `ClientSpkiDigest` over the complete DER
`SubjectPublicKeyInfo`, not a digest of the certificate — and nothing
else (`crates/granary-net/src/identity.rs:12-14,38-40,111`). For each
request that requires an enrolled principal — writes and the
principal-scoped intent control read
(`crates/granary-server/src/adapter.rs:2998,3208`) — the
server resolves the digest through `resolve_write_principal`, caching
nothing (`crates/granary-server/src/principal.rs:10-15,84-96`). Ordinary
reads are served anonymously, without a lookup
(`crates/granary-server/src/principal.rs:28-29`). Authorization is thus
separate from credential verification today, and this lookup is the seam
the decided authority-managed group model (Decided mechanics 3;
Milestone 22) could build on.

**Connection cards.** Cards version their human-readable prefix (`HRP`,
`grancard-v1`, `crates/granary-net/src/connection_card.rs:18-19`) and
refuse every other version in `decode`
(`CardError::UnsupportedVersion`,
`crates/granary-net/src/connection_card.rs:179,191-192`).

**House pattern.** Internal core formats carry and check a single
version: the authority answer's `decode` refuses an unknown version
(`crates/granary-core/src/authority_answer.rs:14,275-276`), and the auth
log carries `VERSION` 1, with `classify` performing the version checks —
it refuses a whole envelope that names a version other than `VERSION`,
and accepts a record only when the record's version matches its
envelope's (`crates/granary-core/src/authlog.rs:71-72`;
`crates/granary-core/src/authlog/classify.rs:120,222-224`). The codec's
record decoder leaves the version-match to its caller, `classify`
(`crates/granary-core/src/authlog/codec.rs:546-550`). They are internal,
not interfaces under this note, but they set the pattern the interfaces
follow.

## Decided mechanics

Note membership is decided under Interfaces above.

1. **Receipt stabilization.** The shared field set after the second-format
   test is the current fourteen fields, including `adapter_version`, which
   is carried for provenance; beyond what every reader checks through
   `Receipt::parse` (the envelope version and required rules, agreement
   between `required` and `audience`, the syntax of every field, including
   a positive `sequence` and the digest form, and expiry;
   `crates/granary-artifact-distribution/src/receipt.rs:33-71`;
   `addons/artifact-distribution/contract/receipt-v1.md:13,15,18,20-23,30`)
   and the requested `id`, which both consumers check when they load the
   receipt from the catalog
   (`crates/granary-artifact-distribution/src/catalog.rs:49-57`;
   `crates/granary-artifact-distribution/src/bin/granary-artifact-gateway/policy.rs:49`;
   `crates/granary-artifact-distribution/src/bin/granary-artifact-view/service.rs:69`),
   the gateway's subset (`root`, `scope` and the `audience` grants) and
   the view's subset (`origin`, `publisher`, `volume`, `sequence`,
   `root`; both consumers check `root`, the gateway against the request
   and the view against the mount's report) — the view rejects a
   receipt unless its origin and publisher match independently configured
   trust, before any mount
   (`crates/granary-artifact-distribution/src/bin/granary-artifact-view/service.rs:82-87`)
   — will be documented per consumer at stabilization
   (`crates/granary-artifact-distribution/src/receipt.rs:11-26`;
   `crates/granary-artifact-distribution/src/bin/granary-artifact-gateway/policy.rs:36-68`;
   `crates/granary-artifact-distribution/src/mount.rs:23-59`).
   Adapter-specific data lives only inside a reserved `adapter_metadata`
   object — a newly reserved name, not one of the fourteen — whose
   contents any reader may ignore; optional metadata fields are already
   ignorable by any reader
   (`addons/artifact-distribution/contract/receipt-v1.md:22-24`).
   Adapters add no other top-level keys, and every other top-level name is
   reserved for future shared fields — the rule that stops a silent
   collision between an adapter-chosen key and a later shared field of a
   different meaning. It is policed by qualification (the second-format
   lab will assert registered receipts carry no unknown top-level keys),
   not by the parser: the struct carries no `deny_unknown_fields`, and
   adding one would contradict the ignorable-metadata rule
   (`crates/granary-artifact-distribution/src/receipt.rs:10-26`).
   Naming: the selector key `(scope, adapter, name)` and relative object
   names are the normative naming rules at stabilization
   (`crates/granary-artifact-distribution/src/catalog.rs:74-85`;
   `addons/artifact-distribution/contract/receipt-v1.md:34-36`;
   `docs/artifact-add-on-plan.md:237-247`); the gateway's
   `/releases/ID/FILE` route stays out of the contract, because adapters
   own their names and routes (`docs/artifact-add-on-plan.md:27-31`; the
   route check is `artifact_path`,
   `crates/granary-artifact-distribution/src/bin/granary-artifact-gateway/policy.rs:111-125`).
   The delivery format and the native delivery reference stay out of the
   receipt: an explicit divergence from the plan's proposal
   (`docs/artifact-add-on-plan.md:42-53`). Until the resolver is built or
   a qualified adapter needs it, the native delivery reference that
   direction 4 exchanges has no versioned home, so direction 4's
   versioning covers only the receipt today; it gains
   one only if the resolver is built (it returns the reference) or a
   qualified adapter shows an in-receipt delivery reference is needed —
   open, since no independent adapter deployment is qualified today
   (`docs/artifact-add-on-plan.md:256-261`). Trust stays operator
   registration, with the local operator catalog as the trust input
   (`addons/artifact-distribution/contract/receipt-v1.md:6-9`);
   authenticating a receipt by adapter identity through the process
   boundary is the growth path, and adapter-signed receipts are added
   only if an independent adapter deployment demands them. Decided.

2. **Receipt versioning mechanics.** An additive, reader-enforceable
   behaviour becomes a new required rule with the envelope left at 1 —
   the `audience` precedent
   (`addons/artifact-distribution/contract/receipt-v1.md:26-30`). A
   change to an existing field's syntax or semantics, any removal, or a
   parse-level break bumps the envelope, implemented with two-phase
   parsing and dual-read in the new reader, and keeps the coordinate
   fields (`origin`, `volume`, `sequence`, `publisher`, `root`)
   layout-invariant, because `check_coordinate` decodes stored receipts
   without version or capability checks
   (`crates/granary-artifact-distribution/src/receipt.rs:87-101`). Any
   envelope bump, alone or with a new rule, ships only after a fresh
   two-direction mixed-version lab; today an envelope bump is tested only
   as refusal. A previously optional field becomes required only via a
   rule, never by convention. `Receipt::parse` moves from the current
   exact-set match to per-rule subset matching before a second
   independently combinable rule is introduced
   (`crates/granary-artifact-distribution/src/receipt.rs:33-46`). Rollout
   is readers before producers: every gateway and view unit serving a
   catalog, and the admin binary, is upgraded before receipts carrying a
   new rule or envelope are promoted — hardened by an admin reader floor
   (not yet built) that will refuse receipts exceeding the floor recorded
   for the catalog, with expiry-driven rotation (also a new design)
   preferred over dual registration. Dual registration is an
   envelope-bump mechanism only, and must never strip a
   security-relevant required rule: `check_coordinate` permits a second
   receipt at the same coordinates when the root matches, so a rule-free
   copy would let old readers serve a release without the restriction the
   rule exists for
   (`crates/granary-artifact-distribution/src/receipt.rs:87-101`).
   Decided.

3. **Credential interface shape.** Connection identity keeps what the
   transport verifies, and a request-scoped verified-credential step
   carries token methods, because a token is presented and verified per
   request and each proof is scoped to its request
   ([#232](https://github.com/granaryfs/granary/issues/232);
   `crates/granary-net/src/identity.rs:33-41`). Kerberos stays on the
   GranaryFS-owned SMB surface with session binding
   ([#240](https://github.com/granaryfs/granary/issues/240),
   [#241](https://github.com/granaryfs/granary/issues/241)), enrollment
   resolved at whichever boundary #241's qualification fixes. Enrollment
   format v2, when needed, keys a kind-qualified digest under public
   domain separation with defined issuer normalization, or stores a
   structured public identifier; the choice follows the versioned format
   for method-qualified identities and the compatibility and migration
   rules that [#231](https://github.com/granaryfs/granary/issues/231)
   defines, and the set keeps holding no secret
   (`docs/operating-enrollment.md:41-43`; its integrity check already
   uses the public label "granary enrollment set v1",
   `crates/granary-core/src/enrollment.rs:27`). Readers that tolerate
   unknown credential kinds and fail closed per entry ship before any v2
   entry is written — today one unknown kind makes a v1 reader reject the
   whole set (`crates/granary-core/src/enrollment.rs:930-932`, strict
   whole-input decode at `:949`) — while restore still refuses a rollback
   that would lose revocations or retired identities (#231). One
   configured provider serves sign-in, with a configuration shape that
   can hold two issuers during the migration window the replaceability
   rehearsal needs. Groups are authority-managed and attached to
   principals;
   [Milestone 22](https://github.com/granaryfs/granary/milestone/22)
   names authority-managed ACLs and groups (`README.md:137-140`). Method
   choice on the API and CLI follows
   [#229](https://github.com/granaryfs/granary/issues/229) — deployment
   and request policy first, then an explicit choice or the configured
   default, and the method, account and target shown before any
   credential is persisted — and fixed floors bound every surface: SMB
   accepts only Kerberos, with no NTLM or anonymous fallback, and client
   certificates are the default on the API and CLI, with OIDC the
   explicitly chosen second method once Milestone 19 qualifies it. The
   token verifier lives outside `granary-core` and `granary-vfs`
   (directions 2 and 5). Whether Milestone 22's protected reads change
   the identity model or only its consumers stays judgment: the mapping
   is unchanged for client certificates, but protected reads end
   anonymous read service and raise per-caller versus mount-wide identity
   on shared mounts, since a mount binds one publisher key for all its
   callers
   (`crates/granary-artifact-distribution/src/bin/granary-artifact-view/service.rs:124-140`;
   `README.md:206-209`) while #240 binds SMB trees and opens to the
   verified session. Invariant: a verified credential resolves to a
   stable enrolled principal. Whether protected reads resolve per request
   and whether resolution may be cached wait for Milestone 22's hot-path
   cost, from checking access on each fetch (`README.md:137-140`), and
   [Milestone 24](https://github.com/granaryfs/granary/milestone/24)'s
   per-caller results on shared mounts (`README.md:149-153`) (judgment).
   Decided, except
   where marked judgment.

## Qualification evidence

No support or stabilization claim is made until the evidence below exists:

1. **Receipt stabilization** — the second-format qualification: separate
   trust policies, one human selector and relative object name reused in
   different scopes, refusal of stale or wrong-scope promotion, one
   adapter upgraded or stopped while the other reads, old receipts under a
   newer reader, an older reader refusing a new required field, registered
   receipts carrying no unknown top-level keys, and version skew tested in
   both directions (`docs/artifact-add-on-plan.md:234-247`); any envelope
   bump, alone or with a new rule, re-runs the fresh two-direction
   mixed-version lab — today an envelope bump is tested only as refusal;
   before the pilot is declared supported, one independent review of the
   final commit and a separate review of the combined evidence
   (`docs/artifact-add-on-plan.md:198-199`).

2. **Resolver support** — a demonstrated discovery need from independent
   consumers before anything is built; then compatibility verified by two
   independent consumers, and tests over previous and current versions,
   refusal of unknown required features and unsupported formats, expired
   receipts and stale selector caches
   (`docs/artifact-add-on-plan.md:248-254`).

3. **Credential interface** — method-choice results from Milestone 17,
   enrollment format-change qualification showing coexistence with v1,
   restore, and refusal of a rollback that would lose revocations or
   retired identities (Milestone 18, `README.md:120-123`),
   qualification of one human OIDC provider with sender-constrained
   tokens (Milestone 19), qualification of managed Kerberos for SMB
   (Milestone 23), and qualification of authority-managed ACLs and groups
   (Milestone 22, `README.md:137-140`).

4. **Provider replaceability** — a rehearsed migration between two
   independently configured real providers, before any replaceability
   claim appears in this repository's docs.

5. **Publication report** — documented consumer skew behaviour for the
   `gran publish --json` report across report versions, before it joins
   this note and is declared supported; the pinned mount report must first
   gain a version (`crates/granary-artifact-distribution/src/mount.rs:30-38`).

---
