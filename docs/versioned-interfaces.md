<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Versioned interfaces

**Status** · Design note for
[#262](https://github.com/granaryfs/granary/issues/262). Direction only; no
milestone owns this note. Each interface and each item under Decided
direction below is marked decided, provisional or proposed; the follow-ups
are marked exploratory. Decided mechanics records the maintainer's
decisions, including those that #262 lists as pending. The Milestone 22
effects they leave open stay judgment where marked. A change that falsifies
a statement here updates this note in the same change.

## Interfaces

Interfaces cross a process, trust or format boundary and may change.
Membership is decided: an interface joins this note iff (a) an implementer
outside this repository is expected to produce or consume it across a
process, trust or format boundary, and GranaryFS versions it and documents
the compatibility and refusal behaviour for producers and consumers, or (b)
it is a durable cross-upgrade or provider-modularity seam with its own
milestoned compatibility qualification. Internal formats keep their own
version checks and stay out (the house pattern under Current
implementation); adapter-native formats stay with their adapters, because
each adapter owns its names, media types, release roots and trust policy
([Responsibilities][plan-responsibilities] in the plan). Decided.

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
types stay internal (section 4). Decided. Each of these is listed below with
its status and its public sources. One more possible candidate, the client
metrics catalogue, is described under Current implementation (House pattern).

### 1. Artifact add-on receipt contract — provisional

A format adapter stages and validates its native format out of process with
its own configuration and credentials, and owns its names, media types,
release roots and trust policy ([Responsibilities][plan-responsibilities] in
the plan). In the pilot, a selector points to an immutable receipt by ID.
The receipt records the adapter identity and the pinned GranaryFS
publication, and readers reject unsupported versions and unknown required
rules before admission ([receipt contract][receipt-contract]). The plan also
proposes including the delivery format and the native delivery reference
([The record adapters can exchange][plan-record] in the plan). The receipt
description sits outside the gateway crate so an independent adapter can use
it without linking the gateway ([Placement][layout-placement] in the
layout).

The contract is provisional ([receipt contract][receipt-contract]; [Build
and operate the pilot][addon-readme]), and the plan is a local proposal
([its status line][plan]). Stock Nix and APT clients passed the local
native-client check ([Pilot evidence][plan-evidence]). The plan treats the
receipt as working configuration until the second-format test passes ([The
record adapters can exchange][plan-record] in the plan), and keeps the
contract provisional while independent adapter deployments and version skew
are qualified (the end of the [delivery steps][plan-steps]). [Milestone
11](https://github.com/granaryfs/granary/milestone/11), Pilot opt-in Linux
artifact distribution, tracks qualification of the installed pilot
([Planned][roadmap] in the README). The read performance roadmap points to
the plan for artifact distribution ([Artifact distribution][read-roadmap]).

Remaining gaps before the contract is declared supported: the second-format
test of the shared fields, version skew tested in both directions before
independent upgrades, and the documented machine-readable publication and
verified-view inputs and outputs each adapter uses ("Test the shared fields
with a second format" in the [delivery steps][plan-steps]). Before the pilot
is declared supported, an independent reviewer checks the final commit and
another checks the combined evidence (the [milestone
section][plan-milestone] of the plan). The shared field set, the reserved
adapter-metadata rule, the naming rules, the trust model and the versioning
mechanics are decided (Decided mechanics 1 and 2); the second-format and
skew tests remain the qualification.

### 2. Optional read-only resolver — proposed, not built

No independent consumer has demonstrated a need for name-based discovery.
The add-on plan's unchecked step "Decide whether to expose an API" asks
whether independent clients need to discover a release by name ([Delivery
steps][plan-steps]); nothing on `main` implements a resolver, and no open
milestone names one. Build the resolver only after that need is shown. Two
requirements apply before it is declared supported: two independent
consumers must verify compatibility, and the resolver must refuse unknown
required features. If built, it will return the concrete delivery reference
and only the metadata the caller may see. Qualification requires tests that
verify compatibility with previous and current versions, verify refusal of
unsupported formats, and check how the resolver handles expired receipts and
stale selector caches. Keep package signing and uploads in the existing
format-specific and GranaryFS interfaces until an operational gap justifies an
API of their own ("Decide whether to expose an API" in the [delivery
steps][plan-steps]). This note introduces no resolver implementation.

#### The artifact catalog's write side — decided read-only remotely, for now

The artifact catalog's write side stays read-only remotely, for now. Receipt
registration and selector promotion have no remote API, and GranaryFS volume
publication stays `gran publish` over the authority path.

**Authoring a receipt.** The decided flow authors receipts locally from the
publication report (section 4, `InvocationReport::json` in
[`publication_report.rs`][report-rs]). The Nix publisher already projects
that report into the `receipt_fields` of its own `report.json`: volume,
sequence, publisher, root and evidence. Only the sequence and root come from
the report's landed completion. Configuration supplies `volume` and
`publisher`, and `evidence` is the closure plan's descriptor ID
(`report_json` in [`main.rs`][nix-release-rs]; the `PublicationReceipt` that
`GranPublisher::publish` returns, in [`gran_publish.rs`][gran-publish-rs]).

First-party pilot tooling under [Milestone
11](https://github.com/granaryfs/granary/milestone/11) will make the
publication report the one way to author a receipt. Explicit flags,
configuration or the adapter's own plan will supply the id, scope, adapter,
adapter version, volume, origin, expiry, publisher, evidence and any required
rules. Today no product tool authors a receipt, only the lab scripts
(`prepare_release` in [`artifact-gateway-lab.py`][gateway-lab];
[`artifact-native-clients-lab.py`][clients-lab]).

**Prerequisite.** The Nix publisher uses authority mode with an enrolled
client certificate by default (`--client-cert`, `--client-key`,
`--credential-context`; `PUBLISH_HELP` in [`command.rs`][command-rs]). It still
accepts `--publish-mode legacy-server`, which authenticates no writer and is for
trusted networks only ([The boot variables][boot-variables]). The publisher
still requires and passes TLS server pins, checked against the server's SPKI
(`Connection::new` in [`gran_publish.rs`][gran-publish-rs];
`verify_server_cert` in [`pin.rs`][pin-rs]). This makes the publishing
boundary authenticated end to end, and later gates the retirement of the
legacy-server mode.

**If a remote publishing gap is filed.** Registration and selection stay
local operations on the catalog host (`register` and `select` in
[`selector.rs`][selector-rs]). If an independent consumer or a multi-gateway
deployment files a gap, the answers are:

- The designed answer is the catalog as a signed GranaryFS volume. Promotion
  becomes a `gran publish` of a new catalog version over the authority path.
  Each gateway reads a pinned, signed catalog publication: a gateway pinned
  mount today, or the [Milestone
  20](https://github.com/granaryfs/granary/milestone/20) portable verified
  reader. The signed catalog must replace the file catalog, not run beside it.
- A narrow remote register-and-promote endpoint is the fallback if that
  design is rejected.
- A delegated sign-and-upload service is rejected on custody grounds: the
  signing seed is a file the publishing client holds and checks
  (`validate_key_seed` and `check_seed_public_key` in
  [`gran_publish.rs`][gran-publish-rs]).

Decided.

### 3. Sign-in credential interface — direction and mechanics decided

GranaryFS implements certificate enrollment. For a request that requires an
enrolled principal, GranaryFS looks up the digest of the verified client
certificate's public key, and each enrollment entry binds that digest to a
principal and tenant ([Operating client enrollment][enrollment-guide]; [What
the server answers][enrollment-answers]). Writable publication through the
authority needs an enrolled TLS client certificate (the trust paragraph of
[How it works][how-it-works]). The remaining sign-in work is filed:
[Milestone 17](https://github.com/granaryfs/granary/milestone/17), Enrolled
authentication, holds
[#228](https://github.com/granaryfs/granary/issues/228),
[#229](https://github.com/granaryfs/granary/issues/229) (the method-choice
issue) and [#230](https://github.com/granaryfs/granary/issues/230);
[Milestone 18](https://github.com/granaryfs/granary/milestone/18),
Enrollment and support versioning, holds
[#231](https://github.com/granaryfs/granary/issues/231); [Milestone
19](https://github.com/granaryfs/granary/milestone/19), First OIDC login,
holds [#232](https://github.com/granaryfs/granary/issues/232); and
[Milestone 23](https://github.com/granaryfs/granary/milestone/23), Managed
Kerberos SMB and owner-only Windows, tracks
[#240](https://github.com/granaryfs/granary/issues/240) and
[#241](https://github.com/granaryfs/granary/issues/241). Provider selection,
the credential interface and the group model are decided in this note
(Decided mechanics 3), superseding #262, which lists them as pending; their
qualification stays with Milestones 17, 18, 19, 22 and 23, with Milestone 22
qualifying the authority-managed ACLs and groups ([Planned][roadmap] in the
README). Provider replaceability is promised only after a migration between
two independently configured real providers has been rehearsed.

### 4. Publication report — decided candidate; joins once consumer skew is documented

`gran publish --json` emits one final report object for every route,
carrying `schema_version` 1. When the outcome is `landed`, it carries the
completion's sequence and signed root (`id`), and its manifest root and the
root it replaced when they decode (they may be null). A successful exit alone does not establish a
completion: `abandon` succeeds with outcome `abandoned` and no completion.
Only `outcome == "landed"` proves a publication, as the Nix reader checks
(`InvocationReport::json`, `Winner` and `Outcome` in
[`publication_report.rs`][report-rs]; `invoke` in
[`publication.rs`][publication-rs]; `landed_coordinates` in
[`gran_publish.rs`][gran-publish-rs]; documented under [Results, JSON and
exit codes][publish-results]).

Third-party publishers integrate against `gran publish` and this report, not
the raw wire protocol. The server's HTTP resources and their versioned media
types (`application/vnd.granary.*.v1`; `ContentType` and `Resource` in
[`wire.rs`][wire-rs]) stay internal. A documented wire protocol is
reconsidered only when a concrete gran-less consumer exists, and no open
issue names one. The report joins under criterion (a) once its consumer skew
behaviour is documented; documenting that skew behaviour is the condition
for joining.

`gran newest --json` prints one object with its own `schema_version` 1: `volume` and
exactly one of `newest` and `error`. `newest` is null for an empty volume, and an object
with `seq` and `id` otherwise. The boolean `name_confirmed` is always beside it. Rules
for readers: refuse another `schema_version` and any other shape, accept additional
fields and unknown values of `error.kind`, never take an error for an empty volume, and
do not rely on a null `newest` without `name_confirmed: true` (`Answer::json` and `refusal_json` in
[`newest.rs`][newest-rs]; documented under [Showing the newest version of a
volume][newest-guide]). With `--saved-minimum`, the object has `saved_minimum` in place
of `newest` and `name_confirmed`: a number, or null if there is none. It has the same
status as the publication report.

`gran status --json` prints one object with its own `schema_version` 1: the list `mounts`
and `error`, one of them always empty or null. Every mount has every field, and an unknown
value is null. Rules for readers: refuse another `schema_version`, accept additional
fields and unknown values of `state`, `reason` and `error.kind`, take `problem` and not
`state` for an alarm, and never take an error for a machine without mounts (`answer_json`
and `mount_json` in [`status.rs`][status-rs]; documented under [Showing the mounts of this
machine][status-guide]). It has the same status as the publication report.

The private mount-control socket uses message kind 7 for the original status
reply and kind 8 for the reply with writable publication facts. Kind 8 carries
the same fields and then one flags byte (bits 0, 1 and 2 for retained changes,
unsettled publication and unknown work), two big-endian u64 counts (files,
bytes), an optional stall time, one stop reason byte (0 absent, 1 ownership,
2 store, 3 view), and an optional failure (u16 Linux error number and i64
time). Times are seconds since 1970. When bit 2 is set, both counts and bit 0
are zero. The reader accepts both kinds.

The pinned mount report line (`gran mount: pinned volume=… seq=… root=…`,
parsed by `check_report` in [`mount.rs`][mount-rs]) is an explicit candidate
that must gain a version before it can join; it carries none today. The Nix
publisher already parses the publication report and writes its own
`report.json` with a `receipt_fields` object (`landed_coordinates` in
[`gran_publish.rs`][gran-publish-rs]; `report_json` in
[`main.rs`][nix-release-rs]). It also depends on words that are not a field: an
`unresolved` report whose `diagnostic` ends with `; explicit recovery required`
makes it call `gran publish` again with `--recover` (`waits_for_recovery` in
[`gran_publish.rs`][gran-publish-rs]). A test compares the sentences of the
client with these words. A typed field in the report must replace them before
the report joins. A refusal does not name a finished publication in the store
either: the Nix publisher sees it only because `routing_evidence` is null
(`finished` in [`gran_publish.rs`][gran-publish-rs]). With `--replace` and an authority it
also reads the one JSON line of
`gran newest --json` (`read_answer` in [`newest.rs`][nix-newest-rs]). Here too it knows
some words that are not a field. If the error output begins with `gran: unknown command;`,
with exit status 2 and nothing on standard output, `gran` is older than `gran newest`. If
the `diagnostic` of a refusal without a server token begins with
`VOLUME has moved on to seq=` or `VOLUME is not empty. Its newest version is seq=`, the
release does not start from the newest version. For a `backend-error` without a response token,
the `diagnostic` beginning `publication failed verifying remote state: the head root carries no
signature by this key; inspect verified remote state before retrying` means the run does not
trust the newest version's signer. In `gran newest`, `error.kind` is `untrusted` for both an
unknown signer and a bad signature. The message `version SEQ is not signed with a trusted
publisher key` identifies the unknown signer. Both commands lead to the same advice to verify
the version with a key from its owner. Authority mode can add that key. A fresh refusal from
`gran newest` precedes publication, including on a repeat after a stop before saving the starting
version. A repeat of a saved publishing run that hits the signer refusal in `gran publish` without
a publication record still warns that the release may have landed. Legacy server mode keeps the
landing warning and requires the key alone and its signing seed. If these words change, the advice
gets less exact.
Decided.

## Decided direction

1. **Narrow, versioned interfaces.** GranaryFS uses narrow, versioned
   interfaces. It does not build a plugin platform, a generic extension
   mechanism or a universal policy language. Decided.

2. **Rust for the core and the first-party adapters.** The existing crates
   are Rust and build with Cargo ([Build from source][source-build]); the
   artifact distribution pilot is a Rust Cargo package
   ([`Cargo.toml`][addon-manifest]). The first sign-in adapters will be
   built into GranaryFS in Rust behind a small credential interface and
   selected through configuration. Provider I/O and vendor SDKs stay in the
   adapters, outside `granary-core` and `granary-vfs`. Decided.

3. **No runtime Rust plugins.** Rust has no stable ABI, so a drop-in Rust
   library is not a supported extension path. Decided.

4. **Third-party adapters cross a process boundary.** They may use any
   implementation language and must use an authenticated, versioned process
   boundary. At the artifact boundary, they exchange the release receipt and
   the native delivery reference. Today the receipt does not authenticate
   its adapter: trust in it comes from the operator who registers it
   (Decided mechanics 1). Decided.

5. **The purity gates hold.** They refuse I/O and Tokio in `granary-core`
   and constrain the `granary-vfs` dependencies ([The gates][gates];
   [`deny.core.toml`][deny-core]). Decided.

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
directions 1 to 4: every extension need is, or is decided to be, served by
an in-tree adapter, a configuration-selected adapter, or that boundary. The
out-of-process pattern is exercised today only by first-party components —
the `gran addon` dispatch, whose hard-coded name match (`executable`
in [`addon.rs`][addon-rs]) selects the optional artifact program,
`gran server`, which starts the installed server through the same
sibling-executable launcher, the publish-time receipt seam (member 1), and
the Caddy `forward_auth` callout to the gateway
([`Caddyfile.release`][caddyfile]), where GranaryFS is the callee of the
operator's edge. In the maintainer's judgment, an in-process host would add
a runtime to the trusted computing base, move per-call budgets and crash
attribution onto the host, and press ecosystem compatibility expectations
onto a young contract — amending Decided directions 1 and 4 (3 as well for a
Rust ABI) — with no third-party demand filed. Decided.

**Escalation order.** Admission policy may outgrow the gateway's static
credential check (`Policy::admit` in [`policy.rs`][policy-rs]), and
server-side policy may do the same after the protected-read qualification of
[Milestone 22](https://github.com/granaryfs/granary/milestone/22). The order
of answers is then fixed:

1. Operator-side composition at the TLS edge, which changes no GranaryFS
   interface.
2. A versioned out-of-process callout or external policy decision point. It
   replaces the static check, so there is one admission path, and it ships
   today's credential allowlist as its first-party default. It is fielded
   only when at least three independent parties file admission-logic needs
   that neither the static check nor edge composition can express.
3. A narrow expression dialect, under the conditions below.
4. A WASM host, only if the shipped dialect is insufficient and Decided
   directions 1 and 4 are amended first.

The dialect ships only when all three of these hold:

- The callout has run on a release that passed the pilot's support gates
  (the [milestone section][plan-milestone] of the plan), and has operated
  long enough to measure.
- One of these is shown: a p99 callout latency above a threshold the
  maintainer sets in advance, an availability failure attributable to the
  callout helper, or three independent deployments that need custom logic
  without operating a second service. No latency threshold is set, so that
  arm cannot fire today.
- The maintainer has recorded a scoping that keeps the dialect inside
  Decided direction 1.

Throughout, "independent" means separate organizations with no shared author
or maintainer of the extension logic. "Filed" means an issue naming a
concrete failing case and a deployment. Any replacement carries a versioned
refuse-unknown contract with two-direction skew tests and two independent
reviews.

**Surfaces that stay first-party.** Sign-in, storage and mount surfaces stay
first-party until their recorded revisit triggers fire:

- Sign-in: three independent organizations needing a method not expressible
  across the boundary.
- Storage: three independent deployments.
- Mount: no trigger, only a maintainer amendment.

A filed compliance requirement that keys never exist on disk in plaintext is
answered first by an out-of-process signer or an exec credential helper
(direction 4), or by an in-tree keychain adapter (direction 2). Decided.

## Out of scope

A plugin marketplace, a runtime Rust ABI, a universal policy language and
a generic extension mechanism. Qualification of a second sign-in provider
belongs in a follow-up.

Platform-internal mount seams are also outside this note, although #262 does
not list them; they keep their own interfaces. This covers the native-mount
work in [Milestone 16](https://github.com/granaryfs/granary/milestone/16)
(Native mount feasibility) and [Milestone
21](https://github.com/granaryfs/granary/milestone/21) (Owner-only macOS
FSKit), and the owner-only Windows work in [Milestone
23](https://github.com/granaryfs/granary/milestone/23) (Managed Kerberos SMB
and owner-only Windows). The FUSE adapter already has its own internal
backend seam (`MountBackend` in [`source.rs`][source-rs]).

## Exploratory follow-ups

Python package delivery and OCI pulls are exploratory follow-ups with no
milestone. The plan already names a possible OCI pull adapter that requires
its own protocol qualification ([Responsibilities][plan-responsibilities] in
the plan).

## Current implementation

**Release receipt v1.** The `Receipt` value carries an envelope `version`
and `required` rule names ([`receipt.rs`][receipt-rs]). `Receipt::parse`
refuses any envelope version other than 1 and any required-rule set other
than the empty set or the single rule `audience`. The contract records the
0.1.0/0.2.0 reader compatibility: 0.2.0 accepts old receipts, 0.1.0 refuses
the new required rule, and both refuse unsupported envelope versions and
rules before admission ([receipt contract][receipt-contract]). The plan
requires versioning the receipt format from the first pilot, with an older
reader refusing unknown required features or a version it cannot interpret
before routing a request ([The record adapters can exchange][plan-record] in
the plan). The `granary-artifact-distribution` crate has four executables;
the Nix publisher, one of the four, builds only with the `nix-release`
feature ([Executable names][layout-names]; the `nix-release` feature in
[`Cargo.toml`][addon-manifest]). The Nix and APT adapters are documented
under `addons/artifact-distribution/adapters/nix/` and
`addons/artifact-distribution/adapters/apt/`.

**Receipt to mount.** The view supervisor reaches GranaryFS only through the
existing mount interface. It mounts the receipt's pinned volume at the
receipt's sequence (`gran mount` with `--seq`, in `supervise` in
[`service.rs`][service-rs]) and admits the view only when the mount report's
volume, sequence and signed root match the receipt (`check_report` in
[`mount.rs`][mount-rs], called by `verify_and_publish` in
[`service.rs`][service-rs]). No separate snapshot-selection interface
exists.

**Enrollment set, format v1.** The enrollment set uses a fixed big-endian
layout with a `version` u16 of 1 and a credential `kind` byte whose only
defined value is client SPKI ([`enrollment.rs`][enrollment-rs]).
`decode_credentials` refuses every other kind
(`SetDecodeError::InvalidCredentialKind`). The set is keyed by client-SPKI
digest.

**Connection identity.** `ConnectionIdentity` is `Anonymous` or
`Verified(ClientSpkiDigest)`: a digest of the end entity certificate's
public key — `ClientSpkiDigest` over the complete DER
`SubjectPublicKeyInfo`, not a digest of the certificate — and nothing else
(`ConnectionIdentity` and `client_spki_digest` in
[`identity.rs`][identity-rs]). For each request that requires an enrolled
principal — writes and the principal-scoped intent control read
(`admit_write` and `answer_intent_or_other` in [`adapter.rs`][adapter-rs]) —
the server resolves the digest through `resolve_write_principal`, caching
nothing ([`principal.rs`][principal-rs]). Ordinary reads are served
anonymously, without a lookup ([`principal.rs`][principal-rs]).
Authorization is thus separate from credential verification today, and this
lookup is the seam the decided authority-managed group model (Decided
mechanics 3; Milestone 22) could build on.

**Connection cards.** Cards version their human-readable prefix (`HRP`,
`grancard-v1`, in [`connection_card.rs`][card-rs]) and refuse every other
version in `decode` (`CardError::UnsupportedVersion`). Field `0x0b` is optional
and not critical. It holds the organization name; readers that do not know it
ignore it.

**House pattern.** Internal core formats carry and check a single version:
the authority answer's `decode` refuses an unknown version
([`authority_answer.rs`][answer-rs]), and the auth log carries `VERSION` 1,
with `classify` performing the version checks — it refuses a whole envelope
that names a version other than `VERSION`, and accepts a record only when
the record's version matches its envelope's ([`authlog.rs`][authlog-rs];
`parse_envelope` and `try_pair` in [`classify.rs`][classify-rs]). The
codec's record decoder leaves the version-match to its caller, `classify`
(`decode_record` in [`codec.rs`][codec-rs]). These two are internal, not
interfaces under this note, but they set the pattern the interfaces follow.
They are only examples: other formats in the tree carry a version too.
Scrapers outside this repository read the client metrics catalogue
(`METRICS_SCHEMA_VERSION` in [`metrics.rs`][metrics-rs]), so it is a
candidate for this note. That is not decided yet.

## Decided mechanics

Note membership is decided under Interfaces above.

1. **Receipt stabilization.** The shared field set after the second-format
   test is the current fourteen fields, including `adapter_version`, which
   is carried for provenance.

   Every reader checks these through `Receipt::parse`
   ([`receipt.rs`][receipt-rs]; [receipt contract][receipt-contract]):

   - the envelope version and required rules;
   - agreement between `required` and `audience`;
   - the syntax of every field, including a positive `sequence` and the
     digest form;
   - expiry.

   Both consumers also check the requested `id` when they load the receipt
   from the catalog (`Catalog::receipt` in [`catalog.rs`][catalog-rs],
   called by `Policy::admit` in [`policy.rs`][policy-rs] and `run` in
   [`service.rs`][service-rs]).

   Each consumer then uses its own subset, which will be documented per
   consumer at stabilization:

   - The gateway uses `root`, `scope` and the `audience` grants. It checks
     `root` against the request (`Policy::admit` in
     [`policy.rs`][policy-rs]).
   - The view uses `origin`, `publisher`, `volume`, `sequence` and `root`.
     Before any mount, it rejects a receipt unless its origin and publisher
     match independently configured trust (`run` in
     [`service.rs`][service-rs]). It checks `root` against the mount's
     report (`check_report` in [`mount.rs`][mount-rs]).

   *Adapter data.* Adapter-specific data lives only inside a reserved
   `adapter_metadata` object, whose contents any reader may ignore. That is
   a newly reserved name, not one of the fourteen. Optional metadata fields
   are already ignorable by any reader ([receipt
   contract][receipt-contract]). Adapters add no other top-level keys, and
   every other top-level name is reserved for future shared fields. This
   stops a silent collision between an adapter-chosen key and a later shared
   field of a different meaning.

   Qualification polices that rule, not the parser: the second-format lab
   will assert that registered receipts carry no unknown top-level keys. The
   struct carries no `deny_unknown_fields`, and adding one would contradict
   the ignorable-metadata rule (`Receipt` in [`receipt.rs`][receipt-rs]).

   *Naming.* The selector key `(scope, adapter, name)` and relative object
   names are the normative naming rules at stabilization
   (`Catalog::selector_path` in [`catalog.rs`][catalog-rs];
   `relative_artifact_path` in [`artifact_path.rs`][artifact-path-rs];
   [receipt contract][receipt-contract]; "Test the shared fields with a
   second format" in the [delivery steps][plan-steps]). The gateway's
   `/releases/ID/FILE` route stays out of the contract, because adapters own
   their names and routes ([Responsibilities][plan-responsibilities] in the
   plan; the route check is `artifact_path` in [`policy.rs`][policy-rs]).

   *Delivery.* The delivery format and the native delivery reference stay
   out of the receipt. This diverges explicitly from the plan's proposal
   ([The record adapters can exchange][plan-record] in the plan). The native
   delivery reference that direction 4 exchanges therefore has no versioned
   home, and direction 4's versioning covers only the receipt today. The
   reference gains a home only if the resolver is built, since it returns
   the reference, or if a qualified adapter shows that an in-receipt
   delivery reference is needed. That is open, since no independent adapter
   deployment is qualified today (the end of the [delivery
   steps][plan-steps]).

   *Trust.* Trust stays operator registration, with the local operator
   catalog as the trust input ([receipt contract][receipt-contract]).
   Authenticating a receipt by adapter identity through the process boundary
   is the growth path. Adapter-signed receipts are added only if an
   independent adapter deployment demands them. Decided.

2. **Receipt versioning mechanics.** An additive, reader-enforceable
   behaviour becomes a new required rule with the envelope left at 1, as
   `audience` did ([receipt contract][receipt-contract]).

   *Envelope bumps.* A change to an existing field's syntax or semantics,
   any removal, or a parse-level break bumps the envelope. The new reader
   implements a bump with two-phase parsing and dual-read. A bump keeps the
   coordinate fields (`origin`, `volume`, `sequence`, `publisher`, `root`)
   layout-invariant, because `check_coordinate` decodes stored receipts
   without version or capability checks ([`receipt.rs`][receipt-rs]). Any
   envelope bump, alone or with a new rule, ships only after a fresh
   two-direction mixed-version lab. Today an envelope bump is tested only as
   refusal.

   *Required rules.* A previously optional field becomes required only via a
   rule, never by convention. `Receipt::parse` moves from the current
   exact-set match to per-rule subset matching before a second independently
   combinable rule is introduced ([`receipt.rs`][receipt-rs]).

   *Rollout.* Readers come before producers: every gateway and view unit
   serving a catalog, and the admin binary, is upgraded before receipts
   carrying a new rule or envelope are promoted. An admin reader floor, not
   yet built, hardens this by refusing receipts that exceed the floor
   recorded for the catalog. Expiry-driven rotation, also a new design, is
   preferred over dual registration.

   *Dual registration.* This is an envelope-bump mechanism only, and must
   never strip a security-relevant required rule. `check_coordinate` permits
   a second receipt at the same coordinates when the root matches, so a
   rule-free copy would let old readers serve a release without the
   restriction the rule exists for ([`receipt.rs`][receipt-rs]). Decided.

3. **Credential interface shape.** Connection identity keeps what the
   transport verifies. A request-scoped verified-credential step carries
   token methods, because a token is presented and verified per request and
   each proof is scoped to its request
   ([#232](https://github.com/granaryfs/granary/issues/232);
   `ConnectionIdentity` in [`identity.rs`][identity-rs]). Kerberos stays on
   the GranaryFS-owned SMB surface with session binding
   ([#240](https://github.com/granaryfs/granary/issues/240),
   [#241](https://github.com/granaryfs/granary/issues/241)). Enrollment for
   it is resolved at whichever boundary #241's qualification fixes.

   *Enrollment format v2.* When needed, it keys a kind-qualified digest
   under public domain separation with defined issuer normalization, or
   stores a structured public identifier. The choice follows the versioned
   format for method-qualified identities and the compatibility and
   migration rules that
   [#231](https://github.com/granaryfs/granary/issues/231) defines. The set
   keeps holding no secret ([Provisioning the
   directory][enrollment-provision]). Its integrity check already uses the
   public label "granary enrollment set v1" (`CHECK_CONTEXT` in
   [`enrollment.rs`][enrollment-rs]).

   *Readers.* Readers that tolerate unknown credential kinds and fail closed
   per entry ship before any v2 entry is written. That tolerance applies to
   version 2 files only. Version 1 is frozen, with a fixed set of accepted
   kinds ([Format status][enrollment-format]): one unknown kind makes a
   reader reject the whole v1 set (`decode_credentials` in
   [`enrollment.rs`][enrollment-rs]; `decode_set` accepts only a whole valid
   set). Restore still refuses a rollback that would lose revocations or
   retired identities (#231).

   *Providers and groups.* One configured provider serves sign-in, with a
   configuration shape that can hold two issuers during the migration window
   the replaceability rehearsal needs. Groups are authority-managed and
   attached to principals. [Milestone
   22](https://github.com/granaryfs/granary/milestone/22) names
   authority-managed ACLs and groups ([Planned][roadmap] in the README).

   *Method choice.* On the API and CLI it follows
   [#229](https://github.com/granaryfs/granary/issues/229): deployment and
   request policy first, then an explicit choice or the configured default,
   and the method, account and target shown before any credential is
   persisted. Fixed floors bound every surface:

   - SMB accepts only Kerberos, with no NTLM or anonymous fallback.
   - Client certificates are the default on the API and CLI, with OIDC the
     explicitly chosen second method once Milestone 19 qualifies it.

   The token verifier lives outside `granary-core` and `granary-vfs`
   (directions 2 and 5).

   *Invariant.* A verified credential resolves to a stable enrolled
   principal.

   *Judgment.* Two questions stay open:

   - Whether Milestone 22's protected reads change the identity model or
     only its consumers. The mapping is unchanged for client certificates.
     Protected reads end anonymous read service for protected volumes only.
     They also raise per-caller versus mount-wide identity on shared mounts,
     since a mount binds one publisher key for all its callers (`supervise`
     in [`service.rs`][service-rs]; the trust paragraph of [How it
     works][how-it-works]), while #240 binds SMB trees and opens to the
     verified session.
   - Whether protected reads resolve per request, and whether resolution may
     be cached. Both wait for Milestone 22's hot-path cost, from checking
     access on each fetch, and for [Milestone
     24](https://github.com/granaryfs/granary/milestone/24)'s per-caller
     results on shared mounts ([Planned][roadmap] in the README).

   Decided, except where marked judgment.

## Qualification evidence

No support or stabilization claim is made until the evidence below exists:

1. **Receipt stabilization** — the second-format qualification ("Test the
   shared fields with a second format" in the [delivery steps][plan-steps])
   shows:

   - separate trust policies;
   - one human selector and relative object name reused in different scopes;
   - refusal of stale or wrong-scope promotion;
   - one adapter upgraded or stopped while the other reads;
   - old receipts under a newer reader, and an older reader refusing a new
     required field;
   - version skew tested in both directions.

   This note adds one requirement of its own: registered receipts carry no
   unknown top-level keys (Decided mechanics 1).

   Any envelope bump, alone or with a new rule, re-runs the fresh
   two-direction mixed-version lab. Today an envelope bump is tested only as
   refusal. Before the pilot is declared supported, it needs one independent
   review of the final commit and a separate review of the combined evidence
   (the [milestone section][plan-milestone] of the plan).

2. **Resolver support** — a demonstrated discovery need from independent
   consumers before anything is built; then the two requirements of section
   2: compatibility verified by two independent consumers, and refusal of
   unknown required features. The add-on plan lists four tests: previous and
   current versions, unsupported formats, expired receipts and stale
   selector caches ("Decide whether to expose an API" in the [delivery
   steps][plan-steps]).

3. **Credential interface** — method-choice results from Milestone 17,
   enrollment format-change qualification showing coexistence with v1,
   restore, and refusal of a rollback that would lose revocations or retired
   identities (Milestone 18, [Planned][roadmap] in the README),
   qualification of one human OIDC provider with sender-constrained tokens
   (Milestone 19), qualification of managed Kerberos for SMB (Milestone 23),
   and qualification of authority-managed ACLs and groups (Milestone 22,
   [Planned][roadmap] in the README).

4. **Provider replaceability** — a rehearsed migration between two
   independently configured real providers, before any replaceability
   claim appears in this repository's docs.

5. **Publication report** — documented consumer skew behaviour for the
   `gran publish --json` report across report versions, before it joins this
   note and is declared supported; the pinned mount report must first gain a
   version (`check_report` in [`mount.rs`][mount-rs]).

[plan]: artifact-add-on-plan.md
[plan-responsibilities]: artifact-add-on-plan.md#responsibilities
[plan-record]: artifact-add-on-plan.md#the-record-adapters-can-exchange
[plan-evidence]: artifact-add-on-plan.md#pilot-evidence
[plan-milestone]: artifact-add-on-plan.md#milestone--pilot-opt-in-linux-artifact-distribution
[plan-steps]: artifact-add-on-plan.md#delivery-steps
[layout-placement]: artifact-add-on-layout.md#placement
[layout-names]: artifact-add-on-layout.md#executable-names
[receipt-contract]: ../addons/artifact-distribution/contract/receipt-v1.md
[addon-readme]: ../addons/artifact-distribution/README.md#build-and-operate-the-pilot
[roadmap]: ../README.md#planned
[how-it-works]: ../README.md#how-it-works
[source-build]: ../README.md#build-from-source
[read-roadmap]: read-performance-roadmap.md#artifact-distribution
[boot-variables]: operating-the-server.md#the-boot-variables
[enrollment-guide]: operating-enrollment.md
[enrollment-provision]: operating-enrollment.md#provisioning-the-directory
[enrollment-format]: operating-enrollment.md#format-status
[enrollment-answers]: operating-enrollment.md#what-the-server-answers
[publish-results]: client-publication-configuration.md#results-json-and-exit-codes
[gates]: ../scripts/README.md#the-gates
[deny-core]: ../deny.core.toml
[receipt-rs]: ../crates/granary-artifact-distribution/src/receipt.rs
[catalog-rs]: ../crates/granary-artifact-distribution/src/catalog.rs
[mount-rs]: ../crates/granary-artifact-distribution/src/mount.rs
[artifact-path-rs]: ../crates/granary-artifact-distribution/src/artifact_path.rs
[newest-rs]: ../crates/granary-cli/src/command/newest.rs
[newest-guide]: cli.md#showing-the-newest-version-of-a-volume
[status-rs]: ../crates/granary-cli/src/command/status.rs
[status-guide]: cli.md#showing-the-mounts-of-this-machine
[gran-publish-rs]: ../crates/granary-artifact-distribution/src/nix_release/gran_publish.rs
[nix-newest-rs]: ../crates/granary-artifact-distribution/src/nix_release/gran_publish/newest.rs
[nix-release-rs]: ../crates/granary-artifact-distribution/src/bin/granary-artifact-nix-release/main.rs
[policy-rs]: ../crates/granary-artifact-distribution/src/bin/granary-artifact-gateway/policy.rs
[selector-rs]: ../crates/granary-artifact-distribution/src/bin/granary-artifact-admin/selector.rs
[service-rs]: ../crates/granary-artifact-distribution/src/bin/granary-artifact-view/service.rs
[addon-manifest]: ../crates/granary-artifact-distribution/Cargo.toml
[publication-rs]: ../crates/granary-cli/src/publication.rs
[report-rs]: ../crates/granary-cli/src/publication_report.rs
[command-rs]: ../crates/granary-cli/src/command.rs
[addon-rs]: ../crates/granary-cli/src/command/addon.rs
[gateway-lab]: ../scripts/artifact-gateway-lab.py
[clients-lab]: ../scripts/artifact-native-clients-lab.py
[caddyfile]: ../packaging/artifact-distribution/Caddyfile.release
[pin-rs]: ../crates/granary-net/src/pin.rs
[identity-rs]: ../crates/granary-net/src/identity.rs
[card-rs]: ../crates/granary-net/src/connection_card.rs
[wire-rs]: ../crates/granary-server/src/wire.rs
[adapter-rs]: ../crates/granary-server/src/adapter.rs
[principal-rs]: ../crates/granary-server/src/principal.rs
[source-rs]: ../crates/granary-fuse/src/source.rs
[enrollment-rs]: ../crates/granary-core/src/enrollment.rs
[answer-rs]: ../crates/granary-core/src/authority_answer.rs
[metrics-rs]: ../crates/granary-client/src/metrics.rs
[authlog-rs]: ../crates/granary-core/src/authlog.rs
[classify-rs]: ../crates/granary-core/src/authlog/classify.rs
[codec-rs]: ../crates/granary-core/src/authlog/codec.rs
