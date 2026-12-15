<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Artifact distribution add-on plan

**Status** · Local proposal for the artifact-distribution milestone.
The [read performance roadmap](read-performance-roadmap.md) owns shared
read-path benchmarks. This plan owns the optional publisher and delivery
integration. Nix is the first compatibility client for the binary-cache
adapter. [Nix HTTP binary cache](https://nix.dev/manual/nix/2.35/store/types/http-binary-cache-store)

The [repository layout](artifact-add-on-layout.md) defines the workspace,
process, and packaging boundaries.

## Responsibilities

| Component | Responsibility |
| --- | --- |
| GranaryFS service and CLI | Publish, retain and verify immutable filesystem snapshots using existing signing, transport and read interfaces. |
| Format adapter | Stage a release, validate its complete reference graph using the format's own trust rules, and expose its native HTTP semantics. Run out of process with independent configuration and credentials. |
| Release selection | Bind a name to a particular verified release. Produce a concrete address for the client's whole job. Scope the selector by namespace, project and format, with an adapter-specific platform variant where needed. Start with CI and operator configuration. |
| Consumer | Use its ordinary client and trust policy to validate and install or use the artifacts. |
| Gateway policy | Authorize discovery, metadata, archive reads and shared cache hits independently of publisher and consumer signatures. |

The first adapter uses a staged directory and a publisher-verified read-only
mount. Keep signer credentials in the appropriate publishing systems.
Give the serving process only the permissions it needs. Future formats can
reuse release selection, retention, gateway policy and observability. Each
adapter owns its names, media types, release roots, completeness rules
and trust policy. Keep protocol-specific responses, headers and
freshness semantics in the adapter's compatibility tests.

| Adapter | What it adds to the test |
| --- | --- |
| Nix binary cache | Native dependency records, signatures and archive retrieval. [HTTP binary-cache store](https://nix.dev/manual/nix/2.35/store/types/http-binary-cache-store) |
| APT repository | Signed repository indexes, by-hash index retrieval and ordinary package downloads. The adapter must honor repository expiry independently of GranaryFS retention. [APT archive authentication](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html) · [APT source options](https://manpages.debian.org/trixie/apt/sources.list.5.en.html) |
| Signed release downloads | A platform-neutral fixture with separate signing keys and unchanged filenames across releases. |
| Possible OCI pull adapter | Native manifest and blob endpoints, descriptor reachability, media types and repository-scoped grants. Requires its own protocol qualification. [OCI pull specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pull) |

## The record adapters can exchange

Use an immutable local release receipt in the pilot. A selector points
to its receipt ID. The shared fields are as follows.

- A stable release ID under an authorized namespace and project, plus the
  delivery format, adapter identity and version, and optional
  adapter-specific variant.
- Verified GranaryFS coordinates, including the origin, volume, sequence,
  publisher identity and signed root digest. These are deployment data and
  may stay internal to the add-on.
- The concrete native delivery reference, such as an immutable cache base
  URL or a registry and repository reference pinned by digest. Use the
  format's existing client commands to consume it.

Keep format-specific output identifiers and evidence with the adapter.
Bind the ready receipt to the snapshot and to a digest of the evidence
for the exact output set that passed validation. Version the receipt
format from the first pilot. An older reader must refuse unknown required
features or a format version it cannot interpret before routing a request.
Reserve optional fields for metadata that does not affect a decision.
Check the signed root digest and sequence against the independently
configured origin and publisher trust. Only authorized publishers may record
receipts, and only authorized operators may promote or roll back a selector.
Persist the receipt before atomically replacing the selector with a check
on the previous revision. A retired or expired receipt cannot become ready
through selection alone.

Route every request through the immutable release. Include the signed
root digest in routing and cache keys alongside the origin, namespace,
adapter, authorization scope and applicable policy version. Enable
cross-release reuse only when the adapter establishes the same immutable
object identity and the current requester can read it through the selected
release. Check read authorization on every hit, miss and waiter release.
Reject references outside the pinned release in the pilot. Prove that
existing GranaryFS retention keeps pinned roots and referenced data reachable
through the declared window, including after restart. Treat the receipt
as working configuration until the second-format test passes.

## Pilot evidence

The local [packaged compatibility check](../addons/artifact-distribution/README.md#reproduce-the-mixed-version-check)
passed 27 HTTP cases and the catalog isolation and update check. It used
add-on builds from the unpublished local commits `c91ee96` (0.1.0) and
`eb480a3` (0.2.0), Caddy over TLS
with HTTP/1.1 and HTTP/2, and Granary `5930f462` backed by loopback MinIO
on Linux arm64. It exercised the same persisted catalog through a crashed
gateway restart, upgrade, downgrade and selector rollback. All 12 HTTP
403 responses and the unavailable-gateway response recorded zero Caddy
pathname operations on either pinned view. The check uses one signed file
adapter.

The [native-client check](../addons/artifact-distribution/README.md#reproduce-the-native-client-check)
passed 21 stock-client cases and two edge controls on the same Linux
architecture and Granary revision. Nix 2.32.8 independently verified
signed 15- and 27-path closures. APT 3.0.3 verified signed indexes and
downloaded byte-matching package archives for both releases. Both clients
used private credential files and were refused on the earlier Bearer-only
gateway, including after a successful download on 0.3. Selector rollback
preserved access to both pinned releases on 0.3. A shared artifact cache
and the supported deployment matrix remain open.

## Milestone · Pilot opt-in Linux artifact distribution

Qualify the 0.4 systemd bundle on a clean Debian 13 VM on x86-64 hardware,
using the VM's own Linux kernel and systemd as PID 1. Build the bundle with
the documented package script and install it with the operator guide.
The 0.3 native-client lab and 0.4 systemd lab on arm64 supply prior evidence.
A supported pilot row identifies the exact OS, architecture, kernel,
GranaryFS build, add-on bundle and stock client versions that passed this
combined run. [Installation guide](../addons/artifact-distribution/systemd.md)
· [Existing systemd evidence](artifact-add-on-layout.md#before-a-supported-release)

Stage two distinguishable signed releases, A and B, for each adapter.
Record their publication roots, native trust keys, output hashes and
immutable URLs. The local operator selector resolves a release once per
job. Every HTTP request uses that release's pinned URL. Give Nix and APT
separate credential scopes. Use fresh consumer stores, disable alternate
sources, and send stock client traffic over the managed HTTPS routes
using Nix's private netrc and APT's private auth file. Combine the
assertions from the native-client and systemd labs in the disposable VM.
Keep the existing systemd script's container guard in place when reusing
its checks. Every gate below must pass.

- **Install and isolate.** On a clean core-only install, a filesystem
  command succeeds and the optional launcher gives an install hint and
  exit 127 on artifact invocation. After installing the bundle and
  explicitly starting its units, the launcher finds the installed admin
  helper and the units reach readiness within their configured deadlines.
  A selector write as the serving identity fails. The operator can
  update it with a matching revision, and a stale revision preserves both
  the selected ID and revision.
- **Deliver and verify.** Stock Nix imports and recursively verifies each
  signed closure and matches its recorded paths and NAR hashes. Stock APT
  verifies signed indexes and downloads each expected archive hash.
  Record the managed route used for metadata and archive requests. Feed
  each client a release signed by an untrusted key in its native signing
  format and verify it refuses the content under its own trust policy.
  Use an APT index with expired `Valid-Until`, a live GranaryFS release receipt and
  fresh client lists to verify that APT enforces its own expiry.
- **Demonstrate overlap.** For each format, resolve A from the operator
  selector and give its pinned URL to a stock client. Throttle the A
  archive response externally after body delivery begins, using an
  archive larger than the test path's recorded buffering limits.
  Promote B, resolve the same selector again, and have a fresh client
  verify B at the pinned URL derived from the new ID while A is held.
  Resume A and verify that Caddy reads more of the A archive for the
  same response and that the client verifies it. Correlate Caddy file
  reads and the selector commit on one monotonic VM clock. Also complete
  a new archive request that starts after promotion using metadata
  obtained from A before promotion and the original pinned URL. Repeat
  the in-flight check during rollback with B held and a fresh consumer
  verifying A. In both adapter directions, prove that the original
  response still reads archive data after the other adapter's view unit
  restarts and reaches readiness.
- **Enforce access and service readiness.** Warm a release, then use a
  fresh client to receive metadata and withhold its target archive request
  until the credential has been revoked. The request is denied before
  file delivery, yields zero artifact bytes, and produces neither the
  requested verified Nix output nor the requested APT archive. For
  each adapter, verify that anonymous, wrong-scope and revoked requests
  for metadata and archives are denied before Caddy accesses a file.
  Exercise both the currently selected pinned release and a retained
  pinned release after rollback. Include a request with revoked
  credentials on a connection reused from a successful read. Rerun the
  installed-service controls for wrong root or publisher, wrong probe,
  symlinks, unreadable catalog, unsafe readiness records, foreign mounts,
  and mount, supervisor and gateway loss. Require failed starts to remain
  unavailable, preserve unrelated mounts and clean up their own state.
  Record the gateway decision and observed Caddy file access for denied
  reads.
- **Retain and roll back.** Reject an incomplete B before selection and
  keep A selected. Roll back a successful promotion with the current
  revision and verify a new client receives A. Verify B by its pinned
  URL within the recorded retention window, including after a service
  restart that verifies the same signed root. Use a separately expiring
  release receipt to show that both delivery and selection refuse it at expiry.
- **Read retained data and recover the deployment.** Use 0.4 to open a
  retained release receipt and catalog produced with the recorded 0.3 bundle
  and verify the original release through the managed route. Rerun the
  separate old-reader refusal of an unknown required rule. Induce and
  record a failed deployment state with delivery unavailable. Restore the
  tested 0.4 bundle and its matching units, catalog and Caddy configuration
  from a recorded baseline. Confirm the expected selector ID and revision,
  verify delivery with fresh stock clients, and verify that revoked
  credentials remain refused. The recovery check covers the tested 0.4
  deployment.

Save the source revisions and package build invocation that produced the
binary and bundle digests. Record the effective service configuration,
Caddy and systemd versions, distro, architecture and kernel, client
versions, signed roots, selector revisions, retention and expiry settings,
native verification output, ordered lifecycle events and authorization
decisions. Keep raw credentials and signing keys out of the evidence
packet. Record unexpected failures by gate. After any candidate change,
rerun all gates together on the final binary, bundle and deployment
configuration.

Have an independent reviewer check the final commit and another check the
combined evidence before declaring the pilot supported. Link dependencies
on [versioned mounts #132](https://github.com/granaryfs/granary/issues/132).
Keep fleet load and measurement reproducibility under
[#157](https://github.com/granaryfs/granary/issues/157) and
[#153](https://github.com/granaryfs/granary/issues/153), respectively.
The milestone qualifies direct delivery for the tested deployment. Shared
caching, range optimization and HTTP/3 retain their own performance gates.

## Delivery steps

- [ ] **Pilot the release lifecycle.** Use the existing publishing CLI,
  verified read-only mount and a stock HTTP server. Prepare two signed
  releases with overlapping dependencies. An incomplete second candidate
  must leave the first selected. Pause a consumer after it fetches metadata
  for release A, promote B, and finish the A download through its pinned
  endpoint. Open a new client on B, then roll back selection to A while B
  stays available for its retention window. Exercise interrupted promotion
  and competing updates to the same selector. Remount the old release
  after a restart within its stated retention window, and test its expiry.
  Test that a release receipt with a conflicting sequence-to-root mapping
  or a wrong publisher key prevents serving. Verify
  both closures in fresh stores using stock Nix import and recursive
  content and signature verification with alternate sources disabled.
- [ ] **Qualify data access.** Test cross-namespace denial, revocation
  between metadata and archive requests, and delivery from a warm cache.
  In one scope, warm a path in A, promote B with different bytes at the
  same path, and read both pinned releases in both cache-fill orders.
  Exercise a missing archive, corrupt response, invalid package signature
  and policy failure. Preserve existing fallbacks and budgets
  on the GranaryFS read path. Compare direct and shared delivery on a
  representative object store. Count consumer requests, GranaryFS responses
  and storage attempts independently. Measure cold and warm consumers,
  bytes reused across releases, CPU, memory and time to first usable
  output. [Benchmark #153](https://github.com/granaryfs/granary/issues/153)
  · [Fleet #157](https://github.com/granaryfs/granary/issues/157)
- [ ] **Test the shared fields with a second format.** Use a platform-neutral
  signed download manifest for process isolation and a native APT
  repository for shared gateway compatibility. Run the format adapters
  under separate trust policies. Give them the same human
  selector and relative object name in different scopes, with different
  bytes and signing identities. Refuse a stale or wrong-scope promotion.
  Upgrade or stop one adapter while a read is in flight in the other.
  Verify old receipts work with a newer reader and an older reader refuses
  a new required field before returning or caching bytes. Use the same
  GranaryFS binary digests and ordinary configuration. Before supporting
  independent upgrades, document the tested GranaryFS versions and the
  machine-readable publication and verified-view inputs and outputs each
  adapter uses, then test version skew in both directions. Resolve naming
  and trust assumptions before stabilizing the receipt schema.
- [ ] **Decide whether to expose an API.** If independent clients need to
  discover a release by name, expose a small versioned, read-only resolver
  returning the concrete delivery reference and only the metadata the
  caller may see. Test previous and current versions, unsupported formats,
  expired receipts and stale selector caches. Keep package signing and
  uploads in the existing format-specific and GranaryFS interfaces until an
  operational gap justifies an API of their own.

Use the milestone above to qualify the independently installed pilot for
the recorded deployment. Shared-cache adoption and fleet performance claims
require the measured comparisons and budgets in the data-access step.
Keep the shared receipt contract provisional while qualifying independent
adapter deployments and version skew. Kernel mounts and transport adoption
retain their existing qualification tracks.
