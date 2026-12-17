<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Read performance and artifact distribution

GranaryFS can mount a verified, immutable publication on Linux. The work below
qualifies that read path for teams that distribute shared toolchains, build
inputs, and release artifacts. The linked issues track proposals and
experiments.

## Staged work

| Stage | Outcome | Tracker |
| --- | --- | --- |
| Reproduce the signed read path | Pin fixtures and revisions. Measure mount setup, time to first usable artifact, and full completion. Keep client, GranaryFS, and storage request counts separate. | [#153](https://github.com/granaryfs/granary/issues/153) |
| Reduce fleet traffic | Compare direct reads, an origin shield (a cache between GranaryFS and object storage), and a site cache shared by nearby workers. Qualify authorization and integrity on cache hits, plus operation during cache failures. Standalone read-only `s3:` serving can enable an [origin shield](operating-the-server.md#origin-shield) by configuration. `scripts/fleet-model.py` projects permit contention for many clients, and `scripts/fleet-loadgen.py` measures ranged reads against one server over loopback. Staggered and independently sparse reads, corrupt fills under load, a working set larger than the shield memory ceiling minus its delivery pin cap, and a site cache remain to be measured. | [#157](https://github.com/granaryfs/granary/issues/157), [#199](https://github.com/granaryfs/granary/issues/199), [#153](https://github.com/granaryfs/granary/issues/153) |
| Reduce requests before and during reads | Qualify bounded manifest batching and independently qualify packing newly published frames. Measure exact merges of touching ranges before adding speculative read-ahead. | [#154](https://github.com/granaryfs/granary/issues/154), [#155](https://github.com/granaryfs/granary/issues/155) |
| Serve immutable artifacts through existing client protocols | Test an HTTP endpoint for a complete, signed dependency closure from a pinned GranaryFS publication. Verify a stock client can consume it and reproduce the expected content and trust decisions. The optional [artifact distribution add-on](artifact-add-on-plan.md) is a pilot for this. | [#183](https://github.com/granaryfs/granary/issues/183) |
| Evaluate optional HTTP/3 | Compare native QUIC with pooled HTTP/2 on calibrated links. Preserve HTTP/1.1 and HTTP/2, including mixed versions and fallback when UDP is unavailable. The `range_transport` example in `granary-server` measures HTTP/1.1 against pooled HTTP/2 bin range reads as the TCP baseline. | [#157](https://github.com/granaryfs/granary/issues/157) |

## Shared reads

Start with exact reads and report which layer absorbs the requests. Compare
simultaneous and staggered cold workers, warm caches, sparse reads, and a small
new release with overlap. Measure retries, deduplicated fills, extra bytes,
time to first usable artifact, job latency, CPU, and peak memory. Keep
authoritative head selection and immutable reads separate.

A shared cache needs to prove release authorization for each requester and
each extent, including waiters, cache hits, and widened ranges. Test scope
isolation, revocation, policy outages, cache eviction, cancelled fills,
overload, and corrupt cached replies. GranaryFS readers still verify the root
and every returned grain. Addressing a bin by digest alone does not grant
access. Use explicit application authorization at a delegated cache and keep
authenticated HTTP responses private unless the applicable cache policy
permits shared reuse. [HTTP caching](https://www.rfc-editor.org/rfc/rfc9111.html#section-3.5)

Manifest batching must preserve historical read compatibility, complete tree
validation, and exact-range recovery inside the original deadline.
[Read-only mount startup uses bounded manifest prefetch](operating-a-mount.md#manifest-prefetch).
Warm-cache qualification requires no correctness regression. In every warm
cache/workload cell, the upper paired 95% bound on warm mean
release-to-completion slowdown relative to the opt-out must be at most one
measured network round trip for that profile. See the
[warm-cache slowdown investigation (#247)](https://github.com/granaryfs/granary/issues/247).
Evaluate writer packing on incremental publications, mixed layouts, and retained
publication replay. Include temporary allocations and retained generations in
memory accounting. Use the [versioned mount pilot](https://github.com/granaryfs/granary/issues/132)
to check old-generation read latency during preparation.

For file reads, first qualify merges that fetch exactly the requested bytes.
Gate speculative reads on held-out sparse and bandwidth-constrained workloads.
Treat disjoint ranges as a separate storage experiment. Advance them only when
they reduce work at the storage layer. [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)

## Artifact distribution

The [artifact distribution add-on plan](artifact-add-on-plan.md) covers
release selection and integration with existing artifact clients.

Start with a static HTTP gateway over a pinned read-only publication. Serve
cache discovery metadata, signed artifact records, and their referenced
encoded archives unchanged. Use GET and HEAD and preserve status codes,
lengths, content hashes, dependency references, and consumer signatures.
Resolve relative archive locations within the selected release. A GranaryFS
publisher signature identifies the mirror snapshot, consumer signatures
authenticate the artifact identities, and gateway access policy controls
disclosure.

Before selecting a delivery release, validate the dependency closure and
check that every referenced archive is available in that release. Test
missing metadata, missing archives, corrupt content, an untrusted signing
key, and interrupted publication. Pin the release URL across metadata and
archive requests. Test a release switch between the two requests and keep
the earlier release available through completion. Record the same checks
when rolling back.

Compare the same stock client and source files through a direct HTTP mirror,
a cold pinned mount, a warm mount, and a shared site cache. Use clean
consumer stores and disable alternate sources for cold comparisons. Include
a first-artifact probe, a fresh closure, and a small update against a
previously populated consumer store. Count consumer metadata and archive GETs
and HEADs, requests reaching GranaryFS, and storage attempts separately.

Measure reuse of already verified artifacts across releases before adding a
new delivery format or changing physical packing. Share immutable responses
and collapse duplicate fills inside the same authorization scope. Keep
complete archive downloads separate from selective filesystem benchmarks.
For selective reads, measure manifest batching, exact touching merges, and
then bounded read-ahead. For full downloads, measure backend amplification
before tuning packing or maintaining a second representation.

## Publishing and recovery

For authority-backed distribution, measure cold volume intake and small
updates separately from artifact delivery. Existing intake verifies whole
bins, then revisits indexes and frames as it walks mappings. Compare bounded
index reuse and validating mapped frames while each verified bin is
resident. Count storage reads and bytes, enforce existing work budgets, and
recheck proofs after restart. Keep disk-loss reconstruction and writable
overlay reopening in their own benchmarks.
[Cold intake verifier](https://github.com/granaryfs/granary/blob/5930f462477838c0298a62d5d6dac1bae927feb1/crates/granary-server/src/authority/content/intake.rs#L279)

## Transport and release checks

Compare pooled HTTP/2 and HTTP/3 with equal RTT, loss, and link cap. Include
matched zero-loss controls, a separately calibrated uncapped run, negotiated
protocol, actual stream concurrency, and CPU per delivered byte. Record
connection setup, first verified bytes, and completion separately. Test
mixed-version client and server pairs, blocked UDP, a bounded setup fallback
with at most one request dispatch, and terminal pin failures. Confirm complete
responses, pins, and authorization across transports.
[HTTP/3 connection establishment](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1)

Qualify package startup and dynamic-library requirements on each supported
userspace separately from transport negotiation and FUSE on native kernels.
Keep experimental settings opt-in until the applicable compatibility, safety,
and performance checks have passed. Report the supported deployment profile
alongside any default change.
