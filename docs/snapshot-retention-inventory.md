<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Snapshot retention inventory (draft)

This draft records what keeps committed and retained roots reachable today.
It is the inventory that issue #219 asks for before any retention, release or
rollback guarantee is defined. It states current behaviour only. Every
guarantee below is pending: no section promises that the behaviour will stay.

Code is cited by path and item name. When an item moves or changes, update
this page in the same change.

## Summary

No shipped code deletes an object from the shared object store. Signed roots,
metadata and bins are written put-if-absent and never removed. The one
overwritten store object is the advisory `CURRENT` hint. Every path that frees
something does so in server memory, in the server's intent state, or on a
client's local disk. Because nothing is collected, no store-side reachability
check exists yet, and every root that was ever committed stays readable.

## What a store holds

The bucket layout is documented in the module comment of
`crates/granary-store/src/backend.rs`.

| Object | Key | Written by | Scope |
| --- | --- | --- | --- |
| Signed root | `root/{volume}/{seq:020}` | `put_root`, `PutMode::Create` | one volume |
| Head hint | `root/{volume}/CURRENT` | `write_hint`, unconditional overwrite | one volume |
| Binmap index, bin table, shards, sheaves | `meta/{volume}/{2hex}/{hex}` | `put_meta` | one volume |
| Bin (grains and manifest nodes) | `bins/{2hex}/{hex}` | `put_bin` through `put_if_absent` | no volume in the key |

A root (`RootDoc` in `crates/granary-core/src/root.rs`) names its `parent`,
`manifest_root`, `binmap_index` and `sheaf_head`. A manifest `GrainRef`
(`crates/granary-core/src/manifest/node.rs`) carries a `GrainId` and a length,
with no volume.

State that lives outside the bucket:

- The server keeps an authority log `{volume}.log`
  (`crates/granary-server/src/authority/file_log.rs`) and an intent snapshot
  `{volume}.intent` (`crates/granary-server/src/authority/intent/persistence.rs`)
  in its state directory.
- A client keeps cached objects, cached roots and mount anchors
  (`crates/granary-client/src/cache.rs`), retained publication submissions and
  archives (`crates/granary-client/src/publication_store.rs`), and overlay
  staging files (`crates/granary-client/src/overlay_store.rs`).
- The artifact add-on keeps receipts and selectors
  (`crates/granary-artifact-distribution/src/catalog.rs`).

## What frees or overwrites data today

| Path | What it frees | What protects a needed object |
| --- | --- | --- |
| `write_hint` (`granary-store` backend) | overwrites the head hint | the hint is advisory; readers verify the root it names |
| `intent::evict` (`granary-server` authority) | released intent rows past retention | `keep = !row.root.is_empty() \|\| !expired`: a live row is never evicted |
| `VerifiedContent::evict_cached_objects` | an in-memory binmap cache | the store copy is re-read on the next attempt |
| shield `Table::evict` (`granary-store/src/shield.rs`) | in-memory byte ranges | a buffer held by a `DeliveryPin` stays alive |
| client cache `evict_to_fit`, `evict_id`, `evict_oversized` | local cache files | none checks use by a mount; a removed file reads as a clean miss and is fetched again |
| client cache `evict_root_bytes` | a cached root | only after it failed the verifier that the wire root passed |
| client cache `reset_mount_anchor` | the mount-private rollback floor | only on `gran mount --reset-floor` |
| publication store `remove_temporaries` and `unlink` | temporaries and duplicate names | never a `frozen` name; an archive pair only after the archive is durable |
| overlay stage retirement (`overlay_store/replacement.rs`) | a retired overlay stage | refused with "retirement still held" while handles or captures remain |

The authority log truncation in `crates/granary-core/src/decisionlog.rs` only
discards an uncommitted tail that recovery classified as an interrupted append.

The server answers an HTTP `DELETE` on a bin with 405 and `Allow: GET, PUT`.
The only `delete_stream` in the server is a delegating wrapper in the
test-only `conformance_http` module.

## Holds by kind

**Held readers.** Nothing pins a sequence in the store, because nothing
removes one. A mount refuses to go below max(shared floor, mount-private floor)
with `MountError::StaleHead`; `raise_mount_anchor` keeps that floor. Overlay
file handles hold their stage through `Stage.handles` and `Stage.captures`.

**Delivery pins.** `DeliveryPin` in `crates/granary-store/src/shield.rs` keeps
a checked buffer in memory until the response that holds it is dropped. It
holds memory only, never a store object.

**Lower generations.** An overlay's immutable base is `Stage.base` and
`Stage.rollback`. Nothing records that base as a hold in the store; it stays
readable only because nothing deletes.

**Live and in-flight publication.** A live intent row is never evicted, and a
live receipt carries its prepared root. Released rows keep their state for
`released_row_retention_secs`, which is max(grace, 86,400 seconds); the server
passes a grace of 86,400 seconds and runs maintenance at startup and every
minute. The retained submission catalogue never evicts a candidate when it
is full. `Authority::intent_roots` visits committed live roots "for future
coordinated collection"; no collector calls it.

**Rollback.** `gran cat --seq N` reads exactly sequence N and never engages
by itself. Artifact release selection is a compare-and-swap on the selector
revision, and an artifact receipt is refused once `expires_at` has passed.

**Cross-volume references.** Bins have no volume in their key and are written
put-if-absent, so one bin can back grains in several volumes. No code records
which volumes reference a bin. Roots, binmaps and other metadata belong to one
volume, and no root or manifest names another volume.

## When a reference or its lifetime cannot be established

- The server refuses publication evidence with `ValidationError::MissingReference`
  when a newly required object is absent, and `ValidationError::Unavailable`
  when a verified object disappears.
- A client read of a missing object fails with `ResolveError::Missing`. A head
  that does not resolve stays an error; the client never falls back to an
  older sequence by itself.
- An evicted or unknown intent row is refused with `IntentAbsent`; a stale
  epoch or instance with `IntentSuperseded`. `intent_roots` reports unavailable
  or fenced state as an error, never as an empty mark.
- The publication store reports `MissingPublication`, `Abandoned`,
  `RemoteIntegrity` or `Unavailable`.
- No refusal exists for a bin that another volume still references, because no
  code tracks references.

## Pending

These are the questions #219 leaves open. Nothing in this page answers them.

- Which roots a future collector must keep: held readers, delivery pins,
  lower generations, live and in-flight publications, rollback targets and
  cross-volume bins, in one store profile.
- When each hold may be released, and what a restart does to it.
- How a collector proves that a bin has no reference from any volume.
- What a reader sees when its root was collected, and which error it gets.
- The demonstration with disposable old and new signed revisions and a
  retained publication receipt (hold, release, restart, rollback).
