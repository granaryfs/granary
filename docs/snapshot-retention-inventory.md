<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Snapshot retention inventory (draft)

This draft records what keeps committed and retained roots reachable today.
It is the inventory that issue #219 asks for before any retention, release or
rollback guarantee is defined. It states current behaviour only. Every
guarantee below is pending: no section promises that the behaviour will stay.

Code is cited by path and item name. A path names the file that holds the
items beside it. When an item moves or changes, update this page in the same
change.

## Summary

No shipped code deletes an object from the shared object store. Signed roots,
metadata and bins are written put-if-absent and never removed. The one
overwritten store object is the advisory `CURRENT` hint. Because nothing is
collected, no store-side reachability check exists yet, and within one store
every committed root stays stored.

That is retention inside a store, not durable availability. With
`GRANARY_STORE=memory:` (`STORE_MEMORY` and `store_from_with` in
`crates/granary-server/src/config.rs`) the server builds a new `InMemory` store
at each start, so a restart loses every root and its content without any
collection.

Apart from that hint, data is freed or overwritten only outside the store:

- in client and server memory
- in the server's state directory: intent state and an uncommitted authority
  log tail
- on client disk: the cache, the local object store, retained publications and
  the overlay area
- in the artifact add-on's catalog: selectors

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
  (`crates/granary-client/src/cache.rs`), a local object store for publishing
  (`crates/granary-client/src/store.rs`), and retained publication submissions
  and archives (`crates/granary-client/src/publication_store.rs`).
- A writable client also keeps an overlay area for each volume. It holds the
  overlay `journal` and its staging files
  (`crates/granary-client/src/overlay_store.rs`), and the `ownership` file with
  the current receipt, its signed root and the pending requests
  (`crates/granary-client/src/writable_store.rs`).
- The artifact add-on keeps receipts and selectors
  (`crates/granary-artifact-distribution/src/catalog.rs`).

## What frees or overwrites data today

On the server:

| Code | What it frees or overwrites | What protects a needed object |
| --- | --- | --- |
| `write_hint` in `crates/granary-store/src/backend.rs` | the head hint | the hint is advisory; readers verify the root it names |
| `evict` in `crates/granary-server/src/authority/intent.rs` | released intent rows past retention | a live row is never evicted |
| `transition` in `crates/granary-server/src/authority/intent.rs` | a row's prepared root bytes (`Row.root`) | none: a higher-generation registration replaces them, and a release clears them at once |
| `VerifiedContent::evict_cached_objects` in `crates/granary-server/src/authority/content.rs` | the binmap cache of one proof, in memory; called only in tests | a later attempt reads again what it needs |
| `Proofs::install` and `Proofs::discard` in `crates/granary-server/src/authority/content/proofs.rs` | landed proofs, in memory: `install` replaces the volume's proof and drops others over the resident limit; `discard` drops the volume's proof when a commit is not classified as landed, or landed without a proof to install. `Proofs::get` also drops a proof that is not for the root it was asked for | none needed: a missing proof is rebuilt from the store, see [when a reference cannot be established](#when-a-reference-or-its-lifetime-cannot-be-established) |
| `Table::evict` in `crates/granary-store/src/shield.rs` | byte ranges, in memory | a buffer held by a `DeliveryPin` stays alive |

In a client's cache, local store and memory:

| Code | What it frees or overwrites | What protects a needed object |
| --- | --- | --- |
| `evict_to_fit`, `evict_id` and `evict_oversized` in `crates/granary-client/src/cache.rs` | index entries and their quota; all but `evict_id` also try to unlink the file, and a failed unlink is only logged. `Cache::get` also unlinks an object whose bytes do not match its ID, and drops its entry | mount use is not checked. A removed file is a cache miss, but degraded head resolution returns `ResolveError::Degraded` before it fetches anything if a required content grain is missing. A file left behind stays readable, because `Cache::get` opens objects by path |
| `evict_root_bytes` in `crates/granary-client/src/cache.rs` | a cached root | only after it failed the verifier that the wire root passed |
| `reset_mount_anchor` in `crates/granary-client/src/cache.rs` | the mount-private rollback floor | only on `gran mount --reset-floor` |
| `RetainedGrains` in `crates/granary-client/src/mount/ram.rs` | a read-only mount's grains kept in RAM because the disk cache was at its free-space watermark: the least recently used go when a new one would pass 8 entries or 4 MiB, and all go on shutdown | none: an evicted grain is fetched again, which needs the origin |
| `Store::repair` in `crates/granary-client/src/store.rs` | a local object file whose bytes do not match its ID | a valid object stays in place, and the replacement must hash to the same ID before it is written. A live rebase and the recovery of a landed commit call it for the commit's own new grains |

In a client's retained publications:

| Code | What it frees or overwrites | What protects a needed object |
| --- | --- | --- |
| `PublicationStore::begin` in `crates/granary-client/src/publication_store.rs` | the live submission of the same scope and volume, when a new publication starts | every retained submission of the volume must be complete or satisfy `terminal_non_landing` (`crates/granary-client/src/sync/engine/commit.rs`), and the publication ID must be new |
| `remove_temporaries` in `crates/granary-client/src/publication_store.rs` | leftover temporaries | never the temporary of a `frozen` volume |
| `PublicationStore::abandon` in `crates/granary-client/src/publication_store/archive.rs`, through `remove_duplicate` | a second name of an archived submission | for two separate files, the bytes must match and the archive must be durable first. For two names of one file, left by a crash during a rename, custody and incomplete content are checked, then `remove_duplicate` unlinks the live name and syncs the directory before `durable_archive` runs |
| `compare` and `retire` in `crates/granary-client/src/recovery.rs`, `apply_answer_classification` and `drive` in `crates/granary-client/src/recovery/coordinator.rs` | candidate bytes in a retained submission | see [candidates that client recovery releases](#candidates-that-client-recovery-releases) |

In a writable client's overlay area:

| Code | What it frees or overwrites | What protects a needed object |
| --- | --- | --- |
| `carry_forward` in `crates/granary-client/src/overlay_store/recovery.rs` | the journal, replaced at startup by a header on a newer base | see [the overlay's base](#the-overlays-base) |
| `install_plan` in `crates/granary-client/src/overlay_store/replacement.rs` | the journal, replaced after a landing, a rejected commit or an adopted head, and the staging files that the new journal retires | refused with "stale replacement plan" if the journal header changed since the plan was built, and with "retirement still held" while handles or captures hold a retired stage |
| `replay` in `crates/granary-client/src/overlay_store/recovery.rs`, `classify_staging` in `crates/granary-core/src/overlay_journal/scan.rs` | at restart, staging files that no journal stage names and that have no synced mark | a file that the journal names is kept; an unnamed one with a synced mark refuses replay with "unnamed synced staging evidence" |
| `replay` in `crates/granary-client/src/overlay_store/recovery.rs` | at restart, an unfinished record at the end of the journal, and the unacknowledged end of a staged file whose content cannot be replayed: the file goes back to its last checkpoint through a `StageRollback` record | replay refuses instead when the content that failed was acknowledged. A file whose last write or truncate is only partly recorded goes back the same way. If an owed commit captured earlier writes or truncates to the file and no fsync of the file follows the commit cursor, `install_plan` adds the `StageRollback` record to the journal that settles the commit. A whole-tree commit uses the names at its cursor, and a projected commit uses its saved file selection |
| `WritableStore` in `crates/granary-client/src/writable_store.rs`: `complete_inner`, `settle_expired_landed_replay` | the signed root of the current receipt in the `ownership` file, replaced by a live reply and cleared by a released one; a granted takeover replaces it with the selected root | in `complete_inner`, a reply without a grant must not have an older generation, and a live one must name the root of a retained `Register` request. `settle_expired_landed_replay` needs a verified row that matches the request or the current receipt exactly |
| the same functions, and `fail_reopened_capture` in `crates/granary-client/src/writable_store/capture.rs` | finished `Register` bodies in the `ownership` file | only a terminal body goes, and only when it has no capture context or its capture is the one that failed. A body that still proves the selected root of a takeover stays until `retire_proved_ordinary_recovery_evidence` (`crates/granary-client/src/writable_store.rs`) removes it |

In the artifact add-on:

| Code | What it frees or overwrites | What protects a needed object |
| --- | --- | --- |
| `select` in `crates/granary-artifact-distribution/src/bin/granary-artifact-admin/selector.rs` | an artifact selector | a compare-and-swap under the catalog lock: the caller must name the current revision. The new receipt must be unexpired and match the scope and adapter |

The tables leave out two kinds of cleanup on purpose: sweeps of leftover
temporary files, except where a guard above matters, and compaction of the
cache's index journal, which rewrites the index and no cached object.
`discard_overlay` in `crates/granary-client/src/overlay_discard.rs` is not listed
either, because it moves an overlay area to an archive and deletes nothing.

### Candidates that client recovery releases

A retained submission lists prepared candidate roots, including ones whose
dispatch has yet to start. Recovery removes a candidate's bytes in four
cases and saves the updated list.

After an occupancy check that verified every submission and found no landing
of its own, `compare` removes:

- retired candidates at a sequence that another root occupies
- history candidates that were proved never decided, if the check found another
  root at any of the submission's sequences

After a verified answer that is not deferred, if the submission is still
incomplete, `apply_answer_classification` removes the non-retired candidates
that match the current request, and enters `Rebase`:

- for `Lost`, always
- for `StaleBase`, only with an exact retry witness, no matching decision
  evidence, and a head that is above the candidate's sequence, or at that
  sequence with the foreign root that the witness saw. Without a witness, the
  submission enters `Rebase` and no candidate is removed

After `EpochMismatch`, `retire` removes the non-retired candidates that were
proved never decided, and marks the rest as retired.

When `drive` saves a rebased candidate, it drops earlier candidates with a
saved attempt count of zero. `send_once` saves the attempt before dispatch,
so those candidates could never have been sent. The submission keeps its
frozen intent for later recovery.

### Server log and `DELETE`

The authority log truncation in `crates/granary-core/src/decisionlog.rs` only
discards an uncommitted tail that recovery classified as an interrupted append.

The server answers an HTTP `DELETE` on a bin with 405, with `Allow: GET` on the
default read-only standalone service and `Allow: GET, PUT` where writes are
admitted. The only `delete_stream` in the server is a delegating wrapper in the
test-only module `crates/granary-server/src/conformance_http/intents.rs`.

## Holds by kind

### Held readers

Nothing pins a sequence in the store, because nothing removes one.

- A mount that discovers its head in `--root-key` or `--trust-server` mode
  refuses a head below the higher of the shared floor and the mount-private
  floor, with `MountError::StaleHead` (`crates/granary-client/src/mount.rs`).
- `raise_mount_anchor` (`crates/granary-client/src/cache.rs`) raises the
  mount-private floor.
- An explicit `--seq` skips that comparison, and `--manifest-root` neither
  reads nor raises a floor.

A mount can therefore serve a sequence below both floors, so the floors are not
a lower bound on the sequences that readers hold.

Overlay file handles hold their stage through `Stage.handles` and
`Stage.captures` (`crates/granary-client/src/overlay_store/state.rs`).

### Delivery pins

`DeliveryPin` in `crates/granary-store/src/shield.rs` keeps a checked buffer in
memory until the response that holds it is dropped. It holds memory only, never
a store object.

### The overlay's base

This is what #219 calls a lower generation. The signed revision that an overlay
was built on is `JournalHeader.base_root` and `base_seq`
(`crates/granary-core/src/overlay_journal/scan.rs`). They are present even when
no file is staged. Replay refuses a journal whose base differs, with "base
root/sequence mismatch".

Before replay, startup can replace the old base: `carry_forward`
(`crates/granary-client/src/overlay_store/recovery.rs`) writes a journal that
is only a header on the opened base. It does so only when:

- the opened base has a higher sequence
- no request is retained unresolved and no publication is unsettled
  (`carry_permitted` in `crates/granary-client/src/writable_start.rs`)
- the journal is clean, bound to this writer and holds only bookkeeping
- the staging directory is empty

`Stage.base` and `Stage.rollback` (`crates/granary-client/src/overlay_store/state.rs`)
are each staged file's own content checkpoint, not that revision.

Nothing records the base revision as a hold in the store. It stays readable
only because nothing deletes.

### Live and in-flight publication

**The intent row on the server.** A live row is never evicted. Its receipt
carries only `prepared_root_id`; the signed bytes are in `Row.root`
(`crates/granary-server/src/authority/intent.rs`). A higher-generation
registration replaces those bytes, and a release clears them at once. A
released row keeps its state for `released_row_retention_secs`
(`crates/granary-core/src/intent.rs`), but not the root that a walk of the old
candidate would need. That time is the longer of the grace and 86,400 seconds.
The server passes a grace of 86,400 seconds, and runs the maintenance at
startup and every minute (`maintain_intents` in
`crates/granary-server/src/adapter.rs`).

**The `ownership` file on the client.** `WritableStore`
(`crates/granary-client/src/writable_store.rs`) saves the full signed root in a
pending `Register` body before it sends the request. It reloads the file on
open, and can replay eligible retained registrations at startup. A covering
live reply replaces the current root, and a covering released reply clears it.
Finished pending bodies are pruned separately.

**The open publication on the server.** This is a separate hold:

1. Before publishing, `admit` (`crates/granary-server/src/authority/worker.rs`)
   commits a durable `Decision` with the candidate and its base.
2. At startup, `VolumeState::apply` (`crates/granary-server/src/authority/state.rs`)
   replays it into `OpenEntry`.
3. `publish` in the same worker retries the root PUT from those bytes.
4. The worker records `Landed` only after it reads back the recorded final
   bytes at that sequence. An absent root is `Unresolved`.

The open decision can therefore survive a restart while the numbered root is
still absent.

**Roots for a future collector.** `AuthorityHandle::intent_roots`
(`crates/granary-server/src/authority.rs`) returns the roots of live intent rows
only, so it omits that open publication. No collector calls it.

**The retained submission on the client.** The list of candidates never evicts
one because it is full, but
[client recovery releases some](#candidates-that-client-recovery-releases).
Pruning the list does not remove `frozen.initial_root`
(`crates/granary-core/src/retained_submission.rs`): replacements of the same
submission keep the original signed bytes. `PublicationStore::begin` with a new
publication ID can replace the whole live `.sub` file for the same scope and
volume, as the table above says.

**The parent root.** A live rebase and the recovery of a landed commit use
`frozen.initial_root` to read that root's manifest structure through its signed
binmap. They use the binmap of its parent root to tell the commit's own grains
from inherited ones. Both therefore still need the parent root and its binmap in
the store, and nothing records that need as a hold.

### Rollback

`gran cat --seq N` reads exactly sequence N, and only when the user asks for
it. If the head that `gran cat` found cannot be read or verified, it does not
walk back through older sequences to find one that works (`cat_resolve` in
`crates/granary-cli/src/main.rs`). A head read can still end at an older
sequence in the two cases that the next section gives.

Artifact release selection is a compare-and-swap on the selector revision, and
an artifact receipt is refused once `expires_at` has passed
(`crates/granary-artifact-distribution/src/receipt.rs`).

### Cross-volume references

Bins have no volume in their key and are written put-if-absent, so one bin can
back grains in several volumes. No code records which volumes reference a bin.
Roots, binmaps and other metadata belong to one volume, and no root or manifest
names another volume.

## When a reference or its lifetime cannot be established

**Checking a publication on the server.** `ValidationError`
(`crates/granary-server/src/authority/content.rs`) includes two refusals for an
absent object, both returned from `crates/granary-server/src/authority/content/budget.rs`:

- `MissingReference`, when a read finds a newly required object absent
- `Unavailable`, when a read finds an already verified object absent

Validation reads only what it needs. With an unchanged manifest and binmap and
a retained parent proof, `validate`
(`crates/granary-server/src/authority/content/binmap.rs`) reads neither, so it
can succeed while inherited objects are missing. A parent proof can be missing
because `Proofs` dropped it or because the server restarted. Intake
(`crates/granary-server/src/authority/content/intake.rs`) then reads the binmap,
bins and manifest, and a missing inherited shard returns `VolumeDamaged`
(`crates/granary-server/src/authority/worker.rs`). None of this is a
reachability check.

**Fetching on a client.** These refusals are in
`crates/granary-client/src/resolve.rs`:

- Missing content fails with `ResolveError::Missing`.
- A missing requested root fails with `NoHead` (`resolve_root`).
- A missing ancestor fails the chain check with `ChainBroken` (`check_chain`).
- In degraded mode, an ancestor missing from the cache fails with
  `ResolveError::Degraded` instead (`read_root_bytes`). That says nothing about
  the remote chain.

**A head read that ends at an older sequence.** This can happen in two cases,
both in `crates/granary-client/src/resolve.rs`:

- The discovered sequence came from the hint and its root is missing.
  `resolve_head_verified_live` then retries once with `max_seq`.
- The transport fails before any bytes are emitted. `resolve_head_verified`
  then falls back to the anchor's sequence, but only with a verifying reader, a
  readable anchor and cached bytes for that anchor's root. Otherwise it returns
  the original remote error.

The second fallback is not cache-only. `resolve_head_degraded` passes the
original remote on, so metadata that the cache lacks is still fetched from the
origin, and that fetch can fail too. Success therefore does not show that the
cached revision can be served offline, or that the first discovered sequence
was readable.

**Intent rows.** These answers are in
`crates/granary-server/src/authority/intent.rs`:

- For an evicted or unknown row, `Takeover`, `Register` and `Release` return
  `IntentAbsent`. `Acquire` with the current cursor can create a fresh row.
- For an existing row, a stale takeover epoch, or a stale epoch or instance in
  a registration or release, returns `IntentSuperseded`. The exception is an
  exact retry of a takeover whose grant is still current: it returns the saved
  grant with 200 and changes nothing.
- `AuthorityHandle::intent_roots` reports unavailable or fenced state as an
  error, never as an empty mark.

**Retained publications.** `PublicationStoreErrorKind`
(`crates/granary-client/src/publication_store.rs`) includes
`MissingPublication`, `Abandoned`, `RemoteIntegrity` and `Unavailable`.

**Bins shared by volumes.** No refusal exists for a bin that another volume
still references, because no code tracks references.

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
