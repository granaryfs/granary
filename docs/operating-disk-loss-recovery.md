<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Operating disk-loss recovery

`gran recover` recovers a writer after its process or local store was lost, or
finishes work retained in a store that a writable mount can no longer start.
It is an offline operation: stop every process using the store and volume first.
Keep the signing seed and client credential outside the store. Losing both the
store and the signing seed is not recoverable.

Recovery can publish the selected prepared root, merge it onto a newer head,
settle an interrupted publication, finish retained journal work, and release the
writer row. It never accepts new user writes or silently resolves a namespace
conflict. Preserve the entire store after any refusal.

## Command and flags

The logging flags precede the command. This form records full conflict paths in
JSON while using the existing credential and publisher trust:

```sh
gran --log-format json --log-paths full recover "$STORE" "$VOLUME" \
  --writer "$WRITER" --key-seed "$KEY_SEED" \
  --endpoint "$ENDPOINT" --pin "$TLS_PIN" \
  --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" \
  --credential-context "$CREDENTIAL_CONTEXT" \
  --publisher-key "$PUBLISHER_KEY"
```

`$WRITER` is exactly 32 lowercase hexadecimal digits. The seed must be the
existing private signing file for the configured publisher key. `--client-cert`
and `--client-key` are a pair. `--pin` may be repeated; if it is omitted,
`GRANARY_TLS_PINS` must provide a nonempty valid pin set. Repeat
`--publisher-key` to add trusted keys. If you supply the flag, include the
public key for the seed. If you omit it, recovery trusts that key alone.
See [using publisher keys during rotation](client-publication-configuration.md#using-publisher-keys-during-rotation).

The optional flags are:

| flag | use |
|---|---|
| `--construction-workspace-mib N` | Local construction budget, 1024 through 16384 MiB; default 1024. Supply the same policy again on a retry. |
| `--overlay-cap-bytes N` | Runtime overlay cap in bytes, at least 44,938,292; default 134,217,728. It is not persisted, so supply it again on a retry. |
| `--acknowledge-takeover "$WRITER"` | Consent to take over the exact authority row selected by `--writer`. The values must match. Without consent, recovery leaves a missing directory or a directory without a store marker untouched and reports the selected epoch, generation, root and parent sequence if readback finds a proposed takeover. Inspect those public identifiers before retrying with consent. In an existing store, recovery can continue a takeover whose consent was already saved. The separate reporting pass can durably acknowledge refusal reports without consent, even on `NothingOwed`. |
| `--acknowledge-resend "$PUBLICATION_ID"` | Permit one exact resend of the named live publication after `RecoveryUnresolved` or `missing-reference`. Naming a matching live candidate selects exact resend in this invocation. If repair has begun and its replacement has never been reserved for a send (including while it is still being built), a matching acknowledgement continues that repair instead. The exact resend does not repack or upload content; other journal work follows normal recovery. Archived evidence is ineligible. Any existing fence still requires settlement. |
| `--acknowledge-missing-commit "$PUBLICATION_ID"` | Continue with the work in an older journal and leave behind the changes from the named refused commit. Use the command or the options that `RecoveryUnpublishedCommit` prints. |

`gran recover --help`, `gran recover -h` and `gran help recover` print the
recovery synopsis on stdout and exit 0. `gran --help` lists `recover` among the
commands.

## Exit codes and completion

| command ending | exit | meaning |
|---|---:|---|
| `NothingOwed` | 0 | The store owes no recovery action. For an `Unowned` carrier, readback also found no Live row for this writer. A Released row can still exist. No completion line is printed. |
| `Released` | 0 | This run released the writer row without finishing a journal, or completed a Release a previous run left pending. When a publication landed in this run, one it sent or a retained publication it confirmed, stderr reads `Released: A recovery publication landed at seq <n> and recovery released the writer row. ...`, with the last such seq. Otherwise it reads `Released: Recovery released the writer row; no publication landed in this run. ...`. Start the writable mount with this store. |
| `JournalFinished` | 0 | All admitted journal work is durable, the journal is clean, retained obligations are absent, and release is durably confirmed. Start the writable mount with this store. |
| Refusal reports pending after local recovery | 1 | Recovery could not confirm that reporting completed. Preserve the store and retry recovery. Any completion line describes durable recovery work and omits the instruction to start the writable mount. |
| Any recovery refusal or runtime error | 1 | Recovery did not complete. Preserve the store and use the refusal table below. A settlement action may already be durable. |
| Invalid syntax, missing required flags, or invalid flag values | 2 | Correct the invocation; stderr names the problem and points to `gran recover --help`. No recovery run starts. |

`recover.fence_settled` identifies a durable settlement or landing-install
action. `JournalFinished:` describes durable journal completion and writer
release. An exit of 1 with that line can indicate pending local refusal
reports. The [journal recovery log reasons](operating-client-observability.md#journal-recovery-reasons)
describe where recovery stopped and, for a prepared version it could not
verify, what evidence was missing or could not be used.

Before stripping a journal boundary after a proved non-landing, writable
mount and recovery save a report for an archived `invalid-reference` or
`publish-work-limit` refusal. `gran recover` can deliver the report once
the boundary is gone. Delivery is also attempted when recovery has nothing
else to do or when a different recovery action is blocked and the local
evidence can be checked. The line on stderr contains the saved refusal token
and the publication ID.

By default, writable mount start and journal-backed recovery repair a retained
`missing-reference` or `invalid-reference` once per invocation when its
unfenced boundary matches, any required proof of the selected root is already
available locally, and the local changes can be reconstructed. A fenced boundary
follows the usual recovery settlement rules. Before repair, GranaryFS looks for
a landing where an attempt is unanswered. Repair then durably discards old upload
confirmations, rebuilds the version, and saves it inside the same submission.
GranaryFS looks for a landing again after saving the new version and before
sending it. An unanswered earlier attempt does not prevent repair, and its
unresolved authority decision stays in the retained history. The publication ID,
epoch and operation stay unchanged, and attempt accounting continues without
resetting. A stopped repair reuses its new durable confirmations. An unreserved
replacement can continue without starting another repair. If an earlier saved
version must be finished first, `gran recover` finishes it, then checks and
retries the candidate as writable start does.

With no earlier version to finish, `gran recover` checks a reserved send with
no saved answer for landing or non-landing. An inconclusive probe stops with
`RecoveryUnresolved`. A matching `--acknowledge-resend` permits an eligible exact
resend.

A second reference refusal stops with its actual error and keeps the live
boundary, history and staging. When a reference refusal stops either command,
the terminal explains the refusal, says the store keeps your saved files, and
prints the retry command when its inputs can be rendered safely. Use that
command after correcting the reported problem. Repair uploads only content new
to the verified base; it does not restore missing or corrupt inherited content.
`unavailable` does not trigger repair. An unanswered attempt with no saved
reference refusal still follows the existing unresolved-recovery rules.
Archives, detached publications and `gran publish` do not use this automatic
repair.

```text
gran recover: archived publication refusal <token> (publication <hex-id>)
```

The report remains pending until the OS accepts a complete line and recovery
durably acknowledges it in the store. A short write, timeout, or crash before
acknowledgement can leave partial output or cause a line to repeat. OS
acceptance alone cannot guarantee redirected bytes survive a host failure or
are retained by a pipe consumer. Terminals, pipes and regular files are
supported. If stderr is unavailable or redirected to `/dev/null`, retry
`gran recover` with writable stderr.

If a report remains pending, the terminal says what blocked it and ends the
sentence with `(WritableRefusalReportsPending: <reason>).` A busy store can
clear when the other process finishes.
If recovery could not check the files needed for a report, check that the
original disk and its saved files are accessible before retrying. If the
refused publication still needs local cleanup, keep the store for inspection.
A pending report can leave recovery at exit 1 after the journal has finished.
Writable start and new discard selections refuse pending reports until
recovery clears them. Writable start also refuses if it cannot read the
publication archive. For `WritableRefusalReportsPending`, `gran mount` prints a
ready-to-paste `gran recover` command when it can safely show all values. Run it
with writable stderr. If a reportable archive exists and journal damage could
hide its boundary, discard keeps the store available for recovery.

After recovery reaches its time limit while uploading journal changes, run
the same `gran recover` command again with the same store. It reuses the
confirmed uploads saved there for pieces it still needs. An interrupted bin
may be sent again.

Archives whose boundaries were stripped before upgrade remain available in
the store. They have no durable report history. An old archive with an open
boundary enters the new path when recovery can safely strip it. A matching
discard intent already established by an older version can still finish for
its acknowledged selection. After this version durably records reports, keep
using it or a newer compatible version on the store. Older versions refuse
the newer ownership format even after all reports are acknowledged.

## What each store shape does

The first matching row wins. Recovery checks the store marker before preparing
the writer lock and checks the overlay scope under that lock.

| store shape | result |
|---|---|
| The store holds overlay data and its marker is missing or damaged | Report the marker problem and store path. Recovery stops before changing the store or asking for takeover consent. Preserve the store. |
| Only one scope has a local state directory for this volume, under another endpoint or credential context | Refuse `WritableStoreScopeDiffers` before selecting a writer or delivering saved refusal reports. |
| More than one scope has a local state directory for this volume | Refuse `second scope for volume` before selecting a writer or delivering saved refusal reports. |
| The store path is absent | Without matching takeover consent, read the authority selection and stop without creating the path. With consent, create the store, persist the selected row and consent, then take it over and classify its prepared root. |
| A writer record without an ownership record names a different writer or volume | Refuse `RecoveryWriterMismatch` before asking for takeover consent. If the record names the requested volume and the command can safely show all inputs, the last line retries recovery for the recorded writer. If the record names another volume, preserve the store for inspection. |
| A saved refusal whose commit is absent from the journal and archive, apart from the selected writer's registered version | Report `RecoveryUnpublishedCommit` before taking ownership or changing the store. If the ownership file is present and the journal has other work, exact consent can let recovery finish that work and archive the refusal. |
| `Unowned`, fence zero, no nonterminal request, nothing owed locally | After retained settlement, check the authenticated cursor against retained evidence. A Live row for this writer is the selection for reporting or acknowledged takeover. Without one, return `NothingOwed`. |
| Fenced, unowned or handshake carrier beside a landed commit that still needs a refresh | Report `RecoveryLandedUnowned`. Matching renewed takeover consent reselects the live row before any landing repair. |
| No owned carrier, all other shapes | With matching renewed takeover consent and a Live row for this writer, an unowned or fenced store takes that row over again and continues with the rows below. Otherwise report `IntentSelectedWriterMissing`; nothing is published or released. Without the consent, this report does not show whether the authority still holds a Live row. |
| Landed commit, refresh or local install still owed | Authenticate the retained record and exact stored landing, replay or register the refresh, install the landing, then finish any suffix. Missing evidence refuses; a residual collision takes the B5 path below. |
| One open boundary with its complete retained record | Record its verified landing, finish the landing, then finish the remaining journal. |
| One open boundary with an incomplete live record | Finish a verified landing. A matched reference refusal follows the bounded same-submission repair above unless exact resend is explicitly acknowledged. Other proved non-landings follow existing archival rules; unresolved work keeps its existing safe stop. |
| Open boundary with no matching retained record | An unfenced unsubmitted boundary is reconciled. A fenced boundary, multiple boundaries, or an unsettled foreign record refuses `SyncCommitRecoveryRequired`. |
| Open boundary with archived evidence | Probe read-only. A proved non-landing can be stripped; unresolved or landed archived evidence keeps the store unchanged and takes its specific refusal. Never resend from an archive. |
| No boundary, terminal refusal of the registered version beside replayable journal changes | Archive the refusal of the registered version, then replay and finish the journal. Other missing commits follow the `RecoveryUnpublishedCommit` row. |
| No boundary, no journal changes, and a terminal refusal of the registered version | Archive the refused publication, then continue with the rows below. A registered version that is still live is compared with the published chain and can be sent again as a new publication. |
| No boundary, incomplete retained publication | Resume its exact retained publication. If the resumed commit is refused, cannot be published on the current head and is missing from the journal and archive, recovery gives its ID and keeps its record. Takeover may already have happened. A landing continues into journal finishing, or, without a journal, into the remaining recovery steps and then release. |
| Published or installed root with only release owed | Replay or send the retained release. Success requires the durable released receipt. A run that still finishes a clean journal returns `JournalFinished`; otherwise the run returns `Released`. |
| Dirty journal without a boundary | Replay and finish it within the shared 30-second recovery deadline. A verified published version can account for the saved selection. When this store lost the answer to its own file sync, its matching saved request and verified journal and file data can also let recovery finish. If those changes were undone and the replayed tree matches the published base, recovery keeps the published version as it is. A selection that describes the published base exactly can also be cleared without a new publication. |
| Clean journal and a live selected prepared root | Compare that root with the verified published chain. Equal, descendant or equal-manifest subsumption publishes nothing; an unchanged parent publishes exactly; disjoint changes merge against the prepared root's own parent; stale ancestry, corruption or a same-path change refuses. A store with an acknowledged takeover and no journal is classified the same way; that run then releases the row and returns `Released`. |
| Clean journal and no live row | Return `NothingOwed`. |

When recovery opens local state, it tries once to print `opened existing local
state for volume <volume> in <directory>` or `created new local state for volume
<volume> in <directory>` to stderr. If it needs takeover consent and the store
has no local state for the volume, it first prints `no local state for volume
<volume> in <directory>; if you expected unpublished work here, stop and check
that the disk with the store is mounted`. Check that before you repeat the command
with `--acknowledge-takeover`: a takeover from an empty store can take away the
right of the missing store to publish its work.

Recovery checks history when it proves a selected prepared root against the
published chain, checks whether retained work can be rebased, or prepares a
publication on the current head.
If that check reaches the 30-second recovery deadline, run the same command
again. It can resume from the last version
[checked and recorded](operating-a-mount.md#how-the-history-of-a-volume-is-checked).

An empty readback for this writer only establishes that there is no Live
selection. A hidden Released row can cause `IntentSelectionChanged` on mount
until eviction. A lost Release reply followed by eviction still fences when
the exact Release is answered absent. A store already fenced by an earlier
absence answer needs explicit recovery. With no Live selection, it has no
in-place repair; use the [fenced-store exit](#fenced-store-with-no-live-row).

## When the answer to a file sync was lost

Putting back an older copy of a store loses changes made after the copy that were never synced.

After a crash, start the writable mount with the original store or run
`gran recover` with that store. If the server accepted the sync and the answer
was lost, recovery checks the exact version the server selected against the
saved request, the local record of changes, and the remaining file data.
Recovery also checks the published history and settles any later commit.
If a whole-tree commit already covered that version, recovery installs the
landing and publishes only work that remains. A commit of only part of the tree
requires proof that the exact selected version was published before recovery
can replace it. If the saved changes were undone and the tree again matches the
published version, recovery leaves that version in place. A lost reply for
an unchanged file can also settle without another publication when the saved
cut and clean journal match the current base. Conflicting changes still stop
recovery, with both sides' work preserved.

Once recovery verifies exact publication, it can restore missing local file
descriptors and grains from that version. It can also replay a rollback of
unsynced writes made after the cut to a file checkpoint preserved inside the
cut. If proof still needs a staged range that is absent or short, the log
reports `selected-root-content-missing`. If the range is present and fails
its saved check, the log reports `selected-root-content-damaged`. Keep the store.

A file set to its current size can also need its original data. If the change
was never published and the data is missing from the local cache, recovery
reports `selected-root-content-missing`. Run the same command again after
restoring the matching data to the cache. Ask the volume administrator to
inspect the store if data cannot be restored or recovery reports damage.

## An older copy of the mount state

An older journal or `overlay` directory can omit files, renames and other
changes made after the copy, even if it has unpublished changes of its own.
When the store still holds proof that one of those commits was refused,
`gran mount` and `gran recover` report `RecoveryUnpublishedCommit` and give
its publication ID. Keep the store. Put back the matching `overlay` directory
or journal with its matching staging files, and repeat the original command.
If the saved changes conflict with the published changes, resolve the
conflict before publication.

If the ownership file is present and the journal still holds other unpublished
changes, the message names `--acknowledge-missing-commit` for that exact
publication, and the writer of those changes if you named another one. It
prints the full command unless a value cannot be included in one.
This option authorizes GranaryFS to finish the work that remains and leave
the named commit's changes behind. GranaryFS checks that the captured changes
merge onto the newest verified version before it archives the refused commit
and saves the successor. Another writer can publish after that check, so the
successor can still need another merge. If replay produces the journal's base
tree or the newest verified tree, GranaryFS archives the refusal and installs
the newest tree without publishing. Recovery may still require separate consent to take over
the writer. The printed retry carries forward any applicable consent that the
call already gave and did not use. If the ownership file is missing or the
journal shows no other work, keep this store and use a new store directory to
recover the registered version.

The check needs a retained, unarchived refusal. A backup can still be old
when the check has no refusal to report.

## Refusal table

A refusal emitted by `gran recover` exits 1. A listed identifier that stops
writable startup makes `gran mount` exit 1 before attachment. A fenced shutdown
of an already attached mount is the separate mount exit 5.

A plain-language refusal ends with its identifier in parentheses. Here is a
conflict reported by `gran recover`.

```text
gran recover: Saved and published changes conflict and the store keeps your saved files, so inspect the conflicting files before trying to resolve them (RecoveryConflict).
```

When the journal supplies a reason, look for it with the identifier, such as
`(RecoveryJournalBlocked: release).`

For `WritableRefusalReportsPending`, `WritableStoreScopeDiffers`,
`WritableStoreReplaced` and a writer mismatch
with a retry for the requested volume, the refusal names any input you need
to supply manually when it cannot print a command. These retry commands
preserve explicit global options such as `--log-paths redacted` before the
`recover` verb and omit consent flags. Give consent again if the new call asks
for it. `RecoveryUnpublishedCommit` names the missing publication and asks you
to restore the matching overlay and repeat the original command. When the
ownership file is present and the journal holds other work, it also names
`--acknowledge-missing-commit` for a retry. A printed retry carries forward
applicable unused takeover consent. Otherwise, it offers recovery of the registered version in a
new store directory without offering omission consent.

Changing only the TLS pins keeps the same scope directory. If recovery reaches
the ownership check and the saved ownership record has different pins, it
refuses with `IntentCarrierBinding`. On a writable mount, a cache created with
the previous pins can cause `WritableReadViewRefused` before that check.

| refusal identifier | operator-facing meaning | remedy |
|---|---|---|
| `WritableStoreScopeDiffers` | An earlier endpoint or credential context has the only local state directory for this volume. | The message shows the endpoint, TLS pins and credential context recorded in this store by an earlier use when those values are safe to show. If you recognise them and a command is shown, run the full command on the last line. It uses the recorded values. For a deliberate change, use a new store directory and keep this one. If the recorded values are unavailable, check `--endpoint` and `--credential-context` before retrying. |
| `WritableStoreOlder` | The saved files are older than the last work recorded for this store. | Keep the files and locate the matching newer store files before trying recovery. |
| `WritableStoreReplaced` | The store directory no longer names the directory the command opened. | Mount the disk with the store first, then run the full command on the last line if one is shown. It uses the settings from your original recovery command. |
| `RecoveryManagedPaths` | The signing seed or TLS private key nests with the store. | Move the private material and store to separate protected paths, then retry. |
| `RecoverySigningKeyRefused` | The existing seed failed custody/content checks or did not yield the engine key. | Restore the exact protected seed and sidecar. A different key cannot recover this writer. |
| `WritableIntentUnavailable`, `WritableAuthorityUnavailable` | Authority readback or intent service is unavailable. | Restore authenticated service/connectivity, then retry the same store. Remote effects may already exist. |
| `WritableIntentDiscoveryInvalid`, `WritableDiscoveryInvalid`, `IntentReadbackRefused`, `IntentReadbackScope`, `IntentPreparedRoot` | Readback, scope or prepared-root evidence is malformed, unverified or inconsistent. The authenticated cursor may be below the store's retained continuity floor. | Preserve the store and investigate authority data and publisher trust. If an authority was reinitialised below the floor, wait for its cursor to reach the floor or use a new store with a new writer identity. |
| `IntentScope`, `IntentSelection`, `IntentSelectionBinding`, `IntentTakeover` | Scope encoding, selection, acknowledgement or takeover bytes do not bind to the requested writer. | Correct the volume, endpoint/pins, credential context and exact writer acknowledgement; inspect the reported selection first. |
| `IntentSelectedWriterMissing` | Recovery needed an owned carrier, or a Live selection with matching takeover consent, and did not have it. A fenced store with no Live selection has no in-place repair. | Preserve the store and inspect the authority row. Do not substitute another writer identity or automatically take over. If the row is still Live for this store's writer and every other process using it is stopped, run `gran recover` again with `--acknowledge-takeover <writer>`. When the store is fenced and the authority holds no row for its writer, use the [fenced-store exit](#fenced-store-with-no-live-row). |
| `IntentSelectionChanged` | The selected row changed, was superseded or disappeared during takeover, or Acquire found an existing row, possibly a hidden Released row. | Read back again and inspect the new selection. Renew takeover consent only for the exact intended row. If a hidden Released row blocks Acquire, wait for eviction. |
| `RecoveryLandedUnowned` | A landed commit still needs its local refresh and the store has no confirmed writer ownership. | Keep the store, stop other processes using it, and inspect the server's current writer before renewing takeover consent. Recovery still checks whether the selected version is accounted for by verified publication or a covering whole-tree commit. |
| `IntentAdoptionBesideEvidence`, `IntentCeilingBelowEvidence`, `IntentOwnershipPending`, `IntentOwnershipUnresolved`, `IntentSelectionAlreadyStarted` | Local ownership evidence makes a new adoption unsafe, or an exact retained ownership operation is still owed. | Preserve the carrier and replay/restore its matching evidence. Do not delete ownership files or start a fresh adoption in this store. |
| `IntentFreshInstanceRequired` | Recovery could not take control of the writer. | Keep the store and use the printed retry when the server is reachable. Recovery can still finish an earlier writer release after its deadline. |
| `IntentEntropyUnavailable`, `IntentDeadlineOverflow`, `IntentEpochExhausted`, `IntentGenerationExhausted` | Required identity, deadline, epoch or generation state cannot be represented safely. | Preserve the store. Restore entropy for the first case; the overflow/exhaustion cases require inspection, not a same-state retry. |
| `WritableRecoveryRequired` | Writable startup found retained recovery work or a visible row for this writer before Acquire. | Stop startup and run `gran recover` on this exact store. If explicit recovery returns the same underlying evidence error, use that row instead of retrying startup. |
| `SyncCommitNotRetained` | Recovery could not find the record for a saved publication. | Keep the store and restore the matching record if you have it. |
| `SyncCommitRecoveryRequired` | An open boundary has no single matching retained record, is fenced without one, or has foreign/unsettled evidence. | Preserve journal, staging and retained records; inspect or restore the matching retained evidence. Do not resend or strip it manually. |
| `RecoveryPublicationMissing`, `RecoveryPublicationUnresolved`, `SyncCommitUnresolved` | A publication owed by the store is absent or still lacks a safe landing/non-landing conclusion. | Restore matching retained evidence or authenticated service. |
| `SyncCommitIdentity`, `SyncCommitLandingBinding`, `RecoveryLandedEvidenceMissing`, `RecoveryManifest`, `SyncBase`, `SyncCommitManifest`, `SyncGraphPoisoned` | Retained publication, landing, base, manifest or in-memory graph evidence does not match the journal-bound work. | Preserve the store and restore the exact matching evidence. Treat authentication or graph disagreement as damage; never manufacture replacement evidence. |
| `SyncBaseRangeRefused` | While installing a landed root as the mount's view, a manifest-node range read was refused because a `206` response had a missing or malformed `Content-Range`, declared a range starting at another offset or ending past the requested end, or carried a body shorter or longer than its declared range. Nothing was installed. A shorter declared range starting at the requested offset with a matching body is allowed by the HTTP store; if it leaves a node incomplete, verification reports `SyncBase`. A range read refused at the transport (bad framing, or too many empty DATA frames or chunks) is not this refusal: a writable start then stops with `WritableAuthorityUnavailable` and a running mount retries it as an outage. | Make the store, and any proxy in front of it, answer range reads with exactly the requested bytes and a matching `Content-Range`. Then retry; a running mount keeps serving its view, retries on its own and prints `COMMIT STALLED` after eight refusals. |
| `RecoveryStale` | The verified published chain no longer reaches the prepared root's parent. | Keep the volume read-only and investigate reinitialised or divergent history. Do not publish this selection onto that chain. |
| `RecoveryRemoteIntegrity: <detail>` | Authenticated remote history is missing, contradictory or fails ancestry/content verification. | Keep the volume read-only. The authority/storage administrator must establish a trustworthy chain before any continuation. |
| `RecoveryConflict` | A verified merge or landing install found a path changed incompatibly by local and published work. | Preserve the store; use the conflict event and the B5 procedure below when it is a landed residual collision. Otherwise change the files or head through a separately supported resolution before retrying. |
| `RecoveryArchivedLanded` | A publication archived with operator acknowledgement is now verified as landed at the event's sequence. | Stop all volume users, preserve the old store unchanged, and use the archived-store exit below. Do not recover or resend from it. |
| `RecoveryArchivedUnresolved` | Archived evidence still cannot be classified; its event sequence is not claimed published. | Preserve the old store and use an independently verified published sequence for read access or the fresh-store exit. Never resend the archive. |
| `RecoveryUnpublishedCommit` | The named refused commit is missing from the mount journal and archive. | Keep the store and see [An older copy of the mount state](#an-older-copy-of-the-mount-state). |
| `RecoveryUnresolved` | A live publication may have written, but probing found no conclusion. | Inspect the retained record and the published history before deciding whether to approve another send. A resend requires explicit consent for that publication as described under [Command and flags](#command-and-flags). The fence remains until later evidence settles it. |
| `missing-reference`, `invalid-reference` | The authority could not find or validate a reference. Eligible live journal work gets one automatic repair; a repeated refusal keeps its boundary and candidate history. | Preserve the store and inspect the actual failure, including inherited content. After fixing it, use the retry printed by the command, or give the input that the message names. An explicit eligible resend sends the exact saved bytes and disables automatic repair for that boundary. |
| `publish-work-limit` | The authority refused the publication work against the observed head. This does not trigger reference repair. | Inspect the publication work. If earlier attempts are unresolved, use the retry if the command prints one. Recovery archives only with proof of non-landing. |
| `RecoveryResendCandidate` | The acknowledged publication has no eligible exact active candidate at the unresolved sequence. | Preserve the store and inspect the retained publication; do not choose a different candidate. |
| `RecoveryResendUnanswered`, `RecoveryResendNoWrite`, `RecoveryResendPending`, `RecoveryResendInvalidAnswer` | The one acknowledged resend completed its transport attempt but did not settle the publication. | Inspect its retained answer and fence. Do not immediately resend again. |
| `OverlayCapacityExhausted`, `SyncCommitExhausted`, `SyncDeadline`, `SyncWorkspaceExhausted` | The overlay cap, attempt arithmetic, the shared 30-second bound, or the configured construction budget stopped recovery. | For overlay capacity, retry with a justified larger `--overlay-cap-bytes` value; for workspace, increase `--construction-workspace-mib`. For transient slowness, restore service before retrying. Exhaustion requires inspection. |
| `RecoveryJournalBlocked` | Recovery could not finish checking or publishing saved work or confirming writer release. | Keep the store and follow the [journal recovery reason](operating-client-observability.md#journal-recovery-reasons). Restore service and use the printed command when an answer or release confirmation is missing. For missing, mismatched or damaged evidence, inspect the store and restore matching files if available. See [the lost-answer cases](#when-the-answer-to-a-file-sync-was-lost) for a refusal that can persist with acknowledged files intact. |
| `WritableCacheCloseFailed`, `WritableFinishLeaked` | Writable-start finishing closed its cache badly or left its engine holding the store. | Check cache storage and retry startup for the cache case. Retry once and report the engine-leak defect for the latter; keep the store. |
| `IntentFenced (ESTALE)` (writable start) | Startup reached a B5 landing collision while its authority ownership/commit is fenced. | Preserve the store. Use explicit recovery to obtain the full-path conflict event; startup does not resolve the collision. |

The residual evidence refusals below are also part of the start/recovery closure.
They all keep the store and exit 1:

| refusal identifier | meaning and remedy |
|---|---|
| `RecoveryResidualCaptureMissing`, `RecoveryResidualCaptureChanged`, `RecoveryResidualCaptureUnknown`, `RecoveryResidualCaptureSignature`, `RecoveryResidualExecChanged`, `RecoveryResidualLandingChanged`, `RecoveryResidualSourceMissing`, `RecoveryResidualSourceChanged`, `RecoveryResidualClosure` | The sealed capture, landing or source is absent, changed, unauthenticated or cannot reconstruct the required namespace. Restore the exact authenticated evidence; do not edit the journal or staging. |
| `RecoveryResidualInventoryCheck`, `RecoveryResidualInventoryCount` | The complete collision inventory does not match its authenticated check or count. Preserve all files and investigate the inventory/evidence pair. |
| `RecoveryResidualPayloadHeader`, `RecoveryResidualPayloadLength` | A staging file's header or physical length does not match its recorded payload. Restore the matching staging file; never trim or substitute it. |
| `RecoveryResidualUnavailable` | Required local or remote residual content is unavailable. Restore storage/service and retry the same store. |
| `RecoveryResidualWorkspace` | Bounded residual validation lacks workspace. Free space outside retained recovery files; do not remove retained files. |
| `RecoveryResidualReadOnly` | A read-only preflight path was asked to mutate or fetch through a forbidden route. Preserve the store and report the defect. |
| `RecoveryResidualValidatedAwaitingExecution` | A previously recorded terminal disposition validated, but this release has no executor for it. Preserve the sealed store for a later supported executor. |
| `RecoveryResidualUnrepresentable` | The residual is outside the supported file-payload shape. Preserve every byte; there is no automatic disposition in this release. |

The shared writable-start finisher can also surface any identifier in the
source-checked sync-engine catalogue. These are exit 1 at startup. The specific
rows above take precedence; the following groups complete that catalogue:

| identifiers | operator-facing meaning and remedy |
|---|---|
| `IntentAcquire`, `IntentAttemptsExhausted`, `IntentBackendDisagreement`, `IntentBound`, `IntentCapExhausted`, `IntentCapOverflow`, `IntentCaptureCompletionStale`, `IntentCaptureProvenanceUnavailable`, `IntentCaptureRecoveryBinding`, `IntentCaptureRecoveryFailed`, `IntentCaptureRegistrationRefused`, `IntentCarrierBinding`, `IntentCarrierCap`, `IntentCarrierChanged`, `IntentClockInvalid`, `IntentCompletionBinding`, `IntentCompletionOwner`, `IntentControlChanged`, `IntentCoveringRootUnknown`, `IntentCursorChanged`, `IntentDrainPending`, `IntentExpiredRegisterUnresolved`, `IntentFenceReceipt`, `IntentForeignControl`, `IntentGrant`, `IntentLandedReplayInvalid`, `IntentNotImplemented`, `IntentOverQuota`, `IntentOwnershipRequest`, `IntentPendingReconciliation`, `IntentPendingSignature`, `IntentPersistencePoisoned`, `IntentPipelineFull`, `IntentPreparedSignature`, `IntentPreparedWriter`, `IntentReceipt`, `IntentRegister`, `IntentRelease`, `IntentReleaseGenerationZero`, `IntentReplacementReserve`, `IntentReplayPending`, `IntentRequestNotRetained`, `IntentRequestRetired`, `IntentRetryDeadline`, `IntentRetryNotEligible`, `IntentRevisionExhausted`, `IntentSnapshotMissing`, `IntentStagingChanged`, `IntentStartupAttemptsExhausted`, `IntentSyncPayloadBinding`, `IntentTerminalRefusal`, `IntentTokenDisplaced`, `IntentUnknownVolume`, `IntentUnmergedChanged`, `IntentUnmergedUnclassified`, `IntentVerdictMismatch`, `OverlayCapacityExhausted` | The authority carrier, a retained request, capture, receipt, grant or its capacity/retry bound prevented safe startup. Preserve the store. Restore service for retry/deadline failures, correct quota/capacity for quota or cap failures, and otherwise inspect or restore the exact retained authority evidence before retrying. A cursor/token displacement requires a fresh readback, not an automatic takeover. |
| `SyncRecoveryRequired` | The saved ownership state or an unfinished file sync does not let the retained work resume yet. No saved work is removed. Keep the store and run the same command once more: the first attempt can already have saved the step that was missing. If it refuses again, preserve the store and report a defect. |
| `SyncBaseBinding`, `SyncBaseOverflow`, `SyncBasePoisoned`, `SyncCallerBinding`, `SyncCallerNotRetained`, `SyncCancelled`, `SyncCommitAlreadyRetained`, `SyncCommitBinmap`, `SyncCommitBootstrap`, `SyncCommitCandidateBinding`, `SyncCommitCapture`, `SyncCommitCheckpoint`, `SyncCommitConstructionPending`, `SyncCommitContainment`, `SyncCommitContext`, `SyncCommitDrainPending`, `SyncCommitInFlight`, `SyncCommitInitialRecord`, `SyncCommitLandingIdentity`, `SyncCommitLaneRequired`, `SyncCommitNamespace`, `SyncCommitReadback`, `SyncCommitRebaseManifest`, `SyncCommitRebaseUnavailable`, `SyncCommitRecord`, `SyncCommitRefresh`, `SyncCommitScope`, `SyncCommitSignature`, `SyncCompletionBinding`, `SyncContentDeadlineRequired`, `SyncDeadlineOverflow`, `SyncDirectoryTarget`, `SyncEngineAlreadyAttached`, `SyncFaultSupervisorLost`, `SyncFileIndex`, `SyncGraphOverflow`, `SyncInjectedFault`, `SyncLeaseExhausted`, `SyncLeaseMissing`, `SyncLocalTransactionLost`, `SyncMaterializationLost`, `SyncMediatorPoisoned`, `SyncOwnerBinding`, `SyncPreparedBase`, `SyncPreparedRoot`, `SyncProjectedBinding`, `SyncRange`, `SyncRechunkContent`, `SyncSelectionUnrepresentable`, `SyncStatePoisoned`, `SyncSupervisorLost`, `SyncWaiterConsumed` | The retained sync lane, authenticated graph, base, candidate, local transaction or supervisor could not be resumed safely. Preserve journal, staging and retained submission. Restore authenticated reads for unavailable/readback failures; otherwise inspect the named evidence or report an injected/internal/supervisor defect. Do not delete the lane or fabricate a completion. |
| `ViewAdapterLost`, `ViewHeadRefused`, `ViewHookBound`, `ViewHookUnbound`, `ViewPending`, `ViewRootEquivocation`, `ViewRootMismatch`, `ViewRootNotAccepted`, `ViewRootUnavailable`, `ViewRootUnpublished`, `ViewTimeUnrepresentable`, `ViewUnattendedUnsupported`, `ViewUnservable` | The temporary authenticated view required to finish the store was unavailable, inconsistent or could not be installed unattended. Restore service for `Unavailable`/`Pending`; investigate publisher trust, root history and local evidence for mismatch, equivocation or refusal; report adapter/hook defects. Keep the store. |
| `WritableRefusalReportsPending`, `RefusalReportBoundaryBinding`, `RefusalReportsFull` | Keep the store. Use the printed recovery command with writable standard error for undelivered reports. If cleanup is still needed before a refusal can be reported, or if the saved refusal cannot be matched to the changes it describes, keep the files for inspection. A reporting retry alone cannot repair missing or mismatched files. |
| `Store binding` | The opened store does not match the store bound to the finishing engine. Preserve both paths and retry only with the exact original store. |

The catalogue also contains the following exact local-evidence refusal strings.
Each exits 1 at startup. They mean the named journal, staging, namespace,
capture, projection or retained-evidence invariant failed. Preserve the whole
store, do not edit or delete the named evidence, and restore the exact matching
files if a known-good copy exists; otherwise report the identifier for repair.

| refusal identifiers |
|---|
| `base read missing`, `base read type`, `base root/sequence mismatch`, `bind base content`, `bind name missing`, `bind type or stage conflict`, `boundary capture context`, `boundary cursor mapping`, `capture buffer range`, `capture context`, `capture dirty version`, `capture exhaustion`, `capture extent mismatch`, `capture extent overflow`, `capture extent range`, `capture file index`, `capture partition`, `capture range context`, `capture stage`, `capture verified range`, `capture version changed`, `capture version missing`, `capture was not flushed`, `carried journal header`, `carried journal scan`, `checkpoint mark missing`, `checkpoint stage missing`, `clean file content`, `clean file identity`, `clean selection`, `close stage`, `close without handle`, `commit graph overflow`, `commit prefix binding`, `commit prefix replay`, `commit prefix scan`, `commit stage missing`, `complete tree payload`, `complete tree selection` |
| `completion boundary`, `copy-up content missing`, `copy-up missing`, `create destination exists`, `cut operation across owed commit`, `cut operation beside unmatched mark`, `damaged mark evidence`, `data encode`, `data value rule`, `delete name missing`, `delete type/stage/nonempty refused`, `detached stage has no handle`, `dirty interval overflow`, `duplicate base entry`, `duplicate unmerged payload`, `durable landing/refresh required`, `durable projection identity/boundary`, `empty path`, `engine graph underflow`, `entry vanished`, `equal mark conflict`, `extent overflow`, `extent size`, `final journal missing`, `final source changed`, `foreign scope`, `foreign staging name`, `foreign unmerged name`, `foreign volume entry`, `foreign volume`, `fragment length`, `fragment supersession`, `graph effect encoding`, `graph extent encoding`, `handle exhaustion`, `immutable object size bound`, `incarnation exhaustion`, `initial journal header`, `initial journal scan`, `initial journal writer`, `inode exhausted` |
| `inode exhaustion`, `invalid base entry`, `journal fenced`, `journal input budget`, `journal input changed or exceeded budget`, `journal missing beside staging`, `journal missing beside unmerged`, `journal missing`, `journal value rule`, `journal version`, `landing boundary missing`, `landing refers to absorbed boundary`, `landing scan`, `live extent bounds`, `live extent mismatch`, `live repair anchor`, `live repair bounds`, `mark above ceiling`, `mark block`, `mark encode`, `mark generation conflict`, `missing unanchored staging`, `move cycle or identity`, `move entry missing`, `move prefix`, `move source missing`, `name missing`, `named stage missing`, `namespace count overflow`, `namespace record kind`, `normalization header`, `normalization image`, `normalization scan`, `normalization writer`, `not extent`, `open stage`, `open unstaged/missing file`, `orphan capture has no prepared-root name`, `overlay root`, `parent is not a directory`, `partial write range` |
| `path bounds`, `platform buffer bound`, `projected prefix binding`, `projected prefix scan`, `projected residual unsupported`, `projected selection unnamed`, `projection base missing`, `projection empty path`, `projection file lacks durable payload`, `projection parent count`, `projection parent identity`, `projection parent missing`, `projection source identity`, `provenance empty path`, `provenance identity mapping`, `provenance journal scan`, `provenance parent missing`, `provenance replay namespace`, `provenance source missing`, `read offset`, `read requires staged routing`, `rebind empty path`, `rebind parent`, `receipt ceiling`, `receipt writer/ceiling`, `record encode`, `recovery commit scan`, `refetched extent mismatch`, `rejection attempt evidence`, `rejection boundary binding`, `rejection boundary missing`, `rejection fenced`, `rejection final scan`, `rejection header`, `rejection scan`, `rejection source`, `rejection torn source`, `rejection writer`, `repair header`, `repair range` |
| `repair stage`, `repaired journal changed`, `repaired journal rescan`, `replace destination missing`, `replace destination refused`, `replacement completion scan`, `replacement cursor map`, `replacement encode`, `replacement fenced source`, `replacement final counters`, `replacement final rescan`, `replacement final writer`, `replacement header`, `replacement pending prefix boundary`, `replacement prefix scan`, `replacement prefix value`, `replacement retained scan`, `replacement source scan`, `replacement source`, `replacement temporary already exists`, `replacement temporary missing`, `replacement torn source`, `replacement unexpected control`, `replacement value rule`, `replacement writer`, `replay ceiling`, `replay would discard held stage`, `residual reconciliation changed`, `residual scan`, `retained orphan has no landed Location`, `retirement header`, `retirement mark range`, `retirement stage`, `retirement still held`, `scope`, `second scope for volume`, `selected consent missing`, `selected ownership`, `selected receipt`, `selected writer binding` |
| `setattr name missing`, `setattr type refused`, `short capture extent`, `short capture read`, `shrink identity`, `short live extent beyond anchor`, `short live extent without anchor`, `short staged read`, `stage encode`, `stage header`, `stage id`, `stage identity binding`, `stage missing`, `stage name missing`, `stage selection`, `stage vanished`, `staging binding`, `staging header encode`, `staging header`, `stale replacement plan`, `sync boundary context`, `sync boundary was not flushed`, `sync directory identity`, `sync file identity`, `sync graph missing`, `sync graph underflow`, `sync projection admission`, `sync stage missing`, `synced mark beyond journal`, `through cursor mapping`, `truncate fold`, `truncate size`, `undone journal scan`, `unmerged capacity`, `unmerged current disposition evidence`, `unmerged custody deadline`, `unmerged custody`, `unmerged installed binding`, `unmerged installed stage id`, `unmerged inventory binding`, `unmerged listing binding`, `unmerged listing missing` |
| `unmerged listing`, `unmerged pair pending retirement`, `unmerged payload binding`, `unmerged payload check`, `unmerged payload header`, `unmerged payload length`, `unmerged payload missing`, `unmerged temporary mismatch`, `unmerged temporary missing final`, `unmerged unresolved disposition`, `unnamed synced staging evidence`, `unprovable short staging header`, `verified source range length`, `write bounds`, `write extent bound`, `writer ceiling or identity`, `writer ceiling rollback/exhaustion`, `writer changed`, `writer decode`, `writer encode`, `writer entropy unavailable`, `writer length changed or exceeded bound`, `writer missing beside evidence`, `writer missing`, `writer volume`, `writer volume/identity`, `zero bound` |

When `path bounds` gives a count and a limit, any saved local changes stay in
the store, so keep it. Use another store to publish a version within the
[folder nesting limits](operating-a-mount.md#folder-nesting-limits), then run the
retry command printed by the refused start or recovery on the kept store.

## Publishing from a store with an unfinished recovery

`gran publish` with `--credential-context` refuses to begin a publication, with
or without `--new`, while a mount or a recovery in the same store is unfinished
for the same volume, endpoint and credential context. A saved publication can
still resume. Stop any mount using the store and run the `gran recover` command
if the refusal prints one. A first mount killed before retaining its first
Register request needs no recovery before publishing. If recovery fails,
follow its message and this guide. When it is safe to publish, publish again with
`--expect-root` or `--replace`. That
replaces the newest version, which can then hold changes that are not in your
source, so bring your source up to date first. If publishing is still refused,
keep this store and use a fresh one only if you can go on without the unfinished
changes. The
[publication guide](client-publication-configuration.md#publishing-from-a-store-that-was-mounted)
lists the messages.

### Inspecting a registration before consent

Run the `gran recover` command from the publication refusal first. In the original
store it can continue a takeover whose consent was already saved, before any
report of a proposed takeover. Starting another takeover of a lost writer after
an expiry or refusal requires fresh consent. Another instance of the writer can
have registered other content.
If recovery finds a proposed takeover that needs consent, it reports the epoch,
generation, root and parent sequence. If recovery still needs consent and the
original store could not report the registration, for example after
`IntentSelectedWriterMissing`, run the same command without consent using a
store path that does not exist. That invocation reports the registration if
readback finds it and leaves the path untouched.

If this is the registration you want to recover, add `--acknowledge-takeover`
to the printed command for the original store, followed by the same writer ID
that the command already contains after `--writer`. The original store holds
the unfinished work.

An expired takeover stays unfinished in the store until `gran recover` or a mount
has run. Time alone does not let `gran publish` begin.
If the writer was recovered elsewhere, the original store can still refuse
publication after `gran recover` exits 0 without a completion line. Use a fresh store if
the original store still refuses and you can go on without its unfinished changes.

### After an older client

An older client did not refuse. If it published in such a store:

- The next `gran recover` could publish the recovered change again, over the newer
  version. The store does not show this. Compare the newest version before and
  after `gran recover`. If your publication was replaced, bring your source up to
  date and publish it again with `gran publish` and `--expect-root` naming
  the version you incorporated. The replaced version stays
  readable with `--seq`.
- `gran recover` can refuse with `RecoveryLandedEvidenceMissing`, because the record
  of the mount's own commit was replaced. Copy the whole store before you retire
  its overlay.

## Retiring a refused overlay

Same-store `gran recover` replays the same journal and can hit the same
refusal. Stop users of the store and volume, and preserve the original store.
On a fresh store, inspect the selection without consent by running
`gran recover "$FRESH" "$VOLUME" --writer "$W"` with the original signing and
authority options. Retry with `--acknowledge-takeover "$W"` for the intended
row and verify the recovered head. Keep the original store for extraction,
discard and reconciliation. Discard alone publishes nothing.

Complete any wanted extraction before retiring the overlay. On the actual
store to retire, run `gran overlay discard --plan --store-dir "$STORE"
--scope "$S" --volume "$V"`, then use the printed S, V, W and I for
`gran overlay discard` with `--writer "$W" --journal-incarnation "$I"
--acknowledge-unsynced-loss --acknowledge-may-land`. Retry a durability or
output failure with the same tuple. Keep the complete store, including
`publications/`. If discard refuses `OverlayDiscardRefusalReportsPending`, run
`gran recover` with this store and a standard error that can be written, and check
its result. Recovery can change the overlay, so then run the `--plan` command
again and use the new tuple. Discard refuses a
healthy, unclaimed overlay. Pending and
archived overlays remain fenced and can be retried with the same tuple.

Run `gran overlay reconcile` with the same tuple and the authority options
in the mount guide. Read a verified landing at its reported sequence
through a separate read cache.
[Mount guide](operating-a-mount.md#preserving-overlay-recovery-evidence)

Exit 0 with no rows settles the archive's late-publication risk.
If `OverlayArchiveUnresolved` is reported, keep the late-publication
acknowledgement in force, use an independently verified published sequence
for reads and rerun when missing authority evidence becomes available.
If writing or flushing the rows fails, reconcile refuses
`OverlayDiscardDurability`; retry with the same tuple.
For a local refusal, resolve the local evidence problem first.
`OverlayArchiveRemoteIntegrity` calls for administrator investigation before
writable continuation. Continue from a separate fresh store and cache, with
a new writer and its own grant, at the verified current head.
See [preserving overlay recovery evidence](operating-a-mount.md#preserving-overlay-recovery-evidence)
for the discard and reconciliation commands.

## Fenced store with no Live row

A store is fenced and the authority holds no row for its writer, for
example when:

- the store still owes local work, such as journal entries nobody
  published, while its row is Released (a row with no registered root),
  and the authority evicts that row after released-row retention;
- a Release reply was lost, the row was evicted, and the replayed Release
  was answered absent.

On a maintenance pass, the authority evicts a Released row once
max(grace, 24 hours) has passed since its last change. After that, writable
start refuses `IntentFenced (ESTALE)`, and both `gran recover` forms, with
and without `--acknowledge-takeover`, refuse `IntentSelectedWriterMissing`
on every later run. Each refusal keeps the journal and staging. The store
has no in-place way back: it may not acquire again while fenced, and no row
is left to take over.

This refusal prints no B5 inventory, so the B5 extraction below does not
apply. No command in this release maps this store's unpublished files to
their paths. If the local work matters, keep a complete copy of the store
(`cp -a -- "$STORE" "$OLD_STORE"`) before anything else; discard also keeps
every byte, in the archive.

To return the volume to writable service:

1. Stop every process using the volume and preserve the store.
2. Retire the overlay as [above](#retiring-a-refused-overlay): the plan
   reports `live` for this store, and the acknowledged discard archives it.
   Ordinary paths then refuse the store with `OverlayArchived`.
3. Reconcile with the same tuple. When the archived journal holds no
   commit boundary, as in both examples above, reconciliation settles the
   archive locally, without contacting the authority, if the preserved
   publication records show that nothing can still land: exit 0 with no
   rows. Any row or refusal is
   handled as [above](#retiring-a-refused-overlay).
4. Start writable service from a separate fresh store and cache with the
   fresh-store command in [B5](#b5-landed-residual-collision) step 4. It
   acquires a new writer at the verified current head. The old store's
   unpublished work is not in it.

## B5: landed residual collision

B5 means a commit has landed as root L, while a later local staging file names a
path whose content in L changed. Both `gran recover` and writable startup refuse
by default. Recovery reports `RecoveryConflict` and exit 1; startup reports
`IntentFenced (ESTALE)` and exit 1. Each refused attempt appends exactly one
landed-refresh journal record and advances retained generation barriers. The conflict refusal itself changes no staging bytes and publishes nothing.
Before the conflict check, replay can restore a cut file to a checkpoint that
does not depend on the landing. For example, if a file lost its name before a
whole-tree commit's cursor, replay restores its checkpoint and lists it as
`B5-stage` with the path `<detached>` when recovery reports a conflict. Repeated
unchanged conflicts only grow the bookkeeping.

Use this manual exit:

1. Stop all volume users. Choose an absent `$OLD_STORE` outside `$STORE` and
   preserve the complete store there before recovery:

   ```sh
   cp -a -- "$STORE" "$OLD_STORE"
   ```

   Keep `$STORE` as the untouched preservation copy; run recovery and extraction
   against the same `$OLD_STORE` working tree. Choose an absent `$STAGE_LIST`,
   capture only the inventory
   stdout, request paths, and confirm exit 1 plus `RecoveryConflict` on stderr:

   ```sh
   umask 077
   gran --log-paths full recover "$OLD_STORE" "$VOLUME" ... >"$STAGE_LIST"
   ```

   If stderr also reports `RecoveryConflictInventoryOutput`, recovery could
   not confirm complete inventory output. Treat the capture as incomplete and
   preserve the working store. Only use an inventory that passes the checks
   below after a run without this output refusal.

2. The list starts with `B5-scope`; its value is `$SCOPE_DIGEST`. A
   default-redacted list still extracts every whole payload but uses `<file>`
   instead of named paths; a `B5-cut` row then does not tell you which file to
   read. Choose an absent `$RECOVERY_DIR`, then run this complete fenced block:

   ```sh
   (
     umask 077
     mkdir -- "$RECOVERY_DIR" || exit 1
     ROWS=0 CUTS=0 SCOPES=0 TRAILERS=0 SCOPE_DIGEST= TRAILER_COUNT= CUT_COUNT=
     TAB=$(printf '\t')
     while IFS=$TAB read -r TAG VALUE STAGE_ID SIZE EXTRA; do
       case "$TAG" in
         B5-scope) [ "$ROWS:$SCOPES:$TRAILERS" = 0:0:0 ] && [ -n "$VALUE" ] &&
           [ -z "$STAGE_ID$SIZE$EXTRA" ] && [ "${#VALUE}" -eq 64 ] || exit 1
           case "$VALUE" in *[!0-9a-f]*) exit 1 ;; esac
           SCOPES=1; SCOPE_DIGEST=$VALUE ;;
         B5-cut) [ "$SCOPES:$TRAILERS:$CUT_COUNT" = 1:0: ] && [ -n "$VALUE" ] &&
           [ "${#STAGE_ID}" -eq 16 ] && [ -n "$SIZE" ] && [ -n "$EXTRA" ] || exit 1
           case "$STAGE_ID" in *[!0-9a-f]*) exit 1 ;; esac
           case "$SIZE$EXTRA" in *[!0-9]*) exit 1 ;; esac
           CUTS=$((CUTS + 1)) ;;
         B5-stage) [ "$SCOPES:$TRAILERS:$CUT_COUNT" = 1:0: ] && [ -n "$VALUE" ] &&
           [ "${#STAGE_ID}" -eq 16 ] && [ -n "$SIZE" ] && [ -z "$EXTRA" ] || exit 1
           case "$STAGE_ID" in *[!0-9a-f]*) exit 1 ;; esac
           case "$SIZE" in *[!0-9]*) exit 1 ;; esac
           ROWS=$((ROWS + 1)) ;;
         B5-cuts) [ "$SCOPES:$TRAILERS:$CUT_COUNT" = 1:0: ] && [ -n "$VALUE" ] &&
           [ -z "$STAGE_ID$SIZE$EXTRA" ] || exit 1
           case "$VALUE" in *[!0-9]*) exit 1 ;; esac
           CUT_COUNT=$VALUE ;;
         B5-stages) [ "$SCOPES:$TRAILERS" = 1:0 ] && [ -n "$VALUE" ] &&
           [ -z "$STAGE_ID$SIZE$EXTRA" ] || exit 1
           case "$VALUE" in *[!0-9]*) exit 1 ;; esac
           TRAILERS=1; TRAILER_COUNT=$VALUE ;;
         *) exit 1 ;;
       esac
     done <"$STAGE_LIST"
     [ "$SCOPES:$TRAILERS" = 1:1 ] && [ "$ROWS" -eq "$TRAILER_COUNT" ] &&
       [ "$CUTS" -eq "${CUT_COUNT:-0}" ] || exit 1
     IDS=$(while IFS=$TAB read -r TAG VALUE STAGE_ID SIZE EXTRA; do
       [ -z "$STAGE_ID" ] || echo "$STAGE_ID"
     done <"$STAGE_LIST" | sort -u | wc -l)
     [ "$IDS" -eq "$((ROWS + CUTS))" ] || exit 1
     COPIED=0
     while IFS=$TAB read -r TAG VALUE STAGE_ID SIZE EXTRA; do
       [ "$TAG" = B5-stage ] || continue
       OUT="$RECOVERY_DIR/$STAGE_ID"
       dd if="$OLD_STORE/overlay/$SCOPE_DIGEST/$VOLUME/staging/$STAGE_ID" \
         of="$OUT" bs=160 skip=1 || exit 1
       [ "$(wc -c <"$OUT")" -eq "$SIZE" ] || exit 1
       COPIED=$((COPIED + 1))
     done <"$STAGE_LIST"
     [ "$COPIED" -eq "$ROWS" ] || exit 1
   )
   ```

3. A missing newline, row or final trailer, a repeated stage identifier, or a file
   that was not copied refuses. The first 160 bytes are the
   common staging header; each output thereafter is exactly the local file bytes.
   Keep the TSV as the path/id map. This is deliberately a superset: some
   recovered files may equal published content. Only after every row and count
   passes, use the existing fresh-store exit; never reuse `$OLD_STORE`.

   A `B5-cut` row names a file whose last write or truncate is only partly
   recorded, so its staged bytes may be a mix. The script checks the row and
   copies nothing. The fields are the path, the staging identifier, the lost
   bytes and a published version. The path names the captured file in the
   verified landing. For `<detached>`, recovery found no match for the captured
   file in that version. With full paths, recovery prints a `gran cat` command on
   stderr when the path and endpoint can be printed as shell words and recovery
   has the verified landed root and a trusted publisher key that signed it.
   The command includes both. Do not take the file from the
   head or by its present name: both can be another file. All later writes to
   the file are lost. The lost bytes can include unchanged parts of an earlier
   write. `B5-cuts` counts these rows and is absent without them. An older copy
   of this script stops with exit 1 at a `B5-cut` row and leaves the files it
   copied before it: remove that output and use the script above.

4. If writable service may proceed without the old unpublished changes, choose
   absent, separate `$FRESH_STORE` and `$FRESH_CACHE` paths and run:

   ```sh
   gran mount "$VOLUME" "$MOUNTPOINT" --writable \
     --endpoint "$ENDPOINT" --pin "$TLS_PIN" --root-key "$PUBLISHER_KEY" \
     --key-seed "$KEY_SEED" --store-dir "$FRESH_STORE" \
     --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" \
     --credential-context "$CREDENTIAL_CONTEXT" \
     --cache-dir "$FRESH_CACHE"
   ```

   This acquires a fresh writer; it does not take over the old row. Retry a
   cursor race with the same fresh store. If admission or row quota still
   refuses, preserve the old store and use authenticated `gran cat` reads until
   the condition clears. Published data is available in the fresh mount, but
   the preserved local residual is not.

## Archived-store exit

For `RecoveryArchivedLanded` or `RecoveryArchivedUnresolved`, stop all processes
using the volume and preserve `$OLD_STORE` unchanged. Read a known published
file into a separate cache:

```sh
gran cat "$VOLUME" "$PUBLISHED_PATH" --seq "$PUBLISHED_SEQ" \
  --root-key "$PUBLISHER_KEY" --endpoint "$ENDPOINT" --pin "$TLS_PIN" \
  --cache-dir "$READ_CACHE"
```

Use the event's sequence for `RecoveryArchivedLanded`. For
`RecoveryArchivedUnresolved`, use an independently known and verified published
sequence. If writable service can proceed without the old residual, use the
fresh-store command above. Never reuse `$OLD_STORE`, `$FRESH_STORE`,
`$FRESH_CACHE` or `$READ_CACHE` for one another.
