<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Client publication configuration

`gran publish` uses authority publication for served volumes on pinned server
routes. The default `--publish-mode auto` runs the recovery coordinator.
To publish to a server run without an authority, pass `--publish-mode legacy-server`
on the client and set `GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true` on the server.
In authority mode, the server refuses to start if the variable is set.
An unserved fallback identifies its route and
exact checked status evidence on stderr and its success record.
In `auto`, fallback requires both preflight and coordinator bootstrap to answer
`404 unknown-volume` on a fresh publication before any POST. An observed
preflight followed by bootstrap `unknown-volume` refuses without a root PUT.

| Option | Checked value and precedence |
|---|---|
| `--client-cert FILE` | Nonempty native filesystem path; every occurrence is checked; last wins. |
| `--client-key FILE` | Nonempty native filesystem path; every occurrence is checked; last wins. |
| `--credential-context NAME` | Exact UTF-8 ASCII `[A-Za-z0-9._-]{1,255}`; every occurrence is checked; last wins. |
| `--publisher-key KEY` | Exactly `ed25519:` followed by 64 lowercase hex digits; nonzero; each occurrence adds a key to the explicit set. |
| `--expect-root ID` | `none`, or a root id as `blake3:` followed by 64 lowercase hex digits. The version your source was made from. |
| `--replace` | No value. Replace the newest version, whatever it holds. |

`--expect-root` and `--replace` say which version a new publication may replace;
see [Publishing to a volume that has a version](#publishing-to-a-volume-that-has-a-version).
They work on every route. Giving both, repeating `--expect-root` with different
values, or giving either option with `--abandon` is a usage error (exit 2).

New options refuse missing and flag-shaped values. Existing options retain their
value-consumption rules. Unknown publish options use a fixed diagnostic without
rendering the option or its value. Credentials, context and publisher trust come
only from explicit flags. There is no credential discovery or configuration-file
layer. Repeated `--pin` values accumulate and replace the entire `GRANARY_TLS_PINS`
fallback. An absent pin option permits that fallback; an empty or blank fallback
refuses. The transport verifier's eight-input-entry cap applies before deduplication.

Certificate and key must be supplied together. The first four options in the table
are server-only and refuse `--direct-s3`. Context without a pair and a pair without context are valid
configuration. Missing/invalid new values, half pairs, and static direct-S3 conflicts
are usage refusals (exit 2). Publisher trust omitting the loaded signing public key,
endpoint userinfo, and publisher keys on a selected direct seam are local configuration
refusals (exit 1). Credential file, custody, size, PEM and correspondence failures are
also local refusals (exit 1).

The certificate file is public. The key is loaded once through a custody-checked
regular-file descriptor: effective-UID ownership, restrictive permissions, exactly
one link, and no granting macOS ACL. Identity is captured from that descriptor
before reading its bounded PEM content. A failed configured load never becomes an
anonymous client. Diagnostics use fixed certificate-file, key-file/custody,
certificate-content, key-content, and key/certificate-mismatch messages; neither
Display, Debug nor source chains render PEM labels, provider text or private bytes.

A credential-aware server route constructs one `HttpStore` with the checked
credential installed before its pool is created. Construction sends no request and
reads no bucket credentials. Callers use that same store for status, probes, reads,
uploads, authority requests and hint writes. Reloading a credential constructs a
fresh store and pool. Direct-S3 refuses a supplied client credential before builder
or environment access; the server route refuses a bucket.

Publisher signing trust is separate from TLS server pins, client certificates and
enrollment digests. Its default is the current signing key alone. Explicit keys
replace that default and must contain the exact signing public key; construction
never appends it implicitly. Overlapping old/new publisher keys and duplicates are
supported. Explicit publisher trust requires authority publication, including when
it contains only the current signer. Direct-S3 and selected direct server seams
cannot consume it. The loaded TLS key is never the root signer.

A checked status answer other than `unknown-target` identifies an authority-configured
server, including `unknown-volume`, `no-log`, service failures and `internal`.
Transport, TLS and malformed-peer failures supply no classification. Authority write
admission must require the pair for every such server write, and context for authority
publication; these status-dependent refusals are local configuration errors (exit 1).
The classification alone grants no write or fallback permission.

Context is an operator declaration of principal continuity, never a transmitted
principal or a verified enrollment claim. Reusing a context with a credential enrolled
to another principal resumes bookkeeping under that declaration; the authority's
authorization fails closed. Names are never inferred from a credential, trimmed or
case-folded. Scope keeps the exact validated endpoint bytes (1–8192 bytes), exact
context bytes, and a nonempty validated pin set sorted by raw bytes and deduplicated.
Endpoint spelling or context changes select a different directory digest. Pin changes
preserve that digest but still refuse full-scope loading; there is no automatic
migration or pin update. Configure pin overlap before retaining a publication.

Protected harvest takes the signing-seed identity and the TLS-key identity. Every
matching opened file, including a nested hard link created after loading, refuses the
whole harvest before reading its grains or making publication writes. Descriptor closure and
path replacement do not change the captured identity. Ordinary and singular harvest,
prepare and publish APIs remain compatibility wrappers.
The TLS-key path must also be outside the store and cache roots, whose `txn/`
sweeps would otherwise unlink it. These checks apply to retained recovery too.

Endpoint guards apply to all client consumers, including `gran cat` and `gran mount`:
userinfo in the authority is forbidden, even empty userinfo; `@` in the path remains
valid. Malformed endpoints and userinfo errors do not render rejected URL bytes.
Direct-S3 applies the same userinfo guard while retaining HTTP/HTTPS support.


Before fresh harvest, the source and configured TLS key parent are resolved
separately. A source containing that parent, including through symlink aliases,
refuses. Resolution errors refuse. This check repeats at the harvest boundary;
it protects a replacement key renamed to the configured pathname. Resume and
abandonment do not inspect the source.

The source must not change while `gran publish` reads it. After the read, a second
walk compares the names and metadata of the whole tree with what was read. A
difference stops the publication before anything is uploaded; run the same command
again when no program writes there. If other programs always write to the folder,
publish a snapshot of it. A change that leaves the same metadata is not noticed,
such as a write of the same length within one clock tick of the file system.

## Signing seed for publication

The publisher needs read and search permission on the directory containing
`--key-seed` so it can sync the seed and its directory before signing.
Publishing refuses a missing seed on resume, on `--recover` or on `--new`
after a retained completion, and refuses to create a key on a file system
that cannot install it safely without replacing an existing file.
In the latter case, create the key on a local file system and copy the seed
to the chosen path with mode 0600, or choose another path.

### Versioned signing key files

These files are available to library callers. No `gran` command uses them yet.
The private file starts with `granaryfs-signing-key-v1` and a line feed.
In order, the remaining lines are `suite=<exact name>`, `algorithm=<exact
name>`, `seed=<64 lowercase hex digits>`, and, for `mldsa87-p384` only,
`p384-scalar=<96 lowercase hex digits>`. The scalar is big-endian.
The exact suite and algorithm pair is either `mldsa87` with `mldsa87` or
`mldsa87-p384` with `mldsa87-p384`. Both key components of a hybrid
key are generated independently.

The last line is `checksum=<64 lowercase hex digits>`, the SHA-256 of
every preceding byte including the final line feed before `checksum=`.
Every private line ends with a line feed and the file ends there. The
adjacent `.pub` file contains only the canonical signing key fingerprint
(`<algorithm>:<64 lowercase hex digits>`), without a line feed. The limits
are 320 bytes for the private file and 77 bytes for the public file.
The checksum detects file damage. A replacement pair with a valid checksum
and a matching fingerprint passes local validation. To establish trust,
compare the loaded fingerprint with an independently trusted expected
fingerprint.

Creation installs and syncs the private file first, with mode 0600
or stricter under the umask. If the process is killed during private staging
before installation, a `.gran-*.tmp` file (or `_gran-*.tmp` for a name
starting with a dot) can remain with that private mode and contain key
material. After private installation, creation installs and syncs the
public file with mode 0666 less the umask. An umask of 000 allows writes
by any local user who can reach the file. An umask of 002 allows writes
by its group. Such a write can make loading refuse the pair.
An occupied path refuses creation.
Loading checks private-file custody and requires a public
fingerprint that matches the key derived from the private file. A missing
public file leaves the pair unusable. Keep both files together and keep
any incomplete pair for inspection. Use another path for fresh creation.
If both files were installed under an umask that stripped owner read
permission, restore mode 0600 on the private file and 0644 on the public
file before loading again.

## Using publisher keys during rotation

On the authority route, `gran publish` and `gran recover` trust only the
current signing key when you omit `--publisher-key`. If you supply the flag,
they trust the keys you list, which must include the current signing public
key. See [`PublisherTrust::build`](../crates/granary-client/src/publication_config.rs).
`gran overlay reconcile` requires at least one `--publisher-key` and trusts
the listed keys. See [`reconcile::parse`](../crates/granary-cli/src/overlay_discard/reconcile.rs)
and [`PublisherTrust::read_keys`](../crates/granary-client/src/publication_config.rs).

For a first authority publication and a read of its file, use the same public key
as `--publisher-key` for publishing and `--root-key` for reading. Here
`$PUBLISHER_KEY` is the public key for `$KEY_SEED`.

```sh
gran publish "$STORE" "$SOURCE" "$VOLUME" --publish-mode authority \
  --endpoint "$ENDPOINT" --pin "$TLS_PIN" --credential-context "$CONTEXT" \
  --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" \
  --key-seed "$KEY_SEED" --publisher-key "$PUBLISHER_KEY"

gran cat "$VOLUME" "$FILE" --endpoint "$ENDPOINT" --pin "$TLS_PIN" \
  --root-key "$PUBLISHER_KEY"
```

To move a volume to a new key, keep this order:

1. Trust the old and the new key on the server and restart it.
2. Stop the publishers and unmount the writable mounts. Settle work that is still
   open under the old key. Keep them all stopped until step 5 is done.
3. Publish the newest tree with the new signing seed.
4. Check that the new key signed the newest version.
5. Remove the old key from the server and restart it. If the server warns about a
   root without a trusted signature, see
   [removing a publisher key](operating-the-authority-lifecycle.md#removing-a-publisher-key).
6. Give readers the new `--root-key` and a new cache directory. Writable mounts
   also need the new seed and a new store directory. Publishers need the new seed.
   If they list keys with `--publisher-key`, the list must contain the new key. If
   they use a cache, it needs a new directory.

A saved whole-tree publication lands only on the version it was started on. If a
writable mount published meanwhile, step 2 cannot finish it, and you give it up;
see [When another version arrives first](#when-another-version-arrives-first).
After removing the old key from the client trust set, use `-` or `--recover`
to report a saved publication when a chain from a trusted newest root
authenticates its stored root. An ordinary folder invocation that repeats a
publication with a receipt still needs a trusted signature on the saved root.
Use `--expect-root` with the verified newest version to publish from that
version, or `--replace` if your source is the complete replacement.

Step 3 lists both public keys, so that the client can verify the old version.
If the client reports an unknown publisher during this step, check that
`$PUBLISHER_KEY` is the verified public key already used for the old version
and that both `--publisher-key` arguments are present.
`--new` publishes the tree with the new key even if the files are unchanged.
`$ROOT_ID` is the root ID of that version, which your source was made from:

```sh
gran publish "$STORE" "$SOURCE" "$VOLUME" --new --expect-root "$ROOT_ID" \
  --publish-mode authority \
  --endpoint "$ENDPOINT" --pin "$TLS_PIN" --credential-context "$CONTEXT" \
  --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" --key-seed "$NEW_KEY_SEED" \
  --publisher-key "$PUBLISHER_KEY" --publisher-key "$NEW_PUBLISHER_KEY"
```

For step 4, read a file of the newest version without `--seq` and without a
cache. This fails if the new key did not sign that version:

```sh
gran cat "$VOLUME" "$FILE" --endpoint "$ENDPOINT" --pin "$TLS_PIN" \
  --root-key "$NEW_PUBLISHER_KEY"
```

For a tree without a regular file, start a new read-only mount with the new key
instead.

For a read, supply the public key that signed the revision you want.
If you repeat `--root-key`, only the last key is used.

## Routing and retained selection

`--publish-mode auto|authority|legacy-server` defaults to `auto`. Explicit modes
conflict with `--direct-s3`. An observed authority status selects the coordinator
in auto/authority and refuses legacy-server. `unknown-volume` permits a server
seam in legacy-server; auto permits it only when both preflight and the
coordinator's bootstrap return that exact token on a fresh publication before
any publication POST. `unknown-target`
requires explicit legacy-server. `no-log` always refuses: initialise the log.
Other checked refusals stop, 503 is Pending, and internal or malformed responses
are BackendError. TLS, connection and deadline failures before submission are
local failures. Stop answers need no credential pair just to report the refusal.
A configured server seam requires the pair; authority publication also requires
context. Every direct seam refuses explicit publisher trust, even singleton self
trust. There is no fallback from retained recovery or a publication answer.

`gran publish` waits and retries when the authority limits bin or metadata
uploads, stopping at five minutes without upload progress or when the server
asks it to wait longer than the time left.

Selection happens under the original Store's exclusive lock before routing or
source work. Retained state requires the original store, exact endpoint spelling,
context and pins.

| Saved publication | What an ordinary authority invocation does |
| --- | --- |
| None | Starts a publication under the usual starting-version checks. |
| Unfinished | Continues the saved publication without reading the source. Repeat after it finishes if files changed. |
| Finished | Verifies the newest version and harvests the source. It repeats the saved result if the tree is unchanged. For changes from the same folder, the same command can publish again under the conditions below. |
| Abandoned | Requires `--new` while the archive is unsettled. After settlement it uses the usual starting-version checks. |

The tree comparison includes names, entry kinds, file contents, executable
status and link targets. A new publication uses the same harvest that was
compared. Use `--recover ID` or the source operand `-` to continue or report
only the saved publication, even when the folder is gone. Without a saved
publication, an ordinary invocation with `-` exits with 2. Direct routes also
check live state across all scopes and refuse every incomplete publication.

When an unchanged tree repeats a finished publication, the result identifies
the earlier publication by its original sequence and publication ID. An
explicit `--expect-root` can match the original starting version only if the
finished root has that parent and the original manifest. Otherwise the
expectation is checked against the verified newest version. With
`--json`, a successful publication or repeat reports `source_result` as
`"published"`, `"unchanged"`, or `"not-read"`. Reports without a source result
use null.

`--recover ID` must name the exact live publication; it authorizes another read
cycle after an interrupted probe, unresolved verification, or a loaded rebase.
An ordinary rerun can retry a store check that returned a transport failure
and restored the earlier phase. IDs are exactly 32 lowercase
hexadecimal digits, including the all-zero value. `--new`, `--recover` and
`--abandon` are mutually exclusive.

In an existing store, recovery of an archived or missing ID refuses with exit 4.
When no live publication matches the scope and an unsettled archive blocks selection,
the refusal explains how to start with `--new`. This also applies to an ordinary
invocation. An ordinary invocation can start a new publication when every
archive is settled. `--new` acknowledges that an archive that is not settled may still land
and that identical content can become another committed version.
With a publication scope, it refuses an incomplete live record of that scope, and
one of another scope unless that record can no longer land. It can replace Complete.
The explicit-new
journal adapter applies this acknowledgement to the coordinator's internal load
as well as initial selection; it does not relax custody or scope checks.

## Publishing from a store that was mounted

A writable mount and `gran recover` use the same store records as `gran publish`.
With `--credential-context`, `gran publish` begins a new publication, with or without
`--new`, only if the store holds no unfinished work of a mount or a recovery for the
same volume, endpoint and credential context. Otherwise it stops with exit 4.
It may have read status, and it has made no upload or publication POST. A finished
publication in the store stays as it is.
`--recover ID` and a rerun of a saved publication are not affected.

The check does not cover mount state of another endpoint or credential context, and it
is not made without `--credential-context`. Such a publication does not touch the
record that the unfinished work needs: a scope has its own record, and a publication
without a scope saves none. A later `gran recover` treats it like a publication from
another store once it is finished. While such a scoped publication is unfinished,
`gran recover` can refuse; finish it first.

| The message says | What to do |
|---|---|
| The store has unfinished work of a mount or recovery | Stop the mount. Run the `gran recover` command at the end of the message. It can continue a takeover whose consent was saved in this store. If it fails, first follow its message and the [recovery guide](operating-disk-loss-recovery.md). When it is safe to publish, use `--expect-root` or `--replace`. If publishing is still refused, keep this store. Use a fresh store only if you can go on without the unfinished changes. |
| A writer recovery was started in this store and not finished | Run the printed `gran recover` command to [inspect the registration before consenting](operating-disk-loss-recovery.md#inspecting-a-registration-before-consent). Then go on as in the row above. If the writer was recovered from another store meanwhile, `gran recover` can exit 0 without a completion line and this store can still refuse publication. Use a fresh store if publishing is still refused and you can go on without the unfinished changes. |
| `ownership` is missing, with a `gran recover` command | Run the command to inspect the registration. If a recovery was interrupted in this store, follow the instructions from `gran recover` to finish it and then publish as in the first row. If publishing is still refused or no recovery was interrupted here, keep this store and use a fresh one only if you can go on without the unfinished changes. |
| publication stopped while checking mount state | The message names the file or folder being checked and why the check failed. Keep this store. Use a fresh one only if you can go on without the unfinished changes. |
| The mount state was written with other TLS pins | If you recognise the recorded pins, stop any mount using the store and run the printed `gran recover` command. It uses those pins. After successful recovery, publish from this store with the recorded pins and `--expect-root` or `--replace`. If the server no longer accepts those pins, publish from a fresh store when it is safe to do so. If the store has no usable recorded pins, the message gives no recovery command because recovery from this store cannot proceed. If recovery cannot proceed or you do not recognise the pins, keep this store. Use a fresh one only if you can go on without the unfinished changes. |

A fresh store does not hold the unfinished changes of this one. If recovery or its
guide says to keep the volume read-only, that also applies to a fresh store.

Recovery can publish a version of its own. Bring your source up to date first
and use `--expect-root` to name the version you incorporated, or use `--replace`
when your source is the complete new content. That applies to a fresh store too.

A clean unmount leaves nothing unfinished. Exported files in the overlay's
`unmerged` folder that a recovery has settled do not stop a publication; damaged or
unsettled ones do. A first mount killed before retaining its first Register request
needs no recovery before publishing. A live registration or a retained Register
request without an answer can require recovery even if the mount wrote no files.
A mount journal that was cut exactly between two records can look clean, and
this check then does not notice it. It does not
notice a missing journal either, if nothing else in the store, such as a staging file,
shows unfinished work.

## Publishing to a volume that has a version

A publication replaces the whole tree of the volume. The new version contains
only the files in your source. To start a publication on a volume that already
has a version, say which version it may replace.

| Option | The publication starts when |
|---|---|
| none, or `--expect-root none` | the volume is empty |
| `--expect-root blake3:…` | the newest version has this root id |
| `--replace` | any verified starting version, including an empty volume |

Otherwise it stops with exit 4. A fresh publication checks this before harvesting.
With a finished authority record, it harvests to distinguish an unchanged retry
from a new publication. The message gives the sequence number and root id of the
newest version, or says that the volume has no version.

Use `--expect-root` when your source was made from an earlier version. Each
successful publication prints its root id: `id=` on the authority route, the
`root` line on the direct routes, and `completion.id` with `--json`. A build job
should save the root id of the version it started from, and give that id when it
publishes. It should not ask for the newest id just before it publishes, because
that id can belong to a version the build has never seen. Use `--replace` only if
the source is the complete new content, whatever the volume holds. To look at the
newest version without publishing, run
[`gran newest`](cli.md#showing-the-newest-version-of-a-volume).

```sh
gran publish "$STORE" "$SOURCE" "$VOLUME" --expect-root "$ROOT_ID" \
  --endpoint "$ENDPOINT" --pin "$TLS_PIN" --credential-context "$CONTEXT" \
  --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" --key-seed "$KEY_SEED"
```

On the authority route, you can edit files in place and repeat the same
`gran publish` command. The newest version must be the one `gran publish`
last made from this store. The store must be able to match the folder's
device, inode and creation time, and the signing key, server address, TLS pins
and credential context must match. Renaming the folder or changing its
permissions preserves these values. A file system with coarse creation times
can report the same three values for a folder recreated within one time step
if it reuses the inode. If creation time is unavailable, the record has no
folder evidence. This can happen on Linux kernels without `statx` or on file
systems that do not report birth time. Linux uses the same birth-time probe
for the static musl client. A changed tree without matching folder evidence
needs `--expect-root` or `--replace`. A saved publication with different TLS pins
is refused even with either option. Writable mounts and `gran recover` do not
save folder evidence.

Jobs with a fresh checkout or a shared source folder must use `--expect-root`
with the version the source was made from. Putting older files back into the
same folder preserves all three values. Use `--expect-root` to name the version
those files were made from.
Use `--new` with the usual replacement checks to publish an unchanged tree again.

An unfinished publication continues only on its saved starting version. If
`--expect-root` names another version, the command stops with exit 4.
Naming the original starting version can repeat a finished publication only
if the finished root has that parent and the original manifest. A saved-only
selection with `-` or `--recover` can only report the saved result. With an
unchanged folder, naming the newest version or using `--replace` repeats
the result when that publication is still newest and publishes a new version
when a later publication has landed. For a changed tree, an explicit
`--expect-root` must name the newest version, even when repeating the same
command would work without it.

The client enforces these options. Use a client that supports them on every publisher.

## When another version arrives first

`gran publish` replaces the whole tree of the volume. It reads the newest
version before it reads the source, and its tree never replaces any other
version. If another publisher lands a version meanwhile, your run leaves it in
place. A new log epoch without a new version does not stop a publication.

| When the other version is noticed | Exit | What to do |
|---|---|---|
| Before anything is saved | 4 | Update the source from the new version and run the printed command with `--expect-root`. |
| After the publication is saved, and no attempt can land any more | 4 | Follow the printed command to give it up, adding `--acknowledge-may-land` yourself. Then update the source and run the printed command with `--expect-root`. Add `--new` if `--abandon` reports that the publication may still land. |
| After the publication is saved, and an attempt may have landed | 5 | Check with `--recover ID`. It reports the landing if there was one. |
| In the answer to the last attempt of a run | 3 | Run the printed recovery command to check what landed. A plain rerun may exit with 5. The run itself exits with 5 instead if it cannot read what holds the place, and with 6 if what it reads does not match the answer. |

Every row gives the next commands with settings from your call. The commands
leave out consent flags. If an argument cannot be shown safely on one line,
the message identifies the input to supply.

When a refusal names another publisher's version, the command leaves
`--expect-root` open. Update your source from that version before supplying
its root ID. The command can fill in the expected root when the verified newest
version is this store's saved completion.

- The exit-3 message does not name the new version. In any of the saved
  publication cases, a plain rerun can exit with 5 before checking the newest
  version. The printed `--recover` command names it if recovery verifies that
  it overtook the saved publication.
- When the volume has no version any more, there is none to name.
- The direct routes save no publication record. If another writer takes the
  sequence during the final write, the call exits 4. It reads the newest version
  and names it if it can verify it. After updating your source, run the printed
  command with that version's `--expect-root`. If the read cannot verify the
  newest version, check the endpoint and signing key before trying again.

`--abandon` reads only the saved answers. It can therefore report that a refused
publication may still land, although `gran publish` saw another version in its
place. The next publication then needs `--new`.

Recovery can report an attempt that already landed, including from a saved
publication with several candidates.

## Recovery and local abandonment

Capacity-exhausted Unresolved and persistently open Pending both retain candidates.
Both `--recover` and `--abandon` require the existing store. Use the original
scope flags.

```sh
gran publish /absolute/store - vol --endpoint https://server --pin sha256/... \
  --key-seed /private/seed --client-cert /private/cert --client-key /private/key \
  --credential-context writer --recover 07070707070707070707070707070707

gran publish /absolute/store - vol --endpoint https://server --pin sha256/... \
  --credential-context writer --abandon 07070707070707070707070707070707 \
  --acknowledge-may-land
```

Abandonment requires endpoint, pins, context, volume, ID and the separate
`--acknowledge-may-land` flag. It loads no signer or credential files and creates
no runtime or transport. It rejects direct-S3, cache, wire-output and replacement options.
It accepts changed pins, reports their difference, and preserves all candidates
in the store-provided archive. Complete cannot be abandoned. Archive retries are
idempotent. Recovery stops locally; publication may still land. If the saved
answers prove that no attempt landed or can land, and no writable mount in this
store holds the publication, the archive is marked as settled and the report
says that the publication cannot land any more. A mount in the same store can
then start again even after the server has dropped its released writer.
Abandonment is not cancellation and does not unblock the volume: a wedged volume
remains unavailable to every publisher until out-of-band repair.

## Results, JSON and exit codes

These exit meanings apply to **gran publish alone**; other verbs keep their own
contracts (mount uses exit 3 for cache-close failure). Publish parse failures use
exit 2; operators relying on exit 1 for parse failures must update their scripts.

| Exit | Outcome |
|---|---|
| 0 | Landed, or successful local Abandoned action |
| 1 | Local configuration, custody, preparation, persistence or output failure |
| 2 | Usage error |
| 3 | Pending: bounded work stopped |
| 4 | Refused: named refusal, incompatible retained selection, unfinished mount or recovery work in the store, or a version the call cannot replace |
| 5 | Unresolved: explicit recovery, capacity, missing-content or direct uncertainty |
| 6 | BackendError: unusable peer response, a failed remote store call (on either route) or remote verification evidence |

Authority success prints `published <volume> seq=<seq> id=<root-id>
publication=<publication-id> route=authority evidence=<receipt|chain>
replaced=<root-id|none>`.
Direct success retains `published <volume> seq <seq> epoch <root-epoch>` and
summary lines; server-seam success appends `route=server-seam`. Then come the
lines `root <root-id>` and `replaced <root-id|none>`. `replaced` is the version
that this one replaced, or `none` for the first version of the volume.
The direct and server-seam summary lines include the ID of the sheaf (the
commit record), which links to the previous commit if there is one.

Non-landed results and advisories go to stderr, except that a successful
abandonment prints its `abandoned` line to stdout. Direct and server-seam success
print two advisories on both streams: `hint NOT updated`, when the hint write
failed, and `cache NOT updated`, when another process held the cache's lock.
“submission retained” requires known live record evidence.
Pending before a new publication is saved says “no submission started” and
recommends rerunning the invocation, without inventing an ID. Pending for a saved
publication prints its ID and recommends continuing or recovering it.
Persistence failure reports the known locator and uncertain durability.
Coordinator uncertainty is preserved; it is not inferred again from the latest
answer.

Standalone `--json` in option position emits one final newline-terminated object
on stdout for every route and for local/usage failures. A flag value spelled
`--json` does not enable JSON. No human prefix is printed on stdout. Output
failure exits 1, reports any known landing or archival on stderr, and cannot
promise an object on stdout. The `gran recover` command for unfinished mount state is
printed only in a report without `--json`; the `diagnostic` field explains the refusal.

Schema v1 always includes these fields; unavailable values are explicit nulls:

| Fields | Contract |
|---|---|
| `schema_version`, `action` | 1; `publish` or `abandon` |
| `route`, `volume`, `publication_id` | authority, server-seam, direct-s3, local or null; selected names/ID or null |
| `outcome`, `exit_code`, `uncertain`, `retention` | typed outcome; code above; unchanged publication uncertainty; none/live/archive/unknown |
| `routing_evidence`, `response` | checked `{status,token,kind}` or null; registered tokens only |
| `diagnostic`, `next_action` | sanitized diagnostic; `{action,publication_id}` remedy or null |
| `completion` | `{seq,id,manifest_root,root_epoch,evidence,receipt,replaced,signers}` or null. The authority receipt is a genuine `{epoch,position}` or null. `replaced` is the root id of the replaced version, `"none"` for a first version, or null. `signers` lists the key IDs of verified publisher keys. |
| `archive`, `pin_difference` | store-provided locator; `{retained,configured}` public pin bytes as hex or null |
| `cache`, `hint` | `{result,reason}` with written/skipped/failed/not-configured/not-attempted results |
| `metrics` | invocation response bytes; direct publication counters or null historical publication costs |

`routing_evidence` is the answer about the status of the volume. Without `--new`,
`gran publish` does not ask for it if the store has a saved publication of the volume
for the same server and credential context. This is also so for a finished one that the
call does not select. The Nix release tool relies on it to tell such a refusal from one
without a saved publication.

The authority receipt's epoch and position identify the log entry.
Root epoch, manifest and the replaced version are decoded from the actual
winning root and remain null if decoding fails. Exact root/answer bytes, private material and raw
provider diagnostics are never output.

## Completion and advisory repair

Only Landed Completion supplies authority output, root-cache bytes, anchor and
hint sequence. A historical winner can differ from the latest candidate. The
winner is checked under publisher trust, and separately under the cache origin's
single signing key before root admission and floor advancement. An old-key
winner excluded by that origin skips both cache operations. A newly completed
publication attempts the independent hint write through the same configured
transport. A saved completion redisplay can repair the cache when the stored
envelope verifies under the signing key used for this invocation. It preserves
any higher cache floor. If the store is unavailable, redisplaying a locally
verified completion without a receipt skips cache repair and can report the
saved copy's ID in `completion.id` under `completion.evidence` of `chain` even
when the numbered object has a different ID. Redisplay skips the hint write
because the backend cannot prevent an older sequence from replacing a newer
hint. Advisory failure leaves Landed at exit 0. Abandoned and non-landed
outcomes perform no completion repair.

Wire snapshots use winner sequence/manifest. Authority publication counters are
null because retained submissions do not preserve historical costs. Direct
counters remain numeric. The snapshot now writes an explicit `publish: null`
where no publish block is available, including non-publish invocations; this is
a deliberate schema change from omission. Cache markers and authority
request/answer formats are unchanged. The pre-release retained-submission
journal writes format 3 when it has folder evidence and format 2 otherwise.
It reads formats 1, 2 and 3. A client that predates format 3 refuses operations
that read such a record before rewriting it.
