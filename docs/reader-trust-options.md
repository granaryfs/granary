<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Attested reader trust and floors

**Status** · Draft: options for maintainer decision. This paper picks no
option. It is input to issue #236. Line numbers refer to main at
`e1553998`.

## Problem

A protected reader must tell an accepted snapshot apart from stale,
unauthenticated or inconsistent evidence. Issue #236 asks to define the
signed root, publisher trust, rollback floors and pin evidence that such a
reader needs. It asks to keep explicit which checks the trusted endpoint
makes and which the reader makes. It asks for a contract and evidence for
authentic pins, held generations, forged or stale roots, publisher-key
rotation and restored state. Any persistent format change must be defined
before use, with a separate version decision for hashed metadata.

The issue depends on #132 (pilot versioned read-only mounts) and #231
(enrollment and support versioning). It uses the rights model of #235.

## What the code has today

### Signed root

- **One signed object.** A root v1 names the volume, seq, parent root id,
  writer, epoch, timestamp, chunker spec and three tree ids. Everything
  above the signature block is the signed prefix
  (`crates/granary-core/src/root.rs:4-41`).
- **Signatures.** Ed25519 is the only accepted algorithm. A root carries
  one or two signature slots; v1 writers fill one
  (`crates/granary-core/src/root.rs:87-102`).
- **Reserved metadata slot.** `metadata_root` is a presence byte whose
  only v1 value is absent. A present value is refused by name, so readers
  must ship support before writers emit it
  (`crates/granary-core/src/root.rs:4-41`).
- **Check.** `check_head` runs the identity checks (volume, seq) before any
  signature (`crates/granary-store/src/crypto/root_check.rs:153-156`).
  `check_signatures` verifies every slot whose key id is in the trusted
  set and fails if none matches
  (`crates/granary-store/src/crypto/root_check.rs:175-193`). A key id is a
  SHA-256 digest of the public key bytes
  (`crates/granary-store/src/crypto.rs:180-183`).
- **Chain.** One head signature covers every ancestor, because each
  child's `parent` id sits inside the signed prefix
  (`crates/granary-client/src/resolve.rs:1022-1056`). `check_chain` walks
  the ancestry (`crates/granary-client/src/resolve.rs:2265-2266`). The
  full resolve runs it before any bytes leave
  (`crates/granary-client/src/resolve.rs:2046-2058`). The mount and the
  published-revision browser do not walk ancestry
  (`crates/granary-client/src/published.rs:4-24`).

### Publisher trust

- **Reader side.** `RootVerifier` holds an optional trusted key set
  (`crates/granary-client/src/resolve.rs:919-920`). The mount builds it
  from one `--root-key` (`crates/granary-client/src/resolve.rs:984-990`,
  `crates/granary-cli/src/attach.rs:541-545`).
- **Three mount trust modes.** `--root-key`, `--manifest-root` and
  `--trust-server` are mutually exclusive. The two keyless modes report
  that signatures are unchecked, and any machine-wide mount needs
  `--root-key` (`crates/granary-client/src/mount.rs:1609-1657`).
- **Publisher key sets.** `PublisherTrust` accepts several explicit keys.
  For publication it requires the current signer to be in the set
  (`crates/granary-client/src/publication_config.rs:57-124`). A server
  volume takes at most 8 publisher keys
  (`crates/granary-server/src/config.rs:396-399`).
- **Connection card.** A card carries one publisher key per volume
  (`crates/granary-net/src/connection_card.rs:73-86`).
- **No rotation path.** Nothing in a root names a next key. Rotation today
  means changing reader configuration. `GRANARY_ROOT_KEYS` is named
  (`crates/granary-net/src/config.rs:28-32`) but no reader consumes it
  outside its declaration and a pin.rs doc comment (`grep -rn
  GRANARY_ROOT_KEYS crates`).

### Endpoint pins

- **TLS pin.** The client pins server SPKI digests, at most 8
  (`crates/granary-net/src/pin.rs:49-53`,
  `crates/granary-net/src/pin.rs:125-129`). Phase 1 has no pin rotation
  mechanism (`crates/granary-net/src/pin.rs:18-26`).
- **Manifest pin.** `--manifest-root` accepts a root only if its
  `manifest_root` matches (`crates/granary-client/src/mount.rs:1367-1374`).
- **Not a trust pin.** `DeliveryPin` in the store is a memory charge on a
  checked range, not trust evidence
  (`crates/granary-store/src/shield.rs:441-459`).

### Floors

- **Two floors.** The shared floor `anchors/<volume>` holds a seq that a
  verified resolve raised it to
  (`crates/granary-client/src/cache.rs:250-272`). It is not necessarily the
  highest seq resolved. The write is best-effort: a degraded cache skips it
  silently, a failed write only warns
  (`crates/granary-client/src/cache.rs:2326-2348`), and the resolve still
  returns success (`crates/granary-client/src/resolve.rs:1564-1569`). A
  test leaves the floor at 3 after a write of 9 fails
  (`crates/granary-client/src/head/tests.rs:1040-1060`). The mount floor
  `anchors/<volume>.mount` belongs to the mount
  (`crates/granary-client/src/mount.rs:147-161`).
- **Order.** Discovery reads the floor first and applies it once to the
  chosen candidate (`crates/granary-client/src/head.rs:4-47`). A
  candidate below it is `StaleHead`
  (`crates/granary-client/src/head.rs:284-305`,
  `crates/granary-client/src/resolve.rs:700-705`).
- **Mount check.** Under `--root-key` and `--trust-server` a mount that
  discovers its head uses the higher of both floors and names which one
  blocked (`crates/granary-client/src/mount.rs:1306-1344`,
  `crates/granary-client/src/mount.rs:188-204`). An explicit `--seq` is a
  user command and skips the floor check
  (`crates/granary-client/src/mount.rs:1282-1289`,
  `crates/granary-client/src/mount.rs:1306-1314`,
  `crates/granary-client/src/mount/tests.rs:2380-2429`). `--manifest-root`
  reads and writes no floor.
- **Mount floor not best-effort.** A mount that cannot persist its mount
  floor refuses
  (`crates/granary-client/src/mount.rs:1493-1506`,
  `crates/granary-client/src/cache.rs:2395-2411`).
- **Format.** A floor file is plain text, `seq <n>`, with no version field
  (`crates/granary-client/src/cache/anchor.rs:200-214`). The optional hint
  line is legal only in the shared floor. The mount floor's parser treats a
  record with a hint as untrusted and returns nothing
  (`crates/granary-client/src/cache/anchor.rs:300-307`,
  `crates/granary-client/src/cache/tests.rs:4740-4761`), and discovery then
  uses 0 as the mount floor
  (`crates/granary-client/src/mount.rs:1311-1314`). Both are written
  mode 0o644 (`crates/granary-client/src/cache.rs:1509`,
  `crates/granary-client/src/cache.rs:1590`).
- **Reset.** `--reset-floor` clears only the mount floor. Clearing the
  shared floor is a separate operator action
  (`crates/granary-client/src/mount.rs:147-161`).
- **Equivocation.** A same-seq conflict is refused only under
  `--root-key`, and only when the cache already holds different root bytes
  for that seq that also verify. The result is `CachedRootEquivocation`.
  Under `--manifest-root` and `--trust-server` a differing cached copy only
  produces a warning (`crates/granary-client/src/mount.rs:1435-1480`). The
  mount raises its floor but does not save the accepted root bytes
  (`crates/granary-client/src/mount.rs:1482-1510`), so a mount alone never
  builds the cached copy this check needs. The test seeds it by hand
  (`crates/granary-client/src/mount/tests.rs:1810-1835`).

### Freshness and generations

- **Replay.** A reachable server can replay an old, validly signed head
  without limit. #132 records that a signed freshness lease is a
  prerequisite for leaving the pilot.
- **One generation per read-only mount.** A snapshot is immutable for the
  life of the mount (`crates/granary-vfs/src/snapshot.rs:30-36`). A
  read-only mount builds one snapshot
  (`crates/granary-client/src/mount.rs:2024-2040`). A writable mount
  differs: when its view switches, each held clean object keeps the
  outgoing pin's material
  (`crates/granary-client/src/writable_start/sync.rs:2171-2189`), so a held
  handle reads the old bytes while a fresh open reads the new ones
  (`crates/granary-client/src/mount/tests/writable/commit_lane/view_install.rs:3021-3049`).
  Held generations on read-only mounts arrive with #132, which bounds
  resident generations, including those held by the kernel.
- **Hint TTL.** The persisted head hint is trusted for 48 s to 72 s
  before a wire check (`crates/granary-client/src/head.rs:105-113`).

## Constraints

- **#236.** Keep the trusted endpoint's checks and the reader's checks
  explicit. Define any persistent format change before use.
- **#132.** `--versioned` requires `--root-key`, applies both floors and
  refuses conflicts with a remembered seq-to-root binding.
- **#237.** Every fetch is bound to principal, verified path, pin, policy
  revision and range. Trust evidence must be something #237 can bind to.
- **#231.** Enrollment formats gain versions first. A trust format
  that lives beside enrollment should follow the same migration rules.
- **#235.** Rights are checked by the authority. A reader that cannot
  verify must still learn which pin it was served.
- **Root v1 is frozen.** Any new root field needs a new root version or
  the reserved slot (`crates/granary-core/src/root.rs:4-41`).

## Options for where the checks live

### Option A: reader verifies end to end

The reader holds the publisher key set, checks the head signature,
hash-links the ancestry as the full resolve does, and keeps both floors.
No ancestor signature is read; the head's covers the chain
(`crates/granary-client/src/resolve.rs:2288-2295`). The endpoint is
trusted only for authorization (#237) and availability.

- Close to today's `--root-key` mount and the #132 pilot, except the
  ancestry walk. Mount open resolves only the selected root and its
  preamble (`crates/granary-client/src/mount.rs:1354-1406`) and reports
  history as unchecked (`crates/granary-client/src/mount.rs:1716-1725`).
- Every reader needs keys and durable floor storage.
- Clients that cannot run Granary code, such as an SMB client behind a
  gateway (#225), cannot be this reader. Their gateway is.

### Option B: trusted endpoint verifies and attests

A trusted endpoint, such as the authority or a gateway, verifies roots and
floors. Readers trust the endpoint through the TLS pin and accept what it
serves.

- Fits native clients with no Granary code.
- Floors move to endpoint state. A restored endpoint can lose them.
- The reader's evidence is only the TLS pin, which has no rotation path
  today (`crates/granary-net/src/pin.rs:18-26`).
- Close to today's `--trust-server`, which reports signatures as
  unchecked (`crates/granary-client/src/mount.rs:1609-1657`).

### Option C: split checks with a signed freshness statement

The reader verifies the publisher signature and keeps local floors, as in
A. The endpoint also signs a short-lived statement naming the current head
seq and root id, as #132 anticipates for its freshness lease. The reader
serves a head only while it holds an unexpired, verified statement whose
root id matches the served root. Comparing only the head seq with the
latest statement held is not enough: an old statement, or a different
root at the same seq, would still pass.

- Closes the unbounded replay that A and B both leave open.
- Adds a new signed object and its key, which needs a format and version
  decision before use.
- Needs a clock bound on the reader. Today the hint TTL is the only clock
  reader in this path (`crates/granary-client/src/head.rs:4-47`).

## Separate decisions

### Publisher-key rotation

- **R1, configured set.** Readers hold a set of keys, as
  `PublisherTrust` already allows for publication. The publisher signs
  with old and new keys during overlap, using the second slot
  (`crates/granary-core/src/root.rs:87-102`). Rotation is a reader
  configuration change. The mount would need to take a set instead of one
  `--root-key`. The mount cache also has to follow. The CLI puts the
  publisher-key digest in the cache origin
  (`crates/granary-cli/src/main.rs:825-830`,
  `crates/granary-cli/src/attach.rs:2834-2844`), and an existing cache's
  marker must match byte for byte
  (`crates/granary-client/src/cache/marker.rs:102-115`,
  `crates/granary-client/src/cache/marker.rs:171-176`). Changing the
  configured key therefore makes the old cache dir incompatible, and a new
  cache dir starts with no floors. A marker that only names a key set
  does not fix this while it is compared byte for byte: a change from
  {K1, K2} to {K2} is again a mismatch. R1 needs a marker rule that keeps
  the cache across a key-set change, or a migration that carries both
  floors across.
- **R2, rotation in the chain.** A root or a new object names the next key
  set, signed by the current one. Readers follow it from one configured
  key. This is a format change and needs a version decision.

### Floor format

- **F1, keep text floors.** No migration. Restored state stays
  undetectable.
- **F2, versioned floor file.** Add a version line and the accepted root
  id beside the seq, so a reader can detect a seq-to-root conflict at one
  seq. Needs a migration rule for existing files. It does not detect a
  restore: a backup taken at seq N restores the root id for N together
  with the seq, so the restored file is consistent. Detecting a restore
  needs evidence outside the restored state, such as option C's
  statement.

### Hashed metadata

- **H1, reserved slot.** Use root v1's `metadata_root` slot. Readers that
  refuse it must ship support first
  (`crates/granary-core/src/root.rs:4-41`).
- **H2, new root version.** Carry the hashed-metadata tree in root v2 with
  its own decode rules.

## Contract and evidence

Each row states what the reader must observe. "Today" is what the code
does on main.

| Case | Today | Evidence to record |
| --- | --- | --- |
| Authentic pin | No mount mode proves one. `--manifest-root` and `--trust-server` serve bytes from a forged root (`crates/granary-client/src/mount/tests.rs:1977-2016`, `crates/granary-client/src/mount/tests.rs:2032-2060`). The exact-root pin of a full resolve checks the stored root bytes (`crates/granary-client/src/resolve.rs:2072-2078`) | Served root id and manifest id per read, for #237 binding |
| Held generation | One per read-only mount (`crates/granary-vfs/src/snapshot.rs:30-36`). A writable mount keeps the outgoing pin's material for held clean handles after a view switch (`crates/granary-client/src/writable_start/sync.rs:2171-2189`) | #132: which seq each open handle reads after adoption |
| Forged root | Refused only under `--root-key`: `BadSignature` or `NoTrustedSlot` (`crates/granary-store/src/crypto/root_check.rs:175-193`). The keyed reader reports `NoTrustedSlot` as `UnknownSigner` and drops the key id (`crates/granary-client/src/resolve.rs:1094-1099`). The keyless modes accept it (rows above) | Refusal with key id, no bytes served |
| Stale root | `StaleHead` for a discovered head (`crates/granary-client/src/mount.rs:188-204`); an explicit `--seq` skips the floor | Both floors and trust mode in the refusal |
| Replayed head | Accepted if at or above floor | Under C only: refusal without an unexpired statement matching the served root id |
| Equivocation | `CachedRootEquivocation` under `--root-key` when a differing cached copy also verifies; a warning otherwise (`crates/granary-client/src/mount.rs:1435-1480`) | Both root ids |
| Key rotation | Reader config edit, which also makes the mount cache dir incompatible | Overlap window with two slots; old key removal refuses old-only roots; floors kept across the cache origin change |
| Restored state | Floors go back with the backup; not detected. A floor file holds only a seq, plus an optional hint line in the shared floor (`crates/granary-client/src/cache/anchor.rs:200-214`); the mount floor is written with no hint (`crates/granary-client/src/cache.rs:1578`). A root id beside the seq is F2, not today's format | Detected only with evidence outside the restored state (C's statement); else operator note |

## Evidence that would decide

No measurements were run for this paper.

1. **Reader population.** Count readers that cannot run Granary code
   (SMB, NFS) against native mounts in the pilot plan (#225, #242). A
   large share favours B over A and C. It does not favour C over A: C's
   reader still runs A's publisher and floor checks and also verifies the
   statement, and a gateway that does this for such clients is the reader
   just as under A.
2. **Restore drill.** Restore a cache dir from a backup taken at seq N
   after the reader accepted N+1, then have a test server answer `max-seq`
   with N. Mount with `--root-key` and record whether seq N is accepted.
   Restoring the cache alone does not select N, because the mount asks the
   remote for `max_seq` (`crates/granary-client/src/mount.rs:1268-1289`),
   and naming N with `--seq` skips the floor
   (`crates/granary-client/src/mount.rs:1306-1314`). Today the expected
   result is acceptance, since the floor file goes back with the backup.
3. **Rotation drill.** Publish with key K1, then with K1 and K2 in both
   slots, then with K2 only. Record which readers accept each root under
   R1. Before and after each change of a reader's key configuration,
   record its shared floor and its mount floor, then serve it a root
   below each recorded floor and record that it is refused. Acceptance of
   the new roots and a usable cache dir do not show that the floors
   survived. This shows whether the second slot is enough without R2.
4. **Replay drill.** Serve an old signed head from a test server to a
   reader whose floor is below it. Record that it is accepted today, as
   #132 documents. This is the baseline that C would change. Under C,
   also serve an expired statement and a statement for a different root
   id at the same seq; each must be refused.
5. **Statement cost.** For C, estimate the signing rate. If one statement
   covers all V volumes and is renewed every L seconds, the endpoint signs
   1 / L per second. If each volume has its own statement, it signs V / L
   per second. With V = 32 and L = 60 that is about 0.017 or 0.53
   signatures per second (an estimate; both inputs are assumptions to
   replace with the pilot's numbers).

## Open questions

1. Is the trusted endpoint the authority, a gateway, or both?
2. Should floors stay per cache dir or move per principal, given #237
   binds reads to a principal?
3. Should `--trust-server` remain allowed for protected volumes?
4. Does the connection card need a key set for R1?
5. Is the hashed-metadata decision tied to root v2 or to the reserved slot?
6. Should the mount walk ancestry like the full resolve does?
