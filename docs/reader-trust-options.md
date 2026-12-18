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

- **Two floors.** The shared floor `anchors/<volume>` holds the highest
  seq this cache dir accepted through a verified resolve
  (`crates/granary-client/src/cache.rs:250-272`). The mount floor
  `anchors/<volume>.mount` belongs to the mount
  (`crates/granary-client/src/mount.rs:147-161`).
- **Order.** Discovery reads the floor first and applies it once to the
  chosen candidate (`crates/granary-client/src/head.rs:4-47`). A
  candidate below it is `StaleHead`
  (`crates/granary-client/src/head.rs:284-305`,
  `crates/granary-client/src/resolve.rs:700-705`).
- **Mount check.** Under `--root-key` and `--trust-server` the mount uses
  the higher of both floors and names which one blocked
  (`crates/granary-client/src/mount.rs:1306-1344`,
  `crates/granary-client/src/mount.rs:188-204`). `--manifest-root` reads
  and writes no floor.
- **Not best-effort.** A mount that cannot persist its floor refuses
  (`crates/granary-client/src/mount.rs:1493-1506`,
  `crates/granary-client/src/cache.rs:2395-2411`).
- **Format.** A floor file is plain text, `seq <n>` and an optional hint
  line, with no version field
  (`crates/granary-client/src/cache/anchor.rs:200-214`). Both are written
  mode 0o644 (`crates/granary-client/src/cache.rs:1509`,
  `crates/granary-client/src/cache.rs:1590`).
- **Reset.** `--reset-floor` clears only the mount floor. Clearing the
  shared floor is a separate operator action
  (`crates/granary-client/src/mount.rs:147-161`).
- **Equivocation.** Two validly signed roots at one seq are refused as
  `CachedRootEquivocation` (`crates/granary-client/src/mount.rs:1443-1453`).

### Freshness and generations

- **Replay.** A reachable server can replay an old, validly signed head
  without limit. #132 records that a signed freshness lease is a
  prerequisite for leaving the pilot.
- **One generation per mount.** A snapshot is immutable for the life of
  the mount (`crates/granary-vfs/src/snapshot.rs:30-36`). The mount builds
  one snapshot (`crates/granary-client/src/mount.rs:2024-2040`). Held
  generations arrive with #132, which bounds resident generations,
  including those held by the kernel.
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

The reader holds the publisher key set, checks every root signature, walks
the chain and keeps both floors. The endpoint is trusted only for
authorization (#237) and availability.

- Matches today's `--root-key` mount and the #132 pilot.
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
refuses a head older than the latest statement it holds.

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
  `--root-key`.
- **R2, rotation in the chain.** A root or a new object names the next key
  set, signed by the current one. Readers follow it from one configured
  key. This is a format change and needs a version decision.

### Floor format

- **F1, keep text floors.** No migration. Restored state stays
  undetectable.
- **F2, versioned floor file.** Add a version line and the accepted root
  id beside the seq, so a reader can detect a seq-to-root conflict after
  restore. Needs a migration rule for existing files.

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
| Authentic pin | `--manifest-root` match (`crates/granary-client/src/mount.rs:1367-1374`) | Served root id and manifest id per read, for #237 binding |
| Held generation | One per mount (`crates/granary-vfs/src/snapshot.rs:30-36`) | #132: which seq each open handle reads after adoption |
| Forged root | `BadSignature` or `NoTrustedSlot` (`crates/granary-store/src/crypto/root_check.rs:175-193`) | Refusal with key id, no bytes served |
| Stale root | `StaleHead` (`crates/granary-client/src/mount.rs:188-204`) | Both floors and trust mode in the refusal |
| Replayed head | Accepted if at or above floor | Under C only: refusal once a newer statement is held |
| Equivocation | `CachedRootEquivocation` (`crates/granary-client/src/mount.rs:1443-1453`) | Both root ids |
| Key rotation | Reader config edit | Overlap window with two slots; old key removal refuses old-only roots |
| Restored state | Floors drop silently | Under F2: seq-to-root conflict detected; else operator note |

## Evidence that would decide

No measurements were run for this paper.

1. **Reader population.** Count readers that cannot run Granary code
   (SMB, NFS) against native mounts in the pilot plan (#225, #242). A
   large share favours B or C.
2. **Restore drill.** Restore a cache dir from a backup taken at seq N
   after the reader accepted N+1. Mount with `--root-key` and record
   whether seq N is accepted. Today the expected result is acceptance,
   since the floor file goes back with the backup.
3. **Rotation drill.** Publish with key K1, then with K1 and K2 in both
   slots, then with K2 only. Record which readers accept each root under
   R1. This shows whether the second slot is enough without R2.
4. **Replay drill.** Serve an old signed head from a test server to a
   reader whose floor is below it. Record that it is accepted today, as
   #132 documents. This is the baseline that C would change.
5. **Statement cost.** For C, estimate the signing rate. If a statement
   lasts L seconds and covers V volumes, the endpoint signs V / L per
   second. With V = 32 and L = 60 that is 32 / 60, about 0.53 signatures
   per second (an estimate; both inputs are assumptions to replace with
   the pilot's numbers).

## Open questions

1. Is the trusted endpoint the authority, a gateway, or both?
2. Should floors stay per cache dir or move per principal, given #237
   binds reads to a principal?
3. Should `--trust-server` remain allowed for protected volumes?
4. Does the connection card need a key set for R1?
5. Is the hashed-metadata decision tied to root v2 or to the reserved slot?
6. Should the mount walk ancestry like the full resolve does?
