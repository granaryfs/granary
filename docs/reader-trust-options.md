<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Attested reader trust and floors

**Status** · Draft for maintainer decision on #236. This paper picks no
option. Line numbers refer to main at `1ab45bc9`.

## Problem

How can a protected reader tell which snapshot it opened, who vouches
for it and how fresh it is? A rollback floor records a minimum sequence
number (seq). Which checks should the reader make, and which can it
leave to a trusted endpoint?

For #236 we need a contract and evidence for authentic pins, held
generations, forged or stale roots, publisher-key rotation and restored
state. This paper assumes the versioned read-only mount pilot (#132),
enrollment and support versioning (#231) and the rights model of #235.

## What the code has today

### Signed root

- **Signed prefix.** The signature on a v1 root covers the volume, seq, parent root ID
  (if any), writer, epoch, timestamp, chunker spec, manifest root,
  metadata presence byte, binmap index and sheaf head. The signature
  block follows (`crates/granary-core/src/root.rs:17-41`).
- **Signatures.** A root has one or two slots. Only Ed25519 is accepted
  (`crates/granary-core/src/root.rs:87-102`).
- **Reserved metadata slot.** The v1 decoder rejects any value of
  `metadata_root` except absent (`crates/granary-core/src/root.rs:634-640`).
- **Check.** `check_head` strictly decodes the root, including its signature
  slots. It checks volume and seq before verifying signatures
  (`crates/granary-core/src/root.rs:690-738`,
  `crates/granary-core/src/root.rs:801-815`,
  `crates/granary-store/src/crypto/root_check.rs:155-163`).
  `check_signatures` requires at least one trusted key ID. Every slot
  naming a trusted key must verify
  (`crates/granary-store/src/crypto/root_check.rs:175-193`). A key ID is a
  SHA-256 digest of the public key bytes
  (`crates/granary-store/src/crypto.rs:180-183`).
- **Chain.** A verified head signature authenticates ancestor bytes
  through the parent links. At each step `check_chain` checks the child's
  parent ID against the hash of the stored parent bytes
  (`crates/granary-client/src/resolve.rs:2274-2323`,
  `crates/granary-core/src/root.rs:866-880`). A full resolve walks the
  chain before emitting file bytes (`crates/granary-client/src/resolve.rs:2046-2067`).
  Mounts and the published-revision browser skip the walk
  (`crates/granary-client/src/published.rs:8-19`).

### Publisher trust

- **Reader side.** `RootVerifier` holds an optional trusted key set
  (`crates/granary-client/src/resolve.rs:919-920`). The mount builds it
  from one `--root-key`. The last occurrence wins
  (`crates/granary-cli/src/attach.rs:542-546`, `docs/operating-a-mount.md:750-751`).
- **Three mount trust modes.** `--root-key`, `--manifest-root` and
  `--trust-server` are mutually exclusive. The two keyless modes report
  that signatures are unchecked, and any machine-wide mount needs
  `--root-key` (`crates/granary-client/src/mount.rs:1609-1657`).
- **Publisher key sets.** For authority publication, `PublisherTrust`
  accepts a set that includes the current signer
  (`crates/granary-client/src/publication_config.rs:92-109`). The server
  allows up to eight publisher keys per volume
  (`crates/granary-server/src/config.rs:414-426`).
- **Connection card.** A card names one volume and one publisher key
  (`ConnectionCard` in `crates/granary-net/src/connection_card.rs`).
- **Rotation.** Authority publication can trust old and new keys together.
  A mount using the old key must switch to verify a root signed only by
  the new key. See
  [Using publisher keys during rotation](client-publication-configuration.md#using-publisher-keys-during-rotation).

### Pins

- **Snapshot pin.** In this paper a pin binds a traversal or handle to
  one publication, identified by volume, seq and root ID.
- **TLS pin.** Clients can configure up to eight server SPKI digests
  (`crates/granary-net/src/pin.rs:51`, `crates/granary-net/src/pin.rs:125-149`).
  Old and new pins can overlap. Updates require a configuration change
  (`docs/client-publication-configuration.md:74-78`).
- **Manifest pin.** `--manifest-root` accepts a root only if its
  `manifest_root` matches (`crates/granary-client/src/mount.rs:1367-1374`).
- **Memory accounting.** The store's `DeliveryPin` tracks a checked
  range and its memory charge
  (`crates/granary-store/src/shield.rs:441-459`).

### Floors

- **Two floors per volume in each cache.** The shared floor is `anchors/<volume>`.
  The mount keeps `anchors/<volume>.mount` separately
  (`crates/granary-client/src/mount.rs:147-161`).
- **Shared floor.** A successful full resolve or a publish that warms the
  cache can raise it (`crates/granary-client/src/resolve.rs:1564-1569`,
  `crates/granary-cli/src/publication.rs:1210-1229`). A read-only degraded
  cache skips the write. A write or directory sync failure warns but
  leaves the resolve successful. After a failed sync the new floor may
  be visible even though its durability is uncertain
  (`crates/granary-client/src/cache.rs:2322-2344`).
- **Full resolve.** Head discovery reads the shared floor first. It
  returns `StaleHead` if the chosen seq falls below it
  (`crates/granary-client/src/head.rs:22-47`,
  `crates/granary-client/src/head.rs:286-303`).
- **Mount discovery.** The mount asks the server for `max_seq` first
  (`crates/granary-client/src/mount.rs:1282-1289`). Under `--root-key`
  and `--trust-server` it refuses a seq below either floor. It names
  both when both block (`crates/granary-client/src/mount.rs:1306-1344`).
  An explicit `--seq` skips this comparison
  (`crates/granary-client/src/mount/tests.rs:2417-2466`). In either mode
  an accepted seq can raise the mount floor even when explicit.
  `--manifest-root` neither reads nor writes floors
  (`crates/granary-client/src/mount.rs:1339-1343`, `:1482-1508`).
- **Mount persistence.** Both modes that keep a floor refuse a read-only
  degraded cache with `DegradedCacheRefused`
  (`crates/granary-client/src/mount.rs:1252-1261`). A failed write or
  required directory sync causes `FloorNotPersisted`, even if the new
  floor is readable (`crates/granary-client/src/cache.rs:1592-1603`,
  `crates/granary-client/src/mount.rs:1503-1505`,
  `crates/granary-client/src/mount/tests.rs:2365-2400`).
- **Format.** The first line is `seq`, a space, exactly 20 zero-padded
  decimal digits and a newline. There is no version field
  (`crates/granary-client/src/cache/anchor.rs:160-191`,
  `crates/granary-client/src/cache/anchor.rs:200-214`). Only the shared
  file allows a hint line. A hint invalidates the whole mount floor
  (`crates/granary-client/src/cache/anchor.rs:300-308`). Discovery counts
  a missing or invalid floor as zero
  (`crates/granary-client/src/mount.rs:1311-1314`).
- **Reset.** `--reset-floor` clears only the mount floor. Clearing the
  shared floor is a separate operator action
  (`crates/granary-client/src/mount.rs:147-161`).
- **Equivocation.** A same-seq conflict is refused only under
  `--root-key`, and only when the cache already holds different root bytes
  for that seq that also verify. The result is `CachedRootEquivocation`.
  A keyed mount evicts a copy that fails verification. The two keyless
  modes warn and use the server's copy
  (`crates/granary-client/src/mount.rs:1435-1480`). After the comparison,
  `accept_into_cache` updates the applicable floor without saving the
  accepted root bytes (`crates/granary-client/src/mount.rs:1482-1510`).

### Freshness and generations

- **Replay.** In both `--root-key` and `--trust-server` discovery, a server
  can replay an old head indefinitely if it meets both floors and passes
  the mode's other checks. Only `--root-key` requires a trusted signature
  (`docs/operating-a-mount.md:918-942`).
- **One generation per read-only mount.** The mount serves its startup
  snapshot until unmount (`docs/operating-a-mount.md:897-905`,
  `crates/granary-vfs/src/snapshot.rs:34-36`). When a writable mount
  switches views, held clean file objects retired by the switch keep the
  old pin's data (`crates/granary-client/src/writable_start/sync.rs:2176-2194`).
  The test checks that a held handle reads the old bytes and a fresh
  open reads the new ones
  (`crates/granary-client/src/mount/tests/writable/commit_lane/view_install.rs:3106-3141`).
- **Hint lifetime.** A full resolve can skip a network head check if a cached
  hint meets the shared floor and its age is nonnegative and below the
  time to live (TTL). The TTL varies from 48 seconds up to, but excluding,
  72 seconds
  (`crates/granary-client/src/head.rs:104-108`,
  `crates/granary-client/src/head.rs:428-437`,
  `crates/granary-client/src/head.rs:585-596`).

## Constraints

- **#236.** Specify which checks the endpoint and reader each make.
  Define pin evidence so clients can distinguish an accepted snapshot
  from stale, unauthenticated or inconsistent evidence. Define persistent
  format changes before use, with a separate version decision for hashed
  metadata.
- **#132.** The proposed `--versioned` pilot requires `--root-key` and
  excludes `--trust-server`. Before switching, verify the signature, check
  both floors, reject conflicts with remembered seq-to-root bindings,
  prepare the tree and durably record acceptance. Bound resident
  generations, including those the kernel holds.
- **#237.** Authorize each fetch against the enrolled principal, verified
  path, pin, policy revision and exact range, including prefetch, cache
  hits and callers sharing an origin read.
- **#231.** Version enrollment and affected support formats while keeping
  v1 decoding and behavior. Test mixed versions and refuse downgrades or
  restores that lose current revocations or retired identities.
- **#235.** The authority manages access control lists and groups and
  enforces a single publisher for the pilot.

## Options for where the checks live

### Option A: reader verifies end to end

The endpoint authorizes requests and supplies data. The reader enforces
both local floors during discovery, verifies the publisher's signature
on the selected root and checks the data against the signed tree.
Walking the parent chain is a separate choice (question 6).

- A compromised endpoint alone cannot forge a root or substitute content
  undetected. It can withhold a newer head indefinitely.
- Each reader needs publisher keys and durable floor storage.

### Option B: trusted endpoint verifies and attests

The endpoint verifies signatures and data and enforces its own floor.
One proposed attestation is a receipt from the endpoint over the
authenticated session. It gives the volume, seq, root ID and verification
status for that open. A gateway could expose it to stock clients as a
virtual file bound to the same pin.

- A GranaryFS client could pin the server's TLS public key. Protected SMB
  would use Kerberos and encrypted SMB 3.1.1 with an approved AES-GCM
  cipher (#240, #241). The macOS NFS probe would test whether NFSv4
  enforces Kerberos privacy (`sec=krb5p`) and refuses weaker fallback
  (#227).
- Clients need neither publisher keys nor local floors. Today's
  `--trust-server` still checks both floors locally during discovery.
- Restoring the endpoint can lose floors. A compromised endpoint can
  pass off forged roots as genuine, roll back or show different roots
  at one seq. Its receipt alone cannot expose the deception.

### Option C: split checks with a signed freshness statement

The reader makes A's checks. Before accepting a head at discovery or
switching to it, the reader also verifies a short-lived signed statement.
It must match the volume, seq and root ID and must be unexpired.
Expiry leaves held handles on their generation.

- Only C proposes a signed freshness lease. Before leaving the pilot or
  moving a view by default, #132 requires such a lease following the
  timestamp role in The Update Framework. With bounded clock error,
  expiry limits replay of one statement. A and B set no age limit.
- The statement needs a format, a version and an online signing key.
  If the endpoint holds that key, a compromised endpoint can renew an
  old publisher-signed head. A separate signer needs its own trusted
  source for the current head.
- If renewal fails, expiry blocks new head acceptance. During a server
  outage #132 calls for serving available data from the last verified
  tree as `STALE`. Protected reads still need online authorization for
  new operations (#238).

## Separate decisions

### Publisher-key rotation

- **R1, configured set.** The publisher signs with both keys during
  overlap so readers can update their trusted sets at different times.
  Today publication uses one signer even when it trusts both keys
  (`crates/granary-client/src/publish.rs:1262-1274`). See
  [Using publisher keys during rotation](client-publication-configuration.md#using-publisher-keys-during-rotation).

  The CLI includes the publisher-key digest and the TLS pin set digest
  in the mount cache origin
  (`crates/granary-cli/src/main.rs:825-830`,
  `crates/granary-cli/src/attach.rs:2932`). At mount open an existing
  marker must match byte for byte
  (`crates/granary-client/src/cache/marker.rs:102-115`,
  `crates/granary-client/src/cache/marker.rs:151-158`). Changing either
  digest makes the old cache incompatible. A fresh cache has no floors
  (`docs/operating-a-mount.md:943-949`).
  R1 must preserve both floors when the configured set changes.
- **R2, rotation in the chain.** The current key signs a delegation to
  the next key set in a root or new object. Readers can keep one
  configured key and a stable cache marker across publisher rotations.
  They must verify each delegation under a versioned format. Whoever
  controls a compromised signing key could appoint their own successor.

### Floor format

- **F1, keep text floors.** No migration. A seq alone reveals neither a
  restore nor a conflicting root. Since mounts save no root bytes on
  acceptance, F1 needs a separate record to check remembered bindings
  under #132.
- **F2, versioned floor file.** Add a version and the accepted root ID
  to detect conflicts at the recorded seq. Older readers count an
  unrecognized file as zero, so replacing it in place risks losing
  rollback protection during migration. A backup restores seq and ID
  together. Detecting that restore still needs independent evidence.

### Hashed metadata

- **H1, reserved slot.** Fill the reserved `metadata_root` slot and keep
  root version 1. Today's readers refuse a filled slot, so readers must
  support it before writers use it
  (`crates/granary-core/src/root.rs:4-41`, `:634-640`).
- **H2, new root version.** Root v2 gives hashed metadata explicit decode
  rules and leaves v1 intact. Readers need both decoders for mixed history.

## Contract and evidence

All three mount modes report the seq, root ID and manifest ID at open
(`crates/granary-client/src/mount.rs:1716-1725`). That receipt identifies
the publication. It cannot establish freshness. For a file read,
`gran cat --expect-root` compares the caller's ID with the hash of the
exact stored root before emitting bytes (`docs/cli.md:108-112`,
`crates/granary-client/src/resolve.rs:2072-2078`).

| Case | Today | Evidence to record |
| --- | --- | --- |
| Authentic pin | `--root-key` verifies the publisher's signature. `--manifest-root` checks the caller's tree digest. `--trust-server` relies on the TLS-pinned server for content authority (`docs/operating-a-mount.md:744-748`). | Compare the pin reported to the client with the snapshot that supplied the bytes |
| Held generation | A read-only mount keeps one snapshot. On a writable mount, held clean files retired by a view change keep the old pin's data (`crates/granary-client/src/writable_start/sync.rs:2176-2194`). | Which seq each open handle reads after a new generation takes effect (#132) |
| Forged root | For an otherwise valid root, `--root-key` reports `UnknownSigner` if no slot names the trusted key, or `BadSignature` if a matching slot fails verification. Both errors carry only the seq (`crates/granary-client/src/resolve.rs:1094-1099`). | Refusal reason, seq, key ID where available and no bytes served |
| Stale root | In `--root-key` or `--trust-server` discovery, a seq below either floor gives `StaleHead` (`crates/granary-client/src/mount.rs:1306-1336`). Explicit `--seq` skips the comparison. | Both floors and trust mode in the refusal |
| Replayed head | Neither `--root-key` nor `--trust-server` limits head age in discovery. | Under C, refusal to adopt a head without a valid, unexpired statement matching its pin |
| Equivocation | A keyed mount reports `CachedRootEquivocation` if a different cached root at the same seq also verifies. Keyless modes warn (`crates/granary-client/src/mount.rs:1435-1480`). | Both root IDs |
| Key rotation | Changing the mount's publisher key makes its cache marker incompatible. | R1 overlap signatures and refusal of old-only roots after key removal. R2 delegation checks. Both floors across each rotation. |
| Restored state | A cache backup restores both floors. Neither stores a root ID (`crates/granary-client/src/cache/anchor.rs:200-214`, `crates/granary-client/src/cache.rs:1596`). | Compare the pin with an independent record. A matching unexpired statement alone cannot rule out a restore. |

## Evidence that would decide

No measurements were run for this paper.

1. **Reader population.** Count GranaryFS mounts and stock SMB and NFS
   clients (#225, #227). Where clients cannot run GranaryFS code, their
   gateway would perform A's or C's checks. Verify how those clients
   could obtain B's receipt for the same open.
2. **Restore drill.** Back up a cache at seq N. After the reader accepts
   N+1, restore the backup and have the test server report N through
   `max_seq`. Use `--root-key` discovery so both floors apply
   (`crates/granary-client/src/mount.rs:1282-1289`,
   `crates/granary-client/src/mount.rs:1306-1314`). Record whether N
   opens. Compare the receipt's seq and root ID with the release
   channel's values (`docs/operating-a-mount.md:912-916`).
3. **Rotation drill.** Under R1, publish with K1, both keys, then K2
   alone. Under R2, try K2 with a valid, missing or invalid delegation
   from K1. Record which readers accept each root. Compare both floors
   before and after rotation. Check discovery still refuses heads below
   either previous floor.
4. **Replay drill.** Use the existing `--root-key` test as the baseline.
   It expects discovery to refuse seq 1 after seeing 2. A fresh cache
   accepts 1, then accepts it again at equality
   (`crates/granary-client/tests/replayed_head.rs:126-163`). Under C,
   test an expired statement and one naming a different root ID at the
   same seq. Both must block adoption. Check held handles and the
   pilot's `STALE` reads during an outage past expiry.
5. **Statement cost.** For C, estimate the signing rate. If one statement
   covers all V volumes and is renewed every L seconds, the signer produces
   1 / L per second. If each volume has its own statement, it signs V / L
   per second. With V = 32 and L = 60 that is about 0.017 or 0.53
   signatures per second. These are estimates. Replace both assumptions
   with the pilot's numbers.

## Open questions

1. Is the trusted endpoint the authority, a gateway, or both?
2. Should floors stay per cache dir or move per principal, given #237
   binds reads to a principal?
3. Should `--trust-server` remain allowed for protected volumes?
4. Does the connection card need a key set for R1?
5. Is the hashed-metadata decision tied to root v2 or to the reserved slot?
6. Should the mount walk ancestry like the full resolve does?
