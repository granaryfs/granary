<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GranaryFS signature forms

This specification describes planned formats. The alpha version record is
transitional. Republish alpha volumes with new keys and trusted fingerprints
when moving to the permanent format. Integers are big-endian. Unqualified
tags and IDs in the registries are single octets. `||` concatenates bytes.

## Registries

| Algorithm | Name | Mode and context | Public key | Signature | Roles | Fingerprint domain |
|---|---|---|---:|---:|---|---|
| `0x01` | `ed25519` | Pure Ed25519 (legacy) | 32 | 64 | Refused | Empty in legacy form (SHA-256 of raw key) |
| `0x02` | `mldsa65` | Reserved for pure ML-DSA-65 | 1,952 | 3,309 | None | Unassigned |
| `0x03` | `mldsa87` | FIPS 204 ML-DSA-87, pure, empty context, hedged | 2,592 | 4,627 | Everyday, offline, provisioner | Key domain below |
| `0x04` | `slh-dsa-sha2-256s` | FIPS 205 SLH-DSA-SHA2-256s, pure, empty context, hedged | 64 | 29,792 | Recovery | Key domain below |
| `0x05` | `mldsa87-p384` | `0x03` plus ECDSA P-384 with SHA-384 (no context) | 2,689 | 4,723 | Everyday, offline, provisioner | Key domain below |
| `0x06` | `id-MLDSA87-ECDSA-P384-SHA512` | Reserved for RFC 10073 | Unassigned | Unassigned | None | Unassigned |

Use the standards' raw public key and signature encodings for `0x03` and
`0x04`. The recovery public key is `PK.seed[32] || PK.root[32]`. Everyday
roles include the alpha publisher and permanent grant signers, including
receipt witnesses.

| Suite | Exact name | Short name | Everyday and offline algorithm | Recovery algorithm (permanent only) | Hash suite |
|---|---|---|---|---|---|
| `0x01` | `mldsa87` | `standard` (default) | `0x03` | `0x04` | `0x01` |
| `0x02` | `mldsa87-p384` | `hybrid` | `0x05` | `0x04` | `0x01` |

Suite and algorithm numbers are separate registries. Resolve the short name
at creation and use the exact name for stored text. Hash suite `0x01` uses
BLAKE3-256 for record hashes and references. A reference is `0x01 || digest[32]`.
Hash the entire stored record, including its signature evidence, for its
reference.
The recovery proof explicitly references a prefix. The key ID uses SHA-256
as specified below. Existing HMAC-SHA-256 uses keep
their own domains. Release builds reserve suite numbers `0xf0..=0xff` for tests.

## Fingerprints and hybrid encoding

The key domain is the 25 ASCII bytes `granaryfs signing key v1\0`, ending
in one NUL octet. The key ID is
`SHA-256(domain || algorithm[1] || raw_public_key)`. A fingerprint is the
pair (algorithm, key ID). Its canonical text is `<algorithm>:<64 hex>`,
with 64 lowercase hexadecimal digits and no whitespace. Read the prefix
as the algorithm name. Refuse `ed25519`, reserved or unknown names and
the all-zero 32-byte ID in
text, cards, records, grants and pins.

For `0x05`, the public key is `ML-DSA-87 key[2592] || 04 || x[48] || y[48]`,
where `04` is the SEC 1 uncompressed point tag and the coordinates are
unsigned. The signature is `ML-DSA-87 signature[4627] || r[48] || s[48]`.
Each scalar is an unsigned, fixed-width big-endian integer.
The components sign the identical input bytes, which name `0x05` and the
key ID of the complete hybrid public key. The signer generates the two
keys independently and dedicates both to this hybrid key. Before storing
the signature, it changes a high `s` to `n - s`, with `n` the order of the
P-384 base point.

Refuse wrong lengths, missing, swapped or surplus bytes, DER, compressed,
identity or off-curve points, coordinates outside the field, either scalar
outside `1..=n-1`, or `s > (n-1)/2`. After the fixed-size split, check both
halves even if one fails, including each half's encoding checks. Require
both to verify and return one hybrid verification error for a failure.

## Closed dispatch table

Each row using `01 / 02` represents two exact choices, in that order.
The algorithm registry supplies the mode, context and fingerprint domain
for each algorithm in the table. Counts are exact. `T` is the established
offline threshold, either one or two. `R` is the recovery threshold,
chosen at creation from one or two and at least `T`. It defaults to `T`.
The byte bounds cover the entire input to a single signing call.

| Version | Suite | Kind | Purpose | Algorithm | Signers | Public key source | Max signed bytes |
|---|---|---|---|---|---:|---|---:|
| `04` | `01 / 02` | `09` Version | Publisher (implicit) | `03 / 05` | 1 | Inline, publisher pin | 542 / 542 |
| `02` | `01 / 02` | `10` Birth | `01` Offline | `03 / 05` | T | Inline, pinned offline authority or pinned birth reference | 39,545 / 39,739 |
| `02` | `01 / 02` | `12` Namespace identity | `0f` Provisioner | `03 / 05` | 1 | Inline, provisioner pin | 2,944 / 3,041 |
| `02` | `01 / 02` | `45` Cover | `01` Offline | `03 / 05` | T | Inline, established offline authority | 1,106,856 / 1,107,050 |
| `02` | `01 / 02` | `45` Cover | `06` Head | `03 / 05` | 1 | Active head grant | 1,101,663 / 1,101,663 |
| `02` | `01 / 02` | `46` Receipt | `09` Witness | `03 / 05` | 1 | Active witness grant and pinned round | 333 / 333 |
| `02` | `01 / 02` | `47` Checkpoint | `01` Offline | `03 / 05` | T | Inline, established offline authority | 9,617 / 9,811 |
| `02` | `01 / 02` | `48` Retirement | `02` Recovery | `04` | R | Inline, retiring birth's pinned recovery authority | 602, sized for R = 2 |
| `02` | `01 / 02` | `49` Succession | `02` Recovery | `04` | R | Inline, retiring birth's pinned recovery authority | 602, sized for R = 2 |
| `02` | `01 / 02` | `4a` Recovery key proof | `02` Recovery | `04` | 1 | Inline, proposed recovery fingerprint | 242 |

Table tags are hexadecimal. Birth, namespace identity and cover have
test-format counterparts. Refuse every other combination before decoding
key and signature evidence.

For every kind, establish the expected scope, suite, purpose, exact
eligible authority and signer count from trusted state or a trusted
reference to the complete frame before relying on any declaration it carries.
For a birth, pin the expected volume and instance and the exact offline
set, threshold and suite, or pin the birth reference and check the entire
frame against it before using any declaration. The birth must match the
pin. For a successor birth, take its reference from the authenticated
succession. For a namespace identity, use the configured provisioner and
suite. The authenticated birth fixes the suite within its incarnation.

Cover zero requires the pinned offline authority. Read later covers with
the authority eligible at their position. Every later cover names the cover
before it in the chain by the reference of its complete frame. The signer
takes the lowest unoccupied cover number above that cover's number and
skips only occupied numbers. A number is occupied if the store holds any
object for it, valid or not. A reader requires a higher number and checks
the predecessor reference whatever the gap. Slot numbers follow one another
without gaps. Check these numbers, the predecessor references, birth and
incarnation against the authenticated state before it. List starts never
decrease. The last slot number and reference are those of its last slot.
For each list the signer names the lowest place, at or above the preceding
cover's list start, at which it read that slot. A slot does not carry its
own places. For each list the slot writer names the lowest place at which
it read and hash-checked the predecessor slot. The preceding cover's list
start limits only the choice of the last slot's places in a cover. A reader
does not refuse predecessor places for differing from a cover's places. A
reader confirms a place by reading the slot there and checking its hash.
Finding it elsewhere is a storage gap to repair and does not change the
cover's validity. A later cover without slots repeats the last slot and
list places of the preceding cover. Check the authority of each slot item
separately. A cover that merely decodes proves no history. Resolve all
three grant ID forms only against authenticated, active, unpaused grants in
scope for the action. Cover purpose `06` requires the head right (`0x200`).
Grant role `05` is the dedicated Head role. Role `06` is PauseLift and
confers the head right only if the right is set. Receipt purpose `09`
requires grant role `0a` (Witness) and the witness pinned for that place,
place incarnation and round.

## Signed bytes

**Alpha version.** The signature input starts with ASCII `GRANARY\0`
(eight octets including NUL), kind `0x09`, version `0x04`. The following
fields are in wire order.

| Field | Encoding |
|---|---|
| Volume | u8 byte count, then a lowercase DNS label, 1–63 bytes |
| Sequence | u64, positive. Never publish or select `u64::MAX` as a head |
| Parent | `00` at sequence one, otherwise `01` and the 33-byte parent reference |
| Writer, epoch | 16-byte writer ID, u64 epoch |
| Timestamp | i64 Unix seconds, u32 nanoseconds below 1,000,000,000 |
| Chunker | u8 byte count, then 1–255 UTF-8 bytes. Writers use the exact `ChunkerSpec` display text of `crates/granary-core/src/thresh.rs` at the commit named below. Decoders accept any nonempty UTF-8 within the bound and check compatibility separately |
| Tree references | 33-byte manifest reference, reserved octet `00`, 33-byte binmap reference, 33-byte sheaf reference |
| Signer | suite octet, algorithm octet, 32-byte key ID |

Append the raw public key and then the signature to store the record.
Their sizes come from the selected algorithm. There is no count or length
field for them. Recompute the ID from the received key and require the
algorithm and ID to match a trusted publisher fingerprint before checking
the signature over the received prefix. Trust lists may hold up to eight
fingerprints during a rotation. The alpha record carries no incarnation ID.
Keep the saved minimum version for the volume in its configured instance
across publisher key changes. Take the instance from trusted configuration,
such as the connection card, independently of publisher keys. A cached
version needs a still-trusted signature.

**Permanent.** The 21-byte signed record header is
`GRANARY\0 || kind || 02 || suite || purpose || flags || body_length:u64`.
The length counts only the body. Writers and readers require `0x07`.
The operation bits are `0x01` read, `0x02` decide and `0x04` delete.
After the body, append the signer count (u64), ordered
descriptors, and all inline keys in descriptor order. This is the common
prefix `P`. Each descriptor is
`purpose || principal[16] || algorithm || key_id[32] || grant_present`.
The purpose repeats the header purpose. For inline keys the last octet is
`00`. For a grant it is `01` followed by one of these grant IDs.

| Grant ID | Bytes |
|---|---|
| Birth | `00 \|\| index:u64` |
| Counted | `01 \|\| reference[33]` |
| Reset | `02 \|\| reference[33] \|\| index:u64` |

Indices start at one. Principals are opaque 16-byte IDs, including zero.
Sort descriptors lexicographically by
`(purpose, principal, key_id)` and require distinct principals and
fingerprints. Signer `i` signs `P || algorithm_i || key_id_i`, using the
exact 33 bytes from its descriptor. The extra selector is only in the
signing input. Append signatures to the stored record in descriptor
order. The algorithm fixes all key and signature lengths. Verify over
the received prefix and the selected descriptor bytes. Every supplied
signature must pass. The received or grant key must hash to the descriptor
fingerprint, and the principal, algorithm and fingerprint must match its
independently established authority for this purpose.

For birth, cover, slot, grant and setting, use the field order, encodings,
bounds and validation in `granary-core` at commit
`f4b1c1d62e4a938da3455fdc3222b1d3eb53b767`. Paths below are relative to
`crates/granary-core/src/`.

| Form | Definitions |
|---|---|
| Birth, route and line | `root/birth.rs`, `root/control_route.rs`, `encoding/record/position.rs` |
| Cover, position and slot | `encoding/control_cover.rs`, `encoding/control_slot.rs` |
| Grants, settings and scoped lists | `root/grant.rs`, `root/setting.rs`, `lists/ordered/scoped.rs`, `lists/ordered.rs` |
| Authority, receipt setup, envelope and extension fields | `encoding/record/authority_set.rs`, `root/receipt_setup.rs`, `encoding/record.rs`, `encoding/record/features.rs` |

The permanent format changes these definitions in five places.

1. Use version `02` in place of `03` throughout the inherited record
   encodings of that commit, including every ordered block, path row and
   list part, and in the grammar for required extensions. The kind selects
   the envelope. Among the inherited kinds, birth, namespace identity and
   cover use the signed header and trailer above. Inherited bound kinds
   keep their 19-byte envelope and end at the body. CustodyMarker and
   AuthorityInventory keep their 19-byte envelope and 32-byte checksum.
2. Omit raw keys from offline and recovery entries and receipt witness
   declarations. Use the suite's algorithm for each role and the new
   fingerprint encoding.
   In a grant holder entry, replace the 32-byte Ed25519 key with the full
   key of the suite's everyday algorithm and use that algorithm's tag and
   fingerprint.
3. Require a separate recovery set (`01` followed by the set). Check the
   offline and recovery thresholds, signer eligibility and the receipt
   quorum rules below.
4. Delete byte 1 (zero-based, the Ed25519 tag) of each 174-byte test birth
   profile to obtain the 173-byte permanent profile. The hash-suite byte
   stays `01` and the signed header supplies the signature suite.
5. Use the byte budgets below for these records, including the grant cap.

Each signature binds every byte of the body, including counts, reserved
fields and permitted extensions.

| Kind | Signed body |
|---|---|
| Birth | The pinned birth layout with the changes above. The initial line is the zero u64 generation followed by its nonzero 16-byte ID. |
| Namespace identity | Exact namespace identity payload, at most 239 bytes. The signature layer treats it as opaque. The consumer must establish that it identifies the expected namespace. |
| Cover | Birth reference, 16-byte incarnation, u64 cover number, predecessor (`00` or `01` and a cover reference), u64 last slot number, last slot reference, u64 list places A then B, u64 list starts A then B, u64 slot count, and each consecutive slot frame preceded by its u64 byte count. |
| Receipt | 16-byte round, 16-byte receipt place, 16-byte place incarnation, position. One witness signs a save for that position. |
| Checkpoint | Birth reference, position, i64 Unix seconds of issue (negative values encode pre-epoch times), u16 timestamp byte count and that many opaque bytes, at most 4,096. Zero count means absent. |
| Retirement | Retiring birth reference, its 16-byte incarnation, then `00` or `01` and the position known when signing. |
| Succession | Retiring birth reference, its 16-byte incarnation, retired algorithm octet, proved end position, nonzero 16-byte successor incarnation, successor birth reference, then `00` or `01` and the 33-byte reference of the checkpoint relied on. |
| Recovery key proof | Creator-generated challenge (32 bytes) followed by `01 \|\| BLAKE3-256(P_birth)`, where `P_birth` is the common prefix of the proposed birth before signatures. Use the proposed birth's suite in the proof header. |

A position is 130 bytes in this order: 16-byte incarnation, u64 cover
number, cover reference, u64 slot number, slot reference, two u64 list
places (A, B), two u64 list starts (A, B). The six cover and slot
coordinates are below `2^63`, as are predecessor slot numbers and places.
Slot predecessors use `00` for absent or `01` followed by number,
reference and places A then B. Cover zero has coordinates
`(0, 0, 0, 0, 1, 1)`, no predecessor and exactly the birth slot.

Authority sets contain a u64 threshold, u64 count and 49-byte entries
(`principal[16] || algorithm || key_id[32]`) in strict key ID order.
The count is at least the threshold and at most the number of complete
49-byte entries left after subtracting all other fields from the birth
body budget. Both sets share that budget. Offline entries and witnesses
use the everyday algorithm. Recovery entries use `04`. At creation and
admission, refuse thresholds that cannot be met by eligible keys of
distinct principals. A receipt place uses the 49-byte witness entry and
occupies 139 bytes. Count only saves for the identical position and pinned
round under its designation and receipt mode. Count each place, rollback
domain, principal and fingerprint at most once across all records. Apply
distinct principal and key counting to approvals across records too.

The creator makes and keeps a fresh, unpredictable challenge for each
proposed recovery key. Verify the proof against that challenge, the
independently computed prefix digest, proposed suite, principal and
fingerprint. Consume each challenge once. Require one proof per declared
key before publishing the exact birth frame. Proofs are setup evidence
and are never stored in the birth or published as volume records.

### Retirement and succession

The header suite of both is the suite of the retiring birth. The birth
reference and incarnation must name that birth.

Signing order: sign and save the retirement, establish the longest proved
history, then sign the succession. A reader may receive the succession
alone.

Once a retirement or succession passes the checks of its own framing,
retiring birth, scope, authority and recovery signatures, save the closure
at once, before checking the successor or the history. The incarnation is
then closed for good. Save the body of each such succession to detect
conflicts. A missing successor birth, an unsupported suite, a history
conflict or any other failed check of the successor prevents its adoption
and never cancels the closure.

The position in a retirement, if present, carries the retiring incarnation.
A different one does not cancel the closure and is shown as unknown. It is
information for the operator and proves nothing about history. It is absent
if no position was readable, and readers then show it as unknown. The
proved history can end before or after it.

The position in a succession is the proved end, belongs to the retiring
incarnation and alone decides which history continues. The successor birth
must match its reference and incarnation and carry the same volume label.
Its instance is the one in that birth. The successor incarnation must be
fresh for the volume. Refuse one that equals the retiring incarnation or
any earlier incarnation of the volume known to the reader. The recovery
signers check the full list of earlier incarnations and retired algorithms.

The retired algorithm is `00` for a planned succession that retires no
algorithm. The successor may then keep the suite. Otherwise it is an
algorithm contained in the everyday algorithm of the retiring suite: `03`
contains `03`, and `05` contains `05` and `03`. A hybrid names `03` when
ML-DSA-87 has fallen and `05` when P-384 has fallen or the combination is
withdrawn. Refuse a successor whose everyday algorithm contains an
algorithm retired by this or an earlier succession of the volume. If no
supported suite qualifies, the volume stays closed. After `03` is retired,
neither released suite qualifies and a new suite is needed.

An incarnation has one succession. Signing again to finish an interrupted
operation is allowed only with an identical body. Signatures over the same
body may differ. If two successions of one retiring birth pass the checks
of framing, retiring birth, scope, authority and recovery signatures and
have different bodies, stop using both successors and history derived from
either immediately upon detecting the conflict, including after a restart,
keep the incarnation closed and report both records. This holds even if a
successor is unavailable, unsupported or ineligible, or a history proof
fails. The remedy is a new birth pinned through a trusted channel. `R`
stolen recovery keys can therefore also stop an existing successor.

Save each closure, succession body and conflict in the reader's own state,
independently of the server, before acting on it. Never reopen a closed
incarnation. A server can still withhold these records from a reader that
has not seen them.

### Recovery trust

The birth fixes its separate recovery set for the whole incarnation.
Ordinary key changes cannot change it. Verify retirement or succession only
for a birth whose reference the reader saved before the compromise or
obtained through a trusted channel. Fingerprints of the retiring algorithm
alone cannot pin that birth for recovery.

Keep authenticated checkpoints independently of the server, taken before
any compromise. Take the first one, at cover zero, when the volume is
created. After an algorithm breaks, a later signature by it, the stated
issue time of a checkpoint, or a chain that extends an older checkpoint
proves nothing. Show the time since a checkpoint was retained from a
trusted local record, or report the age as unknown.

If a succession retires an algorithm, it must name a checkpoint, and its
proved end must be that checkpoint's position, with equal coordinates and
hashes. If it names none, do not follow the successor. The succession still
closes the incarnation, and its body counts for conflicts. Before signing,
the recovery signers check their copy of the exact frame, retained before
the break, or before the decision to withdraw an unbroken algorithm, or
obtained through a trusted channel that establishes this. They also check
its birth and incarnation. Later history is not carried forward and must be
published again. Without such a copy, keep the incarnation closed. Only
when the retired algorithm octet is `00` and the retiring algorithm is
still trusted is the checkpoint optional. That trust is the signers'
judgement. A reader whose release refuses the retiring algorithm does not
follow a successor that still contains it. If present in such a succession,
it must lie on the hash chain at or before the proved end.

A reader relies on the recovery signatures for the proved end and for the
signers' check of where the checkpoint came from. It need not hold the
checkpoint or establish its age. If it holds the referenced frame, it
checks the reference, birth and incarnation, and the position if an
algorithm is retired, otherwise the hash chain, and a failure counts as a
failed proof. A reader with no saved position starts from the signed proved
end. Positions of one incarnation are ordered by cover number, and equal
positions must match in full. A mismatch counts as a failed proof. A reader
whose saved position is at or before the proved end proves that position
through the committed hashes. A reader whose saved position is after it
proves the end against its own history, then stops using and reports
everything after it. This is the only permitted regression. Refuse every
other one. If a proof fails, do not follow the successor, save and report
the conflict, and wait for a position or successor birth pinned through a
trusted channel. The old incarnation stays closed. Verify earlier history
through the hashes and treat unproved history as untrusted.

| Compromise | What remains possible |
|---|---|
| Everyday key stolen | Act within its still-active grants. A head key can sign a fork or advance, or use up the cover numbers, which only a succession repairs. A witness key can sign false saves for its place. |
| Offline threshold stolen | Sign false offline checkpoints, grant changes and covers. The pinned recovery authority stays fixed. |
| One recovery key stolen | With `R = 1`, retire the incarnation or authorize an attacker successor. With `R = 2`, one key cannot do either alone. A compromised recovery key cannot be revoked within its incarnation. |
| ML-DSA-87 broken | Forge standard-suite publisher, grant and offline signatures, including receipts, checkpoints and births for readers relying on fingerprints alone. Recovery for a pinned birth still requires SLH-DSA and independent checkpoint evidence. The hybrid still requires its P-384 half. |

**Separation.** All these inputs and the earlier root and test-format
inputs begin with the same eight-byte magic. For any two different kinds,
the first difference is the kind at offset 8. For the same kind across
formats, offset 9 differs (`01` for the old root, `03` for test birth,
namespace identity and cover, `04` for the alpha, `02` for permanent).
Alpha suites differ in the trailing `suite || algorithm || key_id` selector
after the delimited version fields. In the same permanent
kind, different suites first differ at offset 10; for one suite, distinct
purposes (offline and head cover) first differ at offset 11. In the same
permanent format, the body length, count, descriptors and key lengths
delimit the common prefix. Within one record that prefix is identical for
its signers, and their final selectors differ first in the algorithm or key ID. This
argument compares bytes before signing or hashing.

## Size limits

For the alpha, the fields through the sheaf reference total at most 508
bytes. Add 34 for the signer, then key and signature. The frame caps are
7,761 bytes for standard and 7,954 for hybrid. An authority-log decision
carrying the frame in hex needs at most `3,228 + 2 × frame` bytes
(`crates/granary-core/src/authlog.rs` at the commit named above),
including record framing, or 18,750 and 19,136 bytes respectively.

For permanent records, let `B` be the body cap below and `N` the selected
count. A common prefix is at most `21 + B + 8 + N × D`. Start `D` at 51
bytes and add the exact inline key size or the grant ID size (9, 34 or
42 bytes). Add 33 to the prefix for the signing call, or `N × signature
size` for the stored frame. Check every term, including nested frames,
before allocating or creating the volume. Size each record for the
largest evidence it permits.

| Kind / purpose | Body cap | Stored cap (largest suite) |
|---|---:|---:|
| Birth | 34,197 | 49,152 |
| Namespace identity | 239 | 7,731 |
| Cover / offline | 1,101,508 | 1,116,463 |
| Cover / head | 1,101,508 | 1,106,353 |
| Receipt | 178 | 5,023 |
| Checkpoint | 4,269 | 19,224 |
| Retirement, succession (budgets) | 310 | 60,153 |
| Recovery key proof | 65 | 30,001 |

Birth leaves `49,152 - 21 - 8 - 2 × (51 + 2,689 + 4,723)` bytes for
the body. The namespace identity budget is `381 - 19 - 8 - 51 - 64`,
from the test probe in `crates/granary-core/src/testkit.rs` at the pinned
commit. The largest grant grows from 349 to
`349 - 32 + 2,689 = 3,006` bytes.

A slot is a bound wrapper capped at 65,536 bytes. It keeps its 19-byte
envelope (magic, kind, version, flags, u64 body length) and uses version
`02` in the permanent format. It spends 101 bytes through the item
length at slot zero, and 158 when a predecessor is present. This
leaves 65,435 or 65,378 bytes for a nonempty item. Covers budget
1,048,576 bytes for slot frames, plus eight bytes per length and 172
fixed body bytes. With at most one zero slot and minimum frame sizes
102 and 159, this budgets at most `1 + floor((1,048,576 - 102) / 159)
= 6,595` lengths. The total cover body budget is 1,101,508 bytes.

Size recovery records for two signers and a 310-byte body budget.
The input cap is 602 bytes (`21 + 310 + 8 + 2 × (51 + 64) + 33`).
The stored cap is 60,153 and the later-slot frame is 60,311 bytes,
leaving 5,225 in the 65,536-byte slot. A recovery key proof always has
one signer.

## Connection cards

Use the unsigned one-line Bech32m card with HRP `grancard-v2` and the
GranaryFS line limit below. The 1,024-byte decoded cap includes the
32-byte SHA-256 trailer over
`ASCII("granary.connection-card\0grancard-v2\0") || body`. The TLV envelope
uses a u8 field count, then tag (u8), length (u16) and value for each
field. The field ID is `tag & 0x7f` and the high bit marks a critical
field. IDs increase strictly. Emit suggested profile (`0x81`), 16-byte
nonzero instance ID (`0x82`), ASCII HTTPS endpoint base (`0x83`), TLS
pins (`0x84`), volume label (`0x85`), publisher fingerprints (`0x86`) and
optional organization (`0x0b`), in that order. Refuse ID zero, a known ID
with the wrong critical bit, reserved IDs 8–10 and unknown critical tags.
Skip other unknown noncritical fields at their declared length. The pin
and fingerprint fields each start with a u8 count (1–8), followed by
strictly increasing binary entries. The TLV length includes that count.
A pin is a 32-byte SHA-256 SPKI digest. Each fingerprint is the algorithm
octet followed by its 32-byte key ID. Get cards through a trusted channel.

Profile and volume are DNS labels of 1–63 bytes using `a`–`z`, `0`–`9`
and interior hyphens. An organization is 3–253 bytes with at least two
of these labels separated by dots and a letter starting the last label.
Apply `check_endpoint` and `endpoint::check_base` in `granary-net` at the
pinned commit for endpoint validation.

The total is `69 + P + V + A + 32p + 33f + O` bytes, with profile
and volume lengths `P,V` (1–63), endpoint length `A` (1–512), pin count
`p`, fingerprint count `f`, and `O` zero or three plus the organization
length (3–253). The constant includes both count octets, six TLV headers,
the field count, the instance ID and the trailer.

| Fingerprints | Pins | Max endpoint with 63-byte labels and no organization | Payload at a 512-byte endpoint |
|---:|---:|---:|---:|
| 1 | 1 | 512 | 772 |
| 8 | 1 | 512 | 1,003 |
| 1 | 8 | 512 | 996 |
| 8 | 8 | 309 | 1,227 |

Eight fingerprints and eight pins permit 433 endpoint bytes with
one-byte labels, or 53 with maximum labels and maximum organization.
The encoded line is at most 1,657 characters. The planned card creation
check reports the endpoint bytes available, up to 512, for the selected
fields, and reports how many remain after the endpoint is included. It
refuses combinations that exceed the budget and preserves every selected
pin and fingerprint. At import, each fingerprint
must use the everyday algorithm of at least one allowed read suite. The
signed record names the exact suite, and the program checks that suite at
each use. The planned read setting is `allowed_read_signature_suites`.
Creation and signing will use `allowed_create_signature_suites`. Both
default to allowing all supported suites.

## Signers and TLS

The signing interface exposes a key's algorithm and canonical public
key. It accepts the exact input bytes and returns the algorithm's exact
signature bytes or fails. Caller access to private material and repeatable
signatures are unnecessary. A file signer reads a versioned text key with
suite, algorithm, key material and checksum. The ML-DSA file holds a
32-byte seed. The hybrid file also holds the P-384 private key. Derive
the fingerprint on load, check the sidecar, keep private file permissions,
create atomically and wipe private material from memory. An HSM, PKCS#11
token or cloud key service must expose the corresponding canonical public
key and support the selected modes, context and randomization. The adapter
must produce the exact raw encoding (including normalization of the ECDSA
half). An adapter may hash the ECDSA input with SHA-384 if the service
accepts a digest. Pure ML-DSA and SLH-DSA take the prescribed message bytes.

Persist the signed frame and its operation identity before sending or
publishing it. Validate prepared writer intents with the record's decoder.
Reuse the stored bytes on retry. Recognize approvals and repeated
operations by signed content and operation identity. Sign a version,
round or batch once and commit to its rows by hash. Use recorded signed
fixtures where a test needs exact bytes.

The source code of Kryoptic 1.5.1 includes `CKM_ML_DSA` and the ML-DSA-87
parameter set (supported since 1.5.0). No signing run has been done.

Rates are signs/s and checks/s on one core with a 1,200-byte message and
`aws-lc-rs` 1.18.0. Hybrid rates are calculated from the sum of the times
for the two sequential operations.

| Algorithm | AMD Ryzen 9 5900XT, x86-64 Linux VM | Apple M4 Max, ARM, busy machine |
|---|---:|---:|
| Ed25519 | 104,294 / 33,395 | 165,600 / 47,700 |
| ECDSA P-384 | 14,620 / 6,305 | 18,800 / 8,400 |
| ML-DSA-65 | 7,775 / 24,737 | 14,800 / 43,800 |
| ML-DSA-87 | 6,327 / 15,854 | 11,400 / 27,900 |
| ML-DSA-87 + P-384 (calculated) | 4,416 / 4,511 | 7,097 / 6,456 |

GranaryFS clients, servers and metrics listeners use TLS 1.3 with the
X25519MLKEM768 key exchange and refuse a peer that does not offer it.
The planned policy will also limit certificate keys and handshake
signatures to ECDSA P-384 with SHA-384 and ML-DSA-87. The same list will
apply to client certificates and their certification chains. Server
authentication will use the pinned SPKI and its handshake proof without
chain validation. A P-384 certificate gives classical identity assurance.
TLS is independent of the volume suite. Proxies must pass TLS through,
and metrics collectors need the same key exchange.
The guide will use P-384 certificates and the loopback server ML-DSA-87.

Object-store connections have their own TLS settings. They offer
X25519MLKEM768 first, allow the provider's other default groups and
certificate algorithms and TLS 1.2, and apply the platform's certificate
check. Ed25519 verification of Nix
`narinfo` stays inside the Nix adapter. APT and RPM verify their own
package signatures.

## Refusal cases

- **Readers and servers:** Refuse unsupported versions, suites, kinds
  and purposes, reserved algorithms, invalid scope or flags, incorrect
  suite and algorithm pairs, mismatched hash suites and downgrade requests.
  Release builds refuse test-only suites. Refuse malformed, truncated,
  extra or oversized bytes, wrong signer count or order, duplicate
  principals or fingerprints, and any missing or ineligible key, pin,
  grant or signature. Check altered key IDs and keys independently.
- **Publishers and servers:** Refuse a disallowed signing suite, an offline
  or recovery threshold outside `1..=2`, a recovery threshold below the
  offline threshold, a configuration exceeding any cap, a shared or
  unproved recovery authority, a key file of the wrong version, a bad
  checksum, an inconsistent public sidecar, or a signer producing
  nonconforming evidence. Require canonical hybrid signatures before
  storing them.
- **Readers and recovery tools:** Refuse an untrusted checkpoint, a
  rollback other than the one required by a succession whose end is proved,
  a different hash at a saved position, a mismatched retiring or successor
  birth, a reused incarnation, a successor containing a retired algorithm,
  the successor in a succession that retires an algorithm and names no
  checkpoint, both successors when two authenticated successions of one
  birth have different bodies, and a suite change within an incarnation.
  None of these reopens a closed incarnation.
- **Card import and enrollment:** Refuse old card versions, malformed
  TLVs or checksums, invalid endpoints, zero, duplicate or out-of-order
  pins and fingerprints, and any fingerprint with no matching allowed
  read suite. Fingerprint text parsing also refuses noncanonical hex and
  wrong lengths. Enrollment refuses credential arguments starting with
  `mldsa87:`, `mldsa87-p384:`, or `ed25519:` before looking up a certificate
  file, even if the suffix is malformed. For a relative certificate filename
  starting with one of these prefixes, put `./` before the name. Suite
  policy refuses malformed settings and test-only suite numbers in records,
  settings and command-line selection.
- **GranaryFS TLS clients and servers:** Refuse any other exchange or
  signature scheme and any other certificate key type, including RSA
  of any size, P-256, P-521, Ed25519, ML-DSA-44 and ML-DSA-65. Refuse
  a client chain using a disallowed key or signature and refuse an
  unpinned server key. Object-store connections apply their own provider
  and certificate validation.
