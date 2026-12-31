// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Framing for records in the test environment.
//!
//! # Common conformance matrix
//!
//! Writers use test grammar 03 and flags 07. Readers check the expected kind,
//! grammar, operation and byte limits. Record identity covers the entire
//! record, including its trailer.
//!
//! | Form | Framing and authority check | Refusal cases |
//! | --- | --- | --- |
//! | Signed | Birth, namespace identity and cover select the ordered Ed25519 trailer. Verify the exact prefix and the eligible signer purpose, principal, key and grant. | Wrong domain, scope, purpose, key, algorithm, counts, order, signatures or trailer. |
//! | Custody | Marker and inventory end in the 32-byte derive-key checksum. Verify it over the received prefix with the custody context and match separately held custody evidence. | Wrong checksum, domain, scope, extra or short trailer, or absent custody evidence. |
//! | Bound | The record ends with its body. The owning proof binds its exact bytes or typed hash and establishes its scope. | Wrong parent or reference, unexpected trailer, unknown required form or operation. |
//! | Position | Line is 24 bytes and position is 40 bytes. Enclosing evidence is 41 bytes and needs inclusion in the released entry or selected reset. Established evidence is 75 bytes and needs the exact independently proved predecessor. | Wrong arm, zero line ID, inconsistent zero entry and index, wrong end kind for the generation or entry, missing or mismatched proof, or a same-line predecessor at or after the enclosing entry. |

use super::{Cursor, DecodeError, MAGIC, TEST_VERSION};
use crate::enrollment::{PRINCIPAL_ID_LEN, PrincipalId};
use crate::hash::{DIGEST_LEN, GrainId, GrainIdHasher, HashAlgorithm};
use crate::root::GrantId;
use crate::sheaf::take_id;

mod authority_set;
pub use authority_set::{AuthorityKey, AuthoritySet};
mod features;
pub(crate) use features::EXTENSION_PAYLOAD_MAX_BYTES;
pub use features::{Extension, Extensions, FeatureId, take_required_feature_ids};
mod position;
pub use position::{End, Line, Position, PositionEvidence};

pub(crate) const HEADER_LEN: usize = MAGIC.len() + 3 + size_of::<u64>();
pub(crate) const OPERATION_FLAGS: u8 = 7;
/// Maximum size of a complete test-format birth record.
pub(crate) const BIRTH_MAX_BYTES: usize = 49_152;
/// Context string for the `BLAKE3` derive-key checksum on custody records.
///
/// Callers of [`open_custody_record`] compute and verify the checksum over
/// [`CustodyRecord::authenticated_prefix`] against [`CustodyRecord::checksum`]
/// using this context; framing itself does not verify it.
pub const CUSTODY_CHECKSUM_CONTEXT: &str = "granary storage custody marker";
const RESERVED_RECORD_KINDS: [u8; 2] = [0x0d, 0x0e];
/// Byte length of the trailing custody checksum.
pub(crate) const CUSTODY_CHECKSUM_LEN: usize = DIGEST_LEN;
const SIGNATURE_LEN: usize = crate::signature::ED25519_SIG_LEN;
pub(crate) const ED25519: u8 = crate::signature::SignatureAlgorithm::Ed25519 as u8;
const PROVISIONER_PURPOSE: u8 = 0x0f;
const MIN_DESCRIPTOR_LEN: usize = 1 + PRINCIPAL_ID_LEN + 1 + DIGEST_LEN + 1;

/// Trailer family selected by a [`RecordKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrailerFamily {
    /// No trailer: the record ends at the last byte of its body.
    Bound,
    /// Ordered signer descriptors followed by one `Ed25519` signature per descriptor.
    Signed,
    /// Fixed 32-byte `BLAKE3` derive-key checksum over the envelope and body.
    Custody,
}

impl std::fmt::Display for TrailerFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bound => f.write_str("bound"),
            Self::Signed => f.write_str("signed"),
            Self::Custody => f.write_str("custody"),
        }
    }
}

/// Kind tags for the test-environment record grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    FolderPart = 0x0b,
    FilePart = 0x0c,
    PlainPiece = 0x0f,
    Birth = 0x10,
    VolumeRules = 0x11,
    NamespaceIdentity = 0x12,
    CustodyMarker = 0x13,
    AuthorityInventory = 0x14,
    OrderedBlock = 0x15,
    CardIdentity = 0x19,
    RuleRow = 0x1a,
    DependencyRow = 0x1d,
    PackageFacts = 0x1e,
    Slot = 0x44,
    Cover = 0x45,
    Grant = 0x70,
    Setting = 0x7c,
    PathRow = 0x84,
    FactRow = 0xaf,
}

impl RecordKind {
    /// Resolves a tag in the record registry.
    ///
    /// # Errors
    /// Returns [`RecordDecodeError::UnknownKind`] for any unregistered tag.
    const fn from_tag(tag: u8) -> Result<Self, RecordDecodeError> {
        match tag {
            0x0b => Ok(Self::FolderPart),
            0x0c => Ok(Self::FilePart),
            0x0f => Ok(Self::PlainPiece),
            0x10 => Ok(Self::Birth),
            0x11 => Ok(Self::VolumeRules),
            0x12 => Ok(Self::NamespaceIdentity),
            0x13 => Ok(Self::CustodyMarker),
            0x14 => Ok(Self::AuthorityInventory),
            0x15 => Ok(Self::OrderedBlock),
            0x19 => Ok(Self::CardIdentity),
            0x1a => Ok(Self::RuleRow),
            0x1d => Ok(Self::DependencyRow),
            0x1e => Ok(Self::PackageFacts),
            0x44 => Ok(Self::Slot),
            0x45 => Ok(Self::Cover),
            0x70 => Ok(Self::Grant),
            0x7c => Ok(Self::Setting),
            0x84 => Ok(Self::PathRow),
            0xaf => Ok(Self::FactRow),
            _ => Err(RecordDecodeError::UnknownKind { tag }),
        }
    }

    /// Returns the trailer family carried by records of this kind.
    #[must_use]
    const fn trailer_family(self) -> TrailerFamily {
        match self {
            Self::Birth | Self::NamespaceIdentity | Self::Cover => TrailerFamily::Signed,
            Self::CustodyMarker | Self::AuthorityInventory => TrailerFamily::Custody,
            Self::FolderPart
            | Self::FilePart
            | Self::PlainPiece
            | Self::VolumeRules
            | Self::OrderedBlock
            | Self::CardIdentity
            | Self::RuleRow
            | Self::DependencyRow
            | Self::PackageFacts
            | Self::Slot
            | Self::Grant
            | Self::Setting
            | Self::PathRow
            | Self::FactRow => TrailerFamily::Bound,
        }
    }
}

/// Operation whose must-understand bit applies at a record or extension point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordOperation {
    Read = 1,
    Decide = 2,
    Delete = 4,
}

impl RecordOperation {
    /// Resolves a single-bit operation tag.
    ///
    /// # Errors
    /// Returns [`RecordDecodeError::InvalidOperation`] for zero, combined masks
    /// and unknown operation bits.
    pub(crate) const fn from_tag(operation: u8) -> Result<Self, RecordDecodeError> {
        match operation {
            1 => Ok(Self::Read),
            2 => Ok(Self::Decide),
            4 => Ok(Self::Delete),
            _ => Err(RecordDecodeError::InvalidOperation { operation }),
        }
    }

    /// Checks whether `flags` requires understanding for this operation.
    ///
    /// # Errors
    /// Returns [`RecordDecodeError::InvalidFlags`] when any bit outside `0x07` is set.
    pub(crate) const fn is_required_by(self, flags: u8) -> Result<bool, RecordDecodeError> {
        if let Err(error) = check_operation_flags(flags) {
            return Err(error);
        }
        Ok(flags & self as u8 != 0)
    }
}

impl std::fmt::Display for RecordOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read => f.write_str("read"),
            Self::Decide => f.write_str("decide"),
            Self::Delete => f.write_str("delete"),
        }
    }
}

/// A borrowed frame whose body and trailer have been delimited.
#[derive(Debug, Clone, Copy)]
pub struct RecordEnvelope<'a> {
    kind: RecordKind,
    bytes: &'a [u8],
    body: &'a [u8],
    trailer: &'a [u8],
}

impl<'a> RecordEnvelope<'a> {
    /// Returns the exact bytes of the declared body.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }
}

/// A structurally checked, unverified custody record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyRecord<'a> {
    authenticated_prefix: &'a [u8],
    checksum: &'a [u8; CUSTODY_CHECKSUM_LEN],
}

impl<'a> CustodyRecord<'a> {
    /// Returns the received bytes from the magic through the end of the body.
    #[must_use]
    pub const fn authenticated_prefix(&self) -> &'a [u8] {
        self.authenticated_prefix
    }

    /// Returns the trailing 32-byte custody checksum.
    #[must_use]
    pub const fn checksum(&self) -> &'a [u8; CUSTODY_CHECKSUM_LEN] {
        self.checksum
    }
}

/// A checked frame whose declared body is either complete or a truncated prefix.
#[derive(Debug, Clone, Copy)]
pub(super) enum RecordEnvelopePrefix<'a> {
    Complete(RecordEnvelope<'a>),
    TruncatedBody(&'a [u8]),
}

/// A signer named by a signed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerDescriptor<'a> {
    /// Purpose tag of the signature.
    pub purpose: u8,
    /// Exact enrolled principal named in the descriptor.
    pub principal: PrincipalId,
    /// SHA-256 key identifier carried in the descriptor.
    pub key_id: &'a [u8; DIGEST_LEN],
    /// Canonical grant identifier bytes, excluding the option tag.
    pub grant_id: Option<&'a [u8]>,
}

/// A structurally checked, unauthenticated signed record.
#[derive(Debug)]
pub struct SignedRecord<'a> {
    signed_prefix: &'a [u8],
    descriptors: Vec<SignerDescriptor<'a>>,
    signatures: &'a [[u8; SIGNATURE_LEN]],
}

impl<'a> SignedRecord<'a> {
    /// Returns the received bytes from the magic through the last descriptor.
    #[must_use]
    pub const fn signed_prefix(&self) -> &'a [u8] {
        self.signed_prefix
    }

    /// Returns the strictly ordered signer descriptors.
    #[must_use]
    pub fn descriptors(&self) -> &[SignerDescriptor<'a>] {
        &self.descriptors
    }

    /// Returns the borrowed signatures in descriptor order.
    #[must_use]
    pub const fn signatures(&self) -> &'a [[u8; SIGNATURE_LEN]] {
        self.signatures
    }
}

/// A record framing failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordDecodeError {
    Decode(DecodeError),
    UnknownKind {
        tag: u8,
    },
    UnexpectedKind {
        tag: u8,
    },
    UnknownVersion {
        version: u8,
    },
    InvalidFlags {
        flags: u8,
    },
    InvalidOperation {
        operation: u8,
    },
    WrongTrailerFamily {
        expected: TrailerFamily,
        got: TrailerFamily,
    },
    UnsupportedFeature {
        feature: FeatureId,
        operation: RecordOperation,
    },
    LengthOverflow,
    TooLarge,
    InvalidSigner,
    SignerOrder,
    SignerCount,
    /// Reservation for record encoding or decoding failed.
    AllocationFailed,
    UnsignedKind,
}

impl From<DecodeError> for RecordDecodeError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl std::fmt::Display for RecordDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decode(error) => error.fmt(f),
            Self::UnknownKind { tag } => write!(f, "unknown record kind 0x{tag:02x}"),
            Self::UnexpectedKind { tag } => write!(f, "unexpected record kind 0x{tag:02x}"),
            Self::UnknownVersion { version } => write!(f, "unknown record version {version}"),
            Self::InvalidFlags { flags } => write!(f, "invalid record flags 0x{flags:02x}"),
            Self::InvalidOperation { operation } => {
                write!(f, "invalid record operation 0x{operation:02x}")
            }
            Self::WrongTrailerFamily { expected, got } => {
                write!(
                    f,
                    "wrong record trailer family: expected {expected}, got {got}"
                )
            }
            Self::UnsupportedFeature { feature, operation } => {
                write!(f, "unsupported required {feature} for {operation}")
            }
            Self::LengthOverflow => f.write_str("record length overflow"),
            Self::TooLarge => f.write_str("record exceeds byte limit"),
            Self::InvalidSigner => f.write_str("invalid signer descriptor"),
            Self::SignerOrder => f.write_str("signer descriptors are out of order or duplicated"),
            Self::SignerCount => f.write_str("invalid signer count"),
            Self::AllocationFailed => f.write_str("could not reserve space for record data"),
            Self::UnsignedKind => f.write_str("record kind has no signed trailer"),
        }
    }
}

impl std::error::Error for RecordDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

/// Admits only the test environment.
fn check_version(version: u8) -> Result<(), RecordDecodeError> {
    if version == TEST_VERSION {
        Ok(())
    } else {
        Err(RecordDecodeError::UnknownVersion { version })
    }
}

/// Checks that `version` and `expected_version` are supported and equal.
///
/// Validates `version` before `expected_version`, then refuses any mismatch
/// with the received `version`.
fn check_expected_version(version: u8, expected_version: u8) -> Result<(), RecordDecodeError> {
    check_version(version)?;
    check_version(expected_version)?;
    if version != expected_version {
        return Err(RecordDecodeError::UnknownVersion { version });
    }
    Ok(())
}

/// Checks that `flags` sets only defined operation bits (`0x00..=0x07`).
const fn check_operation_flags(flags: u8) -> Result<(), RecordDecodeError> {
    if flags & !OPERATION_FLAGS != 0 {
        return Err(RecordDecodeError::InvalidFlags { flags });
    }
    Ok(())
}

/// Checks that the fixed header and declared body fit the supplied limit.
fn check_record_len(body_len: u64, cap: usize) -> Result<usize, RecordDecodeError> {
    let body_len = usize::try_from(body_len).map_err(|_| RecordDecodeError::LengthOverflow)?;
    let len = HEADER_LEN
        .checked_add(body_len)
        .ok_or(RecordDecodeError::LengthOverflow)?;
    if len > cap {
        return Err(RecordDecodeError::TooLarge);
    }
    Ok(body_len)
}

/// Takes a u64-length-prefixed byte field that fits the cap and remaining input.
///
/// # Errors
/// Returns `CapExceeded` for a length over the cap or `Truncated` for missing bytes.
pub(crate) fn take_bounded_bytes<'a>(
    cursor: &mut Cursor<'a>,
    cap: usize,
    what: &'static str,
) -> Result<&'a [u8], DecodeError> {
    let got = cursor.u64()?;
    if got > cap as u64 {
        return Err(DecodeError::CapExceeded {
            what,
            got,
            cap: cap as u64,
        });
    }
    let len = usize::try_from(got).map_err(|_| DecodeError::Truncated)?;
    cursor.take(len)
}

/// Emits a u64 byte count and the exact bytes.
pub(crate) fn write_bytes(bytes: &[u8], write: &mut impl FnMut(&[u8])) {
    write(&(bytes.len() as u64).to_be_bytes());
    write(bytes);
}

/// Writes the fixed header for a record with the declared body length.
///
/// The caller bounds the completed object including its trailer.
///
/// # Errors
/// Refuses an unsupported version and a header plus body that cannot fit the cap.
pub fn record_envelope(
    kind: RecordKind,
    version: u8,
    body_len: u64,
    cap: usize,
) -> Result<[u8; HEADER_LEN], RecordDecodeError> {
    check_version(version)?;
    check_record_len(body_len, cap)?;
    let mut header = [0; HEADER_LEN];
    let (magic, rest) = header.split_at_mut(MAGIC.len());
    let (dispatch, length) = rest.split_at_mut(3);
    magic.copy_from_slice(&MAGIC);
    dispatch.copy_from_slice(&[kind as u8, version, OPERATION_FLAGS]);
    length.copy_from_slice(&body_len.to_be_bytes());
    Ok(header)
}

/// Encodes one complete bound record whose body `write_body` appends, within `cap` bytes.
///
/// `write_body` bounds its own output: the length is checked after it has run.
///
/// # Errors
/// Refuses kinds that need a trailer, failure to reserve `cap` bytes and a
/// record over the cap.
pub(crate) fn encode_bound_record(
    kind: RecordKind,
    cap: usize,
    write_body: impl FnOnce(&mut Vec<u8>),
) -> Result<Vec<u8>, RecordDecodeError> {
    check_bound_kind(kind)?;
    encode_record(kind, cap, |bytes| {
        write_body(bytes);
        Ok(())
    })
}

/// Encodes the header and body for any record kind, leaving its trailer to the caller.
///
/// `write_body` bounds its own output. The cap applies to the completed record,
/// and this function checks that the header and body fit within it.
///
/// # Errors
/// Returns body writer errors, reservation failure or a header and body that exceed the cap.
pub(crate) fn encode_record(
    kind: RecordKind,
    cap: usize,
    write_body: impl FnOnce(&mut Vec<u8>) -> Result<(), RecordDecodeError>,
) -> Result<Vec<u8>, RecordDecodeError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(cap)
        .map_err(|_| RecordDecodeError::AllocationFailed)?;
    write_body(&mut bytes)?;
    let header = record_envelope(kind, TEST_VERSION, bytes.len() as u64, cap)?;
    bytes.extend_from_slice(&header);
    // Move the just-appended header ahead of the measured body.
    bytes.rotate_right(HEADER_LEN);
    Ok(bytes)
}

/// Encodes the namespace frame through its sole provisioner descriptor.
pub(crate) fn encode_provisioner_signed_prefix(
    principal: PrincipalId,
    key_id: &[u8; DIGEST_LEN],
    cap: usize,
    write_body: impl FnOnce(&mut Vec<u8>),
) -> Result<Vec<u8>, RecordDecodeError> {
    let mut bytes = encode_record(RecordKind::NamespaceIdentity, cap, |bytes| {
        write_body(bytes);
        Ok(())
    })?;
    // The reserved capacity must fit the descriptor and the caller's signature.
    if bytes.len() > cap.saturating_sub(size_of::<u64>() + MIN_DESCRIPTOR_LEN + SIGNATURE_LEN) {
        return Err(RecordDecodeError::TooLarge);
    }
    bytes.extend_from_slice(&1_u64.to_be_bytes());
    bytes.push(PROVISIONER_PURPOSE);
    bytes.extend_from_slice(principal.as_bytes());
    bytes.push(ED25519);
    bytes.extend_from_slice(key_id);
    bytes.push(0); // Absent grant.
    Ok(bytes)
}

/// Opens a bounded frame for one expected kind and raw operation tag (`1`, `2`, `4`).
///
/// # Errors
/// Refuses frames over the cap, invalid operation tags, malformed envelopes,
/// reserved kinds and unsupported dispatch.
pub fn open_record_envelope(
    bytes: &[u8],
    expected_kind: RecordKind,
    expected_version: u8,
    operation: u8,
    cap: usize,
) -> Result<RecordEnvelope<'_>, RecordDecodeError> {
    if bytes.len() > cap {
        return Err(RecordDecodeError::TooLarge);
    }
    let operation = RecordOperation::from_tag(operation)?;
    open_record_for_operation(bytes, expected_kind, expected_version, operation, cap)
}

/// Opens a bounded frame for one expected kind and typed [`RecordOperation`].
///
/// # Errors
/// Refuses frames over the cap, malformed envelopes, reserved outer record
/// kinds via [`RecordDecodeError::UnsupportedFeature`] and unsupported dispatch.
pub fn open_record_for_operation(
    bytes: &[u8],
    expected_kind: RecordKind,
    expected_version: u8,
    operation: RecordOperation,
    cap: usize,
) -> Result<RecordEnvelope<'_>, RecordDecodeError> {
    match open_record_envelope_prefix(bytes, expected_kind, expected_version, operation, cap)? {
        RecordEnvelopePrefix::Complete(envelope) => Ok(envelope),
        RecordEnvelopePrefix::TruncatedBody(_) => Err(DecodeError::Truncated.into()),
    }
}

/// Opens a complete envelope or borrows the received prefix of a short body.
///
/// Dispatch is checked before the body is delimited. Only a complete body
/// produces a [`RecordEnvelope`], with the trailer framed according to its kind.
///
/// # Errors
/// Refuses oversized frames, malformed headers, reserved kinds, unsupported
/// dispatch and, when the declared body is complete, trailing bytes that do not
/// fit a bound or custody trailer. The bytes after a signed body are returned
/// unchecked, even when there are none; [`open_signed_record`] checks them.
pub(super) fn open_record_envelope_prefix(
    bytes: &[u8],
    expected_kind: RecordKind,
    expected_version: u8,
    operation: RecordOperation,
    cap: usize,
) -> Result<RecordEnvelopePrefix<'_>, RecordDecodeError> {
    if bytes.len() > cap {
        return Err(RecordDecodeError::TooLarge);
    }
    let mut cursor = Cursor::new(bytes);
    if cursor.take(MAGIC.len())? != MAGIC {
        return Err(DecodeError::BadMagic.into());
    }
    let tag = cursor.u8()?;
    let version = cursor.u8()?;
    check_expected_version(version, expected_version)?;
    if RESERVED_RECORD_KINDS.contains(&tag) {
        let flags = cursor.u8()?;
        check_operation_flags(flags)?;
        return Err(RecordDecodeError::UnsupportedFeature {
            feature: FeatureId::ReservedRecordKind(tag),
            operation,
        });
    }
    let kind = RecordKind::from_tag(tag)?;
    if kind != expected_kind {
        return Err(RecordDecodeError::UnexpectedKind { tag });
    }
    let flags = cursor.u8()?;
    if flags != OPERATION_FLAGS {
        return Err(RecordDecodeError::InvalidFlags { flags });
    }
    let body_len = check_record_len(cursor.u64()?, cap)?;
    if body_len > cursor.remaining() {
        return Ok(RecordEnvelopePrefix::TruncatedBody(
            cursor.remaining_bytes(),
        ));
    }
    let body = cursor.take(body_len)?;
    let trailer = match kind.trailer_family() {
        TrailerFamily::Bound => &[],
        TrailerFamily::Signed => cursor.take(cursor.remaining())?,
        TrailerFamily::Custody => cursor.take(CUSTODY_CHECKSUM_LEN)?,
    };
    cursor.finish()?;
    Ok(RecordEnvelopePrefix::Complete(RecordEnvelope {
        kind,
        bytes,
        body,
        trailer,
    }))
}

/// Returns the body of a bound record, refusing records from other trailer families.
///
/// # Errors
/// Returns [`RecordDecodeError::WrongTrailerFamily`] for signed and custody records.
pub const fn open_bound_record(envelope: RecordEnvelope<'_>) -> Result<&[u8], RecordDecodeError> {
    match check_bound_kind(envelope.kind) {
        Ok(()) => Ok(envelope.body),
        Err(error) => Err(error),
    }
}

/// Checks that records of `kind` end with their body.
const fn check_bound_kind(kind: RecordKind) -> Result<(), RecordDecodeError> {
    match kind.trailer_family() {
        TrailerFamily::Bound => Ok(()),
        got => Err(RecordDecodeError::WrongTrailerFamily {
            expected: TrailerFamily::Bound,
            got,
        }),
    }
}

/// Borrows the received magic through the end of the body and the final
/// 32-byte custody checksum. The envelope has checked their widths.
/// The caller verifies the checksum over that prefix using
/// [`CUSTODY_CHECKSUM_CONTEXT`].
///
/// # Errors
/// Returns [`RecordDecodeError::WrongTrailerFamily`] for signed and bound records.
pub fn open_custody_record(
    envelope: RecordEnvelope<'_>,
) -> Result<CustodyRecord<'_>, RecordDecodeError> {
    let got = envelope.kind.trailer_family();
    if !matches!(got, TrailerFamily::Custody) {
        return Err(RecordDecodeError::WrongTrailerFamily {
            expected: TrailerFamily::Custody,
            got,
        });
    }
    let (authenticated_prefix, checksum) = envelope
        .bytes
        .split_last_chunk()
        .ok_or(DecodeError::Truncated)?;
    Ok(CustodyRecord {
        authenticated_prefix,
        checksum,
    })
}

/// Splits a signed record at the received prefix boundary.
///
/// Checks descriptor form, order and signature widths. The caller determines
/// signer eligibility and verifies the signatures.
///
/// # Errors
/// Refuses bound kinds with [`RecordDecodeError::UnsignedKind`], custody kinds
/// with [`RecordDecodeError::WrongTrailerFamily`], malformed signed trailers
/// and allocation failures.
pub fn open_signed_record(
    envelope: RecordEnvelope<'_>,
) -> Result<SignedRecord<'_>, RecordDecodeError> {
    match envelope.kind.trailer_family() {
        TrailerFamily::Signed => {}
        TrailerFamily::Bound => return Err(RecordDecodeError::UnsignedKind),
        got @ TrailerFamily::Custody => {
            return Err(RecordDecodeError::WrongTrailerFamily {
                expected: TrailerFamily::Signed,
                got,
            });
        }
    }
    let mut cursor = Cursor::new(envelope.trailer);
    let count = usize::try_from(cursor.u64()?).map_err(|_| RecordDecodeError::SignerCount)?;
    if count == 0
        || (envelope.kind == RecordKind::NamespaceIdentity && count != 1)
        || count > cursor.remaining() / (MIN_DESCRIPTOR_LEN + SIGNATURE_LEN)
    {
        return Err(RecordDecodeError::SignerCount);
    }

    // The byte-fit check above bounds the signature product and reservation.
    let signature_bytes = count
        .checked_mul(SIGNATURE_LEN)
        .ok_or(RecordDecodeError::LengthOverflow)?;
    let descriptor_bytes = cursor
        .remaining()
        .checked_sub(signature_bytes)
        .ok_or(RecordDecodeError::LengthOverflow)?;
    let mut descriptor_cursor = Cursor::new(cursor.take(descriptor_bytes)?);
    let mut descriptors = Vec::new();
    descriptors
        .try_reserve_exact(count)
        .map_err(|_| RecordDecodeError::AllocationFailed)?;
    let mut previous = None;
    for _ in 0..count {
        let descriptor = take_signer_descriptor(&mut descriptor_cursor, envelope.kind)?;
        let order = (descriptor.purpose, descriptor.principal, descriptor.key_id);
        if previous.is_some_and(|previous| previous >= order) {
            return Err(RecordDecodeError::SignerOrder);
        }
        previous = Some(order);
        descriptors.push(descriptor);
    }
    descriptor_cursor.finish()?;

    let prefix_len = envelope
        .bytes
        .len()
        .checked_sub(signature_bytes)
        .ok_or(RecordDecodeError::LengthOverflow)?;
    let (signed_prefix, signatures) = envelope
        .bytes
        .split_at_checked(prefix_len)
        .ok_or(DecodeError::Truncated)?;
    let (signatures, []) = signatures.as_chunks::<SIGNATURE_LEN>() else {
        return Err(DecodeError::Truncated.into());
    };
    Ok(SignedRecord {
        signed_prefix,
        descriptors,
        signatures,
    })
}

/// Takes one descriptor and checks its permitted purpose and grant form.
fn take_signer_descriptor<'a>(
    cursor: &mut Cursor<'a>,
    kind: RecordKind,
) -> Result<SignerDescriptor<'a>, RecordDecodeError> {
    let purpose = cursor.u8()?;
    let principal = PrincipalId::from_bytes(cursor.array()?);
    if cursor.u8()? != ED25519 {
        return Err(RecordDecodeError::InvalidSigner);
    }
    let key_id = cursor
        .take(DIGEST_LEN)?
        .try_into()
        .map_err(|_| DecodeError::Truncated)?;
    let grant_id = match (kind, purpose, cursor.u8()?) {
        (RecordKind::Birth | RecordKind::Cover, 1, 0)
        | (RecordKind::NamespaceIdentity, PROVISIONER_PURPOSE, 0) => None,
        (RecordKind::Cover, 6, 1) => {
            let grant = cursor.remaining_bytes();
            GrantId::take(cursor).map_err(|error| match error {
                DecodeError::Truncated => error.into(),
                _ => RecordDecodeError::InvalidSigner,
            })?;
            Some(cursor.consumed_bytes(grant)?)
        }
        _ => return Err(RecordDecodeError::InvalidSigner),
    };
    Ok(SignerDescriptor {
        purpose,
        principal,
        key_id,
        grant_id,
    })
}

/// Hashes the complete supplied bytes, including any trailer, with BLAKE3.
///
/// # Errors
/// Refuses inputs exceeding the supplied cap.
pub fn hash_record(bytes: &[u8], cap: usize) -> Result<GrainId, RecordDecodeError> {
    if bytes.len() > cap {
        return Err(RecordDecodeError::TooLarge);
    }
    let mut hasher = GrainIdHasher::new(HashAlgorithm::Blake3);
    hasher.update(bytes);
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::genesis_child_records;
