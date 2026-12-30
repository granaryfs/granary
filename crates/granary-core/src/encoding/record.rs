// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Framing for records in the test environment.

use super::{Cursor, DecodeError, MAGIC, TEST_VERSION};
use crate::enrollment::{PRINCIPAL_ID_LEN, PrincipalId};
use crate::hash::{DIGEST_LEN, GrainId, GrainIdHasher, HashAlgorithm};
use crate::sheaf::take_id;

pub(crate) const HEADER_LEN: usize = MAGIC.len() + 3 + size_of::<u64>();
pub(crate) const OPERATION_FLAGS: u8 = 7;
/// Maximum size of a complete test-format birth record.
pub(crate) const BIRTH_MAX_BYTES: usize = 49_152;
/// Maximum size of a complete test-format cover record.
pub(crate) const COVER_MAX_BYTES: usize = 1_130_496;
const SIGNATURE_LEN: usize = 64;
const MIN_DESCRIPTOR_LEN: usize = 1 + PRINCIPAL_ID_LEN + 1 + DIGEST_LEN + 1;

/// Kind tags for the test-environment record grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    FolderPart = 0x0b,
    FilePart = 0x0c,
    PlainPiece = 0x0f,
    Birth = 0x10,
    VolumeRules = 0x11,
    OrderedBlock = 0x15,
    RuleRow = 0x1a,
    DependencyRow = 0x1d,
    PackageFacts = 0x1e,
    Slot = 0x44,
    Cover = 0x45,
    Grant = 0x70,
    Setting = 0x7c,
    FactRow = 0xaf,
}

impl RecordKind {
    /// Resolves a tag in the record registry.
    fn from_tag(tag: u8) -> Result<Self, RecordDecodeError> {
        match tag {
            0x0b => Ok(Self::FolderPart),
            0x0c => Ok(Self::FilePart),
            0x0f => Ok(Self::PlainPiece),
            0x10 => Ok(Self::Birth),
            0x11 => Ok(Self::VolumeRules),
            0x15 => Ok(Self::OrderedBlock),
            0x1a => Ok(Self::RuleRow),
            0x1d => Ok(Self::DependencyRow),
            0x1e => Ok(Self::PackageFacts),
            0x44 => Ok(Self::Slot),
            0x45 => Ok(Self::Cover),
            0x70 => Ok(Self::Grant),
            0x7c => Ok(Self::Setting),
            0xaf => Ok(Self::FactRow),
            _ => Err(RecordDecodeError::UnknownKind { tag }),
        }
    }

    const fn is_signed(self) -> bool {
        matches!(self, Self::Birth | Self::Cover)
    }
}

/// Operation whose must-understand bit applies at an extension point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordOperation {
    Read = 1,
    Decide = 2,
    Delete = 4,
}

/// A borrowed frame whose body has been delimited.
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

/// Opens a bounded frame for one expected kind and operation.
///
/// Operation tags are 1 for read, 2 for decide and 4 for delete.
///
/// The cap is checked before reading any bytes. Within the cap, the received
/// grammar must be supported and match `expected_version` before a different
/// known kind is refused as [`RecordDecodeError::UnexpectedKind`].
/// Use [`open_signed_record`] to check the signed trailer. Unsigned frames end
/// exactly at the body.
///
/// # Errors
/// Refuses frames over the cap, malformed envelopes, and unsupported dispatch.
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
    if !matches!(operation, 1 | 2 | 4) {
        return Err(RecordDecodeError::InvalidOperation { operation });
    }
    let mut cursor = Cursor::new(bytes);
    if cursor.take(MAGIC.len())? != MAGIC {
        return Err(DecodeError::BadMagic.into());
    }
    let tag = cursor.u8()?;
    let version = cursor.u8()?;
    check_version(version)?;
    check_version(expected_version)?;
    if version != expected_version {
        return Err(RecordDecodeError::UnknownVersion { version });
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
    let body = cursor.take(body_len)?;
    let trailer = if kind.is_signed() {
        cursor.take(cursor.remaining())?
    } else {
        &[]
    };
    cursor.finish()?;
    Ok(RecordEnvelope {
        kind,
        bytes,
        body,
        trailer,
    })
}

/// Splits a signed record at the received prefix boundary.
///
/// Checks descriptor form, order and signature widths. The caller determines
/// signer eligibility and verifies the signatures.
///
/// # Errors
/// Refuses unsigned kinds, malformed signed trailers and allocation failures.
pub fn open_signed_record(
    envelope: RecordEnvelope<'_>,
) -> Result<SignedRecord<'_>, RecordDecodeError> {
    if !envelope.kind.is_signed() {
        return Err(RecordDecodeError::UnsignedKind);
    }
    let mut cursor = Cursor::new(envelope.trailer);
    let count = usize::try_from(cursor.u64()?).map_err(|_| RecordDecodeError::SignerCount)?;
    if count == 0 || count > cursor.remaining() / (MIN_DESCRIPTOR_LEN + SIGNATURE_LEN) {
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
    let principal = PrincipalId::from_bytes(
        cursor
            .take(PRINCIPAL_ID_LEN)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?,
    );
    if cursor.u8()? != 1 {
        return Err(RecordDecodeError::InvalidSigner);
    }
    let key_id = cursor
        .take(DIGEST_LEN)?
        .try_into()
        .map_err(|_| DecodeError::Truncated)?;
    let grant_id = match (kind, purpose, cursor.u8()?) {
        (_, 1, 0) => None,
        (RecordKind::Cover, 6, 1) => {
            let grant = cursor.rest;
            match cursor.u8()? {
                0 if cursor.u64()? > 0 => {}
                tag @ (1 | 2) => {
                    take_id(cursor, "grant id").map_err(|error| match error {
                        DecodeError::Truncated => error.into(),
                        _ => RecordDecodeError::InvalidSigner,
                    })?;
                    if tag == 2 && cursor.u64()? == 0 {
                        return Err(RecordDecodeError::InvalidSigner);
                    }
                }
                _ => return Err(RecordDecodeError::InvalidSigner),
            }
            let width = grant
                .len()
                .checked_sub(cursor.remaining())
                .ok_or(RecordDecodeError::LengthOverflow)?;
            Some(grant.get(..width).ok_or(DecodeError::Truncated)?)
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
