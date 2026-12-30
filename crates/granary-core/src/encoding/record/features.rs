// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Required-feature checks, reserved forms and extensible child framing.

use super::{
    Cursor, DecodeError, RecordDecodeError, RecordOperation, check_expected_version,
    check_operation_flags, check_version, take_bounded_bytes,
};

const EXTENSION_MAX_COUNT: u64 = 16;
const MIN_EXTENSION_LEN: usize = 3 + size_of::<u64>();

/// Maximum byte length of a record or folder extension payload.
pub(crate) const EXTENSION_PAYLOAD_MAX_BYTES: usize = 4096;

/// Identity of a feature or reserved form that may be required for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureId {
    /// Positive feature number from a birth, version or decision feature set.
    Number(u64),
    /// Reserved outer record kind tag (`0x0d` or `0x0e`).
    ReservedRecordKind(u8),
    /// Reserved folder entry type tag (`0x05`, `0x06`, or `0x80..=0x83`).
    ReservedFolderEntry(u8),
    /// Extension kind tag in an extensible record field.
    ExtensionKind(u8),
}

impl std::fmt::Display for FeatureId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(id) => write!(f, "feature {id}"),
            Self::ReservedRecordKind(tag) => write!(f, "reserved record kind 0x{tag:02x}"),
            Self::ReservedFolderEntry(tag) => write!(f, "reserved folder entry 0x{tag:02x}"),
            Self::ExtensionKind(tag) => write!(f, "extension kind 0x{tag:02x}"),
        }
    }
}

/// Takes a big-endian u64 count followed by that many increasing, positive u64
/// feature numbers. A valid nonempty set requires its first feature for every
/// operation.
///
/// # Errors
/// Refuses truncated input, invalid counts, zero or out-of-order feature
/// numbers, and any unsupported feature required for `operation`.
pub fn take_required_feature_ids(
    cursor: &mut Cursor<'_>,
    operation: RecordOperation,
) -> Result<(), RecordDecodeError> {
    let count = cursor.u64()?;
    if count > (cursor.remaining() / size_of::<u64>()) as u64 {
        return Err(DecodeError::Invalid {
            what: "feature id count",
        }
        .into());
    }
    let (mut previous, mut first) = (0_u64, None);
    for _ in 0..count {
        let id = cursor.u64()?;
        if id == 0 {
            return Err(DecodeError::Invalid { what: "feature id" }.into());
        }
        if id <= previous {
            return Err(DecodeError::Invalid {
                what: "feature id order",
            }
            .into());
        }
        previous = id;
        first.get_or_insert(id);
    }
    if let Some(id) = first {
        return Err(RecordDecodeError::UnsupportedFeature {
            feature: FeatureId::Number(id),
            operation,
        });
    }
    Ok(())
}

/// An unknown optional extension child preserved verbatim for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'a> {
    /// Extension kind byte.
    pub kind: u8,
    /// Extension grammar byte.
    pub grammar: u8,
    /// Must-understand operation flags (`0x00..=0x07`).
    pub flags: u8,
    /// Borrowed payload bytes.
    pub payload: &'a [u8],
    /// Exact received bytes: kind (sequence children only), grammar, flags,
    /// big-endian u64 payload length, then payload. A folder entry carries
    /// its kind separately in its entry type field.
    pub raw: &'a [u8],
}

/// Unknown optional extensions preserved verbatim across an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extensions<'a> {
    /// Exact received bytes of the entire extension sequence.
    pub raw: &'a [u8],
    /// Preserved optional extension children in ascending kind order.
    pub items: Vec<Extension<'a>>,
}

impl<'a> Extensions<'a> {
    /// Constructs the canonical empty extension sequence.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            raw: &[0; size_of::<u64>()],
            items: Vec::new(),
        }
    }

    /// Takes a big-endian u64 count and its ordered extension frames, then
    /// refuses unrecognized children required for `operation`.
    ///
    /// # Errors
    /// Refuses bad versions, excess or truncated counts, unsorted or duplicate
    /// kinds, invalid flags, oversized payloads, bad grammars on required
    /// entries, allocation failures, and unsupported required entries.
    pub fn take(
        cursor: &mut Cursor<'a>,
        expected_version: u8,
        operation: RecordOperation,
    ) -> Result<Self, RecordDecodeError> {
        check_version(expected_version)?;
        let start = cursor.remaining_bytes();
        let count = cursor.u64()?;
        if count > EXTENSION_MAX_COUNT {
            return Err(DecodeError::CapExceeded {
                what: "extension count",
                got: count,
                cap: EXTENSION_MAX_COUNT,
            }
            .into());
        }
        if count > (cursor.remaining() / MIN_EXTENSION_LEN) as u64 {
            return Err(DecodeError::Truncated.into());
        }
        let count = usize::try_from(count).map_err(|_| RecordDecodeError::LengthOverflow)?;
        let mut items = Vec::new();
        items
            .try_reserve_exact(count)
            .map_err(|_| RecordDecodeError::AllocationFailed)?;
        let mut previous_kind = None;
        for _ in 0..count {
            let item_start = cursor.remaining_bytes();
            let kind = cursor.u8()?;
            if previous_kind.is_some_and(|prev| prev >= kind) {
                return Err(DecodeError::Invalid {
                    what: "extension order",
                }
                .into());
            }
            previous_kind = Some(kind);
            let grammar = cursor.u8()?;
            let flags = cursor.u8()?;
            check_operation_flags(flags)?;
            let payload =
                take_bounded_bytes(cursor, EXTENSION_PAYLOAD_MAX_BYTES, "extension payload")?;
            items.push(Extension {
                kind,
                grammar,
                flags,
                payload,
                raw: cursor.consumed_bytes(item_start)?,
            });
        }
        for item in &items {
            if operation.is_required_by(item.flags)? {
                check_expected_version(item.grammar, expected_version)?;
                return Err(RecordDecodeError::UnsupportedFeature {
                    feature: FeatureId::ExtensionKind(item.kind),
                    operation,
                });
            }
        }
        Ok(Self {
            raw: cursor.consumed_bytes(start)?,
            items,
        })
    }
}
