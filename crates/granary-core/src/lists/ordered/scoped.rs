// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Kind-15 lists whose consuming field supplies the scope and row kind.
//!
//! The grammar-03 envelope uses flags 07 and ends at the body. The body
//! starts with the scope below, followed by the one-byte row selector,
//! one-byte height, total row count and local count (both big-endian u64).
//!
//! | Mode | Scope | Selectors | Complete leaf / inner byte caps |
//! | --- | --- | --- | --- |
//! | 00 | Birth hash reference | 70, 7c, 84, fe | 1,048,775 / 727 |
//! | 01 | 16-byte birth nonce | 70, 7c, 84 | 1,048,758 / 710 |
//! | 03 | 16-byte inventory ID | fb | 1,048,758 / 710 |
//!
//! Leaf entries carry a big-endian u64 length and up to 65,536 row bytes.
//! Inner entries carry a big-endian u64 child row count and a 33-byte
//! BLAKE3 reference (algorithm 01 and the digest of the complete block).
//! Each level groups up to 16 entries, with only the last group allowed
//! to be short. The descriptor uses the shortest fitting root height.
//! The empty list is nine zero bytes and has no block.
//!
//! Blocks are immutable. An enclosing reference binds the root's hash
//! and supplies the scope, row kind and count. Row codecs and the
//! enclosing record establish the meaning and authority of the rows.

use std::cmp::Ordering;
use std::error::Error;

use crate::encoding::record::{RecordKind, RecordOperation};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::{GrainId, HashAlgorithm};
use crate::sheaf::take_id;

use super::{
    BlockFormat, ListBuildError, ListDecodeError, ListEncodeError, ListReadError, OrderedList,
    OrderedRow, check_order, take_row_bytes,
};

/// Maximum byte length of a row in a scoped list block.
pub(crate) const SCOPED_ROW_MAX_BYTES: usize = 65_536;

/// Identity supplied by the enclosing field for every block in a scoped list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordScope {
    /// Mode 00 binds the birth hash.
    Birth(GrainId),
    /// Mode 01 binds a nonzero birth nonce.
    BirthNonce([u8; 16]),
    /// Mode 03 binds a nonzero custody inventory ID.
    Inventory([u8; 16]),
}

impl RecordScope {
    /// Takes a birth hash or birth nonce scope, as carried by a bound row.
    pub(crate) fn take_birth(
        cursor: &mut Cursor<'_>,
        what_mode: &'static str,
        what_hash: &'static str,
    ) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            0 => Ok(Self::Birth(take_id(cursor, what_hash)?)),
            1 => Ok(Self::BirthNonce(cursor.array()?)),
            _ => Err(DecodeError::Invalid { what: what_mode }),
        }
    }

    /// Passes the mode and its canonical identity bytes to a wire operation.
    pub(crate) fn with_wire<R>(self, apply: impl FnOnce(u8, &[u8]) -> R) -> R {
        match self {
            Self::Birth(id) => apply(0, &id.to_bytes()),
            Self::BirthNonce(id) => apply(1, &id),
            Self::Inventory(id) => apply(3, &id),
        }
    }

    /// Checks that the identity is nonzero and that its lists can hold these rows.
    pub(crate) fn check_row_kind(self, kind: ScopedRowKind) -> Result<(), DecodeError> {
        use ScopedRowKind::{CustodyMember, Grant, Path, ProjectionRoot, Setting};
        match (self, kind) {
            (Self::Birth(_), Grant | Setting | Path | ProjectionRoot)
            | (Self::BirthNonce(_), Grant | Setting | Path)
            | (Self::Inventory(_), CustodyMember) => {}
            _ => {
                return Err(DecodeError::Invalid {
                    what: "scoped list row kind",
                });
            }
        }
        if matches!(self, Self::BirthNonce(id) | Self::Inventory(id) if id == [0; 16]) {
            return Err(DecodeError::Invalid {
                what: "scoped list identity",
            });
        }
        Ok(())
    }
}

/// Row selector supplied by the consuming field of a scoped list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScopedRowKind {
    /// Complete grant record.
    Grant = RecordKind::Grant as u8,
    /// Complete setting record.
    Setting = RecordKind::Setting as u8,
    /// Complete path row record.
    Path = 0x84,
    /// Inline custody member.
    CustodyMember = 0xfb,
    /// Inline projection root.
    ProjectionRoot = 0xfe,
}

impl BlockFormat {
    /// Binds a permitted scope and row selector before any list I/O.
    fn scoped(scope: RecordScope, kind: ScopedRowKind) -> Result<Self, DecodeError> {
        scope.check_row_kind(kind)?;
        Ok(Self {
            scope: Some(scope),
            selector: kind as u8,
            operation: RecordOperation::Read,
            leaf_row_bounds: None,
        })
    }
}

/// An ordered list and the expected scope and row kind from its enclosing field.
///
/// This type binds block reads to those inputs. The consuming field supplies
/// row validation, ordering and any enclosing authority checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedList {
    list: OrderedList,
    format: BlockFormat,
}

impl ScopedList {
    /// Builds blocks from validated row bytes in their canonical order.
    ///
    /// The caller supplies and checks the row contents and order. The sink is
    /// called in child-first order. A failed build can leave unreferenced blocks.
    ///
    /// # Errors
    /// Refuses invalid scope and row-kind combinations, all-zero
    /// [`RecordScope::BirthNonce`] or [`RecordScope::Inventory`] identities,
    /// oversized or empty rows, and allocation, encoding or sink failures.
    pub fn build<E: Error + Send + Sync + 'static>(
        scope: RecordScope,
        kind: ScopedRowKind,
        rows: impl IntoIterator<Item = Vec<u8>>,
        sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let format = BlockFormat::scoped(scope, kind).map_err(ListEncodeError::OrderedBlock)?;
        let list = OrderedList::build_with_format(
            format,
            rows.into_iter(),
            |bytes, _| {
                if !(ScopedRow::MIN_BYTES..=ScopedRow::MAX_BYTES).contains(&bytes.len()) {
                    return Err(ListEncodeError::OrderedBlock(DecodeError::Invalid {
                        what: "scoped row length",
                    })
                    .into());
                }
                Ok(ScopedRow(bytes))
            },
            sink,
        )?;
        Ok(Self { list, format })
    }

    /// Encodes the descriptor's row count and optional root without an envelope.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        self.list.encode()
    }

    /// Opens an exact descriptor under the consuming field's scope and row kind.
    ///
    /// # Errors
    /// Refuses malformed descriptors, invalid scope and row-kind combinations,
    /// and all-zero [`RecordScope::BirthNonce`] or [`RecordScope::Inventory`]
    /// identities.
    pub fn decode(
        bytes: &[u8],
        scope: RecordScope,
        kind: ScopedRowKind,
    ) -> Result<Self, ListDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let list = Self::take(&mut cursor, scope, kind)?;
        cursor.finish()?;
        Ok(list)
    }

    /// Takes an embedded list descriptor under the enclosing scope and selector.
    pub(crate) fn take(
        cursor: &mut Cursor<'_>,
        scope: RecordScope,
        kind: ScopedRowKind,
    ) -> Result<Self, DecodeError> {
        let format = BlockFormat::scoped(scope, kind)?;
        let list = OrderedList::take(cursor)?;
        Ok(Self { list, format })
    }

    /// Appends a descriptor without fetching or writing its blocks.
    pub(crate) fn write(self, bytes: &mut Vec<u8>) {
        self.list.write(bytes);
    }

    /// Checks that the descriptor names at least one row of the expected scope and kind.
    pub(crate) fn check_nonempty(
        self,
        scope: RecordScope,
        kind: ScopedRowKind,
    ) -> Result<(), DecodeError> {
        if self.format.scope != Some(scope) || self.format.selector != kind as u8 {
            return Err(DecodeError::Invalid {
                what: "scoped list format",
            });
        }
        if self.list.row_count == 0 {
            return Err(DecodeError::Invalid {
                what: "empty scoped list",
            });
        }
        Ok(())
    }

    /// Returns the descriptor's total row count without fetching blocks.
    pub(crate) const fn row_count(self) -> u64 {
        self.list.row_count
    }

    /// Yields decoded rows in strict order, stopping at the first error.
    ///
    /// The fetch callback must honor the supplied complete block cap. The
    /// row decoder checks each row and any of its references before returning
    /// the decoded value and its order key. Keys are compared across leaf
    /// boundaries. Both callbacks can use the same fetch function.
    ///
    /// # Errors
    /// Refuses a descriptor above the caller's row limit before fetching.
    /// The iterator reports block, row, order and fetch failures.
    pub fn rows<T, K, E: Error + Send + Sync + 'static, B: AsRef<[u8]>, F>(
        self,
        max_rows: u64,
        fetch: F,
        decode_row: impl FnMut(&[u8], &mut F) -> Result<(T, K), ListReadError<E>>,
        compare: impl FnMut(&K, &K, &mut F) -> Result<Ordering, ListReadError<E>>,
    ) -> Result<impl Iterator<Item = Result<T, ListReadError<E>>>, ListReadError<E>>
    where
        F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    {
        self.rows_bounded(
            max_rows,
            RecordOperation::Read,
            None,
            fetch,
            decode_row,
            compare,
        )
    }

    /// Walks scoped rows with the caller's operation and optional inclusive leaf row byte bounds.
    pub(crate) fn rows_bounded<T, K, E: Error + Send + Sync + 'static, B: AsRef<[u8]>, F>(
        self,
        max_rows: u64,
        operation: RecordOperation,
        leaf_row_bounds: Option<(usize, usize)>,
        fetch: F,
        mut decode_row: impl FnMut(&[u8], &mut F) -> Result<(T, K), ListReadError<E>>,
        mut compare: impl FnMut(&K, &K, &mut F) -> Result<Ordering, ListReadError<E>>,
    ) -> Result<impl Iterator<Item = Result<T, ListReadError<E>>>, ListReadError<E>>
    where
        F: FnMut(GrainId, usize) -> Result<Option<B>, E>,
    {
        if self.list.row_count > max_rows {
            return Err(ListReadError::TooManyRows {
                count: self.list.row_count,
                max: max_rows,
            });
        }
        let mut previous = None;
        Ok(self.list.rows_with_format(
            BlockFormat {
                operation,
                leaf_row_bounds,
                ..self.format
            },
            fetch,
            move |row: ScopedRow, fetch| {
                let (row, key) = decode_row(&row.0, fetch)?;
                if let Some(prior) = &previous {
                    check_order(
                        compare(prior, &key, fetch)?,
                        DecodeError::Invalid {
                            what: "duplicate scoped row",
                        }
                        .into(),
                        DecodeError::Invalid {
                            what: "scoped row order",
                        }
                        .into(),
                    )
                    .map_err(ListReadError::Decode)?;
                }
                previous = Some(key);
                Ok(row)
            },
        ))
    }
}

/// Bounded row bytes whose field-specific codec belongs to the consuming record.
#[derive(Debug)]
struct ScopedRow(Vec<u8>);

impl OrderedRow for ScopedRow {
    const MIN_BYTES: usize = 1;
    const MAX_BYTES: usize = SCOPED_ROW_MAX_BYTES;

    fn encoded_len(&self) -> usize {
        self.0.len()
    }

    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        bytes.extend_from_slice(&self.0);
        Ok(())
    }

    /// Reads the length-prefixed bytes before allocating the owned row.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        let bytes = take_row_bytes(
            cursor,
            Self::MAX_BYTES,
            "scoped row length",
            "scoped row length",
        )?;
        Ok(Self(bytes))
    }
}

/// Exercises the scoped decoder with scopes fixed independently of the input.
///
/// Returns `true` when `data` decoded and canonically re-encoded under one of
/// the fixed probe scopes and `false` when every fixed scope rejected it.
pub(crate) fn probe_block(data: &[u8]) -> bool {
    let id = [0x73; 16];
    let mut accepted = false;
    for (scope, kind) in [
        (
            RecordScope::Birth(GrainId::from_parts(HashAlgorithm::Blake3, [0x91; 32])),
            ScopedRowKind::Grant,
        ),
        (RecordScope::BirthNonce([0x21; 16]), ScopedRowKind::Setting),
        (RecordScope::BirthNonce([0x21; 16]), ScopedRowKind::Path),
        (RecordScope::Inventory(id), ScopedRowKind::CustodyMember),
        (
            RecordScope::Inventory([0x32; 16]),
            ScopedRowKind::CustodyMember,
        ),
    ] {
        let Ok(format) = BlockFormat::scoped(scope, kind) else {
            continue;
        };
        if let Ok((block, _, total)) =
            super::OrderedBlock::<ScopedRow>::decode_with_format(data, format)
        {
            assert_eq!(block.encode_with_format(format), Ok((data.to_vec(), total)));
            accepted = true;
        }
    }
    accepted
}

#[cfg(test)]
mod tests;
