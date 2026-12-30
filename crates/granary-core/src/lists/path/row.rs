// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Birth-bound kind-84 rows. Decoding a row establishes no grant authority.
//!
//! Grammar 03, flags 07, no trailer. The body is mode 00 and a 33-byte birth
//! hash, or mode 01 and a nonzero 16-byte birth nonce, followed by a nonempty
//! path descriptor. Complete rows are 95 or 78 bytes respectively. Names are
//! neutral kind-15 children; only a checked enclosing grant gives the row meaning.

use super::TreePath;
use crate::encoding::DecodeError;
use crate::encoding::record::{HEADER_LEN, RecordKind};
use crate::lists::{
    ListDecodeError, ListEncodeError, RecordScope, ScopedRowKind, decode_record,
    write_record_header,
};
use crate::sheaf::take_id;

/// A path descriptor with its declared birth hash or nonce.
/// The row alone grants no authority and does not validate its name blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathRow {
    /// The same birth identity as every enclosing scoped block.
    pub scope: RecordScope,
    /// The prefix named by the consuming grant.
    pub path: TreePath,
}

impl PathRow {
    /// The complete row with a birth hash. With a nonce it has 78 bytes.
    const MAX_BYTES: usize = 95;

    /// Encodes the complete bound path row without reading its name blocks.
    ///
    /// # Errors
    /// Refuses inventory scope, a zero nonce or empty path, and framing or allocation failures.
    pub fn encode(self) -> Result<Vec<u8>, ListEncodeError> {
        self.validate().map_err(ListEncodeError::InvalidField)?;
        let path = self.path.to_ordered_list();
        self.scope.with_wire(|mode, id| {
            let len = HEADER_LEN + 1 + id.len() + path.encoded_len();
            let mut bytes = Vec::new();
            write_record_header(&mut bytes, RecordKind::PathRow, len, Self::MAX_BYTES)?;
            bytes.push(mode);
            bytes.extend_from_slice(id);
            path.write(&mut bytes);
            Ok(bytes)
        })
    }

    /// Decodes a complete bound row; the enclosing list reader checks its names and authority.
    ///
    /// # Errors
    /// Refuses malformed framing, reserved modes, a zero nonce and empty paths.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        decode_record(bytes, RecordKind::PathRow, Self::MAX_BYTES, |cursor| {
            let scope = match cursor.u8()? {
                0 => RecordScope::Birth(take_id(cursor, "path row birth hash")?),
                1 => RecordScope::BirthNonce(cursor.array()?),
                _ => {
                    return Err(DecodeError::Invalid {
                        what: "path row mode",
                    }
                    .into());
                }
            };
            let path = TreePath::take(cursor)?;
            let row = Self { scope, path };
            row.validate()?;
            Ok(row)
        })
    }

    /// Checks the row fields shared by encoding and decoding.
    fn validate(self) -> Result<(), DecodeError> {
        self.scope.check_row_kind(ScopedRowKind::Path)?;
        if self.path.component_count() == 0 {
            return Err(DecodeError::Invalid {
                what: "empty grant path",
            });
        }
        Ok(())
    }
}
