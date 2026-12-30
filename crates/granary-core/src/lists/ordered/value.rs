// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Opaque bytes stored in neutral ordered blocks.

use std::borrow::Cow;

use crate::encoding::{Cursor, DecodeError};
use crate::hash::GrainId;
use crate::lists::build::ListBuildError;
use crate::lists::fetch::ListReadError;
use crate::lists::{ListDecodeError, ListEncodeError, copy_bytes};

use super::{NeutralRow, OrderedList, OrderedRow, take_row_bytes};

const CHUNK_BYTES: usize = 4_096;

/// The byte length and optional ordered block root of an opaque value.
///
/// A descriptor checks its framing. Resolving it checks the referenced blocks
/// and the length of each chunk before returning the bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RecordValue {
    byte_len: u64,
    root: Option<GrainId>,
}

impl RecordValue {
    /// Builds the canonical chunks and delivers their blocks in child-first order.
    ///
    /// Staging the encoded blocks before calling the sink uses additional
    /// memory proportional to the input length. The caller must bound the input
    /// to fit its memory budget. A repeated block may reach the sink more than once.
    ///
    /// # Errors
    /// Reports length, writer allocation and encoding failures before calling the sink.
    /// The sink manages its own allocations. A sink failure may leave earlier
    /// blocks unreferenced.
    pub fn build<E: std::error::Error + Send + Sync + 'static>(
        bytes: &[u8],
        mut sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let byte_len = u64::try_from(bytes.len()).map_err(|_| ListEncodeError::TotalsOverflow)?;
        let mut blocks = Vec::new();
        let result = OrderedList::build(
            bytes.chunks(CHUNK_BYTES),
            |chunk, _| Ok(ValueChunk(Cow::Borrowed(chunk))),
            |id, encoded| {
                let allocation = ListEncodeError::OrderedBlockAllocationFailed;
                blocks.try_reserve(1).map_err(|_| allocation.clone())?;
                let encoded = copy_bytes(encoded).map_err(|_| allocation)?;
                blocks.push((id, encoded));
                Ok(())
            },
        );
        // The internal sink only reserves and copies, so its errors are build errors.
        let list = result.map_err(|error| match error {
            ListBuildError::Input(error)
            | ListBuildError::Sink(error)
            | ListBuildError::Value(error) => ListBuildError::Value(error),
        })?;
        for (id, encoded) in blocks {
            sink(id, &encoded).map_err(ListBuildError::Sink)?;
        }
        Ok(Self {
            byte_len,
            root: list.root,
        })
    }

    /// Encodes the byte length and optional root without an envelope.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        self.to_ordered_list().encode()
    }

    /// Returns the opaque byte length declared by this descriptor.
    pub(crate) const fn byte_len(self) -> u64 {
        self.byte_len
    }

    /// Appends this descriptor to a containing field.
    pub(crate) fn write(self, bytes: &mut Vec<u8>) {
        self.to_ordered_list().write(bytes);
    }

    /// Uses the shared count and optional-root encoding.
    const fn to_ordered_list(self) -> OrderedList {
        OrderedList {
            row_count: self.byte_len,
            root: self.root,
        }
    }

    /// Decodes a complete record value descriptor without fetching its blocks.
    ///
    /// # Errors
    /// Refuses malformed descriptors, including a root whose presence disagrees
    /// with the byte length.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        Ok(Self::from_ordered_list(OrderedList::decode(bytes)?))
    }

    /// Reads a descriptor inside a containing field.
    pub(crate) fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        Ok(Self::from_ordered_list(OrderedList::take(cursor)?))
    }

    /// Interprets the ordered descriptor count as a byte length.
    const fn from_ordered_list(OrderedList { row_count, root }: OrderedList) -> Self {
        Self {
            byte_len: row_count,
            root,
        }
    }

    /// Returns the complete bytes after checking all referenced blocks and chunks.
    ///
    /// The caller supplies the maximum result length in bytes. The fetch callback
    /// must honor the supplied complete block byte cap. Space for the result
    /// grows only as checked chunks arrive.
    ///
    /// # Errors
    /// Returns [`ListReadError::ValueTooLong`] before fetching any block if the
    /// descriptor exceeds `max_bytes`. Also reports fetch, proof, chunk length
    /// and allocation failures.
    pub fn resolve<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        max_bytes: u64,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<Vec<u8>, ListReadError<E>> {
        if self.byte_len > max_bytes {
            return Err(ListReadError::ValueTooLong {
                len: self.byte_len,
                max: max_bytes,
            });
        }
        let chunk_bytes = CHUNK_BYTES as u64;
        let mut remaining = self.byte_len;
        let list = OrderedList {
            row_count: remaining.div_ceil(chunk_bytes),
            root: self.root,
        };
        let mut bytes = Vec::new();
        for chunk in list.rows::<ValueChunk<'_>, _, _, _>(fetch, |_, _| Ok(())) {
            let chunk = chunk?.0;
            // Before the final row, the bytes left always require a full chunk.
            let expected = remaining.min(chunk_bytes);
            if chunk.len() as u64 != expected {
                return Err(ListReadError::Decode(
                    DecodeError::Invalid {
                        what: "record value chunk length",
                    }
                    .into(),
                ));
            }
            remaining = remaining.saturating_sub(expected);
            let additional = chunk.len();
            #[cfg(test)]
            let additional = if tests::FAIL_VALUE_RESERVATION.replace(false) {
                usize::MAX
            } else {
                additional
            };
            bytes.try_reserve(additional).map_err(|_| {
                ListReadError::Decode(ListDecodeError::OrderedValueAllocationFailed)
            })?;
            bytes.extend_from_slice(&chunk);
        }
        if remaining != 0 {
            return Err(ListReadError::Decode(
                DecodeError::Invalid {
                    what: "record value byte total",
                }
                .into(),
            ));
        }
        Ok(bytes)
    }
}

/// A nonempty raw chunk of a record value leaf.
#[derive(Debug)]
pub(crate) struct ValueChunk<'a>(Cow<'a, [u8]>);

impl NeutralRow for ValueChunk<'_> {
    const SELECTOR: u8 = 0xfd;
}

impl OrderedRow for ValueChunk<'_> {
    const MIN_BYTES: usize = 1;
    const MAX_BYTES: usize = CHUNK_BYTES;

    fn encoded_len(&self) -> usize {
        self.0.len()
    }

    /// Appends only raw bytes because the block supplies the length prefix.
    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        bytes.extend_from_slice(&self.0);
        Ok(())
    }

    /// Checks a chunk's wire length before copying it into owned storage.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        let bytes = take_row_bytes(
            cursor,
            CHUNK_BYTES,
            "record value chunk",
            "record value chunk length",
        )?;
        Ok(Self(Cow::Owned(bytes)))
    }
}

#[cfg(test)]
mod tests;
