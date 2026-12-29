// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Volume-neutral rule declarations. Reading these records confers no permission.
//!
//! Growing and safe-removal rules name folders, fixed-member rules name any
//! entry, and moving-link rules name symlinks. A volume with a safe-removal rule
//! needs a dependency list for each version, even when that list is empty.
//! Checks for rule applicability against the tree and for the version dependency
//! list are pending.
//!
//! Record 1a holds a path descriptor followed by a rule byte. Record 11 holds
//! a mode byte, the rule-list descriptor and a Boolean byte. An ordinary volume
//! has an empty list and a clear flag. A rules volume has a nonempty list.
//! Rules occupy complete records within neutral ordered blocks (15).

use std::cmp::Ordering;

use crate::encoding::record::{
    HEADER_LEN, RecordKind, RecordOperation, TEST_VERSION, open_record_envelope, record_envelope,
    take_bounded_bytes,
};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::GrainId;
use crate::manifest::Name;
use crate::manifest::node::check_strictly_sorted;

use super::build::ListBuildError;
use super::fetch::ListReadError;
use super::ordered::{OrderedList, OrderedRow};
use super::path::TreePath;
use super::{ListDecodeError, ListEncodeError};

const VOLUME_RULES_CAP: usize = 63;

/// The declared role of one tree path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleKind {
    GrowingFolder = 1,
    FixedMember = 2,
    MovingLink = 3,
    SafeRemovalFolder = 4,
}

/// One rule bound to an exact, tree-relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleRow {
    pub path: TreePath,
    pub kind: RuleKind,
}

impl RuleRow {
    /// Encodes the complete neutral rule row.
    ///
    /// # Errors
    /// Returns a framing error if the row cannot be encoded.
    pub fn encode(self) -> Result<Vec<u8>, ListEncodeError> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    /// Decodes the row and its path descriptor.
    ///
    /// # Errors
    /// Refuses malformed records and unknown rule numbers.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let envelope = open_record_envelope(
            bytes,
            RecordKind::RuleRow,
            TEST_VERSION,
            RecordOperation::Read as u8,
            Self::MAX_BYTES,
        )
        .map_err(ListDecodeError::Record)?;
        let mut cursor = Cursor::new(envelope.body());
        let path = TreePath::take(&mut cursor)?;
        let kind = match cursor.u8()? {
            1 => RuleKind::GrowingFolder,
            2 => RuleKind::FixedMember,
            3 => RuleKind::MovingLink,
            4 => RuleKind::SafeRemovalFolder,
            tag => return Err(ListDecodeError::UnknownRule { tag }),
        };
        cursor.finish()?;
        Ok(Self { path, kind })
    }
}

impl OrderedRow for RuleRow {
    const SELECTOR: u8 = RecordKind::RuleRow as u8;
    const MIN_BYTES: usize = 29;
    const MAX_BYTES: usize = 62;

    fn encoded_len(&self) -> usize {
        HEADER_LEN + self.path.to_ordered_list().encoded_len() + 1
    }

    /// Writes one complete framed rule row.
    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        let path = self.path.to_ordered_list();
        let header = record_envelope(
            RecordKind::RuleRow,
            TEST_VERSION,
            (path.encoded_len() + 1) as u64,
            Self::MAX_BYTES,
        )
        .map_err(ListEncodeError::Record)?;
        bytes.extend_from_slice(&header);
        path.write(bytes);
        bytes.push(self.kind as u8);
        Ok(())
    }

    /// Opens one bounded rule row and checks its exact record kind.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        Self::decode(take_bounded_bytes(
            cursor,
            Self::MAX_BYTES,
            "ordered rule row",
        )?)
    }
}

/// Descriptor of a volume's ordered list of rule rows and its reassignment flag.
/// The default is an ordinary volume.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VolumeRules {
    list: OrderedList,
    prohibit_fixed_name_reassignment: bool,
}

impl VolumeRules {
    /// Sorts checked name sequences by their raw components and builds their rules list.
    ///
    /// The builder buffers the declarations to sort them, then builds paths as
    /// each rule leaf is filled. An empty declaration set with a clear flag
    /// builds ordinary volume rules.
    ///
    /// # Errors
    /// Refuses duplicate paths and a reassignment prohibition on an ordinary
    /// volume. Returns an error if the declarations cannot be reserved, or if
    /// encoding or the sink fails. A failed build can leave previously
    /// delivered blocks unreferenced.
    pub fn build<E: std::error::Error + Send + Sync + 'static>(
        declarations: impl IntoIterator<Item = (Vec<Name>, RuleKind)>,
        prohibit_fixed_name_reassignment: bool,
        sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let input = declarations.into_iter();
        // Use the lower bound only to reject a count that cannot fit in a Vec.
        let max_declarations = isize::MAX as usize / size_of::<(Vec<Name>, RuleKind)>();
        if input.size_hint().0 > max_declarations {
            return Err(ListEncodeError::OrderedBlockAllocationFailed.into());
        }
        let mut declarations = Vec::new();
        for declaration in input {
            declarations
                .try_reserve(1)
                .map_err(|_| ListEncodeError::OrderedBlockAllocationFailed)?;
            declarations.push(declaration);
        }
        // Vec<Name> uses the same component ordering as TreePath::compare.
        declarations.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        if !check_strictly_sorted(&declarations, |row| &row.0) {
            return Err(ListEncodeError::DuplicateRulePath.into());
        }
        if declarations.is_empty() && prohibit_fixed_name_reassignment {
            return Err(ListEncodeError::VolumeRules(DecodeError::Invalid {
                what: "volume rules mode, list or reassignment flag",
            })
            .into());
        }
        let list = OrderedList::build(
            declarations.into_iter(),
            |(names, kind), sink| {
                let path = TreePath::build(names, sink)?;
                Ok(RuleRow { path, kind })
            },
            sink,
        )?;
        Ok(Self {
            list,
            prohibit_fixed_name_reassignment,
        })
    }

    /// Returns whether the rules prohibit fixed-name reassignment.
    #[must_use]
    pub const fn prohibit_fixed_name_reassignment(self) -> bool {
        self.prohibit_fixed_name_reassignment
    }

    /// Encodes the complete neutral volume rules descriptor.
    ///
    /// # Errors
    /// Returns a framing error if the descriptor cannot be encoded.
    pub fn encode(self) -> Result<Vec<u8>, ListEncodeError> {
        let body_len = self.list.encoded_len() + 2;
        let header = record_envelope(
            RecordKind::VolumeRules,
            TEST_VERSION,
            body_len as u64,
            VOLUME_RULES_CAP,
        )
        .map_err(ListEncodeError::Record)?;
        let mut bytes = Vec::with_capacity(HEADER_LEN + body_len);
        bytes.extend_from_slice(&header);
        bytes.push(u8::from(self.list.root.is_some()));
        self.list.write(&mut bytes);
        bytes.push(u8::from(self.prohibit_fixed_name_reassignment));
        Ok(bytes)
    }

    /// Decodes the descriptor. The referenced blocks are checked by [`Self::rows`].
    ///
    /// # Errors
    /// Refuses malformed records or a mode that disagrees with the list or flag.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let envelope = open_record_envelope(
            bytes,
            RecordKind::VolumeRules,
            TEST_VERSION,
            RecordOperation::Read as u8,
            VOLUME_RULES_CAP,
        )
        .map_err(ListDecodeError::Record)?;
        let mut cursor = Cursor::new(envelope.body());
        let mode = cursor.u8()?;
        let list = OrderedList::take(&mut cursor)?;
        let flag = cursor.u8()?;
        if !matches!(
            (mode, list.root.is_some(), flag),
            (0, false, 0) | (1, true, 0 | 1)
        ) {
            return Err(DecodeError::Invalid {
                what: "volume rules mode, list or reassignment flag",
            }
            .into());
        }
        cursor.finish()?;
        Ok(Self {
            list,
            prohibit_fixed_name_reassignment: flag == 1,
        })
    }

    /// Lazily yields rules in strict path order, checking each referenced block
    /// under its complete cap and expected ID. The source must honor the cap.
    /// Pending blocks use memory proportional to height, and the iterator ends
    /// after the first error. A source can enforce a work limit by returning an
    /// error. Checks for rule applicability against the tree and for the version
    /// dependency list are pending.
    pub fn rows<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> impl Iterator<Item = Result<RuleRow, ListReadError<E>>> {
        let mut previous: Option<TreePath> = None;
        self.list.rows(fetch, move |row: &RuleRow, fetch| {
            if let Some(path) = previous {
                match path.compare(row.path, &mut *fetch)? {
                    Ordering::Less => {}
                    Ordering::Equal => {
                        return Err(ListReadError::Decode(ListDecodeError::DuplicateRulePath));
                    }
                    Ordering::Greater => {
                        return Err(ListReadError::Decode(ListDecodeError::RulePathOrder));
                    }
                }
            }
            // Comparison can stop early. Check the entire path before yielding it.
            for name in row.path.names(fetch) {
                name?;
            }
            previous = Some(row.path);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
