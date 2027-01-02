// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Volume-neutral rule declarations. Reading these records confers no permission.
//!
//! Growing and safe-removal rules name folders, fixed-member rules name
//! entries of any supported kind, and moving-link rules name symlinks. A
//! checked tree can preserve opaque entries. Rule paths that name or traverse
//! an opaque entry are refused. A volume with a safe-removal rule needs a
//! dependency list for each version, even when that list is empty.
//! [`super::dependency::validate_dependencies`] checks applicability and the
//! dependency-list requirement against the final tree.
//!
//! Record 1a holds a path descriptor followed by a rule byte. Record 11 holds
//! a mode byte, the rule-list descriptor and a Boolean byte. An ordinary volume
//! has an empty list and a clear flag. A rules volume has a nonempty list.
//! Rules occupy complete records within neutral ordered blocks (15).

use crate::encoding::record::{HEADER_LEN, RecordKind, take_bounded_bytes};
use crate::encoding::{Cursor, DecodeError};
use crate::hash::GrainId;
use crate::manifest::Name;

use super::build::ListBuildError;
use super::fetch::ListReadError;
use super::ordered::{NeutralRow, OrderedList, OrderedRow, check_order, sort_rows};
use super::path::TreePath;
use super::{ListDecodeError, ListEncodeError, decode_record, write_record_header};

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
    /// Returns a framing or allocation failure.
    pub fn encode(self) -> Result<Vec<u8>, ListEncodeError> {
        OrderedRow::encode(&self)
    }

    /// Decodes the row and its path descriptor.
    ///
    /// # Errors
    /// Refuses malformed records and unknown rule numbers.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        decode_record(bytes, RecordKind::RuleRow, Self::MAX_BYTES, |cursor| {
            let path = TreePath::take(cursor)?;
            let kind = match cursor.u8()? {
                1 => RuleKind::GrowingFolder,
                2 => RuleKind::FixedMember,
                3 => RuleKind::MovingLink,
                4 => RuleKind::SafeRemovalFolder,
                tag => return Err(ListDecodeError::UnknownRule { tag }),
            };
            Ok(Self { path, kind })
        })
    }
}

impl NeutralRow for RuleRow {
    const SELECTOR: u8 = RecordKind::RuleRow as u8;
}

impl OrderedRow for RuleRow {
    const MIN_BYTES: usize = 29;
    const MAX_BYTES: usize = 62;

    fn encoded_len(&self) -> usize {
        HEADER_LEN + self.path.to_ordered_list().encoded_len() + 1
    }

    /// Writes one complete framed rule row.
    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), ListEncodeError> {
        let path = self.path.to_ordered_list();
        write_record_header(
            bytes,
            RecordKind::RuleRow,
            self.encoded_len(),
            Self::MAX_BYTES,
        )?;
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
        // Vec<Name> uses the same component ordering as TreePath::compare.
        let declarations = sort_rows(
            declarations,
            |row| &row.0,
            ListEncodeError::DuplicateRulePath,
        )?;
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
    /// Returns a framing or allocation failure.
    pub fn encode(self) -> Result<Vec<u8>, ListEncodeError> {
        let mut bytes = Vec::new();
        write_record_header(
            &mut bytes,
            RecordKind::VolumeRules,
            HEADER_LEN + self.list.encoded_len() + 2,
            VOLUME_RULES_CAP,
        )?;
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
        decode_record(bytes, RecordKind::VolumeRules, VOLUME_RULES_CAP, |cursor| {
            let mode = cursor.u8()?;
            let list = OrderedList::take(cursor)?;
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
            Ok(Self {
                list,
                prohibit_fixed_name_reassignment: flag == 1,
            })
        })
    }

    /// Lazily yields rules in strict path order, checking each referenced block
    /// under its complete cap and expected ID. The source must honor the cap.
    /// Pending blocks use memory proportional to height, and the iterator ends
    /// after the first error. A source can enforce a work limit by returning an
    /// error. Use [`super::dependency::validate_dependencies`] to check the
    /// declarations against a final tree.
    pub fn rows<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        self,
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> impl Iterator<Item = Result<RuleRow, ListReadError<E>>> {
        let mut previous: Option<TreePath> = None;
        self.list.rows(fetch, move |row: &RuleRow, fetch| {
            if let Some(path) = previous {
                check_order(
                    path.compare(row.path, &mut *fetch)?,
                    ListDecodeError::DuplicateRulePath,
                    ListDecodeError::RulePathOrder,
                )
                .map_err(ListReadError::Decode)?;
            }
            // Comparison can stop early. Check the entire path before yielding it.
            row.path.validate(fetch)?;
            previous = Some(row.path);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
