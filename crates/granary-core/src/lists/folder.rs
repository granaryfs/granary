// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Folder parts in the test record grammar.

use std::cmp::Ordering;
use std::num::NonZeroU64;

use crate::encoding::record::{
    EXTENSION_PAYLOAD_MAX_BYTES, Extension, FeatureId, HEADER_LEN, RecordDecodeError, RecordKind,
    RecordOperation, open_bound_record, open_record_for_operation, record_envelope,
    take_bounded_bytes, write_bytes,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::manifest::name::{NAME_MAX, SYMLINK_TARGET_MAX};
use crate::manifest::node::check_strictly_sorted;
use crate::manifest::{Name, SymlinkTarget};
use crate::sheaf::{Timestamp, take_id, take_timestamp};

use super::file::{FileContent, FileTotals};
use super::{ListDecodeError, ListEncodeError, MAX_HEIGHT, copy_bytes, decode_name, take_rows};

const LONG_LEN: usize = size_of::<u64>();
const MIN_NAME_LEN: usize = LONG_LEN + 1;
const MIN_LEAF_ROW_LEN: usize = MIN_NAME_LEN + 2 + 1;
const MIN_UPPER_ROW_LEN: usize = GRAIN_ID_BINARY_LEN + MIN_NAME_LEN + 3 * LONG_LEN;
const FOLDER_EXTENSION_MIN_KIND: u8 = 0x80;
/// Canonical content tag of the empty folder.
pub(crate) const EMPTY_FOLDER_TAG: u8 = 0;
const POLICY: u8 = 1;
const MTIME: u8 = 2;

/// The cut parameters selected by a test birth or fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderProfile {
    mean_rows: u64,
    row_limit: usize,
    divisor: u64,
    look_back: u64,
    byte_limit: usize,
}

impl FolderProfile {
    /// The working test profile.
    pub const WORKING: Self = Self {
        mean_rows: 120,
        row_limit: 480,
        divisor: 92,
        look_back: 24,
        byte_limit: 131_072,
    };

    /// The earlier test profile retained for compatibility fixtures and births.
    pub const COMPATIBILITY: Self = Self {
        mean_rows: 128,
        row_limit: 512,
        divisor: 100,
        ..Self::WORKING
    };

    /// A small profile for exhaustive recutting tests.
    #[cfg(test)]
    pub(super) const SMALL: Self = Self {
        mean_rows: 2,
        row_limit: 2,
        divisor: 2,
        look_back: 1,
        ..Self::WORKING
    };

    /// Target mean number of rows per part.
    #[must_use]
    pub const fn mean_rows(self) -> u64 {
        self.mean_rows
    }

    /// Maximum number of rows per part.
    #[must_use]
    pub const fn row_limit(self) -> usize {
        self.row_limit
    }

    /// Divisor used by the folder cut predicate.
    #[must_use]
    pub const fn divisor(self) -> u64 {
        self.divisor
    }

    /// Number of preceding rows considered for a natural cut.
    #[must_use]
    pub const fn look_back(self) -> u64 {
        self.look_back
    }

    /// Maximum complete part length in bytes.
    #[must_use]
    pub const fn byte_limit(self) -> usize {
        self.byte_limit
    }

    /// Checks the common part bounds before row allocation or encoding.
    fn validate_shape(self, height: u8, count: usize) -> Result<(), ListEncodeError> {
        if height > MAX_HEIGHT {
            return Err(invalid("folder part height"));
        }
        if count == 0 || count > self.row_limit() {
            return Err(invalid("folder part row count"));
        }
        Ok(())
    }
}

/// The number of descendant names, file bytes and piece occurrences.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FolderTotals {
    pub name_count: u64,
    pub byte_count: u64,
    pub piece_count: u64,
}

/// A declared folder list root and its summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderRoot {
    pub id: GrainId,
    pub height: u8,
    pub totals: FolderTotals,
}

impl FolderRoot {
    /// Checks the declared root height and totals before using the reference.
    pub(super) fn validate(self) -> Result<(), ListEncodeError> {
        if self.height > MAX_HEIGHT {
            return Err(invalid("folder root height"));
        }
        self.totals.validate(if self.height == 0 { 1 } else { 2 })
    }
}

/// Contents of a folder occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderContent {
    Empty,
    List(FolderRoot),
}

impl FolderContent {
    /// Reads the short empty form or a folder root descriptor.
    pub(super) fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            EMPTY_FOLDER_TAG => Ok(Self::Empty),
            1 => Ok(Self::List(FolderRoot {
                id: take_id(cursor, "folder root id")?,
                height: cursor.u8()?,
                totals: FolderTotals::take(cursor)?,
            })),
            _ => Err(DecodeError::Invalid {
                what: "folder content tag",
            }),
        }
    }

    /// Emits the short empty form or a folder root descriptor.
    pub(super) fn write(self, write: &mut impl FnMut(&[u8])) {
        match self {
            Self::Empty => write(&[EMPTY_FOLDER_TAG]),
            Self::List(root) => {
                write(&[1]);
                write(&root.id.to_bytes());
                write(&[root.height]);
                root.totals.write(write);
            }
        }
    }
}

/// A named occurrence with optional policy and modification time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    pub name: Name,
    pub policy: Option<NonZeroU64>,
    pub mtime: Option<Timestamp>,
    pub kind: FolderEntryKind,
}

/// An entry's locally framed content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderEntryKind {
    Folder(FolderContent),
    File {
        executable: bool,
        content: FileContent,
    },
    Symlink(SymlinkTarget),
    /// A framed extension carrying its tag, grammar, flags and exact opaque payload.
    Unknown {
        tag: u8,
        grammar: u8,
        flags: u8,
        payload: Vec<u8>,
    },
}

/// An upper row with the full first name and declared totals of its child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderChild {
    pub id: GrainId,
    pub first_name: Name,
    pub totals: FolderTotals,
}

impl FolderChild {
    /// Writes an upper row in wire order.
    pub(super) fn write(&self, write: &mut impl FnMut(&[u8])) {
        write(&self.id.to_bytes());
        write_bytes(self.first_name.as_bytes(), write);
        self.totals.write(write);
    }
}

/// Pending upper rows on one path through a folder list.
#[derive(Debug, Default)]
pub(super) struct FolderParents(Vec<(FolderRoot, std::vec::IntoIter<FolderChild>)>);

impl FolderParents {
    /// Retains the unvisited rows of an upper part during descent.
    pub(super) fn push(
        &mut self,
        parent: FolderRoot,
        rows: std::vec::IntoIter<FolderChild>,
    ) -> Result<(), ListDecodeError> {
        self.0
            .try_reserve(1)
            .map_err(|_| ListDecodeError::FolderAllocationFailed)?;
        self.0.push((parent, rows));
        Ok(())
    }

    /// Takes the next child from the nearest ancestor with rows left.
    pub(super) fn next_child(&mut self) -> Option<(FolderRoot, FolderChild)> {
        while let Some((parent, rows)) = self.0.last_mut() {
            if let Some(child) = rows.next() {
                return Some((*parent, child));
            }
            self.0.pop();
        }
        None
    }

    /// Counts the live upper rows held across suspension.
    #[cfg(test)]
    pub(super) fn retained_row_count(&self) -> usize {
        self.0.iter().map(|(_, rows)| rows.len()).sum()
    }
}

/// A leaf of named occurrences or an upper part with children at height minus one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderPart {
    Leaf(Vec<FolderEntry>),
    Upper { height: u8, rows: Vec<FolderChild> },
}

impl FolderPart {
    /// Counts the entries or child references in this part.
    pub(super) fn row_count(&self) -> usize {
        match self {
            Self::Leaf(rows) => rows.len(),
            Self::Upper { rows, .. } => rows.len(),
        }
    }

    /// Returns the first immediate name represented by this part.
    pub(super) fn first_name(&self) -> Option<&Name> {
        match self {
            Self::Leaf(rows) => rows.first().map(|row| &row.name),
            Self::Upper { rows, .. } => rows.first().map(|row| &row.first_name),
        }
    }

    /// Checks the first immediate name against the parent separator.
    pub(super) fn matches_separator(&self, separator: &Name) -> bool {
        self.first_name() == Some(separator)
    }

    /// Encodes a locally valid folder part under the selected test profile.
    ///
    /// # Errors
    /// Refuses invalid part shape, order, fields, totals or byte length,
    /// and reports allocation failure.
    pub fn encode(&self, profile: FolderProfile) -> Result<Vec<u8>, ListEncodeError> {
        self.encode_with_totals(profile).map(|(bytes, _)| bytes)
    }

    /// Encodes a part and returns the validated totals written in its header.
    pub(super) fn encode_with_totals(
        &self,
        profile: FolderProfile,
    ) -> Result<(Vec<u8>, FolderTotals), ListEncodeError> {
        let (height, count) = match self {
            Self::Leaf(rows) => (0, rows.len()),
            Self::Upper { height, rows } if *height != 0 => (*height, rows.len()),
            Self::Upper { .. } => return Err(invalid("upper folder part height")),
        };
        profile.validate_shape(height, count)?;
        let totals = self.validate_totals()?;

        // Measure the same field sequence that is emitted below.
        let mut body_len = Some(0usize);
        self.write_body(height, totals, count, &mut |field| {
            body_len = body_len.and_then(|len| len.checked_add(field.len()));
        });
        let body_len =
            body_len.ok_or(ListEncodeError::Record(RecordDecodeError::LengthOverflow))?;
        let header = record_envelope(
            RecordKind::FolderPart,
            TEST_VERSION,
            body_len as u64,
            profile.byte_limit(),
        )
        .map_err(ListEncodeError::Record)?;
        let capacity = HEADER_LEN
            .checked_add(body_len)
            .ok_or(ListEncodeError::FolderAllocationFailed)?;
        let mut out = Vec::new();
        out.try_reserve_exact(capacity)
            .map_err(|_| ListEncodeError::FolderAllocationFailed)?;
        out.extend_from_slice(&header);
        self.write_body(height, totals, count, &mut |field| {
            out.extend_from_slice(field);
        });
        Ok((out, totals))
    }

    /// Decodes one folder part under the selected test profile and operation.
    ///
    /// Checks local fields, ordering and declared totals. Child references
    /// and cross-part order require evidence outside this part.
    ///
    /// # Errors
    /// Refuses malformed fields, unsupported operations on extensions,
    /// unverifiable or mismatched totals, and failed allocation.
    pub fn decode(
        bytes: &[u8],
        profile: FolderProfile,
        operation: RecordOperation,
    ) -> Result<Self, ListDecodeError> {
        Self::decode_with_totals(bytes, profile, operation).map(|(part, _)| part)
    }

    /// Decodes a folder part and returns the totals verified against its rows.
    pub(super) fn decode_with_totals(
        bytes: &[u8],
        profile: FolderProfile,
        operation: RecordOperation,
    ) -> Result<(Self, FolderTotals), ListDecodeError> {
        let envelope = open_record_for_operation(
            bytes,
            RecordKind::FolderPart,
            TEST_VERSION,
            operation,
            profile.byte_limit(),
        )
        .map_err(ListDecodeError::Record)?;
        let body = open_bound_record(envelope).map_err(ListDecodeError::Record)?;
        let mut cursor = Cursor::new(body);
        let height = cursor.u8()?;
        let declared = FolderTotals::take(&mut cursor)?;
        let count = usize::try_from(cursor.u64()?)
            .map_err(|_| ListDecodeError::InvalidValue(invalid("folder part row count")))?;
        profile
            .validate_shape(height, count)
            .map_err(ListDecodeError::InvalidValue)?;
        let part = if height == 0 {
            Self::Leaf(take_rows(
                &mut cursor,
                count,
                MIN_LEAF_ROW_LEN,
                ListDecodeError::FolderAllocationFailed,
                |cursor| FolderEntry::take(cursor, operation),
            )?)
        } else {
            Self::Upper {
                height,
                rows: take_rows(
                    &mut cursor,
                    count,
                    MIN_UPPER_ROW_LEN,
                    ListDecodeError::FolderAllocationFailed,
                    |cursor| {
                        Ok(FolderChild {
                            id: take_id(cursor, "folder child id")?,
                            first_name: take_name(cursor)?,
                            totals: FolderTotals::take(cursor)?,
                        })
                    },
                )?,
            }
        };
        cursor.finish()?;
        if part
            .validate_totals()
            .map_err(ListDecodeError::InvalidValue)?
            != declared
        {
            return Err(ListDecodeError::FolderTotalsMismatch);
        }
        Ok((part, declared))
    }

    /// Emits the body in field order for both sizing and encoding.
    fn write_body(
        &self,
        height: u8,
        totals: FolderTotals,
        count: usize,
        write: &mut impl FnMut(&[u8]),
    ) {
        write(&[height]);
        totals.write(write);
        write(&(count as u64).to_be_bytes());
        match self {
            Self::Leaf(rows) => {
                for row in rows {
                    row.write(write);
                }
            }
            Self::Upper { rows, .. } => {
                for row in rows {
                    row.write(write);
                }
            }
        }
    }

    /// Checks local row order and fields, then recomputes the part summary.
    fn validate_totals(&self) -> Result<FolderTotals, ListEncodeError> {
        let mut totals = FolderTotals::default();
        match self {
            Self::Leaf(rows) if check_strictly_sorted(rows, |row| &row.name) => {
                for row in rows {
                    totals = totals.checked_add(row.validate_totals()?)?;
                }
            }
            Self::Upper { rows, .. } if check_strictly_sorted(rows, |row| &row.first_name) => {
                for row in rows {
                    row.totals.validate(1)?;
                    totals = totals.checked_add(row.totals)?;
                }
            }
            _ => return Err(invalid("folder row name order")),
        }
        Ok(totals)
    }
}

impl FolderTotals {
    /// Reads all three declared counts in wire order.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        let name_count = cursor.u64()?;
        let FileTotals {
            byte_count,
            piece_count,
        } = FileTotals::take(cursor)?;
        Ok(Self {
            name_count,
            byte_count,
            piece_count,
        })
    }

    /// Emits the name count followed by the two file counts.
    fn write(self, write: &mut impl FnMut(&[u8])) {
        write(&self.name_count.to_be_bytes());
        self.file_totals().write(write);
    }

    /// Checks the summary of a subtree with at least the given number of names.
    fn validate(self, min_names: u64) -> Result<(), ListEncodeError> {
        if self.name_count < min_names {
            return Err(invalid("folder subtree name count"));
        }
        if self.byte_count != 0 || self.piece_count != 0 {
            self.file_totals()
                .validate()
                .map_err(|_| ListEncodeError::FolderChildTotals)?;
        }
        Ok(())
    }

    /// Sums the counts without wrapping.
    pub(super) fn checked_add(self, other: Self) -> Result<Self, ListEncodeError> {
        let FileTotals {
            byte_count,
            piece_count,
        } = self
            .file_totals()
            .checked_add(other.file_totals())
            .map_err(|_| ListEncodeError::FolderTotalsOverflow)?;
        let name_count = self
            .name_count
            .checked_add(other.name_count)
            .ok_or(ListEncodeError::FolderTotalsOverflow)?;
        Ok(Self {
            name_count,
            byte_count,
            piece_count,
        })
    }

    /// Projects the file byte and piece counts.
    fn file_totals(self) -> FileTotals {
        FileTotals {
            byte_count: self.byte_count,
            piece_count: self.piece_count,
        }
    }
}

impl FolderEntry {
    /// Returns the displayed modification time for this occurrence.
    ///
    /// Supply a retained first-use time only when it has been checked for this
    /// occurrence under the applicable fixed-member rule.
    #[must_use]
    pub fn effective_mtime(
        &self,
        publication_time: Timestamp,
        fixed_member_first_use: Option<Timestamp>,
    ) -> Timestamp {
        self.mtime
            .unwrap_or(fixed_member_first_use.unwrap_or(publication_time))
    }

    /// Takes one entry. For extensions, borrows the name and reads the kind,
    /// option mask, any policy and mtime, and the grammar before checking
    /// flags. It checks flags before testing the operation bit or copying the
    /// name or payload.
    fn take(cursor: &mut Cursor<'_>, operation: RecordOperation) -> Result<Self, ListDecodeError> {
        let name_bytes = take_bounded_bytes(cursor, NAME_MAX, "folder name length")?;
        let tag = cursor.u8();
        // Ordinary entries report name errors before other row errors.
        let name = match tag {
            Ok(FOLDER_EXTENSION_MIN_KIND..=u8::MAX) => None,
            _ => Some(decode_name(
                name_bytes,
                ListDecodeError::FolderAllocationFailed,
            )?),
        };
        let tag = tag?;
        let mask = cursor.u8()?;
        if mask & !(POLICY | MTIME) != 0 {
            return Err(DecodeError::Invalid {
                what: "folder entry option mask",
            }
            .into());
        }
        let policy = if mask & POLICY != 0 {
            Some(NonZeroU64::new(cursor.u64()?).ok_or(DecodeError::Invalid {
                what: "folder entry policy",
            })?)
        } else {
            None
        };
        let mtime = if mask & MTIME != 0 {
            Some(take_timestamp(cursor)?)
        } else {
            None
        };
        let kind = match tag {
            1 => FolderEntryKind::Folder(FolderContent::take(cursor)?),
            2 | 3 => FolderEntryKind::File {
                executable: tag == 3,
                content: FileContent::take(cursor)?,
            },
            4 => FolderEntryKind::Symlink(take_symlink_target(
                cursor,
                ListDecodeError::FolderAllocationFailed,
            )?),
            _ => {
                let extension = Extension::take_folder_entry(cursor, tag, operation)?;
                FolderEntryKind::Unknown {
                    tag,
                    grammar: extension.grammar,
                    flags: extension.flags,
                    payload: copy_bytes(extension.payload)
                        .map_err(|_| ListDecodeError::FolderAllocationFailed)?,
                }
            }
        };
        Ok(Self {
            name: name.map_or_else(
                || decode_name(name_bytes, ListDecodeError::FolderAllocationFailed),
                Ok,
            )?,
            policy,
            mtime,
            kind,
        })
    }

    /// Emits the fields of a locally validated entry.
    pub(super) fn write(&self, write: &mut impl FnMut(&[u8])) {
        let tag = match self.kind {
            FolderEntryKind::Folder(_) => 1,
            FolderEntryKind::File { executable, .. } => {
                if executable {
                    3
                } else {
                    2
                }
            }
            FolderEntryKind::Symlink(_) => 4,
            FolderEntryKind::Unknown { tag, .. } => tag,
        };
        let mask =
            (u8::from(self.policy.is_some()) * POLICY) | (u8::from(self.mtime.is_some()) * MTIME);
        write_bytes(self.name.as_bytes(), write);
        write(&[tag, mask]);
        if let Some(policy) = self.policy {
            write(&policy.get().to_be_bytes());
        }
        if let Some(mtime) = self.mtime {
            write(&mtime.secs.to_be_bytes());
            write(&mtime.nanos.to_be_bytes());
        }
        match &self.kind {
            FolderEntryKind::Folder(content) => content.write(write),
            FolderEntryKind::File { content, .. } => content.write(write),
            FolderEntryKind::Symlink(target) => write_bytes(target.as_bytes(), write),
            FolderEntryKind::Unknown {
                grammar,
                flags,
                payload,
                ..
            } => {
                write(&[*grammar, *flags]);
                write_bytes(payload, write);
            }
        }
    }

    /// Validates the occurrence and counts its name and declared contents.
    pub(super) fn validate_totals(&self) -> Result<FolderTotals, ListEncodeError> {
        if self.mtime.is_some_and(|mtime| !mtime.is_valid()) {
            return Err(invalid("folder entry mtime"));
        }
        let mut totals = FolderTotals {
            name_count: 1,
            ..FolderTotals::default()
        };
        match &self.kind {
            FolderEntryKind::Folder(FolderContent::List(root)) => {
                root.validate()?;
                totals = totals.checked_add(root.totals)?;
            }
            FolderEntryKind::File { content, .. } => {
                let file = content.validate_totals()?;
                totals.byte_count = file.byte_count;
                totals.piece_count = file.piece_count;
            }
            FolderEntryKind::Unknown {
                tag,
                flags,
                payload,
                ..
            } => {
                if *tag < FOLDER_EXTENSION_MIN_KIND || payload.len() > EXTENSION_PAYLOAD_MAX_BYTES {
                    return Err(invalid("folder extension framing"));
                }
                if RecordOperation::Read
                    .is_required_by(*flags)
                    .map_err(|_| invalid("folder extension framing"))?
                {
                    return Err(ListEncodeError::UnknownFolderTotals { tag: *tag });
                }
            }
            FolderEntryKind::Folder(FolderContent::Empty) | FolderEntryKind::Symlink(_) => {}
        }
        Ok(totals)
    }
}

impl<'a> Extension<'a> {
    /// Takes a folder extension frame after its separately supplied `kind` byte.
    ///
    /// For `kind` in `0x80..=0xff`, reads the grammar, flags, length, and
    /// payload from `cursor`, returning `raw` starting at the grammar byte.
    ///
    /// # Errors
    /// Refuses reserved kinds `0x05` and `0x06` as
    /// [`RecordDecodeError::UnsupportedFeature`] before reading `cursor`, and
    /// other kinds below `0x80` as an invalid `"folder entry kind"`. Refuses
    /// invalid flags as invalid `"folder extension framing"`, and required
    /// entries before reading the payload length (`0x80..=0x83` as
    /// [`RecordDecodeError::UnsupportedFeature`] and `0x84..=0xff` as
    /// [`ListDecodeError::RequiredFolderExtension`]). Also propagates truncation
    /// and oversized payload lengths.
    pub(crate) fn take_folder_entry(
        cursor: &mut Cursor<'a>,
        kind: u8,
        operation: RecordOperation,
    ) -> Result<Self, ListDecodeError> {
        let unsupported = || {
            ListDecodeError::Record(RecordDecodeError::UnsupportedFeature {
                feature: FeatureId::ReservedFolderEntry(kind),
                operation,
            })
        };
        match kind {
            0x05 | 0x06 => return Err(unsupported()),
            FOLDER_EXTENSION_MIN_KIND..=u8::MAX => {}
            _ => {
                return Err(DecodeError::Invalid {
                    what: "folder entry kind",
                }
                .into());
            }
        }
        let start = cursor.remaining_bytes();
        let grammar = cursor.u8()?;
        let flags = cursor.u8()?;
        if operation
            .is_required_by(flags)
            .map_err(|_| ListDecodeError::InvalidValue(invalid("folder extension framing")))?
        {
            return Err(if matches!(kind, 0x80..=0x83) {
                unsupported()
            } else {
                ListDecodeError::RequiredFolderExtension { tag: kind, grammar }
            });
        }
        let payload = take_bounded_bytes(
            cursor,
            EXTENSION_PAYLOAD_MAX_BYTES,
            "folder extension length",
        )?;
        Ok(Self {
            kind,
            grammar,
            flags,
            payload,
            raw: cursor.consumed_bytes(start)?,
        })
    }
}

/// Reads a bounded raw link target and checks its byte-level invariants.
pub(super) fn take_symlink_target(
    cursor: &mut Cursor<'_>,
    allocation_error: ListDecodeError,
) -> Result<SymlinkTarget, ListDecodeError> {
    let bytes = take_bytes(
        cursor,
        SYMLINK_TARGET_MAX,
        "symlink target length",
        allocation_error,
    )?;
    SymlinkTarget::new(bytes).map_err(ListDecodeError::SymlinkTarget)
}

/// Reads one long field, bounding its allocation by the field cap and available bytes.
fn take_bytes(
    cursor: &mut Cursor<'_>,
    cap: usize,
    what: &'static str,
    allocation_error: ListDecodeError,
) -> Result<Vec<u8>, ListDecodeError> {
    copy_bytes(take_bounded_bytes(cursor, cap, what)?).map_err(|_| allocation_error)
}

/// Reads a long-form name and applies the shared byte-level name rules.
fn take_name(cursor: &mut Cursor<'_>) -> Result<Name, ListDecodeError> {
    decode_name(
        take_bounded_bytes(cursor, NAME_MAX, "folder name length")?,
        ListDecodeError::FolderAllocationFailed,
    )
}

/// Checks adjacent folder names, distinguishing duplicates from inversions.
pub(super) fn check_name_order(previous: &Name, next: &Name) -> Result<(), ListEncodeError> {
    match previous.cmp(next) {
        Ordering::Less => Ok(()),
        Ordering::Equal => Err(invalid("duplicate folder name")),
        Ordering::Greater => Err(invalid("folder row name order")),
    }
}

/// Reports a locally invalid folder value.
pub(super) fn invalid(what: &'static str) -> ListEncodeError {
    ListEncodeError::Folder(DecodeError::Invalid { what })
}

#[cfg(test)]
mod tests;
