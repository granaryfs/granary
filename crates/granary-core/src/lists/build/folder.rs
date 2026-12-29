// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Folder-specific rows and limits for streaming list construction.

use std::cmp::Ordering;

use crate::encoding::record::{HEADER_LEN, RecordDecodeError};
use crate::hash::{GRAIN_ID_BINARY_LEN, GrainId};
use crate::lists::ListEncodeError;
use crate::lists::cut::folder_raw_end;
use crate::lists::folder::{
    FolderChild, FolderContent, FolderEntry, FolderEntryKind, FolderPart, FolderProfile,
    FolderRoot, copy_bytes, decode_name, invalid,
};
use crate::manifest::{Name, SymlinkTarget};

use super::{Level, ListBuildError, PartLimits, UpperFormat, deliver, finish_upper, push_child};

// Height, three totals, and row count follow the envelope. Each upper
// row adds an ID, a length prefix and three totals to the bare name.
const PART_HEADER_BYTES: usize = HEADER_LEN + 1 + 4 * size_of::<u64>();
const UPPER_ROW_FIXED_BYTES: usize = GRAIN_ID_BINARY_LEN + 4 * size_of::<u64>();

/// Builds a canonical folder list from entries sorted by unsigned name bytes.
///
/// The builder keeps one part's rows and an incoming row at each height, plus
/// an encoding buffer during delivery. It accepts arbitrarily long stretches
/// within the representable list bounds. Each child part reaches the sink before its
/// parent. On success, every delivered part is reachable from the returned
/// content. On failure, parts already delivered may be unreferenced.
///
/// ```
/// use std::convert::Infallible;
/// use granary_core::lists::{build::build_folder, folder::{FolderContent, FolderProfile}};
///
/// let content = build_folder(FolderProfile::WORKING, [], |_, _| Ok::<_, Infallible>(()))?;
/// assert_eq!(content, FolderContent::Empty);
/// # Ok::<_, granary_core::lists::build::ListBuildError<Infallible>>(())
/// ```
///
/// # Errors
/// Refuses unordered or duplicate names, invalid entries, unknown totals,
/// overflow, or parts exceeding the height limit. Reports allocation
/// failures and propagates the first input or sink failure.
pub fn build_folder<E: std::error::Error + Send + Sync + 'static>(
    profile: FolderProfile,
    entries: impl IntoIterator<Item = Result<FolderEntry, E>>,
    mut sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<FolderContent, ListBuildError<E>> {
    let limits = folder_limits(profile)?;
    let mut leaf = Level::<FolderEntry>::with_look_back(limits.look_back);
    let mut upper = Vec::new();
    for entry in entries {
        let entry = entry.map_err(ListBuildError::Input)?;
        if let Some(previous) = leaf.rows.last() {
            match previous.name.cmp(&entry.name) {
                Ordering::Less => {}
                Ordering::Equal => return Err(invalid("duplicate folder name").into()),
                Ordering::Greater => return Err(invalid("folder row name order").into()),
            }
        }
        entry.validate_totals()?;
        let width = entry_width(&entry)?;
        let entry = into_bounded_entry(entry)?;
        if leaf.cut_before(width, &limits)? {
            let child = emit_folder(profile, FolderPart::Leaf(leaf.take()), &mut sink)?;
            push_child(&mut upper, &limits, &profile, &mut sink, 1, child)?;
        }
        let raw = folder_raw_end(profile, 0, &entry.name);
        leaf.push(entry, width, raw, &limits)?;
    }
    if !leaf.rows.is_empty() {
        let child = emit_folder(profile, FolderPart::Leaf(leaf.take()), &mut sink)?;
        push_child(&mut upper, &limits, &profile, &mut sink, 1, child)?;
    }
    Ok(
        match finish_upper(&mut upper, &limits, &profile, &mut sink)? {
            Some((height, child)) => FolderContent::List(FolderRoot {
                id: child.id,
                height,
                totals: child.totals,
            }),
            None => FolderContent::Empty,
        },
    )
}

/// Derives the streaming limits and errors for a folder profile.
fn folder_limits(profile: FolderProfile) -> Result<PartLimits, ListEncodeError> {
    Ok(PartLimits {
        rows: profile.row_limit(),
        row_bytes: profile
            .byte_limit()
            .checked_sub(PART_HEADER_BYTES)
            .ok_or(ListEncodeError::Record(RecordDecodeError::TooLarge))?,
        look_back: u8::try_from(profile.look_back()).map_err(|_| invalid("folder look-back"))?,
        allocation_error: ListEncodeError::FolderAllocationFailed,
        height_error: invalid("folder part height"),
    })
}

/// Measures a leaf row with the field writer used by the part encoder.
fn entry_width(entry: &FolderEntry) -> Result<usize, ListEncodeError> {
    let mut width = Some(0usize);
    entry.write(&mut |field| width = width.and_then(|n| n.checked_add(field.len())));
    width.ok_or(ListEncodeError::Record(RecordDecodeError::LengthOverflow))
}

/// Replaces backing storage with spare capacity by fallibly copying its bytes.
fn into_bounded_entry(mut entry: FolderEntry) -> Result<FolderEntry, ListEncodeError> {
    if entry.name.capacity() > entry.name.as_bytes().len() {
        entry.name = copy_name(&entry.name)?;
    }
    match &mut entry.kind {
        FolderEntryKind::Symlink(target) if target.capacity() > target.as_bytes().len() => {
            *target = SymlinkTarget::new(
                copy_bytes(target.as_bytes())
                    .map_err(|_| ListEncodeError::FolderAllocationFailed)?,
            )
            .map_err(|_| invalid("symlink target"))?;
        }
        FolderEntryKind::Unknown { payload, .. } if payload.capacity() > payload.len() => {
            *payload = copy_bytes(payload).map_err(|_| ListEncodeError::FolderAllocationFailed)?;
        }
        _ => {}
    }
    Ok(entry)
}

/// Copies a validated name into storage bounded by its wire length.
fn copy_name(name: &Name) -> Result<Name, ListEncodeError> {
    decode_name(name.as_bytes()).map_err(|_| ListEncodeError::FolderAllocationFailed)
}

impl UpperFormat for FolderProfile {
    type Child = FolderChild;

    fn row_width(&self, row: &FolderChild) -> Result<usize, ListEncodeError> {
        UPPER_ROW_FIXED_BYTES
            .checked_add(row.first_name.as_bytes().len())
            .ok_or(ListEncodeError::Record(RecordDecodeError::LengthOverflow))
    }

    fn raw_end(&self, height: u8, row: &FolderChild) -> bool {
        folder_raw_end(*self, height, &row.first_name)
    }

    fn emit_upper<E>(
        &self,
        height: u8,
        rows: Vec<FolderChild>,
        sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<FolderChild, ListBuildError<E>> {
        emit_folder(*self, FolderPart::Upper { height, rows }, sink)
    }
}

/// Emits a locally checked part and moves the first name into its reference.
fn emit_folder<E>(
    profile: FolderProfile,
    part: FolderPart,
    sink: &mut impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<FolderChild, ListBuildError<E>> {
    let (bytes, totals) = part.encode_with_totals(profile)?;
    let first_name = match part {
        FolderPart::Leaf(rows) => rows.into_iter().next().map(|row| row.name),
        FolderPart::Upper { rows, .. } => rows.into_iter().next().map(|row| row.first_name),
    }
    .ok_or_else(|| invalid("folder part row count"))?;
    let id = deliver(&bytes, profile.byte_limit(), sink)?;
    Ok(FolderChild {
        id,
        first_name,
        totals,
    })
}

#[cfg(test)]
mod tests;
