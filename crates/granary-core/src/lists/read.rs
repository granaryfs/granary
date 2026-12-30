// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Byte-offset lookup in validated file lists and named lookup and listing in validated folder lists.

use crate::hash::GrainId;
use crate::manifest::Name;

mod folder;
pub use folder::{FolderEntryAt, entries_from, lookup};

use super::ListDecodeError;
pub use super::fetch::ListReadError;
use super::fetch::fetch_file_part;
use super::file::{FileChild, FileContent, FilePart, FileRoot};
use super::folder::FolderRoot;
use super::validate::{ValidatedFileList, ValidatedFolderList};

/// A part coordinate and its right border in one checked folder list.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the follow-up folder change stores checked part coordinates"
    )
)]
pub(super) struct FolderPartAt<'a> {
    folder: &'a ValidatedFolderList,
    root: FolderRoot,
    first_name: Name,
    next_name: Option<Name>,
}

/// The piece occurrence covering a byte offset and the offset within that piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceAt {
    pub id: GrainId,
    pub length: u64,
    pub offset_in_piece: u64,
}

/// Finds the piece at a byte offset, returning `None` at or beyond EOF.
///
/// Reads one root-to-leaf path. The fetch callback receives the part ID and
/// maximum complete byte length and must bound retrieval to that length.
///
/// # Errors
/// Propagates fetch failures and refuses missing or corrupt parts on the path.
pub fn piece_at<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    file: &ValidatedFileList,
    mut offset: u64,
    mut fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
) -> Result<Option<PieceAt>, ListReadError<E>> {
    if offset >= file.totals().byte_count {
        return Ok(None);
    }
    let mut root = match file.content() {
        FileContent::Empty => return Ok(None),
        FileContent::Piece { id, length } => {
            return Ok(Some(PieceAt {
                id,
                length,
                offset_in_piece: offset,
            }));
        }
        FileContent::List(root) => root,
    };
    loop {
        match fetch_file_part(root, &mut fetch)? {
            FilePart::Leaf(rows) => {
                for row in rows {
                    let bytes = row
                        .checked_totals()
                        .map_err(|error| {
                            ListReadError::Decode(ListDecodeError::InvalidValue(error))
                        })?
                        .byte_count;
                    if let Some(remaining) = offset.checked_sub(bytes) {
                        offset = remaining;
                    } else {
                        let offset_in_piece = offset
                            .checked_rem(row.length)
                            .ok_or(ListReadError::TotalsMismatch { id: root.id })?;
                        return Ok(Some(PieceAt {
                            id: row.id,
                            length: row.length,
                            offset_in_piece,
                        }));
                    }
                }
                return Err(ListReadError::TotalsMismatch { id: root.id });
            }
            FilePart::Upper { height, rows } => {
                let child = rows
                    .into_iter()
                    .find(|row| {
                        if let Some(remaining) = offset.checked_sub(row.totals.byte_count) {
                            offset = remaining;
                            false
                        } else {
                            true
                        }
                    })
                    .ok_or(ListReadError::TotalsMismatch { id: root.id })?;
                let height = height
                    .checked_sub(1)
                    .ok_or(ListReadError::HeightMismatch { id: root.id })?;
                let FileChild { id, totals } = child;
                root = FileRoot { id, height, totals };
            }
        }
    }
}

#[cfg(test)]
mod tests;
