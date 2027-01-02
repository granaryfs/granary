// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Structural validation using evidence from a checked base list.

use crate::hash::GrainId;
use crate::lists::change::{FolderChange, ListChangeError, change_folder_with_list_error};
use crate::lists::fetch::fetch_part_bytes;
use crate::lists::file::FileContent;
use crate::lists::folder::FolderContent;

use super::{
    ListValidationError, ValidatedFileList, ValidatedFolderList, validate_file_with_parts,
};

/// Checks a candidate file, reusing exact part and piece-length evidence from the base.
///
/// The candidate file list root is checked from bytes. Reused subtrees must
/// match the verified part ID, height and totals. Their cut transitions and
/// adjacent leaf rows are checked in the candidate's order, even if offsets changed.
/// The returned proof remembers the parts visited. A later change can read
/// descendants that this check skipped as part of a reused subtree.
///
/// The caller must use the same authoritative piece-length evidence for the
/// base and candidate and keep the reused objects readable. Use
/// [`super::validate_file`] to check availability of all inherited parts and
/// piece-length evidence again. Both callbacks follow that function's bounds.
///
/// # Errors
/// Propagates required source failures and refuses invalid references, cuts,
/// leaf borders and piece lengths.
pub fn validate_file_change<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    base: &ValidatedFileList,
    candidate: FileContent,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    piece_length: impl FnMut(GrainId) -> Result<u64, E>,
) -> Result<ValidatedFileList, ListValidationError<E>> {
    validate_file_with_parts(candidate, Some(&base.parts), fetch, piece_length)
}

/// Checks that a candidate folder matches the ordered edits to a checked base.
///
/// Replays [`crate::lists::change::change_folder`] and verifies the resident
/// identity of every part emitted by the replay. Inherited spans use the base
/// proof and the recutter's checked border reads. The result binds the base's
/// profile and operation. Both fetch callbacks must honor the supplied cap and
/// return `None` for a missing part. The caller must keep inherited parts
/// readable in the candidate's view. Use [`super::validate_folder`] to check
/// every resident part or validate a candidate without its edit stream.
///
/// # Errors
/// Refuses invalid edits or a different resulting root, and propagates missing
/// or corrupt replay output and errors from any required source read.
pub fn validate_folder_change<
    E: std::error::Error + Send + Sync + 'static,
    B: AsRef<[u8]>,
    C: AsRef<[u8]>,
>(
    base: &ValidatedFolderList,
    candidate: FolderContent,
    edits: impl IntoIterator<Item = Result<FolderChange, E>>,
    fetch_base: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    mut fetch_candidate: impl FnMut(GrainId, usize) -> Result<Option<C>, E>,
) -> Result<ValidatedFolderList, ListChangeError<E>> {
    let cap = base.profile().byte_limit();
    let expected = change_folder_with_list_error(base, edits, fetch_base, |id, _| {
        fetch_part_bytes(id, cap, &mut fetch_candidate, |_| Ok(()))?;
        Ok(())
    })?;
    if expected != candidate {
        return Err(ListChangeError::FolderChangeMismatch);
    }
    Ok(base.with_content(candidate))
}
