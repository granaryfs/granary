// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Local edits to checked folder lists.

use std::fmt;

use crate::hash::GrainId;
use crate::manifest::Name;

use super::ListEncodeError;
use super::build::folder::into_bounded_entry;
use super::build::{ListBuildError, into_bounded_name};
use super::folder::{FolderContent, FolderEntry, FolderEntryKind, check_name_order};
use super::read::ListReadError;
use super::validate::ValidatedFolderList;

mod folder;
#[cfg(test)]
mod tests;

/// A change to one immediate entry in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderChange {
    /// Inserts the entry or replaces the entry of the same name.
    Put(FolderEntry),
    /// Removes the existing entry of this name.
    Remove(Name),
}

impl FolderChange {
    fn key(&self) -> &Name {
        match self {
            Self::Put(entry) => &entry.name,
            Self::Remove(name) => name,
        }
    }
}

/// Copies a checked name into bounded storage with the editor's allocation error.
fn copy_name(name: &Name) -> Result<Name, ListEncodeError> {
    name.try_clone()
        .map_err(|_| ListEncodeError::FolderAllocationFailed)
}

/// Failure to apply an edit to a checked list.
#[derive(Debug)]
#[non_exhaustive]
pub enum ListChangeError<E> {
    Input(E),
    Sink(E),
    Read(ListReadError<E>),
    Value(ListEncodeError),
    MissingName(Name),
    UnknownPut(Name),
    UnknownRemove(Name),
    /// The supplied folder root differs from the canonical result of the edits.
    FolderChangeMismatch,
}

impl<E: fmt::Display> fmt::Display for ListChangeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => write!(f, "change input: {error}"),
            Self::Sink(error) => write!(f, "list part sink: {error}"),
            Self::Read(error) => error.fmt(f),
            Self::Value(error) => error.fmt(f),
            Self::MissingName(name) => {
                write!(
                    f,
                    "cannot remove missing name '{}'",
                    name.as_bytes().escape_ascii()
                )
            }
            Self::UnknownPut(name) => {
                write!(
                    f,
                    "cannot put unknown entry '{}'",
                    name.as_bytes().escape_ascii()
                )
            }
            Self::UnknownRemove(name) => write!(
                f,
                "unknown entry '{}' requires understanding to remove",
                name.as_bytes().escape_ascii()
            ),
            Self::FolderChangeMismatch => f.write_str("folder root disagrees with the list edits"),
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> std::error::Error for ListChangeError<E> {
    /// Returns the underlying input, sink, read or value error.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Input(error) | Self::Sink(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::Value(error) => Some(error),
            Self::MissingName(_)
            | Self::UnknownPut(_)
            | Self::UnknownRemove(_)
            | Self::FolderChangeMismatch => None,
        }
    }
}

impl<E> From<ListEncodeError> for ListChangeError<E> {
    fn from(error: ListEncodeError) -> Self {
        Self::Value(error)
    }
}

impl<E> From<ListReadError<E>> for ListChangeError<E> {
    fn from(error: ListReadError<E>) -> Self {
        Self::Read(error)
    }
}

impl<E> From<ListBuildError<E>> for ListChangeError<E> {
    fn from(error: ListBuildError<E>) -> Self {
        match error {
            ListBuildError::Input(error) => Self::Input(error),
            ListBuildError::Sink(error) => Self::Sink(error),
            ListBuildError::Value(error) => Self::Value(error),
        }
    }
}

/// Applies edits in strictly increasing unsigned name order.
///
/// Delivers children before parents. Each delivered part is reachable on
/// success. The caller owns durability and can reclaim prior writes on error.
/// An empty edit stream returns the checked base without calling fetch or sink.
/// `fetch` receives a part ID and a byte cap. It must read at most that many
/// bytes and return `None` for a missing part. `sink` receives a part ID and the
/// complete encoded part. Both callbacks are synchronous and may block.
///
/// # Errors
/// Refuses unordered edits, missing removals, unknown puts, changes that
/// remove or replace a Delete-required row, and invalid list values. Returns
/// the first input, fetch or sink error. The caller may have received parts
/// before the error.
pub fn change_folder<E: std::error::Error + Send + Sync + 'static, B: AsRef<[u8]>>(
    base: &ValidatedFolderList,
    edits: impl IntoIterator<Item = Result<FolderChange, E>>,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    mut sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
) -> Result<FolderContent, ListChangeError<E>> {
    change_folder_with_list_error(base, edits, fetch, |id, bytes| {
        sink(id, bytes).map_err(ListChangeError::Sink)
    })
}

/// Applies the same ordered edit stream with a sink that reports list errors directly.
pub(super) fn change_folder_with_list_error<
    E: std::error::Error + Send + Sync + 'static,
    B: AsRef<[u8]>,
>(
    base: &ValidatedFolderList,
    edits: impl IntoIterator<Item = Result<FolderChange, E>>,
    fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    sink: impl FnMut(GrainId, &[u8]) -> Result<(), ListChangeError<E>>,
) -> Result<FolderContent, ListChangeError<E>> {
    let mut previous = None;
    let edits = edits.into_iter().fuse().map(|edit| {
        let edit = edit.map_err(ListChangeError::Input)?;
        if let Some(previous) = &previous {
            check_name_order(previous, edit.key())?;
        }
        let edit = match edit {
            FolderChange::Put(entry) if matches!(entry.kind, FolderEntryKind::Unknown { .. }) => {
                return Err(ListChangeError::UnknownPut(entry.name));
            }
            edit => edit,
        };
        previous = Some(copy_name(edit.key())?);
        match edit {
            FolderChange::Put(entry) => {
                entry.validate_totals()?;
                Ok(FolderChange::Put(into_bounded_entry(entry)?))
            }
            FolderChange::Remove(name) => Ok(FolderChange::Remove(into_bounded_name(
                name,
                ListEncodeError::FolderAllocationFailed,
            )?)),
        }
    });
    folder::recut(base, edits, fetch, sink)
}
