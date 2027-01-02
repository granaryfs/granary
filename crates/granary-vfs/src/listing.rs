// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The portable parts of a directory listing: the descent that
//! `readdir`/`readdirplus`/`opendir` all need, and the place at which an
//! open directory goes on. The sink-shaped listing algorithms that call
//! these (`list_dir`, `list_dir_plus`) stay with the adapter's own listing
//! module — they are written against its platform reply types and are not
//! portable.

use alloc::vec::Vec;

use granary_core::manifest::{DirEntry, EntryKind, Name};

use crate::{FolderRef, InodeTable, ReaddirEntry, ReaderError, Version};

/// The positions of `.` and `..`, which no version stores.
const DOT_ENTRIES: u64 = 2;

/// Resolves the two B-tree nodes a `readdir`/`readdirplus`/`opendir` needs
/// for `ino`: the directory's OWN node (what its entries live in) and its
/// PARENT's (what `..` is synthesised from), both in `version`.
///
/// `InodeTable::resolve(ino)` returns the PARENT's node, not `ino`'s own —
/// see `InodeEntry::dir`'s field doc. For the root the two coincide (the
/// root is its own parent); for any other directory, naively listing
/// `table.resolve(ino).1` lists the PARENT's entries instead of `ino`'s own.
/// Descending correctly means looking `ino`'s own path up BY NAME inside its
/// parent and taking the `EntryKind::Dir` out of the result.
///
/// The caller passes the version that `InodeTable::resolve(ino)` names.
///
/// # Errors
///
/// Returns [`ReaderError::Inconsistent`] if `ino` is unknown, if its
/// recorded path is empty but it is not the root, or if the resolved
/// entry is not a directory.
pub fn dir_and_parent(
    table: &InodeTable,
    version: &dyn Version,
    ino: u64,
) -> Result<(FolderRef, FolderRef), ReaderError> {
    let (path, parent, _kind) = table.resolve(ino)?;
    if ino == table.root_ino() {
        // The root is its own parent, and `resolve`'s `dir` field for it
        // IS the root's own node (`InodeTable::new`).
        return Ok((parent, parent));
    }
    let last = path.last().ok_or(ReaderError::Inconsistent)?;
    let entry = version.lookup(&parent.folder, last)?;
    match entry.kind {
        EntryKind::Dir { child } => Ok((parent.version.folder(child), parent)),
        _ => Err(ReaderError::Inconsistent),
    }
}

/// How far an open directory has been listed.
///
/// A listing stays in the version that its first entry came from, and goes on
/// after the last name. Listing from the start again takes the version that
/// the mount shows then.
///
/// The position that an entry gives to the host is its place in that version,
/// counted from `.` and `..`. So a position means the same in every open
/// directory of one version, also one that this listing never gave out.
#[derive(Debug, Default)]
pub struct FolderListing {
    /// The directory and its parent, once the first entry was given out.
    folders: Option<(FolderRef, FolderRef)>,
    /// The names of the last reply, with the one before it and the one that no
    /// longer fitted.
    names: Vec<Name>,
    /// How many entries of the directory come before `names`.
    before: u64,
}

impl FolderListing {
    /// The directory and its parent that an answer from `position` reads, or
    /// `None` when the listing begins and takes them from the version shown.
    #[must_use]
    pub fn folders(&self, position: u64) -> Option<(FolderRef, FolderRef)> {
        self.folders.filter(|_| position != 0)
    }

    /// Gives the entries from `position` on to `emit`, until it returns
    /// `true`. `version` is the one of `folder`.
    ///
    /// The listing moves to these folders and this place once `emit` took an
    /// entry. A call that gave out nothing leaves it as it was.
    ///
    /// # Errors
    ///
    /// A [`ReaderError`] when the folder cannot be read, or when an entry has
    /// no position after it.
    pub fn list(
        &mut self,
        version: &dyn Version,
        (folder, parent): (FolderRef, FolderRef),
        position: u64,
        mut emit: impl FnMut(ReaddirEntry) -> bool,
    ) -> Result<(), ReaderError> {
        let mut at = position;
        let mut overflowed = false;
        let mut give = |name: &[u8], kind: EntryKind| {
            let Some(next) = at.checked_add(1) else {
                overflowed = true;
                return true;
            };
            let name = name.to_vec();
            let full = emit(ReaddirEntry { name, kind, next });
            if !full {
                at = next;
            }
            full
        };
        // They go out with the first entry, so an unreadable folder gives an
        // error and not two entries that the caller could not take back.
        let mut dots = [(0, b".".as_slice(), folder), (1, b"..".as_slice(), parent)]
            .into_iter()
            .filter(|(place, _name, _dir)| position <= *place)
            .map(|(_place, name, dir)| (name, EntryKind::Dir { child: dir.folder }));

        let index = position.saturating_sub(DOT_ENTRIES);
        let folders = Some((folder, parent));
        let last = index
            .checked_sub(1)
            .filter(|_last| self.folders == folders)
            .and_then(|last| self.name_at(last));
        let mut began = Self {
            folders,
            before: index.saturating_sub(u64::from(last.is_some())),
            names: last.iter().cloned().collect(),
        };
        let mut full = false;
        let names = &mut began.names;
        let mut take = |entry: DirEntry| {
            full = dots.any(|(name, kind)| give(name, kind))
                || give(entry.name.as_bytes(), entry.kind);
            names.push(entry.name);
            full
        };
        let mut walked = match &last {
            Some(last) => version.entries_after(&folder.folder, last.as_bytes(), &mut take),
            None => version.entries_at(&folder.folder, index, &mut take),
        };
        if walked.is_ok() && !full {
            // An empty folder has no entry that takes them along.
            let _full = dots.any(|(name, kind)| give(name, kind));
        }
        if overflowed {
            walked = Err(ReaderError::Inconsistent);
        }
        if at > position {
            *self = began;
        }
        walked
    }

    /// The name of the entry with `index`, counted without `.` and `..`, when
    /// the last reply holds it.
    fn name_at(&self, index: u64) -> Option<Name> {
        let held = usize::try_from(index.checked_sub(self.before)?).ok()?;
        self.names.get(held).cloned()
    }
}

#[cfg(test)]
mod tests;
