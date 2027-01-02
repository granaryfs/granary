// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The portable parts of a directory listing: the descent that
//! `readdir`/`readdirplus`/`opendir` all need, and the place at which an
//! open directory goes on. The sink-shaped listing algorithms that call
//! these (`list_dir`, `list_dir_plus`) stay with the adapter's own listing
//! module — they are written against its platform reply types and are not
//! portable.

use alloc::vec::Vec;

use granary_core::manifest::{EntryKind, Name};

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
    /// The directory and its parent, once the first entry was asked for.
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
    /// # Errors
    ///
    /// A [`ReaderError`] when the folder cannot be read.
    pub fn list(
        &mut self,
        version: &dyn Version,
        (folder, parent): (FolderRef, FolderRef),
        position: u64,
        mut emit: impl FnMut(ReaddirEntry) -> bool,
    ) -> Result<(), ReaderError> {
        self.folders = Some((folder, parent));
        if position < DOT_ENTRIES {
            // An unreadable folder answers an error and not `.` and `..`, which
            // the caller could no longer take back.
            version.entries_from(&folder.folder, None, &mut |_| true)?;
        }
        for (place, name, dir) in [(0, b".".as_slice(), folder), (1, b"..".as_slice(), parent)] {
            if position <= place
                && emit(ReaddirEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Dir { child: dir.folder },
                    next: place.saturating_add(1),
                })
            {
                return Ok(());
            }
        }
        let skipped = position.saturating_sub(DOT_ENTRIES);
        let after = match skipped.checked_sub(1) {
            None => None,
            Some(last) => match self.name_at(version, folder, last)? {
                Some(name) => Some(name),
                // The folder ends before this position.
                None => return Ok(()),
            },
        };
        self.before = skipped.saturating_sub(1);
        self.names.clear();
        self.names.extend(after.clone());

        let mut next = skipped.saturating_add(DOT_ENTRIES);
        let names = &mut self.names;
        version.entries_from(
            &folder.folder,
            after.as_ref().map(Name::as_bytes),
            &mut |entry| {
                next = next.saturating_add(1);
                let full = emit(ReaddirEntry {
                    name: entry.name.as_bytes().to_vec(),
                    kind: entry.kind,
                    next,
                });
                names.push(entry.name);
                full
            },
        )
    }

    /// The name of the entry with `index`, counted without `.` and `..`, or
    /// `None` when the folder has fewer entries.
    ///
    /// Counts from the start of the folder when the last reply does not hold
    /// the name, as after a jump to another position.
    fn name_at(
        &self,
        version: &dyn Version,
        folder: FolderRef,
        index: u64,
    ) -> Result<Option<Name>, ReaderError> {
        let held = index
            .checked_sub(self.before)
            .and_then(|held| usize::try_from(held).ok())
            .and_then(|held| self.names.get(held));
        if let Some(name) = held {
            return Ok(Some(name.clone()));
        }
        let mut left = index;
        let mut found = None;
        version.entries_from(&folder.folder, None, &mut |entry| {
            if let Some(fewer) = left.checked_sub(1) {
                left = fewer;
                return false;
            }
            found = Some(entry.name);
            true
        })?;
        Ok(found)
    }
}

#[cfg(test)]
mod tests;
