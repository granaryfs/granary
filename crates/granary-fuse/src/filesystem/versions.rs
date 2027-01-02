// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The versions that a mount serves from.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use granary_vfs::{Attr, FolderListing, FolderRef, InodeTable, ReaderError, Version, VersionId};

use crate::{DirPlusSink, SinkOutcome};

/// A version with the time that its files show.
#[derive(Debug, Clone)]
pub(super) struct ServedVersion {
    pub(super) reader: Arc<dyn Version>,
    /// The version's time, converted once to the kernel's timestamp type.
    pub(super) time: SystemTime,
}

/// The versions that inodes and listings refer to. A mount serves one.
#[derive(Debug)]
pub(super) struct Versions(BTreeMap<VersionId, ServedVersion>);

impl Versions {
    /// Begins with one version, and answers its top folder.
    pub(super) fn new(version: ServedVersion) -> (Self, FolderRef) {
        let mut versions = Self(BTreeMap::new());
        let top = versions.insert(VersionId::FIRST, version);
        (versions, top)
    }

    fn insert(&mut self, id: VersionId, version: ServedVersion) -> FolderRef {
        let folder = version.reader.top_folder();
        self.0.insert(id, version);
        id.folder(folder)
    }

    pub(super) fn get(&self, id: VersionId) -> Result<&ServedVersion, ReaderError> {
        self.0.get(&id).ok_or(ReaderError::Inconsistent)
    }

    /// The version in which the path of `ino` was found.
    pub(super) fn of_inode(
        &self,
        inodes: &InodeTable,
        ino: u64,
    ) -> Result<&ServedVersion, ReaderError> {
        let (_path, dir, _kind) = inodes.resolve(ino)?;
        self.get(dir.version)
    }

    /// The version that a listing of `ino` reads from `offset` on.
    pub(super) fn listed(
        &self,
        inodes: &InodeTable,
        listing: &FolderListing,
        ino: u64,
        offset: u64,
    ) -> Result<&ServedVersion, ReaderError> {
        match listing.folders(offset) {
            Some((folder, _parent)) => self.get(folder.version),
            None => self.of_inode(inodes, ino),
        }
    }

    /// Adds another version, and answers its top folder.
    #[cfg(test)]
    pub(super) fn add(&mut self, version: ServedVersion) -> FolderRef {
        let next = self.0.last_key_value().map_or(0, |(id, _)| id.0 + 1);
        self.insert(VersionId(next), version)
    }
}

/// Offers each entry with the time of the version that is listed.
pub(super) struct TimedSink<'a, S> {
    pub(super) inner: &'a mut S,
    pub(super) time: SystemTime,
}

impl<S: DirPlusSink> DirPlusSink for TimedSink<'_, S> {
    fn offer(&mut self, attr: Attr, name: &[u8], next: u64) -> SinkOutcome {
        self.inner.offer_timed(attr, self.time, name, next)
    }
}
