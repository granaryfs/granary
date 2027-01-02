// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What a mount needs from one version of a volume.

use alloc::vec::Vec;

use granary_core::hash::GrainId;
use granary_core::manifest::{DirEntry, FileGrains};

use crate::{Attr, Entry, GrainSlice, ReaderError, Snapshot};

/// The number that a mount gives to a version for as long as the mount runs.
///
/// It is not the number of the version in the store, and it is never used for
/// another version of the same mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VersionId(pub u64);

impl VersionId {
    /// The version at the start of a mount.
    pub const FIRST: Self = Self(0);

    /// Names a folder of this version.
    #[must_use]
    pub const fn folder(self, folder: GrainId) -> FolderRef {
        FolderRef {
            version: self,
            folder,
        }
    }
}

/// A folder of one version.
///
/// The same folder in two versions has the same `folder` and a different
/// `version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderRef {
    pub version: VersionId,
    pub folder: GrainId,
}

/// Reads one version of a volume by the references that it gives out.
///
/// Every reader of a version answers the same calls, so nothing above it has
/// to know whether the whole version is in memory or each part is fetched when
/// it is read. References belong to the version that gave them out. Two equal
/// references have equal content, also for a whole folder and in two versions.
pub trait Version: core::fmt::Debug + Send + Sync {
    /// The folder at the top of the version.
    fn top_folder(&self) -> GrainId;

    /// Finds the entry with exactly this name.
    ///
    /// # Errors
    ///
    /// [`ReaderError::NotFound`] when the folder has no such entry, or another
    /// [`ReaderError`] when the folder cannot be read.
    fn lookup(&self, folder: &GrainId, name: &[u8]) -> Result<Entry, ReaderError>;

    /// Gives the entries of a folder to `emit` in the order of their names,
    /// beginning with the one at `index`, until `emit` returns `true`. Gives
    /// nothing when the folder has no entry there.
    ///
    /// # Errors
    ///
    /// A [`ReaderError`] when the folder cannot be read.
    fn entries_at(
        &self,
        folder: &GrainId,
        index: u64,
        emit: &mut dyn FnMut(DirEntry) -> bool,
    ) -> Result<(), ReaderError>;

    /// Gives the entries of a folder to `emit` in the order of their names,
    /// beginning after the name `after`, until `emit` returns `true`.
    ///
    /// `after` does not have to be in the folder.
    ///
    /// # Errors
    ///
    /// A [`ReaderError`] when the folder cannot be read.
    fn entries_after(
        &self,
        folder: &GrainId,
        after: &[u8],
        emit: &mut dyn FnMut(DirEntry) -> bool,
    ) -> Result<(), ReaderError>;

    /// Names the pieces of a file that hold a range of its bytes, in order.
    ///
    /// # Errors
    ///
    /// A [`ReaderError`] when the file's list cannot be read, disagrees with
    /// `declared_size` or needs too many pieces.
    fn read_plan(
        &self,
        grains: &FileGrains,
        declared_size: u64,
        offset: u64,
        size: u32,
    ) -> Result<Vec<GrainSlice>, ReaderError>;

    /// The attributes that a mount reports for an entry.
    ///
    /// `ino` and `generation` come from the inode table and are passed on. Of
    /// `entry`, only its kind counts.
    ///
    /// # Errors
    ///
    /// A [`ReaderError`] when the folder behind the entry cannot be read or
    /// a mount cannot serve the entry's kind.
    fn attr_for(&self, entry: &Entry, ino: u64, generation: u64) -> Result<Attr, ReaderError>;
}

impl Version for Snapshot {
    fn top_folder(&self) -> GrainId {
        self.manifest_root()
    }

    fn lookup(&self, folder: &GrainId, name: &[u8]) -> Result<Entry, ReaderError> {
        Self::lookup(self, folder, name)
    }

    fn entries_at(
        &self,
        folder: &GrainId,
        index: u64,
        emit: &mut dyn FnMut(DirEntry) -> bool,
    ) -> Result<(), ReaderError> {
        Self::entries_at(self, folder, index, emit)
    }

    fn entries_after(
        &self,
        folder: &GrainId,
        after: &[u8],
        emit: &mut dyn FnMut(DirEntry) -> bool,
    ) -> Result<(), ReaderError> {
        Self::entries_after(self, folder, after, emit)
    }

    fn read_plan(
        &self,
        grains: &FileGrains,
        declared_size: u64,
        offset: u64,
        size: u32,
    ) -> Result<Vec<GrainSlice>, ReaderError> {
        Self::read_plan(self, grains, declared_size, offset, size)
    }

    fn attr_for(&self, entry: &Entry, ino: u64, generation: u64) -> Result<Attr, ReaderError> {
        Self::attr_for(self, entry, ino, generation)
    }
}
