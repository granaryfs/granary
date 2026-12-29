// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Descriptor custody for administrator-installed volume cards and writer settings.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};

use super::at::{self, EntryKind};
use super::check_owner_mode;
use crate::custody::{refuse_granting_acl_on_fd, refuse_granting_directory_acl_on_fd};
use crate::volume_cards::VolumeCardError;

/// Write access for group or others. These configuration files are readable.
const FORBIDDEN_MODE: u32 = 0o022;

/// An open directory in the card or writer settings walk, whose owner and
/// permissions were checked through its descriptor.
#[derive(Debug)]
pub(crate) struct CardDirectory {
    directory: File,
    path: PathBuf,
    owner: u32,
    directory_subject: &'static str,
}

impl CardDirectory {
    /// Open the `volumes` tree under the checked `granary` directory for listing.
    pub(crate) fn open_volumes(&self) -> Result<Self, VolumeCardError> {
        self.open_listed(OsStr::new("volumes"))
    }

    /// Open `granary` under `base` for descriptor-relative lookups.
    ///
    /// `base` itself is trusted: it may be a symbolic link, and its owner and
    /// permissions are not checked.
    pub(crate) fn open_granary(base: &Path, owner: u32) -> Result<Self, VolumeCardError> {
        let anchor = at::anchor(base, true).map_err(|error| match error.raw_os_error() {
            Some(libc::ELOOP) => unreadable(base, error),
            Some(libc::ENOTDIR) => unsafe_entry(base, "not a directory".to_owned()),
            _ => open_error(base, error),
        })?;
        open_child(
            &anchor,
            base,
            OsStr::new("granary"),
            owner,
            at::search_directory,
            "a directory of volume cards",
        )
    }

    /// Open the optional `writers` tree under the checked `granary` directory.
    pub(crate) fn open_writers(&self) -> Result<Option<Self>, VolumeCardError> {
        match open_child(
            &self.directory,
            &self.path,
            OsStr::new("writers"),
            self.owner,
            at::directory,
            "a directory of writer settings",
        ) {
            Ok(directory) => Ok(Some(directory)),
            Err(VolumeCardError::Missing { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Open the child directory `name` so that its entries can be opened by
    /// name. This needs search permission on it and no read permission.
    pub(crate) fn open_searched(&self, name: &OsStr) -> Result<Self, VolumeCardError> {
        open_child(
            &self.directory,
            &self.path,
            name,
            self.owner,
            at::search_directory,
            self.directory_subject,
        )
    }

    /// Open the child directory `name` for listing.
    pub(crate) fn open_listed(&self, name: &OsStr) -> Result<Self, VolumeCardError> {
        open_child(
            &self.directory,
            &self.path,
            name,
            self.owner,
            at::directory,
            self.directory_subject,
        )
    }

    /// The path of the entry `name`, for messages.
    pub(crate) fn path_of(&self, name: &OsStr) -> PathBuf {
        self.path.join(name)
    }

    /// The names of all entries, sorted. The directory must be open for listing.
    pub(crate) fn names(&self) -> Result<Vec<OsString>, VolumeCardError> {
        let (names, error) = self.names_with_error();
        error.map_or(Ok(names), Err)
    }

    /// Return the sorted names seen before the end of the directory or a listing failure.
    pub(crate) fn names_with_error(&self) -> (Vec<OsString>, Option<VolumeCardError>) {
        let mut names = Vec::new();
        let result = at::entry_names(&self.directory).and_then(|mut entries| {
            entries.try_for_each(|entry| entry.map(|name| names.push(name)))
        });
        names.sort_unstable();
        (
            names,
            result.err().map(|error| unreadable(&self.path, error)),
        )
    }

    /// Read at most `limit + 1` names from this checked directory and sort them.
    pub(crate) fn names_bounded(&self, limit: usize) -> Result<Vec<OsString>, VolumeCardError> {
        let mut names = at::names_bounded(&self.directory, limit)
            .map_err(|error| unreadable(&self.path, error))?;
        names.sort_unstable();
        Ok(names)
    }

    /// The kind of the entry `name`, without following a symbolic link.
    pub(crate) fn kind(&self, name: &OsStr) -> Result<EntryKind, VolumeCardError> {
        at::kind(&self.directory, name).map_err(|error| open_error(&self.path_of(name), error))
    }

    /// Read at most `limit + 1` bytes of the regular file `name`, after
    /// checking its owner and permissions through the same descriptor. The
    /// extra byte lets the caller see that a file is too long.
    pub(crate) fn read(
        &self,
        name: &OsStr,
        limit: usize,
        subject: &str,
    ) -> Result<Vec<u8>, VolumeCardError> {
        let path = self.path_of(name);
        let file = at::regular_read(&self.directory, name, &path)
            .map_err(|error| open_error(&path, error))?;
        check_custody(&file, &path, self.owner)?;
        refuse_granting_acl_on_fd(file.as_fd(), &path, subject)
            .map_err(|reason| unsafe_entry(&path, reason))?;
        let mut bytes = Vec::new();
        file.take((limit as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| unreadable(&path, error))?;
        Ok(bytes)
    }
}

/// Open the directory `name` under `parent` with `open`, then check it.
fn open_child(
    parent: &File,
    parent_path: &Path,
    name: &OsStr,
    owner: u32,
    open: impl FnOnce(&File, &OsStr) -> io::Result<File>,
    directory_subject: &'static str,
) -> Result<CardDirectory, VolumeCardError> {
    let path = parent_path.join(name);
    let directory = open(parent, name).map_err(|error| open_error(&path, error))?;
    check_custody(&directory, &path, owner)?;
    refuse_granting_directory_acl_on_fd(directory.as_fd(), &path, directory_subject)
        .map_err(|reason| unsafe_entry(&path, reason))?;
    Ok(CardDirectory {
        directory,
        path,
        owner,
        directory_subject,
    })
}

/// Check the open entry's owner and group and other write mode bits.
fn check_custody(file: &File, path: &Path, owner: u32) -> Result<(), VolumeCardError> {
    let meta = file.metadata().map_err(|error| unreadable(path, error))?;
    check_owner_mode(&meta, owner, FORBIDDEN_MODE)
        .map_err(|error| unsafe_entry(path, error.to_string()))
}

/// Classify a failed open as a missing entry, an entry of the wrong type or
/// an I/O failure.
fn open_error(path: &Path, error: io::Error) -> VolumeCardError {
    if error.kind() == io::ErrorKind::NotFound {
        return VolumeCardError::Missing {
            path: path.to_owned(),
        };
    }
    // `at::regular_read` reports InvalidData for anything but a regular file.
    if error.kind() == io::ErrorKind::InvalidData {
        return unsafe_entry(path, "not a regular file".to_owned());
    }
    match error.raw_os_error() {
        Some(libc::ELOOP) => unsafe_entry(path, "a symbolic link is not accepted".to_owned()),
        Some(libc::ENOTDIR) => unsafe_entry(
            path,
            "not a directory, or a symbolic link to one".to_owned(),
        ),
        _ => unreadable(path, error),
    }
}

fn unsafe_entry(path: &Path, reason: String) -> VolumeCardError {
    VolumeCardError::Unsafe {
        path: path.to_owned(),
        reason,
    }
}

fn unreadable(path: &Path, source: io::Error) -> VolumeCardError {
    VolumeCardError::Unreadable {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests;
