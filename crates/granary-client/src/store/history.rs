// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The last recorded version whose history this client has checked, kept in the
//! store's `history/` directory and in memory.
//!
//! The file only saves work. Whatever is wrong with it or its directory reads
//! as no point, and a save that fails is dropped: neither refuses anything,
//! and neither poisons the store.

use super::{atomic_write_named, check_control_file};
use crate::fsguard::at;
use crate::lock::LockedFile;
use crate::publication_store::protected;
use granary_core::history_point::{
    HistoryBinding, HistoryPoint, POINT_LEN, decode_point, encode_point,
};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

const DIRECTORY: &str = "history";

/// The history point of one open store. It holds no share of the store lock,
/// except through a [`HistorySave`].
#[derive(Debug)]
pub(crate) struct HistoryArea {
    root: Arc<File>,
    lock: Weak<LockedFile>,
    state: Mutex<State>,
    #[cfg(test)]
    pub(crate) faults: tests::Faults,
}

#[derive(Debug, Default)]
struct State {
    latest: Option<(HistoryBinding, HistoryPoint)>,
    save_failed: bool,
    saving: bool,
    reading: Option<ReadState>,
}

#[derive(Debug, PartialEq, Eq)]
enum ReadState {
    Pending,
    Superseded,
}

impl State {
    /// Returns the last recorded point if it is for this binding.
    fn remembered(&self, binding: HistoryBinding) -> Option<HistoryPoint> {
        self.latest
            .filter(|(saved, _)| *saved == binding)
            .map(|(_, point)| point)
    }
}

impl HistoryArea {
    pub(super) fn new(root: &Arc<File>, lock: &Arc<LockedFile>) -> Self {
        Self {
            root: Arc::clone(root),
            lock: Arc::downgrade(lock),
            state: Mutex::default(),
            #[cfg(test)]
            faults: tests::Faults::default(),
        }
    }

    /// Locks the state. Its updates keep it valid between assignments, so
    /// the state can still be used if the lock is poisoned.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserves a disk read without doing I/O. Returns the point in memory or
    /// no point if a read is already outstanding.
    pub(crate) fn begin_read(
        self: &Arc<Self>,
        binding: HistoryBinding,
    ) -> Result<HistoryRead, Option<HistoryPoint>> {
        let mut state = self.state();
        let point = state.remembered(binding);
        if point.is_some() || state.reading.is_some() {
            return Err(point);
        }
        state.reading = Some(ReadState::Pending);
        Ok(HistoryRead {
            area: Arc::clone(self),
            binding,
        })
    }

    /// Reads the point for `binding` from memory, else from the store if no
    /// other read is outstanding. Blocks on file operations.
    pub(crate) fn load(self: &Arc<Self>, binding: HistoryBinding) -> Option<HistoryPoint> {
        match self.begin_read(binding) {
            Ok(read) => read.read(),
            Err(point) => point,
        }
    }

    /// Remembers `point` and returns the save that is due. There is none after
    /// a failed save, while another save runs or once the store is closed.
    pub(crate) fn remember(
        self: &Arc<Self>,
        binding: HistoryBinding,
        point: HistoryPoint,
    ) -> Option<HistorySave> {
        let mut state = self.state();
        state.latest = Some((binding, point));
        if state.reading.is_some() {
            state.reading = Some(ReadState::Superseded);
        }
        if state.save_failed || state.saving {
            return None;
        }
        let lock = self.lock.upgrade()?;
        state.saving = true;
        Some(HistorySave {
            area: Arc::clone(self),
            binding,
            point,
            _lock: lock,
        })
    }

    /// Remembers `point` and replaces the file for `binding` when a write
    /// is due. Blocks on file operations.
    pub(crate) fn put(self: &Arc<Self>, binding: HistoryBinding, point: HistoryPoint) {
        if let Some(save) = self.remember(binding, point) {
            save.write();
        }
    }

    /// Opens `history/` if owned by this user, with access bits `0o700`
    /// and no ACL that grants access.
    fn directory(&self) -> io::Result<File> {
        let directory = at::directory(&self.root, OsStr::new(DIRECTORY))?;
        protected(&directory, Path::new(DIRECTORY), euid(), Some(0o700))?;
        Ok(directory)
    }

    /// Reads up to `POINT_LEN + 1` bytes from the history file for this binding
    /// after checking its owner, single link, `0o444` mode and ACL.
    fn read(&self, binding: HistoryBinding) -> io::Result<Vec<u8>> {
        #[cfg(test)]
        self.faults.read()?;
        let leaf = binding.to_hex();
        let display = Path::new(DIRECTORY).join(&leaf);
        let file = at::regular_read(&self.directory()?, OsStr::new(&leaf), &display)?;
        check_control_file(&file, &display, euid(), 0o444).map_err(io::Error::other)?;
        let mut bytes = Vec::with_capacity(POINT_LEN + 1);
        file.take(POINT_LEN as u64 + 1).read_to_end(&mut bytes)?;
        #[cfg(test)]
        self.faults.after_read();
        Ok(bytes)
    }

    /// Replaces the file for `binding`. The one staging name of a binding
    /// keeps repeated failures from filling `txn/`.
    fn write(&self, binding: HistoryBinding, point: HistoryPoint) -> io::Result<()> {
        #[cfg(test)]
        self.faults.write()?;
        at::make_directory(
            &self.root,
            OsStr::new(DIRECTORY),
            nix::sys::stat::Mode::S_IRWXU,
        )?;
        let directory = self.directory()?;
        let staging = at::search_directory(&self.root, OsStr::new("txn"))?;
        let leaf = binding.to_hex();
        let staged = format!("{DIRECTORY}-{leaf}");
        match at::unlink_file(&staging, OsStr::new(&staged)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        atomic_write_named(
            &staging,
            OsStr::new(&staged),
            &directory,
            OsStr::new(&leaf),
            &encode_point(binding, point),
        )
    }
}

/// One reserved read. It holds the history area and its root descriptor.
#[derive(Debug)]
pub(crate) struct HistoryRead {
    area: Arc<HistoryArea>,
    binding: HistoryBinding,
}

impl HistoryRead {
    /// Reads and remembers the point unless a check recorded one meanwhile.
    /// Blocks on file operations without holding the state mutex.
    pub(crate) fn read(self) -> Option<HistoryPoint> {
        let bytes = self.area.read(self.binding).ok();
        let point = bytes.and_then(|bytes| decode_point(self.binding, &bytes));
        let mut state = self.area.state();
        if state.reading == Some(ReadState::Pending)
            && let Some(point) = point
        {
            state.latest = Some((self.binding, point));
        }
        state.remembered(self.binding).or(point)
    }
}

impl Drop for HistoryRead {
    fn drop(&mut self) {
        self.area.state().reading = None;
    }
}

/// One save that is due. It holds the store lock until it is dropped, so no
/// other process can use the staging name meanwhile.
#[derive(Debug)]
#[must_use = "the point is only in memory until the save is written"]
pub(crate) struct HistorySave {
    area: Arc<HistoryArea>,
    binding: HistoryBinding,
    point: HistoryPoint,
    _lock: Arc<LockedFile>,
}

impl HistorySave {
    /// Writes the file. Blocks on file operations. A failure is the last
    /// attempt for this open store.
    pub(crate) fn write(self) {
        if self.area.write(self.binding, self.point).is_err() {
            self.area.state().save_failed = true;
        }
    }
}

impl Drop for HistorySave {
    fn drop(&mut self) {
        self.area.state().saving = false;
    }
}

fn euid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(test)]
pub(super) mod tests;
