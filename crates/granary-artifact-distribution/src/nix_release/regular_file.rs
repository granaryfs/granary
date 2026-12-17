// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Open an input without following a final symlink or blocking on a FIFO.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// Open `path` for reading, or return `None` if the opened descriptor is
/// for a nonregular file.
///
/// Do not follow a final symlink or let a FIFO block the open before the
/// descriptor can be checked. The caller supplies the refusal diagnostic.
///
/// # Errors
/// The path cannot be opened, is a symlink, or its metadata cannot be read.
pub fn open_regular(path: &Path) -> io::Result<Option<File>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)?;
    Ok(file.metadata()?.is_file().then_some(file))
}
