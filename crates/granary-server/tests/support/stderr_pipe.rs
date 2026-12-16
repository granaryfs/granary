// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use nix::{sys::stat::Mode, unistd::mkfifo};

pub(super) use super::pipe::fill_nonblocking_pipe as fill;

/// Open a reader, a nonblocking fill writer, and a blocking child writer.
pub(super) fn open(path: &Path) -> io::Result<(File, File, File)> {
    mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)?;
    // The initial reader allows the nonblocking writer to open. That writer
    // then allows the blocking reader to open without waiting for the child.
    let _initial_reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let fill_writer = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let reader = File::open(path)?;
    let child_writer = OpenOptions::new().write(true).open(path)?;
    Ok((reader, fill_writer, child_writer))
}

#[track_caller]
pub(super) fn assert_full(writer: &mut File) {
    let result = writer.write(&[0]);
    assert!(
        result.is_err_and(|error| error.kind() == ErrorKind::WouldBlock),
        "stderr must refuse a one-byte write with WouldBlock before SIGTERM"
    );
}
