// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Adapt the raw records from a pinned directory for [`super::list`]
//! and [`super::list_bounded`].

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Seek as _, SeekFrom};
use std::os::unix::ffi::OsStringExt as _;

use granary_dir_stream::{DirRecord, DirStream};

use super::EntryKind;

/// One directory entry other than `.` and `..`: its name, and its kind
/// when the stream reported one (`None`: the caller decides it by a
/// non-following stat).
pub(super) struct Entry {
    pub(super) name: OsString,
    pub(super) kind: Option<EntryKind>,
    pub(super) ino: u64,
}

/// List the pinned directory from the beginning, skipping `.` and `..`
/// and reading each record's `d_type` as [`kind_of`] does.
/// Duplicating the readable descriptor permits listing a directory with
/// read permission alone. Opening `.` through it also needs search permission.
///
/// # Errors
/// Duplicating or rewinding the descriptor failed, or `fdopendir` refused it.
///
/// # Safety
/// From this call until the returned stream is dropped, the caller must
/// ensure that no operation outside the stream changes the directory's
/// open file description's offset or status flags through any descriptor.
/// Offset-neutral operations such as `fstatat` or `openat` through
/// `directory` are permitted.
#[expect(
    unsafe_code,
    reason = "the rewound duplicate passed to DirStream shares the caller's open file description"
)]
pub(super) unsafe fn open_rewound(
    directory: &File,
) -> io::Result<impl Iterator<Item = io::Result<Entry>>> {
    let mut duplicate = directory.try_clone()?;
    duplicate.seek(SeekFrom::Start(0))?;
    // SAFETY: the duplicate is owned and rewound. The caller guarantees
    // that operations through other descriptors preserve the shared offset
    // and status flags until the returned stream is dropped.
    let stream = unsafe { DirStream::from_owned(duplicate.into()) }?;
    Ok(entries(stream))
}

/// Converts raw records to leaf entries, skipping the two dot entries.
pub(super) fn entries(stream: DirStream) -> impl Iterator<Item = io::Result<Entry>> {
    stream.filter_map(|record| match record {
        Err(error) => Some(Err(error)),
        Ok(DirRecord { name, d_type, ino }) => {
            // The leaf already copied the name once, out of the record
            // into owned NUL-terminated bytes; `into_bytes` hands those
            // over to the `OsString` with no second allocation or copy.
            let bytes = name.into_bytes();
            if matches!(bytes.as_slice(), b"." | b"..") {
                None
            } else {
                Some(Ok(Entry {
                    name: OsString::from_vec(bytes),
                    kind: kind_of(d_type),
                    ino,
                }))
            }
        }
    })
}

/// The kind a record's `d_type` states, or `None` when the caller must
/// decide it by a non-following stat. As Rust std's `DirEntry::file_type`
/// (library/std/src/sys/fs/unix.rs, rustc 1.97.1): the seven named types
/// are taken as stated, and every other value, `DT_UNKNOWN`, `DT_WHT` or
/// one this libc does not name, falls back to the stat.
fn kind_of(d_type: u8) -> Option<EntryKind> {
    match d_type {
        libc::DT_DIR => Some(EntryKind::Directory),
        libc::DT_REG => Some(EntryKind::Regular),
        libc::DT_LNK => Some(EntryKind::Symlink),
        libc::DT_FIFO | libc::DT_CHR | libc::DT_BLK | libc::DT_SOCK => Some(EntryKind::Other),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
