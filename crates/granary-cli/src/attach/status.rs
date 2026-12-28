// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What `gran status` can know about the mounts of this machine.
//!
//! A mount that hangs must not stop the command that shows it. So nothing here
//! opens, looks up or resolves a mountpoint: the paths come from the mount table
//! and are only text. The serving process answers from its memory, over a socket
//! outside every mount. If no answer comes, the lock on the record of the mount
//! tells whether the process still runs.
//!
//! The mount table, the answer and the record belong to different moments. Mount
//! numbers are used again at once, so only the random number that each mount
//! carries joins them, and the mount table is read again at the end.

use std::path::PathBuf;

use granary_core::mount_control::{Mode, Status};

/// Which mounts to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Selection {
    All,
    /// The absolute path as the mount table writes it, never followed.
    Path(PathBuf),
    /// Every mount with this name as its source.
    Name(String),
}

/// One mount that looks like one of `GranaryFS`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    pub path: PathBuf,
    /// The name in the mount table, for a mount by name. Anyone who can mount can
    /// write it there.
    pub name: Option<String>,
    /// The user who runs the serving process, if the mount table names one.
    pub owner: Option<u32>,
    pub state: State,
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux has mounts to look at")
)]
pub(crate) enum State {
    /// The serving process answered for exactly this mount.
    Working(Mode, Box<Status>),
    /// The serving process runs and did not answer in time.
    NotAnswering,
    /// The serving process has ended and the mount is still there.
    ProcessGone {
        /// Whether `gran umount` would remove it for this user.
        removable: bool,
    },
    Unknown(Reason),
}

/// Why nothing is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "only Linux has mounts to look at")
)]
pub(crate) enum Reason {
    OtherUser,
    Starting,
    /// The serving process says that its mount is closing. Or it gave no answer,
    /// its record is still locked, and it has no control socket.
    Closing,
    NoRecord,
    OtherRecordForm,
    NotRecorded,
    Changed,
    Covered,
    /// Another FUSE mount can make every look at the control files hang.
    RuntimeFolder,
}

impl Reason {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 9] = [
        Self::OtherUser,
        Self::Starting,
        Self::Closing,
        Self::NoRecord,
        Self::OtherRecordForm,
        Self::NotRecorded,
        Self::Changed,
        Self::Covered,
        Self::RuntimeFolder,
    ];

    /// The word for scripts.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::OtherUser => "other-user",
            Self::Starting => "starting",
            Self::Closing => "closing",
            Self::NoRecord => "no-record",
            Self::OtherRecordForm => "other-record-form",
            Self::NotRecorded => "not-recorded",
            Self::Changed => "changed",
            Self::Covered => "covered",
            Self::RuntimeFolder => "runtime-folder",
        }
    }

    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::OtherUser => "it belongs to another user",
            Self::Starting => "it is starting",
            Self::Closing => "it is closing or lost its control service",
            Self::NoRecord => "gran mount left no usable record of it",
            Self::OtherRecordForm => "another version of gran recorded it",
            Self::NotRecorded => "gran mount did not record this mount",
            Self::Changed => "it changed while this command was checking",
            Self::Covered => "another mount covers it",
            Self::RuntimeFolder => {
                "the runtime folder of gran is on a FUSE mount, and a look at it could hang"
            }
        }
    }
}

/// Looks at the selected mounts without waiting for more than one limit.
///
/// # Errors
/// Fails if the mount table cannot be read.
pub(crate) fn mounts(selection: &Selection, euid: u32) -> std::io::Result<Vec<Mount>> {
    #[cfg(target_os = "linux")]
    return mounts_with(selection, euid, super::mount_table::read_mountinfo);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (selection, euid);
        Err(std::io::Error::other("mounts are supported on Linux only"))
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::mounts_with;

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::path::PathBuf;

    use granary_fuse::mountinfo_rows;

    use super::super::control::{self, Asked, MountRecordFile, RecordState, Reply};
    use super::super::mount_table::{
        ControlMount, boot_id, control_mount, control_mounts_in, is_candidate,
        is_fuse_family_fstype, mount_namespace, mount_record_in, record_text,
    };
    use super::super::umount_control_target;
    use super::{Mount, Reason, Selection, State};

    /// One selected row of the mount table.
    #[derive(Debug, PartialEq, Eq)]
    struct Row {
        path: PathBuf,
        source: Vec<u8>,
        /// `None` if the row does not say who serves it.
        mount: Option<ControlMount>,
        /// What the record of this mount must hold. `None` without a mark.
        record: Option<Vec<u8>>,
    }

    /// The selected rows of one reading of the mount table, and whether another
    /// mount is at the same path, on top of the row.
    fn rows(
        bytes: &[u8],
        selection: &Selection,
        namespace: (u64, u64),
        boot_id: &[u8],
    ) -> io::Result<Vec<(Row, bool)>> {
        let table = mountinfo_rows(bytes)?;
        let mut selected = Vec::new();
        for row in table.iter().filter(|row| is_candidate(row)) {
            let path = row.mount_point()?;
            let wanted = match selection {
                Selection::All => true,
                Selection::Path(wanted) => path == *wanted,
                Selection::Name(name) => row.source == name.as_bytes(),
            };
            if !wanted {
                continue;
            }
            let mut covered = false;
            for other in table.iter().filter(|other| other.parent_id == row.mount_id) {
                covered |= other.is_at(&path)?;
            }
            let mount = control_mount(row, namespace).ok();
            let record =
                mount.and_then(|mount| record_text(row, &mount, &path, namespace, boot_id));
            selected.push((
                Row {
                    source: row.source.to_vec(),
                    path,
                    mount,
                    record,
                },
                covered,
            ));
        }
        Ok(selected)
    }

    /// Whether a FUSE mount is at or above the folder with the control files of
    /// this user. Then only the mount table can be trusted to answer in time.
    ///
    /// One at `/` does not count: this program and `/proc` are below it, so they
    /// were read already.
    fn runtime_folder_can_hang(bytes: &[u8], euid: u32) -> io::Result<bool> {
        let folder = control::directory_name(euid);
        for row in mountinfo_rows(bytes)? {
            if is_fuse_family_fstype(row.filesystem) {
                let path = row.mount_point()?;
                if path.parent().is_some() && folder.starts_with(&path) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// The question for the serving process of `row`. Nobody asks for the mount
    /// of another user: its socket and its record are private.
    fn asked(row: &Row, euid: u32) -> Option<Asked<'_>> {
        let mount = row.mount.filter(|mount| mount.owner == euid)?;
        Some(Asked {
            target: &row.path,
            mount,
            mark: mount.identity.mark()?.number(),
        })
    }

    /// Looks at the record of a mount whose serving process gave no answer.
    fn from_record(row: &Row) -> State {
        let state = row.mount.zip(row.record.as_ref()).map(|(mount, record)| {
            let namespace = (mount.key.namespace_dev, mount.key.namespace_ino);
            MountRecordFile::open_for(mount.owner, namespace, &row.path)?.state(record)
        });
        match state {
            None | Some(Ok(RecordState::OtherMount)) => State::Unknown(Reason::NotRecorded),
            Some(Err(_) | Ok(RecordState::Missing)) => State::Unknown(Reason::NoRecord),
            Some(Ok(RecordState::OtherForm)) => State::Unknown(Reason::OtherRecordForm),
            Some(Ok(RecordState::Running { has_socket: true })) => State::NotAnswering,
            Some(Ok(RecordState::Running { has_socket: false })) => State::Unknown(Reason::Closing),
            Some(Ok(RecordState::Ended)) => State::ProcessGone { removable: false },
        }
    }

    /// Whether `gran umount` accepts this dead mount, by the rules that it has
    /// for the two kinds of mounts.
    fn removable(bytes: &[u8], row: &Row, namespace: (u64, u64), boot_id: &[u8]) -> bool {
        let Some(mount) = row.mount else { return false };
        if mount.configured {
            return matches!(
                mount_record_in(bytes, &row.path, namespace, boot_id),
                Ok(Some(record)) if record.mount == mount
            );
        }
        control_mounts_in(bytes, &row.path, namespace)
            .is_ok_and(|here| matches!(umount_control_target(&here, mount.owner), Ok(Some(_))))
    }

    /// [`super::mounts`] with the reader of the mount table.
    pub(in crate::attach) fn mounts_with(
        selection: &Selection,
        euid: u32,
        mut read_table: impl FnMut() -> io::Result<Vec<u8>>,
    ) -> io::Result<Vec<Mount>> {
        let namespace = mount_namespace()?;
        let boot_id = boot_id()?;
        let bytes = read_table()?;
        let before = rows(&bytes, selection, namespace, &boot_id)?;
        let can_hang = runtime_folder_can_hang(&bytes, euid)?;

        let questions: Vec<_> = before
            .iter()
            .map(|(row, _)| asked(row, euid).filter(|_| !can_hang))
            .collect();
        let asked: Vec<_> = questions.iter().flatten().copied().collect();
        let mut replies = control::ask(&asked, euid)?.into_iter();
        let states: Vec<State> = before
            .iter()
            .zip(&questions)
            .map(|((row, _), question)| {
                if row.mount.is_some_and(|mount| mount.owner != euid) {
                    return State::Unknown(Reason::OtherUser);
                }
                if can_hang {
                    return State::Unknown(Reason::RuntimeFolder);
                }
                match question.and_then(|_| replies.next()) {
                    Some(Reply::Status(mode, status)) => State::Working(mode, status),
                    Some(Reply::Starting) => State::Unknown(Reason::Starting),
                    Some(Reply::Closing) => State::Unknown(Reason::Closing),
                    Some(Reply::None) | None => from_record(row),
                }
            })
            .collect();

        // The second reading asks nobody. It decides which mounts are shown.
        let bytes = read_table()?;
        let after = rows(&bytes, selection, namespace, &boot_id)?;
        let mut found: Vec<_> = before.into_iter().map(|(row, _)| row).zip(states).collect();
        let mounts = after.into_iter().map(|(row, covered)| {
            let same = found.iter().position(|(old, _)| *old == row);
            let state = match same.map(|index| found.swap_remove(index).1) {
                _ if covered => State::Unknown(Reason::Covered),
                None => State::Unknown(Reason::Changed),
                Some(State::ProcessGone { .. }) => State::ProcessGone {
                    removable: removable(&bytes, &row, namespace, &boot_id),
                },
                Some(state) => state,
            };
            Mount {
                path: row.path,
                name: String::from_utf8(row.source)
                    .ok()
                    .filter(|name| name != "gran"),
                owner: row.mount.map(|mount| mount.owner),
                state,
            }
        });
        Ok(mounts.collect())
    }
}

#[cfg(test)]
mod tests;
