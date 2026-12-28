// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Removal of a mount by name after its serving process has ended.
//!
//! The source of a mount is only a label, and mount IDs and device numbers are
//! used again at once. So a mount by name carries a random mark, and its
//! serving process saves a record of the mount with that mark beside its
//! control socket. `remove` unmounts only the mount that the command found
//! first, only if the record describes it, only while the lock shows that the
//! mount is no longer served, and only if nothing uses the mount.

use std::path::Path;

use granary_fuse::{DetachOutcome, UnmountAction, UnmountError};

use super::control::{HANDSHAKE_BOUND, MountRecordFile};
use super::mount_table::{ControlMount, Place, boot_id, mount_record, place_of};

/// What became of the mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Removal {
    /// This command unmounted it.
    Detached,
    /// An unmount at its path succeeded, and it is listed at another one.
    DetachedHere,
    /// It was gone before.
    AlreadyGone,
}

/// Why the mount was not removed, for the terminal.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// Nothing was unmounted.
    NothingUnmounted(String),
    /// The mount can be gone or not.
    ResultUnknown(String),
    /// An unmount at the path succeeded, and the mount is still there.
    StillThere,
}

/// Unmounts the dead mount by name at the resolved `target`, if it is still
/// the one that was `seen` there.
pub(super) fn remove(target: &Path, seen: &ControlMount) -> Result<Removal, Failure> {
    if !seen.configured {
        return Err(Failure::NothingUnmounted(
            "refusing: this is not a volume mounted by name".to_owned(),
        ));
    }
    let (file, _lock) = claim(target, seen).map_err(Failure::NothingUnmounted)?;
    let boot = boot_id().map_err(|error| {
        Failure::NothingUnmounted(format!("could not read the boot ID: {error}"))
    })?;
    let Some(record) = mount_record(target, &boot)
        .map_err(|error| Failure::NothingUnmounted(error.to_string()))?
    else {
        // The record can belong to a later mount, so it stays.
        return settle(
            Ok(DetachOutcome::AlreadyGone),
            place_of(seen.identity, target),
            target,
        );
    };
    if record.mount != *seen {
        return Err(Failure::NothingUnmounted(
            "refusing: another mount took the place of the one that this command found first"
                .to_owned(),
        ));
    }
    let holds = |text: &[u8]| {
        file.holds(text)
            .map_err(|error| Failure::NothingUnmounted(no_record(&error)))
    };
    // Every version holds the lock that is taken above, so the text of the
    // version before this one proves the same.
    let recorded = match record.earlier_text() {
        Some(earlier) => holds(&record.text)? || holds(&earlier)?,
        None => holds(&record.text)?,
    };
    if !recorded {
        return Err(Failure::NothingUnmounted(
            "refusing: this mount is not the one that gran mount recorded here".to_owned(),
        ));
    }
    let unmounted = granary_fuse::unmount_unused(target, || match mount_record(target, &boot)? {
        None => Ok(UnmountAction::AlreadyGone),
        Some(now) if now.text == record.text => Ok(UnmountAction::Proceed),
        Some(_) => Err(std::io::Error::other("another mount took its place")),
    });
    let removal = settle(unmounted, place_of(seen.identity, target), target);
    if matches!(removal, Ok(Removal::Detached | Removal::AlreadyGone)) {
        // One that stays matches no later mount.
        let _ = file.remove();
    }
    removal
}

/// Opens the record of the mount and takes the lock that its serving process
/// holds as long as the mount can be served.
///
/// That process may be ending right now, so it gets as long as for one answer.
/// The lock stays held to the end: no `gran mount` starts at this path
/// meanwhile, and a second `gran umount` waits.
fn claim(target: &Path, seen: &ControlMount) -> Result<(MountRecordFile, std::fs::File), String> {
    let namespace = (seen.key.namespace_dev, seen.key.namespace_ino);
    let file = MountRecordFile::open_for(seen.owner, namespace, target)
        .map_err(|error| no_record(&error))?;
    let lock = file
        .lock_within(HANDSHAKE_BOUND)
        .map_err(|error| no_record(&error))?
        .ok_or_else(|| still_served(target))?;
    Ok((file, lock))
}

/// What the end of the unmount and one more look at the whole mount table say.
fn settle(
    unmounted: Result<DetachOutcome, UnmountError>,
    place: std::io::Result<Place>,
    target: &Path,
) -> Result<Removal, Failure> {
    match (unmounted, place) {
        (Err(error), Ok(Place::Gone)) if error.leaves_result_unknown() => Ok(Removal::Detached),
        (Err(error), _) if error.leaves_result_unknown() => {
            Err(Failure::ResultUnknown(unmount_refusal(&error)))
        }
        (Err(error), _) => Err(Failure::NothingUnmounted(unmount_refusal(&error))),
        (Ok(_), Err(error)) => Err(Failure::ResultUnknown(format!(
            "could not look for the mount afterwards: {error}"
        ))),
        (Ok(DetachOutcome::Detached), Ok(Place::Gone)) => Ok(Removal::Detached),
        (Ok(DetachOutcome::Detached), Ok(Place::Elsewhere)) => Ok(Removal::DetachedHere),
        (Ok(DetachOutcome::Detached), Ok(Place::Here)) => Err(Failure::StillThere),
        (Ok(DetachOutcome::AlreadyGone), Ok(Place::Gone)) => Ok(Removal::AlreadyGone),
        (Ok(DetachOutcome::AlreadyGone), Ok(Place::Elsewhere)) => Err(Failure::NothingUnmounted(
            "refusing: the mount was moved and is now at another path".to_owned(),
        )),
        (Ok(DetachOutcome::AlreadyGone), Ok(Place::Here)) => {
            Err(Failure::NothingUnmounted(format!(
                "refusing: the mount was away from this path for a moment. To try again, {}",
                run_again(target)
            )))
        }
    }
}

/// Why there is no usable evidence for the mount.
fn no_record(error: &std::io::Error) -> String {
    format!("refusing: gran mount left no usable record for this mount: {error}")
}

/// Why a lock that is still held refuses the removal.
fn still_served(target: &Path) -> String {
    format!(
        "refusing: the serving process still runs but does not answer, or another gran umount is \
         at work here. End the serving process first, then {}",
        run_again(target)
    )
}

/// The complete command, if a terminal line can hold its path.
fn run_again(target: &Path) -> String {
    super::shell_word(target.as_os_str()).map_or_else(
        || "run this command again".to_owned(),
        |path| format!("run `gran umount {path}`"),
    )
}

/// Why the unmount did not happen, with the likely cause of a busy mount.
fn unmount_refusal(error: &UnmountError) -> String {
    if error.may_be_in_use() {
        format!("{error}. An open file or another mount can be in the way")
    } else {
        error.to_string()
    }
}

#[cfg(test)]
mod tests;
