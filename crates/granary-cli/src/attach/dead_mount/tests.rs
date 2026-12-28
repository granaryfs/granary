// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

//! What each end of an unmount says. `attach/tests/daemon_linux.rs` removes
//! and refuses real mounts.

use std::io::{Error, ErrorKind};
use std::os::unix::process::ExitStatusExt as _;

use granary_fuse::{FUSERMOUNT_TIMEOUT, FusermountAttempt, FusermountOutcome};

use super::*;

fn umount2(errno: i32) -> UnmountError {
    UnmountError::Umount2(Error::from_raw_os_error(errno).try_into().unwrap())
}

fn attempt(outcome: FusermountOutcome) -> FusermountAttempt {
    FusermountAttempt {
        binary: "/usr/bin/fusermount3".into(),
        outcome,
    }
}

fn helper_failed(outcome: FusermountOutcome) -> UnmountError {
    UnmountError::FusermountFallbackFailed {
        attempts: vec![attempt(outcome)],
    }
}

const UNWAITED: &str = "no fusermount helper confirmed the unmount: /usr/bin/fusermount3 could not be \
                        waited for: lost (it was killed and reaped)";

fn helper_unwaited() -> UnmountError {
    helper_failed(FusermountOutcome::Wait {
        source: Error::other("lost"),
        reap: Ok(()),
    })
}

fn helper_timed_out() -> UnmountError {
    UnmountError::FusermountTimedOut {
        binary: "/usr/bin/fusermount3".into(),
        timeout: FUSERMOUNT_TIMEOUT,
        attempts: vec![],
        reap: Ok(()),
    }
}

#[test]
fn a_refusal_names_the_likely_cause_only_where_a_use_can_be_the_reason() {
    let exited = FusermountOutcome::Failed(std::process::ExitStatus::from_raw(1 << 8));
    let mut cases = 0;
    for (error, expected) in [
        (
            UnmountError::TargetCheck(Error::other("another mount took its place")),
            "could not confirm the target: another mount took its place",
        ),
        (
            // As the check words it, with the word once.
            UnmountError::TargetCheck(Error::other("refusing: more than one mount")),
            "could not confirm the target: refusing: more than one mount",
        ),
        (
            umount2(libc::EBUSY),
            "umount2 failed: EBUSY: Device or resource busy. An open file or another mount can \
             be in the way",
        ),
        (
            umount2(libc::EPERM),
            "umount2 failed: EPERM: Operation not permitted",
        ),
        (
            helper_failed(exited),
            "no fusermount helper confirmed the unmount: /usr/bin/fusermount3 exited with exit \
             status: 1. An open file or another mount can be in the way",
        ),
        (
            // No helper ran, so none was refused by the mount.
            helper_failed(FusermountOutcome::Spawn(Error::other("no helper"))),
            "no fusermount helper confirmed the unmount: /usr/bin/fusermount3 could not be started: \
             no helper",
        ),
        (helper_unwaited(), UNWAITED),
        (
            helper_failed(FusermountOutcome::Failed(
                std::process::ExitStatus::from_raw(libc::SIGKILL),
            )),
            "no fusermount helper confirmed the unmount: /usr/bin/fusermount3 exited with signal: \
             9 (SIGKILL)",
        ),
    ] {
        assert_eq!(unmount_refusal(&error), expected);
        cases += 1;
    }
    assert_eq!(cases, 8);
    assert_eq!(
        no_record(&ErrorKind::NotFound.into()),
        "refusing: gran mount left no usable record for this mount: entity not found"
    );
    let served = "refusing: the serving process still runs but does not answer, or another gran \
                  umount is at work here. End the serving process first, then run";
    assert_eq!(
        still_served(Path::new("/mnt/a b")),
        format!("{served} `gran umount '/mnt/a b'`")
    );
    assert_eq!(
        still_served(Path::new("/mnt/a\nb")),
        format!("{served} this command again")
    );
}

/// What each end means, by where the mount is afterwards.
#[test]
fn the_end_says_whether_the_mount_is_gone_only_if_that_is_known() {
    use DetachOutcome::{AlreadyGone, Detached};
    use Place::{Elsewhere, Gone, Here};
    const HUNG: &str = "fusermount helper /usr/bin/fusermount3 did not exit within 10s; it was \
                        killed and reaped";
    let nothing = |reason: &str| Err(Failure::NothingUnmounted(reason.to_owned()));
    let unknown = |reason: &str| Err(Failure::ResultUnknown(reason.to_owned()));
    let not_seen = || unknown("could not look for the mount afterwards: no table");
    let refused = || nothing("umount2 failed: EPERM: Operation not permitted");
    let mut cases = 0;
    for (unmounted, gone, here, elsewhere, unreadable) in [
        (
            (|| Ok(Detached)) as fn() -> Result<DetachOutcome, UnmountError>,
            Ok(Removal::Detached),
            Err(Failure::StillThere),
            Ok(Removal::DetachedHere),
            not_seen(),
        ),
        (
            || Ok(AlreadyGone),
            Ok(Removal::AlreadyGone),
            nothing(
                "refusing: the mount was away from this path for a moment. To try again, run \
                 `gran umount '/mnt/a b'`",
            ),
            nothing("refusing: the mount was moved and is now at another path"),
            not_seen(),
        ),
        (
            || Err(helper_timed_out()),
            Ok(Removal::Detached),
            unknown(HUNG),
            unknown(HUNG),
            unknown(HUNG),
        ),
        (
            || Err(helper_unwaited()),
            Ok(Removal::Detached),
            unknown(UNWAITED),
            unknown(UNWAITED),
            unknown(UNWAITED),
        ),
        (
            || Err(umount2(libc::EPERM)),
            refused(),
            refused(),
            refused(),
            refused(),
        ),
    ] {
        for (place, expected) in [
            (Ok(Gone), gone),
            (Ok(Here), here),
            (Ok(Elsewhere), elsewhere),
            (Err(Error::other("no table")), unreadable),
        ] {
            assert_eq!(settle(unmounted(), place, Path::new("/mnt/a b")), expected);
            cases += 1;
        }
    }
    assert_eq!(cases, 20);
}

/// Every line that the terminal shows.
#[test]
fn each_end_has_its_whole_message() {
    const COMMANDS: &str = "Check the mount with `findmnt -rn -o SOURCE,FSTYPE,OPTIONS \
                            --mountpoint '/mnt/a b'`. After confirming the serving process has \
                            ended and the only mount there is the one you intend to remove, an \
                            administrator can run `umount -- '/mnt/a b'`";
    let mut cases = 0;
    for (result, expected) in [
        (
            Ok(Removal::Detached),
            vec!["detached; shutdown outcome unavailable".to_owned()],
        ),
        (
            Ok(Removal::DetachedHere),
            vec![
                "an unmount at this path succeeded, and the recorded mount is listed at another \
                 path; shutdown outcome unavailable"
                    .to_owned(),
            ],
        ),
        (
            Ok(Removal::AlreadyGone),
            vec!["the mount is gone; shutdown outcome unavailable".to_owned()],
        ),
        (
            Err(Failure::NothingUnmounted("reason".to_owned())),
            vec![
                "reason".to_owned(),
                format!("nothing was unmounted. {COMMANDS}"),
            ],
        ),
        (
            Err(Failure::ResultUnknown("reason".to_owned())),
            vec![
                "reason".to_owned(),
                format!("it is not known whether the mount was removed. {COMMANDS}"),
            ],
        ),
        (
            Err(Failure::StillThere),
            vec![format!(
                "an unmount at this path succeeded, but this mount is still there. Another mount \
                 was probably on top of it. {COMMANDS}"
            )],
        ),
    ] {
        let expected: Vec<_> = expected
            .iter()
            .map(|line| format!("gran umount: {line}"))
            .collect();
        assert_eq!(
            super::super::dead_mount_report(&result, Path::new("/mnt/a b")),
            expected
        );
        cases += 1;
    }
    assert_eq!(cases, 6);
}

/// `gran status` needs a record of every mount. Only one by name is removed with
/// its record.
#[test]
fn a_mount_without_a_name_is_refused() {
    let table = "8 1 0:42 / /mnt rw - fuse gran ro,user_id=0,max_read=1342177311\n";
    let mounts =
        super::super::mount_table::control_mounts_in(table.as_bytes(), Path::new("/mnt"), (4, 77));
    assert_eq!(
        remove(Path::new("/mnt"), &mounts.unwrap()[0]),
        Err(Failure::NothingUnmounted(
            "refusing: this is not a volume mounted by name".to_owned()
        ))
    );
}
