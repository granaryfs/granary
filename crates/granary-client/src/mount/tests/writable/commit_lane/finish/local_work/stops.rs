// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Each point where a mount or a recovery of its own store can stop, and
//! damaged mount state.

use super::*;

/// Killed before it wrote, the store has a live registration of a published
/// version. Recovery publishes nothing.
#[test]
fn a_mount_killed_before_it_wrote_is_owed_a_recovery() {
    let stopped = stop(remount(unmount(mounted(true))));
    let before = newest(&stopped);
    let writer = carrier(&stopped).writer;
    assert_eq!(answer(publish_new(&stopped, &["c"])), "unfinished");
    assert_eq!(
        recover_as(&stopped, writer, false),
        Ok("JournalFinished { base_seq: 2 }".into())
    );
    assert_eq!(newest(&stopped), before);
    assert_eq!(answer(publish_new(&stopped, &["c"])), "published");
}

const CUTS: [Cut; 5] = [
    UNSENT_OWNERSHIP,
    UNANSWERED_OWNERSHIP,
    UNREGISTERED,
    UNSENT_REGISTER,
    UNANSWERED_REGISTER,
];

/// [`start_cut`] at each of [`CUTS`], with its requests open and expired,
/// checked against what [`publish_recover_then_publish`] must answer.
fn start_cuts(first: bool) {
    let mut wrong = vec![];
    for cut in CUTS {
        for late in [false, true] {
            let stopped = start_cut(first, cut);
            if late {
                expire(&stopped);
            }
            let writer = carrier(&stopped).writer;
            let name = format!("start first={first} cut={cut:?} expired={late}");
            let expected = match cut {
                UNSENT_REGISTER => row("unfinished", "NothingOwed", "published"),
                UNANSWERED_REGISTER => {
                    row("unfinished", "JournalFinished { base_seq: 2 }", "published")
                }
                // A later mount takes the released registration over.
                UNSENT_OWNERSHIP | UNANSWERED_OWNERSHIP if !first => {
                    row("unfinished", "NothingOwed", "published")
                }
                _ => row("published", "NothingOwed", "published"),
            };
            let seen = publish_recover_then_publish(&stopped, writer);
            if seen != expected {
                wrong.push((name, seen));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_first_start_is_owed_a_recovery_from_its_first_register() {
    start_cuts(true);
}

/// A later start is owed a recovery while its takeover of the released
/// registration is open, and again from its first Register. Once the
/// registration is granted and before a Register is saved, nothing is owed.
#[test]
fn a_later_start_owes_recovery_during_takeover_and_from_its_first_register() {
    start_cuts(false);
}

/// Each stage of a commit, in a store with a finished record of an earlier
/// mount.
#[test]
fn a_commit_is_owed_a_recovery_at_every_stage() {
    let mut wrong = vec![];
    for (phase, rule) in [
        ("none", RecoveryRule::DirtyJournal),
        ("boundary_recorded", RecoveryRule::BoundaryUnrecorded),
        ("landed_readback", RecoveryRule::LandedUnrefreshed),
        ("landed_refresh", RecoveryRule::LandedUnrefreshed),
        ("before_replace", RecoveryRule::LandedRefreshed),
    ] {
        let mut fixture = remount(unmount(mounted(true)));
        create(fixture.ready.backend_for_test(), "e", DIRTY);
        if phase != "none" {
            fixture
                .faults
                .arm("sync.commit", phase, 1, crate::FaultAction::Fail);
            let result = construct_commit(&fixture.engine, &fixture.runtime, 71)
                .and_then(|lane| drive_commit(&fixture.engine, &fixture.runtime, &lane, 81));
            assert!(
                format!("{result:?}").contains("SyncInjectedFault"),
                "premise: {phase} {result:?}"
            );
        }
        let stopped = stop(fixture);
        let owed = super::super::recovery::classify(&stopped);
        let writer = carrier(&stopped).writer;
        let seen = publish_recover_then_publish(&stopped, writer);
        if (owed, &seen)
            != (
                rule,
                &row("unfinished", "JournalFinished { base_seq: 3 }", "published"),
            )
        {
            wrong.push((phase, owed, seen));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_unmount_is_owed_a_recovery_until_its_release_is_answered() {
    let mut wrong = vec![];
    for cut in [UNSENT_OWNERSHIP, UNANSWERED_OWNERSHIP] {
        for late in [false, true] {
            let fixture = remount(unmount(mounted(true)));
            let faults = fixture.faults.clone();
            faults.arm(cut.0, "before", cut.1, crate::FaultAction::Crash);
            let (outcome, stopped) = shut_down(fixture, BOUND, no_shutdown_change);
            assert_eq!(faults.fired().len(), 1, "premise: {cut:?}, {outcome:?}");
            assert!(!outcome.released(), "premise: {outcome:?}");
            if late {
                expire(&stopped);
            }
            let writer = carrier(&stopped).writer;
            let name = format!("release cut={} expired={late}", cut.0);
            let seen = publish_recover_then_publish(&stopped, writer);
            if seen != row("unfinished", "Released { landed_seq: None }", "published") {
                wrong.push((name, seen));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The server has no live row of the writer.
const MISSING: &str = "intent refused: IntentSelectedWriterMissing";

/// Recovery itself ends at each of its requests, of a mount killed after its
/// commit, or of one whose first registration was not answered.
fn recovery_cuts(registering: bool, cuts: [Cut; 2]) {
    let mut wrong = vec![];
    for cut in cuts {
        for late in [false, true] {
            for lost in [false, true] {
                let stopped = if registering {
                    start_cut(true, UNANSWERED_REGISTER)
                } else {
                    stop(remount(unmount(mounted(true))))
                };
                let writer = carrier(&stopped).writer;
                let faults = armed(cut);
                let ended = recover_with_faults(&stopped, writer, None, 130, faults.clone());
                assert_eq!(faults.fired().len(), 1, "premise: {ended:?}");
                if late {
                    expire(&stopped);
                }
                if lost {
                    // The server no longer has the writer's row.
                    stopped.state.lock().unwrap().row = None;
                }
                let name = format!(
                    "recovery registering={registering} cut={cut:?} expired={late} row lost={lost}"
                );
                let taking = matches!(cut, UNSENT_OWNERSHIP | UNANSWERED_OWNERSHIP);
                let expected = match (taking, late, lost) {
                    // Only the release was left.
                    (false, _, false) => {
                        row("unfinished", "Released { landed_seq: None }", "published")
                    }
                    (true, false, true) => row("unfinished", GONE, "unfinished"),
                    (_, _, true) => row("unfinished", &consented(MISSING, MISSING), "unfinished"),
                    (true, false, false) => {
                        row("unfinished", "JournalFinished { base_seq: 2 }", "published")
                    }
                    (true, true, false) => row(
                        "unfinished",
                        &consented(MISSING, "JournalFinished { base_seq: 2 }"),
                        "published",
                    ),
                };
                let seen = publish_recover_then_publish(&stopped, writer);
                if seen != expected {
                    wrong.push((name, seen));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

const TAKEOVER: [Cut; 2] = [UNSENT_OWNERSHIP, UNANSWERED_OWNERSHIP];

/// The second request of a recovery is its release.
const RELEASE: [Cut; 2] = [UNSENT_REGISTER, UNANSWERED_REGISTER];

#[test]
fn a_recovery_of_a_mount_stopped_in_its_takeover_is_still_owed() {
    recovery_cuts(false, TAKEOVER);
}

#[test]
fn a_recovery_of_a_mount_stopped_in_its_release_is_still_owed() {
    recovery_cuts(false, RELEASE);
}

#[test]
fn a_recovery_of_an_open_register_stopped_in_its_takeover_is_still_owed() {
    recovery_cuts(true, TAKEOVER);
}

#[test]
fn a_recovery_of_an_open_register_stopped_in_its_release_is_still_owed() {
    recovery_cuts(true, RELEASE);
}

/// Another instance took the killed mount's registration over.
#[test]
fn a_displaced_mount_is_owed_a_recovery() {
    let mut wrong = vec![];
    for held in [false, true] {
        let stopped = stop(remount(unmount(mounted(true))));
        let writer = carrier(&stopped).writer;
        displace(&stopped);
        if !held {
            let mut state = stopped.state.lock().unwrap();
            state.row.as_mut().unwrap().state = ReceiptState::Released;
            state.root.clear();
        }
        let name = format!("displaced, held={held}");
        let seen = publish_recover_then_publish(&stopped, writer);
        let expected = if held {
            row(
                "unfinished",
                &consented(DISPLACED, "JournalFinished { base_seq: 2 }"),
                "published",
            )
        } else {
            row("unfinished", GONE, "unfinished")
        };
        if seen != expected {
            wrong.push((name, seen));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

type Damage = (&'static str, fn(&std::path::Path), [&'static str; 3]);

/// Mount files with wrong content, and a missing journal.
const CHANGED: [Damage; 7] = [
    (
        "ownership cut short",
        |area| cut_short(&area.join("ownership")),
        [
            "damaged ownership",
            "fails ownership refused: check",
            "damaged ownership",
        ],
    ),
    (
        "writer cut short",
        |area| cut_short(&area.join("writer")),
        [
            "damaged writer",
            "fails overlay refused: writer decode",
            "damaged writer",
        ],
    ),
    (
        "journal header cut short",
        |area| {
            let bytes = std::fs::read(area.join("journal")).unwrap();
            std::fs::write(area.join("journal"), &bytes[..8]).unwrap();
        },
        [
            "damaged journal",
            "fails overlay refused: journal fenced",
            "damaged journal",
        ],
    ),
    (
        "journal with a torn end",
        |area| {
            let mut bytes = std::fs::read(area.join("journal")).unwrap();
            bytes.extend_from_slice(&[0, 0, 0, 9, 1]);
            std::fs::write(area.join("journal"), bytes).unwrap();
        },
        ["unfinished", "JournalFinished { base_seq: 2 }", "published"],
    ),
    (
        "journal cut in its last record",
        |area| {
            let bytes = std::fs::read(area.join("journal")).unwrap();
            std::fs::write(area.join("journal"), &bytes[..bytes.len() - 1]).unwrap();
        },
        ["unfinished", "JournalFinished { base_seq: 2 }", "published"],
    ),
    (
        "journal missing",
        |area| std::fs::remove_file(area.join("journal")).unwrap(),
        ["published", "NothingOwed", "published"],
    ),
    (
        "journal missing, a staging file left",
        |area| {
            std::fs::remove_file(area.join("journal")).unwrap();
            leave_staging(area);
        },
        ["damaged journal", "NothingOwed", "damaged journal"],
    ),
];

/// Files that are left over or missing.
const LEFT_OR_MISSING: [Damage; 5] = [
    (
        "a staging file left",
        leave_staging,
        [
            "unfinished",
            "fails overlay refused: unprovable short staging header",
            "unfinished",
        ],
    ),
    (
        "ownership missing",
        |area| std::fs::remove_file(area.join("ownership")).unwrap(),
        [
            "damaged ownership",
            "fails intent refused: IntentSelectedWriterMissing",
            "damaged ownership",
        ],
    ),
    (
        "writer missing",
        |area| std::fs::remove_file(area.join("writer")).unwrap(),
        [
            "damaged writer",
            "fails overlay refused: writer missing",
            "damaged writer",
        ],
    ),
    (
        "only writer left",
        |area| {
            std::fs::remove_file(area.join("ownership")).unwrap();
            std::fs::remove_file(area.join("journal")).unwrap();
        },
        [
            "missing ownership",
            "fails intent refused: IntentSelectedWriterMissing",
            "missing ownership",
        ],
    ),
    (
        "only writer left, cut short",
        |area| {
            std::fs::remove_file(area.join("ownership")).unwrap();
            std::fs::remove_file(area.join("journal")).unwrap();
            cut_short(&area.join("writer"));
        },
        [
            "damaged writer",
            "fails overlay refused: writer decode",
            "damaged writer",
        ],
    ),
];

#[test]
fn a_damaged_mount_file_is_named() {
    check_damage(&CHANGED);
}

#[test]
fn a_leftover_or_missing_mount_file_is_named() {
    check_damage(&LEFT_OR_MISSING);
    let stopped = unmount(remount(unmount(mounted(true))));
    let area = area(&stopped);
    std::fs::remove_dir(area.join("staging")).unwrap();
    assert_eq!(answer(publish_new(&stopped, &["c"])), "damaged staging");
    std::fs::write(area.join("staging"), b"not a directory").unwrap();
    assert_eq!(answer(publish_new(&stopped, &["c"])), "damaged staging");
}

/// Each case changes the mount state of a store after a clean unmount, and
/// [`publish_recover_then_publish`] must give its answers. A recovery answer that starts with `fails ` is
/// that error with and without consent. Some cases are damage, and some are
/// what a crash or a cut takeover leaves.
fn check_damage(cases: &[Damage]) {
    let mut wrong = vec![];
    for &(name, damage, expected) in cases {
        let stopped = unmount(remount(unmount(mounted(true))));
        let writer = carrier(&stopped).writer;
        damage(&area(&stopped));
        let seen = publish_recover_then_publish(&stopped, writer);
        let [new, recovered, again] = expected;
        // Consent does not help against damage.
        let recovered = recovered
            .strip_prefix("fails ")
            .map_or(recovered.to_owned(), |error| consented(error, error));
        if seen != row(new, &recovered, again) {
            wrong.push((name, seen));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Truncates a fixture file to half its original length.
fn cut_short(path: &std::path::Path) {
    let bytes = std::fs::read(path).unwrap();
    std::fs::write(path, &bytes[..bytes.len() / 2]).unwrap();
}

/// Leaves a private staging file without a matching journal entry.
fn leave_staging(area: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let path = area.join("staging/0000000000000009");
    std::fs::write(&path, b"left").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
