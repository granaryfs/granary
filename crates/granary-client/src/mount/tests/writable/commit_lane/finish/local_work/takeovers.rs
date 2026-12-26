// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publication and resume beside stopped takeovers and recovery journals,
//! including retained landings, interrupted publications and archives.

use super::*;

/// The takeover has no answer: `--new` waits, recovery publishes the change
/// once, and a second recovery publishes nothing.
#[test]
fn an_unanswered_takeover_of_a_lost_writer_is_finished_before_a_publication() {
    let mut wrong = vec![];
    for cut in [UNSTARTED, UNSENT_OWNERSHIP, UNANSWERED_OWNERSHIP] {
        for late in [false, true] {
            let (stopped, writer) = adoption_cut(cut);
            if late {
                expire(&stopped);
            }
            let head = newest(&stopped).0;
            let new = answer(publish_new(&stopped, &["c", "b"]));
            let first = recover_as(&stopped, writer, true);
            let recovered = newest(&stopped);
            let second = recover_as(&stopped, writer, true);
            let last = newest(&stopped);
            let again = publish_new(&stopped, &["d"]);
            let seen = (new.as_str(), first, recovered, second, last, again);
            let landed = (head + 1, tree_of(&["b", "f.txt"]));
            let released = format!("Released {{ landed_seq: Some({}) }}", head + 1);
            if seen
                != (
                    "unfinished",
                    Ok(released),
                    landed,
                    Ok("NothingOwed".into()),
                    landed,
                    Ok(head + 2),
                )
            {
                wrong.push(format!("{cut:?} {late} {seen:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// How a takeover of a lost writer was given up: it expired and a recovery
/// without consent settled it, or the server refused its first attempt.
fn given_up(expired: bool) -> (Stopped, [u8; 16]) {
    let (stopped, writer) = if expired {
        let (stopped, writer) = adoption_cut(UNANSWERED_OWNERSHIP);
        expire(&stopped);
        (stopped, writer)
    } else {
        let (stopped, writer) = lost_writer();
        stopped.state.lock().unwrap().ownership_refusals = 1;
        (stopped, writer)
    };
    let refused = recover_as(&stopped, writer, !expired);
    assert!(refused.is_err(), "{refused:?}");
    let left = carrier(&stopped);
    assert_eq!((left.phase, left.fence), (Phase::Unowned, 0));
    assert!(left.pending.iter().all(|pending| pending.terminal));
    (stopped, writer)
}

/// `--new` waits. Recovery with consent publishes the lost change once. It keeps
/// the live receipt that it selected, which does not hold back a publication.
#[test]
fn a_takeover_that_was_given_up_is_finished_before_a_publication() {
    for expired in [true, false] {
        let (stopped, writer) = given_up(expired);
        let head = newest(&stopped).0;
        let new = answer(publish_new(&stopped, &["c", "b"]));
        let recovered = recover_as(&stopped, writer, true);
        let landed = newest(&stopped);
        let after = carrier(&stopped);
        let live = [&after.selected, &after.current].map(|receipt| {
            matches!(
                intent::decode_receipt(receipt).unwrap().state,
                ReceiptState::Live { .. }
            )
        });
        assert_eq!(live, [true, false], "premise: expired={expired}");
        let again = publish_new(&stopped, &["c", "b"]);
        assert_eq!(
            (new.as_str(), recovered, landed, again),
            (
                "given up",
                Ok(format!("Released {{ landed_seq: Some({}) }}", head + 1)),
                (head + 1, tree_of(&["b", "f.txt"])),
                Ok(head + 2)
            ),
            "expired={expired}"
        );
    }
}

/// The server no longer has the lost writer's row, or another instance holds
/// it, or the takeover was renewed after that.
#[test]
fn a_takeover_that_lost_its_row_leaves_a_way_to_publish() {
    let mut wrong = vec![];
    let landed = "Released { landed_seq: Some(5) }";
    for (name, late, expected) in [
        ("lost", false, row("unfinished", GONE, "published")),
        // The disk does not tell that the server has nothing left.
        ("lost", true, row("unfinished", "NothingOwed", "given up")),
        (
            "taken",
            false,
            row("unfinished", &consented(DISPLACED, landed), "published"),
        ),
        (
            "taken",
            true,
            row(
                "unfinished",
                &consented(UNACKNOWLEDGED, landed),
                "published",
            ),
        ),
        (
            "renewed",
            false,
            row(
                "unfinished",
                "Released { landed_seq: Some(5) }",
                "published",
            ),
        ),
    ] {
        let (mut stopped, writer) = adoption_cut(UNANSWERED_OWNERSHIP);
        if late {
            expire(&stopped);
        }
        if name == "lost" {
            let mut state = stopped.state.lock().unwrap();
            state.ownership_strict = true;
            state.row = None;
        } else {
            displace(&stopped);
        }
        if name == "renewed" {
            let fenced = recover_as(&stopped, writer, false);
            assert!(fenced.is_err(), "{fenced:?}");
            let faults = armed(UNANSWERED_OWNERSHIP);
            let ended = recover_with_faults(&stopped, writer, Some(writer), 130, faults.clone());
            assert!(ended.is_err() && faults.fired().len() == 1, "{ended:?}");
        }
        let seen = publish_recover_then_publish(&stopped, writer);
        if seen != expected {
            wrong.push((name, late, seen));
        }
        if name == "lost" && late {
            // The lost writer already uses the second store.
            stopped.paths.store = stopped.paths.store.with_extension("new");
            assert_eq!(answer(publish_new(&stopped, &["b", "d"])), "published");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A recovery that has published the lost change, ended before it saves its
/// release request. It is cut at each `intent.pending` write in turn, up to the
/// eighth.
fn landed_without_release() -> (Stopped, [u8; 16]) {
    (1..=8)
        .find_map(|write| {
            let (stopped, writer) = lost_writer();
            let head = newest(&stopped).0;
            let faults = armed(("intent.pending", write));
            let ended = recover_with_faults(&stopped, writer, Some(writer), 130, faults.clone());
            assert!(
                ended.is_err() && faults.fired().len() == 1,
                "write {write}: {ended:?}"
            );
            (newest(&stopped).0 > head).then_some((stopped, writer))
        })
        .unwrap_or_else(|| panic!("no intent.pending write ends a recovery after it landed"))
}

/// A recovery that landed and stopped before saving its release request must
/// finish without publishing again. Its store has no journal.
#[test]
fn a_recovery_that_landed_is_not_undone_by_the_next() {
    let (stopped, writer) = landed_without_release();
    let landed = newest(&stopped);
    assert_eq!(landed.1, tree_of(&["b", "f.txt"]));
    let new = publish_new(&stopped, &["b"]);
    let before = newest(&stopped);
    let recovered = recover_as(&stopped, writer, false);
    let after = newest(&stopped);
    assert_eq!(
        (answer(new), recovered, after),
        (
            "unfinished".into(),
            Ok("Released { landed_seq: None }".into()),
            landed
        ),
        "the second recovery published over {before:?}"
    );
    assert_eq!(publish_new(&stopped, &["d"]), Ok(landed.0 + 1));
}

/// A plain publication store protects the finished record that recovery still needs.
#[test]
fn library_begin_refuses_to_replace_a_landed_recovery() {
    let (stopped, _) = landed_without_release();
    let saved = record(&stopped).unwrap();
    assert!(saved.is_complete());
    let head = newest(&stopped);
    let posts = stopped.state.lock().unwrap().publications.len();
    for exact in [false, true] {
        stopped.state.lock().unwrap().next_status = Some(Ok(crate::StatusResponse::Internal));
        let result = {
            let input = input(&stopped.tree, &stopped.paths);
            let mut store = Store::open(&stopped.paths.store).unwrap();
            let authority = Authority::new(&stopped.tree, &stopped.state).with_publication();
            let parts = crate::RecoveryParts {
                transport: &authority,
                journal: &mut store.publications(input.euid).unwrap(),
                publisher_keys: &trusted(&stopped.tree),
                signer: &stopped.tree.key,
                secure: &mut Entropy(240),
                clock: &Time(stopped.state.clone()),
                delay: &mut NoDelay,
            };
            if exact {
                runtime().block_on(crate::begin_exact_publication(
                    parts,
                    saved.scope.clone(),
                    saved.volume.clone(),
                    saved.frozen.writer_identity,
                    saved.frozen.initial_root.clone(),
                ))
            } else {
                runtime().block_on(crate::begin_publication(
                    parts,
                    saved.scope.clone(),
                    saved.volume.clone(),
                    head.1,
                    Policy::default(),
                ))
            }
        };
        assert!(
            matches!(
                result,
                Err(crate::RecoveryError::Journal(PublicationStoreError {
                    kind: PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Unfinished { .. }),
                    ..
                }))
            ),
            "exact={exact}: {result:?}"
        );
        assert_eq!(record(&stopped).as_ref(), Some(&saved));
        let mut state = stopped.state.lock().unwrap();
        assert!(state.next_status.take().is_some(), "exact={exact}");
        assert_eq!(state.publications.len(), posts);
    }
    assert_eq!(newest(&stopped), head);
}

/// A publication under another credential context has its own record. The
/// recovery still finds the record of the version that it landed, and does not
/// publish that change again.
#[test]
fn a_publication_of_another_scope_leaves_the_record_of_a_landed_recovery() {
    let (stopped, writer) = landed_without_release();
    let kept = record(&stopped);
    assert!(kept.as_ref().is_some_and(Submission::is_complete));
    assert_eq!(answer(publish_new(&stopped, &["c"])), "unfinished");
    let mut other = input(&stopped.tree, &stopped.paths).scope.unwrap();
    other.credential_context = b"another-writer".to_vec();
    let seq = publish_in(&stopped, other, &["c"], Stop::Never, true).unwrap();
    let published = newest(&stopped);
    assert_eq!(published, (seq, tree_of(&["c"])));
    assert_eq!(record(&stopped), kept);
    recover_as(&stopped, writer, false).unwrap();
    assert_eq!(newest(&stopped), published);
    assert_eq!(publish_new(&stopped, &["d"]), Ok(seq + 1));
}

/// A landed recovery with a saved release request blocks a new publication.
/// The lost writer's store has a clean journal. A fresh recovery store has none.
#[test]
fn a_recovery_that_landed_is_finished_before_a_publication() {
    for own in [false, true] {
        for cut in [("intent.send", 2), ("intent.reply", 2)] {
            let (stopped, writer) = if own {
                let stopped = own_change();
                let writer = carrier(&stopped).writer;
                let faults = armed(cut);
                let ended = recover_with_faults(&stopped, writer, None, 130, faults.clone());
                assert!(ended.is_err() && faults.fired().len() == 1, "{ended:?}");
                (stopped, writer)
            } else {
                adoption_cut(cut)
            };
            let area = area(&stopped);
            let journal = crate::overlay_store::journal_condition(
                &mut OverlayDisk::new(
                    stopped.paths.store.as_path(),
                    input(&stopped.tree, &stopped.paths).euid,
                ),
                &area,
            )
            .unwrap()
            .map(|(_, clean)| clean);
            let landed = newest(&stopped);
            let new = publish_new(&stopped, &["b"]);
            let recovered = recover_as(&stopped, writer, false);
            assert_eq!(
                (journal, answer(new), &recovered, newest(&stopped)),
                (
                    own.then_some(true),
                    "unfinished".into(),
                    &Ok("Released { landed_seq: None }".into()),
                    landed
                ),
                "own={own} {cut:?}"
            );
            assert_eq!(landed.1, tree_of(&["b", "f.txt"]));
            assert_eq!(publish_new(&stopped, &["d"]), Ok(landed.0 + 1));
        }
    }
}

/// A takeover that ends between `writer` and `ownership` leaves only the first
/// file. Recovery with consent finishes it.
#[test]
fn a_takeover_that_stored_only_its_writer_is_finished_with_consent() {
    let (stopped, writer) = adoption_cut(("intent.pending", 1));
    let area = area(&stopped);
    assert_eq!(
        ["writer", "ownership", "journal"].map(|file| area.join(file).exists()),
        [true, false, false]
    );
    let seen = publish_recover_then_publish(&stopped, writer);
    assert_eq!(
        seen,
        row(
            "missing ownership",
            &consented(UNACKNOWLEDGED, "Released { landed_seq: Some(5) }"),
            "published"
        )
    );
}

/// Both resume paths finish a saved publication beside a clean journal with missing ownership.
#[test]
fn a_saved_publication_finishes_when_mount_state_blocks_a_new_one() {
    for explicit in [false, true] {
        let stopped = unmount(remount(unmount(mounted(true))));
        let head = newest(&stopped).0;
        assert!(
            publish_until(&stopped, &["c"], Stop::Stored, true)
                .unwrap_err()
                .contains(STOPPED)
        );
        let saved = record(&stopped).unwrap();
        assert!(!saved.is_complete());
        std::fs::remove_file(area(&stopped).join("ownership")).unwrap();
        {
            let mut store = Store::open(&stopped.paths.store).unwrap();
            let euid = input(&stopped.tree, &stopped.paths).euid;
            let journal = store.publications(euid).unwrap();
            let error = journal
                .check_no_local_work(&saved.scope, &saved.volume)
                .unwrap_err();
            assert_eq!(refused(&stopped, &error), "damaged ownership");
        }
        let landed = if explicit {
            publish_recover(&stopped)
        } else {
            publish_until(&stopped, &["d"], Stop::Never, false)
        };
        assert_eq!(landed, Ok(head + 1), "explicit={explicit}");
        assert_eq!(
            record(&stopped).unwrap().publication_id,
            saved.publication_id
        );
        assert_eq!(newest(&stopped), (head + 1, tree_of(&["c"])));
    }
}

/// `--new` ends right after its record is stored. What `gran publish
/// --recover` answers, and then `gran recover`.
fn cut_new(name: &str, stopped: &Stopped) -> [Result<String, String>; 2] {
    let new = publish_until(stopped, &["c", "b"], Stop::Stored, true).unwrap_err();
    assert!(new.contains(STOPPED), "{name}: {new}");
    let writer = carrier(stopped).writer;
    let resumed = publish_recover(stopped).map(|seq| seq.to_string());
    let recovered = recover_as(stopped, writer, true);
    [resumed, recovered]
}

/// While a takeover of the lost writer is open, `--new` is refused, and the
/// store's record stays as it was. Recovery with consent then publishes the
/// lost change.
#[test]
fn a_cut_publication_cannot_block_a_takeover() {
    for cut in [UNSTARTED, UNSENT_OWNERSHIP, UNANSWERED_OWNERSHIP] {
        let (stopped, writer) = adoption_cut(cut);
        let (head, saved) = (newest(&stopped).0, record(&stopped));
        let new = publish_until(&stopped, &["c", "b"], Stop::Stored, true);
        assert_eq!(answer(new), "unfinished", "{cut:?}");
        assert_eq!(record(&stopped), saved, "{cut:?}");
        assert_eq!(
            recover_as(&stopped, writer, true),
            Ok(format!("Released {{ landed_seq: Some({}) }}", head + 1)),
            "{cut:?}"
        );
        assert_eq!(newest(&stopped), (head + 1, tree_of(&["b", "f.txt"])));
    }
}

/// With a journal, a cut publication beside a mount's leftovers is finished
/// with `gran publish --recover`.
#[test]
fn a_cut_publication_beside_a_journal_can_be_finished() {
    let done = [Ok("3".to_owned()), Ok("NothingOwed".to_owned())];
    let stopped = start_cut(false, UNREGISTERED);
    assert_eq!(cut_new("later mount, granted", &stopped), done);
    let stopped = start_cut(true, UNREGISTERED);
    assert_eq!(cut_new("first mount, granted", &stopped), done);
    let stopped = unmount(remount(unmount(mounted(true))));
    assert_eq!(cut_new("clean unmount", &stopped), done);
}

/// A settled registration in a released store still has the context of the
/// fsync that asked for it. Recovery clears it, and needs no record for that.
#[test]
fn an_fsync_context_alone_does_not_hold_back_a_publication() {
    let stopped = start_cut(false, UNANSWERED_REGISTER);
    recover_as(&stopped, carrier(&stopped).writer, false).unwrap();
    let mut kept = carrier(&stopped);
    let register = kept
        .pending
        .iter_mut()
        .find(|pending| pending.operation == Operation::Register)
        .unwrap();
    assert!(register.terminal);
    register.context = b"context".to_vec();
    let area = area(&stopped);
    std::fs::write(
        area.join("ownership"),
        granary_core::overlay_ownership::encode(&kept).unwrap(),
    )
    .unwrap();
    let new = publish_new(&stopped, &["c"]);
    let recovered = recover_as(&stopped, kept.writer, false);
    let contexts = carrier(&stopped)
        .pending
        .iter()
        .filter(|pending| !pending.context.is_empty())
        .count();
    assert_eq!(
        (new, recovered, contexts),
        (Ok(3), Ok("NothingOwed".into()), 0)
    );
}

/// An abandoned publication that may still land stays a matter of `--new`'s
/// own acknowledgement, not of recovery.
#[test]
fn an_abandoned_publication_does_not_hold_back_a_new_one() {
    let stopped = unmount(remount(unmount(mounted(true))));
    let cut = publish_until(&stopped, &["b"], Stop::Stored, true).unwrap_err();
    assert!(cut.contains(STOPPED), "{cut}");
    abandon(&stopped);
    // A finished record beside the archive.
    let first = publish_new(&stopped, &["e"]);
    let seen = publish_recover_then_publish(&stopped, carrier(&stopped).writer);
    assert_eq!(
        (first, seen),
        (Ok(3), row("published", "NothingOwed", "published"))
    );
}

/// A stopped mount whose store's registered root changes `f.txt` of version 2,
/// while version 3 adds `b`. Its journal is over version 2, holds that
/// registration and changes nothing.
fn own_change() -> Stopped {
    let (fixture, landed, prepared) = registered_change();
    let stopped = semantic_history(stop(fixture), Outcome::Committed(landed));
    let input = input(&stopped.tree, &stopped.paths);
    let (header, mut records) = captured_records(&stopped.paths, &input);
    // The newest registration names the store's registered root.
    let registration = records
        .iter_mut()
        .rev()
        .find(|record| matches!(record, Record::IntentRegistered { .. }))
        .unwrap();
    let Record::IntentRegistered {
        prepared_root,
        cause,
        ..
    } = registration
    else {
        unreachable!("the search matched a registration")
    };
    (*prepared_root, *cause) = (GrainId::of(&prepared), journal::IntentCause::DirectorySync);
    std::fs::write(
        overlay_area(&stopped.paths, &input).join("journal"),
        journal::encode_journal(&header, &records).unwrap(),
    )
    .unwrap();
    stopped
}

/// A recovery of [`own_change`] lands both as version 4 and stops before it
/// normalizes the journal. Then, if `new`, `--new` of `b` runs. Then recovery
/// runs again, and `--new` of `d` after it.
fn dirty_landed(new: bool) -> (RecoveryRule, bool, [String; 2], bool) {
    let stopped = own_change();
    let faults = armed(("overlay.normalize.mark_clear", 1));
    let first = recover_stopped_outcome(&stopped, faults.clone(), None);
    assert!(first.is_err() && faults.fired().len() == 1, "{first:?}");
    let mut local = super::super::recovery::local_store(&stopped);
    let rule = local.recovery_rule().unwrap();
    let scope = local.snapshot().scope.clone();
    let name = local.snapshot().volume.clone();
    let carried = local.snapshot().root.clone();
    let owed = local
        .publication_transaction(|journal| journal.observe(&scope, &name))
        .unwrap()
        .is_some_and(|record| record.is_complete() && record.frozen.initial_root == carried);
    drop(local);
    let published = if new {
        answer(publish_new(&stopped, &["b"]))
    } else {
        "not run".into()
    };
    let before = newest(&stopped);
    let rerun = recover_stopped_outcome(&stopped, crate::FaultControl::default(), None)
        .map_err(|error| error.to_string());
    let after = newest(&stopped);
    let again = answer(publish_new(&stopped, &["d"]));
    assert!(rerun.is_ok(), "{rerun:?}");
    (rule, owed, [published, again], before == after)
}

/// Without the publication, the second run publishes nothing.
#[test]
fn a_landed_recovery_behind_a_dirty_journal_publishes_nothing_again() {
    assert_eq!(
        dirty_landed(false),
        (
            RecoveryRule::DirtyJournal,
            true,
            ["not run", "published"].map(String::from),
            true
        )
    );
}

/// The publication is refused, the second recovery publishes nothing, and then
/// the publication is let in.
#[test]
fn a_recovery_behind_a_dirty_journal_leaves_a_new_publication_alone() {
    assert_eq!(
        dirty_landed(true),
        (
            RecoveryRule::DirtyJournal,
            true,
            ["unfinished", "published"].map(String::from),
            true
        )
    );
}
