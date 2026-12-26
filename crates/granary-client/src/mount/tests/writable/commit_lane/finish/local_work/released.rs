// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Publication admission during first mount and recovery, including unsettled
//! takeovers, released registrations, and mount state written with other pins.

use super::*;

/// The documented recovery of a lost writer in a fresh store has no answer.
/// `gran publish` waits with and without `--new`, and recovery then publishes
/// the change once.
#[test]
fn a_fresh_store_finishes_its_takeover_before_it_publishes() {
    let mut wrong = vec![];
    for cut in [UNSTARTED, UNSENT_OWNERSHIP, UNANSWERED_OWNERSHIP] {
        for new in [false, true] {
            let mut stopped = stop(registered_change().0);
            let writer = carrier(&stopped).writer;
            fresh_store(&mut stopped);
            let faults = armed(cut);
            let ended = recover_with_faults(&stopped, writer, Some(writer), 130, faults.clone());
            assert!(ended.is_err() && faults.fired().len() == 1, "{ended:?}");
            let head = newest(&stopped).0;
            let first = answer(publish_until(&stopped, &["c", "b"], Stop::Stored, new));
            let stored = record(&stopped).is_some();
            let recovered = recover_as(&stopped, writer, true);
            let landed = newest(&stopped);
            // The record is now the recovery's, so a plain rerun would only
            // report that one. `--new` publishes the source.
            let kept = record(&stopped).map(|record| {
                (
                    record.is_complete(),
                    record.frozen.writer_identity == writer,
                )
            });
            let again = publish_new(&stopped, &["c", "b"]);
            let released = format!("Released {{ landed_seq: Some({}) }}", head + 1);
            if (first.as_str(), stored, &recovered, landed, kept)
                != (
                    "unfinished",
                    false,
                    &Ok(released),
                    (head + 1, tree_of(&["b", "f.txt"])),
                    Some((true, true)),
                )
                || again != Ok(head + 2)
                || newest(&stopped).1 != tree_of(&["b", "c"])
            {
                wrong.push((cut, new, first, recovered));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The first mount of a store that never published is killed and its journal
/// has a torn end.
#[test]
fn a_first_mount_with_a_torn_journal_is_finished_before_a_publication() {
    let mut wrong = vec![];
    for new in [false, true] {
        let stopped = stop(mounted(true));
        assert!(record(&stopped).is_none());
        let path = area(&stopped).join("journal");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0, 0, 0, 9, 1]);
        std::fs::write(path, bytes).unwrap();
        let writer = carrier(&stopped).writer;
        let first = answer(publish_until(&stopped, &["c", "b"], Stop::Stored, new));
        let stored = record(&stopped).is_some();
        let recovered = recover_as(&stopped, writer, false);
        let again = answer(publish_new(&stopped, &["d"]));
        if (first.as_str(), stored, recovered.as_deref(), again.as_str())
            != (
                "unfinished",
                false,
                Ok("JournalFinished { base_seq: 2 }"),
                "published",
            )
        {
            wrong.push((new, first, recovered, again));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Without mount state, or after a clean unmount, a store without a record
/// publishes at once.
#[test]
fn a_store_without_a_record_publishes_when_nothing_is_unfinished() {
    for new in [false, true] {
        let mut stopped = unmount(mounted(false));
        assert!(record(&stopped).is_none() && area(&stopped).exists());
        let seen = answer(publish_until(&stopped, &["b"], Stop::Never, new));
        fresh_store(&mut stopped);
        let fresh = answer(publish_until(&stopped, &["c", "b"], Stop::Never, new));
        assert_eq!([seen, fresh], ["published"; 2], "new={new}");
    }
}

/// The first mount of a store without a record registered, and wrote nothing.
/// Its recovery leaves no record either, and `--new` publishes the source.
#[test]
fn a_recovery_without_a_record_is_followed_by_a_new_publication() {
    let mut stopped = unmount(mounted(false));
    fresh_store(&mut stopped);
    stopped.state.lock().unwrap().row = None;
    cut_start(&stopped, UNANSWERED_REGISTER);
    let head = newest(&stopped).0;
    let first = [false, true].map(|new| answer(publish_until(&stopped, &["c"], Stop::Never, new)));
    let recovered = recover_as(&stopped, carrier(&stopped).writer, false);
    let kept = record(&stopped).is_some();
    let again = publish_new(&stopped, &["c"]);
    assert_eq!(first, ["unfinished"; 2]);
    assert_eq!(
        (recovered.is_ok(), kept, again, newest(&stopped).1),
        (true, false, Ok(head + 1), tree_of(&["c"]))
    );
}

/// The first mount ends between `writer` and `ownership`. The writer has never
/// asked the server for anything.
#[test]
fn a_first_mount_that_stored_only_its_writer_does_not_hold_back_a_publication() {
    let stopped = start_cut(true, ("intent.pending", 1));
    assert_eq!(
        ["writer", "ownership", "journal"].map(|file| area(&stopped).join(file).exists()),
        [true, false, false]
    );
    assert_eq!(answer(publish_new(&stopped, &["c"])), "published");
    let recovered = recover_as(&stopped, writer_of(&stopped), false);
    assert_eq!(
        recovered,
        Err("intent refused: IntentSelectedWriterMissing".into())
    );
    // The same in a store without a record, with and without `--new`.
    for new in [false, true] {
        let mut stopped = unmount(mounted(false));
        fresh_store(&mut stopped);
        stopped.state.lock().unwrap().row = None;
        cut_start(&stopped, ("intent.pending", 1));
        assert_eq!(
            ["writer", "ownership", "journal"].map(|file| area(&stopped).join(file).exists()),
            [true, false, false],
            "new={new}"
        );
        assert!(record(&stopped).is_none());
        let seen = answer(publish_until(&stopped, &["c"], Stop::Never, new));
        assert_eq!(seen, "published", "new={new}");
    }
}

/// The server refuses the recovery's replay of the takeover. The request stays
/// open, and `--new` waits for a recovery that settles it.
#[test]
fn a_takeover_that_a_recovery_did_not_settle_still_holds_back_a_publication() {
    let stopped = start_cut(false, UNANSWERED_OWNERSHIP);
    let writer = carrier(&stopped).writer;
    stopped.state.lock().unwrap().ownership_refusals = 1;
    let refused = recover_as(&stopped, writer, false);
    let new = answer(publish_new(&stopped, &["c"]));
    let recovered = recover_as(&stopped, writer, false);
    let again = answer(publish_new(&stopped, &["c"]));
    assert_eq!(
        (refused.is_err(), new, recovered, again),
        (
            true,
            "unfinished".into(),
            Ok("NothingOwed".into()),
            "published".into()
        ),
        "{refused:?}"
    );
}

/// The server dropped the released registration, and the next mount's request
/// for a new one has no answer. A publication is let in, and a cut one can be
/// finished.
#[test]
fn an_open_acquire_of_a_used_store_does_not_hold_back_a_publication() {
    for stop in [Stop::Never, Stop::Stored] {
        let stopped = start_cut(false, UNSENT_OWNERSHIP);
        stopped.state.lock().unwrap().row = None;
        let writer = carrier(&stopped).writer;
        assert_eq!(
            recover_as(&stopped, writer, false),
            Ok("NothingOwed".into())
        );
        cut_start(&stopped, UNANSWERED_OWNERSHIP);
        let saved = carrier(&stopped);
        let acquire = saved.pending.iter().any(|pending| {
            !pending.terminal
                && intent::decode_ownership(&pending.body).is_ok_and(|request| {
                    matches!(request.mode, intent::OwnershipMode::Acquire { .. })
                })
        });
        assert_eq!((acquire, saved.current.is_empty()), (true, false));
        let head = newest(&stopped).0;
        let new = answer(publish_until(&stopped, &["c"], stop, true));
        let blocked = (stop == Stop::Stored).then(|| recover_as(&stopped, writer, false));
        let resumed = (stop == Stop::Stored).then(|| publish_recover(&stopped));
        let recovered = recover_as(&stopped, writer, false);
        if stop == Stop::Stored {
            assert!(new.contains(STOPPED), "{new}");
            assert_eq!(
                (blocked, resumed),
                (
                    Some(Err("WritableRecoveryRequired".into())),
                    Some(Ok(head + 1))
                )
            );
        } else {
            assert_eq!(new, "published");
        }
        assert_eq!(
            (recovered, newest(&stopped)),
            (Ok("NothingOwed".into()), (head + 1, tree_of(&["c"])))
        );
        assert!(restart(&stopped, &Events::default()).is_ok());
    }
}

/// The mount state was written with other pins, which is not damage.
#[test]
fn mount_state_of_other_pins_has_its_own_refusal() {
    let mut stopped = unmount(mounted(false));
    let input = input(&stopped.tree, &stopped.paths);
    let mut scope = input.scope.unwrap();
    scope.pins = vec![[7; 32]];
    let error = Store::open(&stopped.paths.store)
        .unwrap()
        .publications(input.euid)
        .unwrap()
        .load_for_new(&scope, &input.volume, MayLandAcknowledgement::Acknowledged)
        .unwrap_err();
    assert_eq!(refused(&stopped, &error), "other pins ownership");
    fresh_store(&mut stopped);
    assert_eq!(answer(publish_new(&stopped, &["b"])), "published");
}

/// A retained publication with the recorded pins leaves them visible to begin
/// attempts while resume still requires the exact saved scope.
#[test]
fn retained_publication_with_other_pins_reports_mount_state_before_begin() {
    let stopped = unmount(mounted(false));
    let cut = publish_until(&stopped, &["b"], Stop::Stored, true).unwrap_err();
    assert!(cut.contains(STOPPED), "{cut}");
    let saved = record(&stopped).unwrap();
    let mut changed = saved.scope.clone();
    changed.pins = vec![[7; 32]];
    assert_ne!(changed.pins, saved.scope.pins);
    {
        let euid = input(&stopped.tree, &stopped.paths).euid;
        let mut store = Store::open(&stopped.paths.store).unwrap();
        let mut journal = store.publications(euid).unwrap();
        for error in [
            journal
                .inspect_for_begin(&changed, &saved.volume)
                .unwrap_err(),
            journal.load_for_begin(&changed, &saved.volume).unwrap_err(),
            journal
                .load_for_new(
                    &changed,
                    &saved.volume,
                    MayLandAcknowledgement::Acknowledged,
                )
                .unwrap_err(),
        ] {
            assert_eq!(refused(&stopped, &error), "other pins ownership");
            assert_eq!(
                error.kind,
                PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::OtherPins {
                    recorded: Box::new(saved.scope.clone()),
                    writer: writer_of(&stopped),
                })
            );
        }
        assert_eq!(
            journal
                .inspect_selected(&changed, &saved.volume)
                .unwrap_err()
                .kind,
            PublicationStoreErrorKind::Selection
        );
        assert_eq!(
            journal.load(&changed, &saved.volume).unwrap_err().kind,
            PublicationStoreErrorKind::Selection
        );
        assert_eq!(
            journal
                .inspect_selected(&saved.scope, &saved.volume)
                .unwrap(),
            Some(saved)
        );
    }
    assert!(publish_recover(&stopped).is_ok());
}

/// What the server did with the released registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Server {
    Kept,
    Dropped,
    /// Another instance took it over.
    Taken,
}

/// A mount's takeover of the store's own released registration has no answer.
/// One `gran recover` settles it, also if that recovery fails, and `--new` is
/// then let in.
fn released_takeover(cut: Cut, archive: bool) {
    let mut wrong = vec![];
    for late in [false, true] {
        for server in [Server::Kept, Server::Dropped, Server::Taken] {
            let stopped = unmount(remount(unmount(mounted(true))));
            if archive {
                let stopped_at =
                    publish_until(&stopped, &["c", "b"], Stop::Stored, true).unwrap_err();
                assert!(stopped_at.contains(STOPPED), "{stopped_at}");
                abandon(&stopped);
                publish_new(&stopped, &["d"]).unwrap();
            }
            cut_start(&stopped, cut);
            if late {
                expire(&stopped);
            }
            match server {
                Server::Kept => (),
                Server::Dropped => stopped.state.lock().unwrap().row = None,
                Server::Taken => displace(&stopped),
            }
            let writer = carrier(&stopped).writer;
            let first = answer(publish_new(&stopped, &["e", "f"]));
            let recovered = recover_as(&stopped, writer, false);
            let left = carrier(&stopped);
            let open = left.pending.iter().any(|pending| !pending.terminal);
            let again = answer(publish_new(&stopped, &["g", "f"]));
            // The recovery's answer, and the fence that it leaves.
            let expected = match (late, server) {
                (false, Server::Taken) => (Err("IntentSelectionChanged"), 1),
                (false, Server::Dropped) if archive => (Err("IntentSelectionChanged"), 2),
                (true, _) if archive => (Err("intent refused: IntentSelectedWriterMissing"), 0),
                _ => (Ok("NothingOwed"), 0),
            };
            let seen = (recovered.as_deref().map_err(String::as_str), left.fence);
            if (first.as_str(), seen, open, again.as_str())
                != ("unfinished", expected, false, "published")
            {
                wrong.push(format!(
                    "{late} {server:?} {first} {seen:?} open={open} {again}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_unsent_takeover_of_a_released_registration_is_settled_first() {
    released_takeover(UNSENT_OWNERSHIP, false);
}

#[test]
fn an_unanswered_takeover_of_a_released_registration_is_settled_first() {
    released_takeover(UNANSWERED_OWNERSHIP, false);
}

#[test]
fn an_unsent_released_takeover_beside_an_archive_is_settled_first() {
    released_takeover(UNSENT_OWNERSHIP, true);
}

#[test]
fn an_unanswered_released_takeover_beside_an_archive_is_settled_first() {
    released_takeover(UNANSWERED_OWNERSHIP, true);
}

/// The server drops the row, and `--new`, which would end right after its
/// record is stored, is refused as unfinished. `gran recover` with consent then
/// settles the takeover without a fence. The store must stay usable for a mount.
#[test]
fn a_cut_publication_does_not_fence_a_released_store() {
    let stopped = start_cut(false, UNSENT_OWNERSHIP);
    stopped.state.lock().unwrap().row = None;
    let writer = carrier(&stopped).writer;
    let new = publish_until(&stopped, &["c", "b"], Stop::Stored, true).unwrap_err();
    let recovered = recover_as(&stopped, writer, true);
    assert_eq!(
        (new, recovered, carrier(&stopped).fence),
        ("unfinished".to_owned(), Ok("NothingOwed".into()), 0)
    );
    assert!(restart(&stopped, &Events::default()).is_ok());
}

/// The server has lost the lost writer's row before the takeover was sent.
#[test]
fn an_unsent_takeover_without_a_row_leaves_a_way_to_publish() {
    for cut in [UNSTARTED, UNSENT_OWNERSHIP] {
        let (stopped, writer) = adoption_cut(cut);
        {
            let mut state = stopped.state.lock().unwrap();
            state.ownership_strict = true;
            state.row = None;
        }
        let seen = publish_recover_then_publish(&stopped, writer);
        assert_eq!(seen, row("unfinished", GONE, "published"), "{cut:?}");
    }
}

/// A refusal uploads nothing, submits nothing and leaves the finished record
/// as it is.
#[test]
fn a_refused_publication_changes_nothing() {
    use object_store::{ObjectStore as _, ObjectStoreExt as _};

    let (stopped, _) = adoption_cut(UNANSWERED_OWNERSHIP);
    let objects = || {
        runtime().block_on(async {
            let mut listed = stopped.tree.mem.list(None);
            let mut bytes = std::collections::BTreeMap::new();
            while let Some(entry) = std::future::poll_fn(|cx| listed.as_mut().poll_next(cx)).await {
                let path = entry.unwrap().location;
                let body = stopped
                    .tree
                    .mem
                    .get(&path)
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap();
                assert!(bytes.insert(path, body).is_none());
            }
            bytes
        })
    };
    let before_objects = objects();
    assert!(
        before_objects
            .keys()
            .any(|path| path.as_ref().starts_with("root/")),
        "premise: the objects are listed"
    );
    let before = (
        record(&stopped),
        before_objects,
        publications(&stopped),
        newest(&stopped),
    );
    let seen = [["c", "b"], ["d", "b"]].map(|names| answer(publish_new(&stopped, &names)));
    assert_eq!(seen, ["unfinished"; 2]);
    assert!(
        before
            .0
            .as_ref()
            .is_some_and(granary_core::retained_submission::Submission::is_complete)
    );
    assert_eq!(
        (
            record(&stopped),
            objects(),
            publications(&stopped),
            newest(&stopped)
        ),
        before
    );
}

/// The takeover ends unanswered after its request expired. A recovery that
/// reaches no server still settles it, and a publication is let in.
#[test]
fn an_expired_takeover_is_settled_without_an_answer() {
    let stopped = start_cut(false, UNANSWERED_OWNERSHIP);
    let writer = carrier(&stopped).writer;
    expire(&stopped);
    stopped.state.lock().unwrap().next_readback_rule = Some("family_unavailable");
    let recovered = recover_as(&stopped, writer, false);
    let new = answer(publish_new(&stopped, &["c"]));
    assert_eq!((recovered.is_err(), new.as_str()), (true, "published"));
}

/// A displaced mount's consented takeover is renewed, cut, expires and is
/// settled without consent. The carrier is both live and given up, and only
/// recovery with consent finishes it.
#[test]
fn a_given_up_takeover_of_a_displaced_mount_asks_for_consent() {
    let stopped = stop(remount(unmount(mounted(true))));
    let writer = carrier(&stopped).writer;
    displace(&stopped);
    recover_as(&stopped, writer, false).unwrap_err();
    let faults = armed(UNSENT_OWNERSHIP);
    let ended = recover_with_faults(&stopped, writer, Some(writer), 130, faults.clone());
    assert_eq!(
        (ended.is_err(), faults.fired().len()),
        (true, 1),
        "{ended:?}"
    );
    expire(&stopped);
    let settled = recover_as(&stopped, writer, false);
    let new = answer(publish_new(&stopped, &["c"]));
    let recovered = recover_as(&stopped, writer, true);
    let again = answer(publish_new(&stopped, &["c"]));
    assert_eq!(
        (settled.is_err(), new.as_str(), recovered, again.as_str()),
        (
            true,
            "given up",
            Ok("JournalFinished { base_seq: 2 }".into()),
            "published"
        )
    );
}
