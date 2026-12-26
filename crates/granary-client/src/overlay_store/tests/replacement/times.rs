// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The times the overlay gives to changes, and what an install does to them.

use super::super::residual::ns;
use super::*;
use crate::overlay_store::{ROOT_INODE, location, start_time};
use granary_core::clock::Clock;
use granary_core::overlay_journal::{CreateKind, DeleteKind};
use granary_core::sheaf::Timestamp;

/// A clock that reads what the row last set.
struct SetClock(Mutex<Timestamp>);
impl SetClock {
    fn set(&self, secs: i64, nanos: u32) {
        *self.0.lock().unwrap() = Timestamp { secs, nanos };
    }
}
impl Clock for SetClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

const fn time(secs: i64, nanos: u32) -> Timestamp {
    Timestamp { secs, nanos }
}

/// Give the overlay a clock, and `start` as the time its files show.
fn timed(f: &mut Fixture, start: Timestamp) -> Arc<SetClock> {
    let clock = Arc::new(SetClock(Mutex::new(start)));
    f.overlay.start_times(clock.clone(), start);
    clock
}

fn located(p: &str) -> codec::Location {
    location(&path(p)).unwrap()
}

fn create(f: &mut Fixture, p: &str) -> u64 {
    f.overlay
        .create_file(&mut f.store, &f.owner, located(p), false)
        .unwrap()
}

fn delete_file(f: &mut Fixture, p: &str) {
    let stage_id = f.overlay.namespace.entries.get(&path(p)).unwrap().stage_id;
    ns(
        f,
        Record::Delete {
            at: located(p),
            kind: DeleteKind::File { stage_id },
        },
    );
}

/// The time a query answers for `p`, the root when empty.
fn shown(f: &mut Fixture, p: &str) -> Option<Timestamp> {
    let at = if p.is_empty() { vec![] } else { path(p) };
    match f.overlay.query_path(&f.store, &f.owner, &at).unwrap() {
        OverlayQuery::Found(entry) => entry.modified,
        other => panic!("{p}: {other:?}"),
    }
}

/// The base's file content is resolved from the fixture's own source.
fn over(entries: Vec<OverlayEntry>, contents: &[&[u8]]) -> Fixture {
    let mut source = Source::default();
    for bytes in contents {
        source.0.insert(GrainId::of(bytes), bytes.to_vec());
    }
    Fixture::with_base(entries, source)
}

/// Each step reads the clock at its own second, so a file's or directory's
/// time names the step that moved it. Steps that change neither content nor
/// a name's place move nothing.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "each step's row builds on the names the steps before it left"
)]
fn each_change_moves_the_time_of_what_it_changed() {
    let mut f = over(
        vec![
            file("clean", b"c0"),
            nested("d", OverlayKind::Directory),
            nested("e", OverlayKind::Directory),
            nested("d/in", content(b"i0")),
        ],
        &[b"c0", b"i0"],
    );
    let clock = timed(&mut f, time(100, 0));
    let mut stage = 0;
    let moved = |f: &mut Fixture, second, step: &mut dyn FnMut(&mut Fixture)| {
        clock.set(second, 0);
        step(f);
        let entries: Vec<_> = f.overlay.namespace.entries.values().cloned().collect();
        entries
            .iter()
            .map(|entry| (names_of(&entry.path), entry.inode))
            .chain([(".".to_owned(), ROOT_INODE)])
            .filter(|(_, inode)| f.overlay.modified(*inode) == Some(time(second, 0)))
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    };
    let write = |f: &mut Fixture, id, bytes: &[u8]| {
        f.overlay
            .write(&mut f.store, &f.owner, id, 0, bytes)
            .unwrap();
    };
    let observed = [
        (
            "create",
            moved(&mut f, 101, &mut |f| stage = create(f, "f")),
        ),
        (
            "write",
            moved(&mut f, 102, &mut |f| write(f, stage, b"one")),
        ),
        (
            "same length",
            moved(&mut f, 103, &mut |f| write(f, stage, b"two")),
        ),
        (
            "empty write",
            moved(&mut f, 104, &mut |f| write(f, stage, b"")),
        ),
        (
            "truncate to the same size",
            moved(&mut f, 105, &mut |f| {
                f.overlay
                    .truncate(&mut f.store, &f.owner, stage, 3)
                    .unwrap();
            }),
        ),
        (
            "copy-up",
            moved(&mut f, 106, &mut |f| {
                f.overlay
                    .copy_up(&mut f.store, &f.owner, at("clean"), &mut f.source)
                    .unwrap();
            }),
        ),
        (
            "exec",
            moved(&mut f, 107, &mut |f| {
                ns(
                    f,
                    Record::SetattrExec {
                        at: at("f"),
                        exec: true,
                    },
                );
            }),
        ),
        (
            "mkdir",
            moved(&mut f, 108, &mut |f| {
                ns(
                    f,
                    Record::Create {
                        at: at("n"),
                        kind: CreateKind::Dir,
                    },
                );
            }),
        ),
        (
            "symlink",
            moved(&mut f, 109, &mut |f| {
                ns(
                    f,
                    Record::Create {
                        at: located("d/link"),
                        kind: CreateKind::Symlink {
                            target: SymlinkTarget::new(b"t".to_vec()).unwrap(),
                        },
                    },
                );
            }),
        ),
        (
            "rename out of the root",
            moved(&mut f, 110, &mut |f| {
                ns(
                    f,
                    Record::Move {
                        from: at("f"),
                        to: located("d/f"),
                    },
                );
            }),
        ),
        (
            "rename over a file",
            moved(&mut f, 111, &mut |f| {
                ns(
                    f,
                    Record::Replace {
                        from: located("d/f"),
                        to: at("clean"),
                    },
                );
            }),
        ),
        (
            "delete",
            moved(&mut f, 112, &mut |f| delete_file(f, "d/in")),
        ),
    ];
    let expected: [(&str, &[&str]); 12] = [
        ("create", &["f", "."]),
        ("write", &["f"]),
        ("same length", &["f"]),
        ("empty write", &[]),
        ("truncate to the same size", &["f"]),
        ("copy-up", &[]),
        ("exec", &[]),
        ("mkdir", &["n", "."]),
        ("symlink", &["d", "d/link"]),
        ("rename out of the root", &["d", "."]),
        ("rename over a file", &["d", "."]),
        ("delete", &["d"]),
    ];
    assert_eq!(
        observed,
        expected.map(|(step, paths)| (step, paths.iter().map(ToString::to_string).collect()))
    );
    assert_eq!(
        (
            shown(&mut f, "clean"),
            shown(&mut f, ""),
            shown(&mut f, "e")
        ),
        (Some(time(105, 0)), Some(time(111, 0)), None),
        "(the renamed file keeps its time, the root's, an untouched directory's)"
    );
}

fn names_of(path: &[Name]) -> String {
    path.iter()
        .map(|name| String::from_utf8_lossy(name.as_bytes()).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// A clock that stops, steps back or reads nonsense still gives each change a
/// later time than the one before, until no later time exists.
#[test]
fn a_later_change_never_gets_an_earlier_time() {
    for (case, start, reading, expected) in [
        ("ahead", time(100, 5), time(101, 0), time(101, 0)),
        ("still", time(100, 5), time(100, 5), time(100, 6)),
        ("back", time(100, 5), time(50, 0), time(100, 6)),
        ("carry", time(100, 999_999_999), time(50, 0), time(101, 0)),
        (
            "before the epoch",
            time(-1, 999_999_999),
            time(-9, 0),
            time(0, 0),
        ),
        (
            "invalid",
            time(100, 5),
            time(200, 1_500_000_000),
            time(100, 6),
        ),
        (
            "at the end",
            time(i64::MAX, 999_999_999),
            time(50, 0),
            time(i64::MAX, 999_999_999),
        ),
    ] {
        let mut f = Fixture::new();
        let clock = timed(&mut f, start);
        clock.set(reading.secs, reading.nanos);
        f.create();
        assert_eq!(shown(&mut f, "f"), Some(expected), "{case}");
    }
}

#[test]
fn a_mount_starts_at_the_earlier_of_the_signed_time_and_the_clock() {
    let signed = time(100, 5);
    for (case, reading, expected) in [
        ("clock ahead", time(200, 0), signed),
        ("clock behind", time(50, 0), time(50, 0)),
        ("invalid", time(50, 1_500_000_000), signed),
    ] {
        let clock = SetClock(Mutex::new(reading));
        assert_eq!(start_time(signed, &clock), expected, "{case}");
    }
}

/// The installed version's signed time counts only if it is later than every
/// time given and not ahead of the clock. A change after the install is later
/// than what the install gave.
#[test]
fn an_installed_version_gets_its_signed_time_only_in_order_and_not_from_the_future() {
    let listed = || ViewChange {
        paths: vec![PathChange {
            path: path("other"),
            old: None,
            new: Some(9),
        }],
        ..ViewChange::default()
    };
    for (case, signed, clock_at, expected) in [
        ("in order", time(110, 0), time(120, 0), time(110, 0)),
        ("at the clock", time(120, 0), time(120, 0), time(120, 0)),
        (
            "before the last change",
            time(103, 0),
            time(120, 0),
            time(120, 0),
        ),
        ("equal to it", time(106, 0), time(120, 0), time(120, 0)),
        ("from the future", time(130, 0), time(120, 0), time(120, 0)),
        ("clock back", time(110, 0), time(50, 0), time(106, 1)),
        (
            "invalid",
            time(110, 1_500_000_000),
            time(120, 0),
            time(120, 0),
        ),
    ] {
        let mut f = Fixture::new();
        let clock = timed(&mut f, time(100, 0));
        clock.set(106, 0);
        let id = f.create();
        clock.set(clock_at.secs, clock_at.nanos);
        let mut nothing = ViewChange::default();
        f.overlay.stamp_view_change(&mut nothing, signed);
        let mut change = listed();
        f.overlay.stamp_view_change(&mut change, signed);
        f.write(id, b"after");
        assert_eq!(
            (nothing.time, change.time),
            (None, Some(expected)),
            "{case}: (nothing listed, one path listed)"
        );
        assert!(
            shown(&mut f, "f") > Some(expected),
            "{case}: the next write"
        );
    }
    let mut f = Fixture::new();
    let mut change = listed();
    f.overlay.stamp_view_change(&mut change, time(1, 0));
    f.create();
    assert_eq!(
        (change.time, shown(&mut f, "f")),
        (None, None),
        "a store without a clock records nothing"
    );
}

/// The landing itself records a truncate to the present size for an open
/// file, which is no change of this mount.
#[test]
fn a_landing_moves_no_time_of_the_mounts_own_changes() {
    let mut f = over(vec![file("other", b"o0")], &[b"o0", b"o1"]);
    let clock = timed(&mut f, time(100, 0));
    clock.set(101, 0);
    let id = f.create();
    f.overlay
        .open_stage(&mut f.store, &f.owner, &path("f"))
        .unwrap();
    clock.set(102, 0);
    f.write(id, b"one");
    clock.set(103, 0);
    let proof = f.boundary_proof();
    let mut proof = f.landing(proof);
    for entry in &mut proof.entries {
        if entry.path == path("other") {
            entry.kind = content(b"o1");
        }
    }
    let change = f
        .overlay
        .replace_landed(&mut f.store, &f.owner, proof)
        .unwrap();
    let after = (
        shown(&mut f, "f"),
        shown(&mut f, ""),
        shown(&mut f, "other"),
    );
    clock.set(104, 0);
    f.write(id, b"two");
    assert_eq!(
        (
            change
                .paths
                .iter()
                .map(|change| names_of(&change.path))
                .collect::<Vec<_>>(),
            after,
            shown(&mut f, "f"),
        ),
        (
            vec!["other".to_owned()],
            (Some(time(102, 0)), Some(time(101, 0)), None),
            Some(time(104, 0)),
        ),
        "(foreign paths, times after the landing, the next write)"
    );
}

/// What another writer replaced takes its time out with the change, for the
/// handles still open on it; the file that came for it has none here.
#[test]
fn a_replaced_file_takes_its_time_out_of_the_overlay() {
    let mut f = Fixture::new();
    let clock = timed(&mut f, time(100, 0));
    clock.set(101, 0);
    let id = f.create();
    f.write(id, b"mine");
    let proof = f.boundary_proof();
    let proof = f.landing(proof);
    f.overlay
        .replace_landed(&mut f.store, &f.owner, proof)
        .unwrap();
    let inode = f.overlay.namespace.entries.get(&path("f")).unwrap().inode;
    let mine = shown(&mut f, "f");
    f.source.0.insert(GrainId::of(b"hers"), b"hers".to_vec());
    let change = f
        .overlay
        .replace_adopted(
            &mut f.store,
            &f.owner,
            grain(9),
            3,
            vec![file("f", b"hers")],
        )
        .unwrap();
    assert_eq!(
        (
            mine.is_some(),
            change.modified,
            shown(&mut f, "f"),
            shown(&mut f, "")
        ),
        (
            true,
            BTreeMap::from([(inode, mine.unwrap())]),
            None,
            Some(time(101, 0))
        ),
        "(edited here, times the change carries, the new file's, the root's)"
    );
}

/// Names that come and go leave no times behind after a landing. A deleted
/// file that is still open keeps its own.
#[test]
fn a_landing_forgets_the_times_of_files_that_are_gone() {
    let mut f = Fixture::new();
    timed(&mut f, time(100, 0));
    for index in 0..50 {
        create(&mut f, &format!("gone-{index}"));
        delete_file(&mut f, &format!("gone-{index}"));
    }
    create(&mut f, "kept");
    let held = create(&mut f, "held");
    f.overlay
        .open_stage(&mut f.store, &f.owner, &path("held"))
        .unwrap();
    let held_inode = f.overlay.accessible_stage(held).unwrap().inode;
    let kept_inode = f
        .overlay
        .namespace
        .entries
        .get(&path("kept"))
        .unwrap()
        .inode;
    let before = f.overlay.times.modified.len();
    let proof = f.boundary_proof();
    let proof = f.landing(proof);
    delete_file(&mut f, "held");
    f.overlay
        .replace_landed(&mut f.store, &f.owner, proof)
        .unwrap();
    assert_eq!(
        (
            before,
            f.overlay.times.modified.keys().copied().collect::<Vec<_>>()
        ),
        (53, vec![ROOT_INODE, kept_inode, held_inode]),
        "(times before the landing, inodes with one after it)"
    );
}

/// A change the journal refused has no time.
#[test]
fn a_refused_change_gets_no_time() {
    let mut f = Fixture::new();
    let clock = timed(&mut f, time(100, 0));
    clock.set(101, 0);
    f.create();
    clock.set(102, 0);
    {
        let mut model = f.io.0.lock().unwrap();
        model.fail = Some("entries");
        model.fail_path = Some(f.overlay.area.clone());
    }
    let result = f.overlay.namespace_record(
        &mut f.store,
        &f.owner,
        Record::Move {
            from: at("f"),
            to: at("g"),
        },
    );
    assert!(result.is_err(), "premise: the append is refused");
    assert_eq!(shown(&mut f, ""), Some(time(101, 0)));
}
