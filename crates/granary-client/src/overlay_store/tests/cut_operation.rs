// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A journal that ends inside one write or truncate: its own record is there
//! and the record of a part it kept is not. The next start must not fill that
//! part from older content. The file returns to its checkpoint, after the one
//! owed commit is settled if its capture holds earlier payload of the file.

use super::grouped_append::Operation;
use super::residual::{
    create_at, hold, inventory_from_source, land, ns, publish, residual_inventory_source, unlink,
    write_model,
};
use super::*;
use crate::overlay_test_support::{bind, file_create_record, write};
use granary_core::manifest::{FileGrains, GrainRef, node::file_payload};

pub(super) const MARK: &str = "overlay refused: cut operation beside unmatched mark";
const OWED: &str = "overlay refused: cut operation across owed commit";

/// One action in a stopped-store recovery fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Write(u64, &'static [u8]),
    Truncate(u64),
    Sync,
    /// A sync whose capture comes before this write.
    SyncBefore(u64, &'static [u8]),
    /// A whole-tree boundary, open until it is settled.
    Commit,
}

/// Store `bytes` as a file payload that a repair after a landing can read.
pub(super) fn local_content(f: &mut Fixture, bytes: &[u8]) -> GrainId {
    let grain = super::incremental::inline_grain(bytes);
    let payload = encode_inline_payload(bytes, grain.as_ref());
    let content = GrainId::of(&payload);
    put_inline_payload(&f.store, bytes, grain.as_ref(), content, &payload);
    f.source.0.insert(content, bytes.to_vec());
    content
}

/// Encodes a fixture file's payload from its one grain, if present.
fn encode_inline_payload(bytes: &[u8], grain: Option<&GrainRef>) -> Vec<u8> {
    file_payload(
        bytes.len() as u64,
        &FileGrains::Inline(grain.into_iter().copied().collect()),
    )
    .unwrap()
}

/// Writes the encoded payload and its data grain to the fixture's store.
fn put_inline_payload(
    store: &Store,
    bytes: &[u8],
    grain: Option<&GrainRef>,
    content: GrainId,
    payload: &[u8],
) {
    if let Some(grain) = grain {
        store.put(&grain.id, bytes).unwrap();
    }
    store.put(&content, payload).unwrap();
}

/// Returns the payload bytes of stage `id`, stripping the staging header.
pub(super) fn staged(f: &Fixture, id: u64) -> Vec<u8> {
    f.io.bytes(&f.overlay.stage_path(id))[codec::STAGING_HEADER_LEN..].to_vec()
}

/// A staged file and the state needed to script its writes, syncs and commits.
pub(super) struct Script {
    pub f: Fixture,
    pub id: u64,
    generation: u64,
    commits: Vec<LandedProof>,
}

impl Script {
    /// A new file `f`, or a published one that holds `base`.
    pub(super) fn new(base: Option<&[u8]>) -> Self {
        let Some(bytes) = base else {
            let mut f = Fixture::new();
            let id = f.create();
            return Self::of(f, id);
        };
        let grain = super::incremental::inline_grain(bytes);
        let payload = encode_inline_payload(bytes, grain.as_ref());
        let content = GrainId::of(&payload);
        let mut source = Source::default();
        source.0.insert(content, bytes.to_vec());
        let entry = super::incremental::file("f", (content, bytes.len() as u64), false);
        let mut f = Fixture::with_base(vec![entry], source);
        put_inline_payload(&f.store, bytes, grain.as_ref(), content, &payload);
        let id = f
            .overlay
            .copy_up(&mut f.store, &f.owner, at("f"), &mut f.source)
            .unwrap();
        Self::of(f, id)
    }

    fn of(f: Fixture, id: u64) -> Self {
        Self {
            f,
            id,
            generation: 0,
            commits: Vec::new(),
        }
    }

    /// Applies the steps in order.
    pub(super) fn run(&mut self, steps: &[Step]) {
        for step in steps {
            self.step(*step);
        }
    }

    /// Runs `step`, also updating `generation` on syncs, local content, and `commits` on commits.
    pub(super) fn step(&mut self, step: Step) {
        let (f, id) = (&mut self.f, self.id);
        match step {
            Step::Write(offset, bytes) => Operation::Write(offset, bytes).run(f, id).unwrap(),
            Step::Truncate(size) => Operation::Truncate(size).run(f, id).unwrap(),
            Step::Sync => {
                self.generation += 1;
                let bytes = staged(f, id);
                let content = local_content(f, &bytes);
                f.sync_with_content(id, self.generation, |_, _| content);
            }
            Step::SyncBefore(offset, bytes) => {
                self.generation += 1;
                let content = local_content(f, &staged(f, id));
                let capture = f.capture_before_write(id, offset, bytes);
                f.record_synced(&capture, self.generation, content).unwrap();
            }
            Step::Commit => {
                let mut proof = if self.commits.is_empty() {
                    f.boundary_proof()
                } else {
                    let boundary = commit::boundary(f, 8);
                    LandedProof {
                        boundary_seq: boundary,
                        landed_seq: 3,
                        ..self.commits[0].clone()
                    }
                };
                for entry in &mut proof.entries {
                    let bytes = match entry.kind {
                        OverlayKind::File { content: Some(id) } => f.source.0[&id].clone(),
                        _ => panic!("premise: {entry:?}"),
                    };
                    entry.kind = OverlayKind::File {
                        content: Some(local_content(f, &bytes)),
                    };
                }
                proof.captured_entries.clone_from(&proof.entries);
                self.commits.push(proof);
            }
        }
    }

    /// Reads the fixture's current journal bytes.
    pub(super) fn journal(&self) -> Vec<u8> {
        self.f.io.bytes(&self.f.overlay.journal_path())
    }

    /// Run `last` and keep `count` of its records, and half of the next one if
    /// `torn`. The staged file keeps all of `last`, as after a kill.
    fn cut(&mut self, last: Step, count: usize, torn: bool) {
        let before = frame_ends(&self.journal()).len();
        self.step(last);
        let ends = frame_ends(&self.journal());
        assert!(before + count < ends.len(), "premise: {last:?}");
        let [end, next] = [ends[before + count - 1], ends[before + count]];
        self.keep_journal(if torn { end + (next - end) / 2 } else { end });
    }

    /// Truncates the simulated journal file in `self.f.io` to `length` bytes in place.
    fn keep_journal(&self, length: usize) {
        self.f
            .io
            .mutate(&self.f.overlay.journal_path(), |b| b.truncate(length));
    }

    /// The file as a reader gets it, checked against its staged bytes.
    pub(super) fn read(&mut self) -> Vec<u8> {
        let entry = self.f.overlay.entries(&mut self.f.store, &self.f.owner);
        let entry = entry
            .unwrap()
            .iter()
            .find(|e| e.stage_id == Some(self.id) || e.path == [name("f")])
            .cloned();
        let entry = entry.unwrap();
        if entry.stage_id.is_none() {
            let OverlayKind::File { content: Some(id) } = entry.kind else {
                panic!("premise: {entry:?}");
            };
            return self.f.source.0[&id].clone();
        }
        let read = super::grouped_append::read(&mut self.f, self.id);
        assert_eq!(read.len() as u64, entry.size);
        read
    }

    /// Moves path `"f"` to `to` by recording `Record::Move` via `ns`.
    fn rename(&mut self, to: &str) {
        let (from, to) = (at("f"), at(to));
        ns(&mut self.f, Record::Move { from, to });
    }

    /// Records `self.commits[commit]` as landed together with its
    /// `LandedRefresh` intent.
    pub(super) fn landed(&mut self, commit: usize) {
        self.generation += 1;
        let (f, proof) = (&mut self.f, &self.commits[commit]);
        f.overlay
            .record_landed(&mut f.store, &f.owner, proof)
            .unwrap();
        f.overlay
            .record_intent_registered(
                &mut f.store,
                &f.owner,
                self.generation,
                proof.landed_root,
                codec::IntentCause::LandedRefresh,
            )
            .unwrap();
    }

    /// Replaces the journal base with the landed proof of `self.commits[0]`.
    fn replace(&mut self) -> Result<ViewChange, OverlayError> {
        let f = &mut self.f;
        f.overlay
            .replace_landed(&mut f.store, &f.owner, self.commits[0].clone())
    }

    /// Start twice; neither start changes a journal or staged byte.
    pub(super) fn starts_unchanged(&mut self) -> [Result<OverlayReadiness, String>; 2] {
        let before = self.f.journal_and_stages();
        [(); 2].map(|()| {
            let start = self.f.reopen().map(|()| self.f.overlay.readiness());
            assert_eq!(self.f.journal_and_stages(), before, "{start:?}");
            start.map_err(|error| error.to_string())
        })
    }
}

/// The end of the journal header and of each record's frame.
pub(super) fn frame_ends(journal: &[u8]) -> Vec<usize> {
    let mut ends = vec![codec::JOURNAL_HEADER_LEN];
    for frame in super::grouped_append::appended(&journal[..codec::JOURNAL_HEADER_LEN], journal) {
        ends.push(ends.last().unwrap() + frame);
    }
    ends
}

/// Expected pair for `Script::starts_unchanged` when both starts wait on
/// recovery.
fn waiting() -> [Result<OverlayReadiness, String>; 2] {
    [(); 2].map(|()| Ok(OverlayReadiness::PendingRecovery))
}

/// Expected pair for `Script::starts_unchanged` when both starts refuse with
/// `reason`.
pub(super) fn refused(reason: &str) -> [Result<OverlayReadiness, String>; 2] {
    [(); 2].map(|()| Err(reason.to_owned()))
}

/// Published content, steps, the cut operation and its kept records, then the
/// checkpoint and the discarded bytes.
type Cut = (
    Option<&'static [u8]>,
    &'static [Step],
    Step,
    usize,
    &'static [u8],
    u64,
);

const CUTS: [Cut; 9] = [
    (
        None,
        &[
            Step::Write(0, b"y-data-1"),
            Step::Sync,
            Step::Write(1, b"ABCDEF"),
        ],
        Step::Write(3, b"zz"),
        1,
        b"y-data-1",
        8,
    ),
    (
        None,
        &[
            Step::Write(0, b"y-data-1"),
            Step::Sync,
            Step::Write(1, b"ABCDEF"),
        ],
        Step::Write(3, b"zz"),
        2,
        b"y-data-1",
        8,
    ),
    (
        None,
        &[Step::Write(0, b"yABCDEF1"), Step::Sync],
        Step::Write(3, b"zz"),
        1,
        b"yABCDEF1",
        8,
    ),
    (
        None,
        &[Step::Write(0, b"yABCDEF1"), Step::Sync],
        Step::Write(3, b"zz"),
        2,
        b"yABCDEF1",
        8,
    ),
    (
        None,
        &[Step::Write(0, b"y-data-1"), Step::Sync],
        Step::Truncate(3),
        1,
        b"y-data-1",
        3,
    ),
    (
        None,
        &[Step::Write(0, b"abcdef")],
        Step::Write(2, b"zz"),
        1,
        b"",
        6,
    ),
    (
        Some(b"y-data-1"),
        &[Step::Write(1, b"ABCDEF")],
        Step::Write(3, b"zz"),
        1,
        b"y-data-1",
        6,
    ),
    (
        Some(b"y-data-1"),
        &[Step::Write(1, b"ABCDEF")],
        Step::Truncate(3),
        1,
        b"y-data-1",
        2,
    ),
    (
        None,
        &[Step::Write(0, b"ABCD"), Step::SyncBefore(0, b"WXYZ")],
        Step::Write(1, b"zz"),
        1,
        b"ABCD",
        4,
    ),
];

/// Without a commit the start rolls back at once and reports it, and a second
/// start finds the same content.
#[test]
fn a_cut_operation_returns_its_file_to_the_checkpoint() {
    for (base, steps, last, count, content, discarded) in CUTS {
        for torn in [false, true] {
            let mut s = Script::new(base);
            s.run(steps);
            s.cut(last, count, torn);
            let row = format!("{steps:?} {last:?} {count} torn={torn}");
            for start in 1..=2 {
                let events = LogBytes::default();
                let guard = events.guard();
                s.f.reopen().unwrap();
                drop(guard);
                let summary = s.f.overlay.summary();
                assert_eq!(
                    (
                        s.read().as_slice(),
                        rollback_count(&s.journal()),
                        summary.rolled_back_stages,
                        summary.rolled_back_bytes,
                        events.lines_of("overlay.stage_rolled_back").len(),
                    ),
                    (content, 1, 1, discarded, 1),
                    "{row}, start {start}"
                );
            }
            s.step(Step::Write(0, b"new"));
            s.f.reopen().unwrap();
            assert_eq!(&s.read()[..3], b"new", "{row}");
        }
    }
}

/// Later records of an older version: the next missing part keeps the gap
/// open, any other write closes it and the journal opens as it is.
#[test]
fn only_the_next_missing_part_continues_a_cut_operation() {
    for (offset, bytes, read) in [
        (1, b"QQ", &b"y-data-1"[..]),
        (5, b"QQ", &b"y-dzzQQ1"[..]),
        (3, b"QQ", &b"y-dQQa-1"[..]),
    ] {
        let mut s = Script::new(None);
        s.run(&[
            Step::Write(0, b"y-data-1"),
            Step::Sync,
            Step::Write(1, b"ABCDEF"),
        ]);
        s.cut(Step::Write(3, b"zz"), 1, false);
        // The older version opened the journal, filled the gaps and wrote on.
        let journal = s.journal();
        let scan = codec::scan_journal(&journal).unwrap();
        let record = write(s.id, offset, bytes);
        let frame = codec::encode_record(&scan.header, scan.state.next_seq(), &record).unwrap();
        s.f.io
            .mutate(&s.f.overlay.journal_path(), |b| b.extend_from_slice(&frame));
        s.f.io.mutate(&s.f.overlay.stage_path(s.id), |body| {
            let at = codec::STAGING_HEADER_LEN;
            body[at..].copy_from_slice(b"y-dzza-1");
            body[at + usize::try_from(offset).unwrap()..][..2].copy_from_slice(bytes);
        });
        s.f.reopen().unwrap();
        assert_eq!(
            (s.read().as_slice(), rollback_count(&s.journal())),
            (read, usize::from(offset == 1)),
            "write at {offset}"
        );
    }
}

/// How the owed commit ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    /// It landed before the last operation.
    Before,
    /// It landed after the start that waits for it.
    After,
    Rejected,
}

/// Published content, steps and the cut operation, then the content if the
/// commit landed and if it was rejected, and the bytes discarded either way.
type Wait = (
    Option<&'static [u8]>,
    &'static [Step],
    Step,
    &'static [u8],
    &'static [u8],
    u64,
);

const WAITS: [Wait; 6] = [
    (
        Some(b"ABCD"),
        &[Step::Write(0, b"XY"), Step::Commit],
        Step::Write(0, b"Z"),
        b"XYCD",
        b"ABCD",
        2,
    ),
    (
        Some(b"abcdefgh"),
        &[
            Step::Write(4, b"EFGH"),
            Step::Commit,
            Step::Write(0, b"Xbcd"),
        ],
        Step::Write(1, b"zzzzz"),
        b"abcdEFGH",
        b"abcdefgh",
        8,
    ),
    (
        None,
        &[
            Step::Write(0, b"XYCD"),
            Step::Sync,
            Step::Write(2, b"PQ"),
            Step::Commit,
            Step::Write(0, b"1234"),
        ],
        Step::Write(1, b"zz"),
        b"XYPQ",
        b"XYCD",
        4,
    ),
    // A truncate alone is payload.
    (
        Some(b"ABCDEFGH"),
        &[Step::Truncate(4), Step::Commit, Step::Write(0, b"123456")],
        Step::Write(1, b"zz"),
        b"ABCD",
        b"ABCDEFGH",
        6,
    ),
    // The cut truncate leaves the landed size and no extent.
    (
        None,
        &[
            Step::Write(0, b"XYCD"),
            Step::Commit,
            Step::Write(0, b"12345678"),
        ],
        Step::Truncate(4),
        b"XYCD",
        b"",
        4,
    ),
    (
        Some(b"ABCD"),
        &[
            Step::Write(0, b"XY"),
            Step::Commit,
            Step::Write(0, b"12345678"),
        ],
        Step::Truncate(4),
        b"XYCD",
        b"ABCD",
        4,
    ),
];

/// With earlier payload in the one owed commit, the start waits and changes
/// nothing. The replacement then returns the file to its new checkpoint.
#[test]
fn a_cut_operation_waits_for_the_owed_commit() {
    for (base, steps, last, landed, rejected, discarded) in WAITS {
        for settled in [Settled::Before, Settled::After, Settled::Rejected] {
            let mut s = Script::new(base);
            for step in steps {
                s.step(*step);
                if *step == Step::Commit && settled == Settled::Before {
                    s.landed(0);
                }
            }
            s.cut(last, 1, false);
            let row = format!("{steps:?} {last:?} {settled:?}");
            assert_eq!(s.starts_unchanged(), waiting(), "{row}");
            let events = LogBytes::default();
            let guard = events.guard();
            if settled == Settled::Rejected {
                let (f, boundary) = (&mut s.f, s.commits[0].boundary_seq);
                f.overlay
                    .replace_rejected(&mut f.store, &f.owner, boundary, [7; 16])
                    .unwrap();
            } else {
                if settled == Settled::After {
                    s.landed(0);
                    assert_eq!(s.starts_unchanged(), waiting(), "{row}: landed");
                }
                s.replace().unwrap();
            }
            drop(guard);
            let content = if settled == Settled::Rejected {
                rejected
            } else {
                landed
            };
            let summary = s.f.overlay.summary();
            assert_eq!(
                (
                    s.read().as_slice(),
                    summary.rolled_back_stages,
                    summary.rolled_back_bytes,
                    events.lines_of("overlay.stage_rolled_back").len(),
                ),
                (content, 1, discarded, 1),
                "{row}"
            );
            s.f.reopen().unwrap();
            let summary = s.f.overlay.summary();
            assert_eq!(
                (
                    s.read().as_slice(),
                    summary.rolled_back_stages,
                    summary.rolled_back_bytes,
                ),
                (content, 1, discarded),
                "{row}: next start"
            );
        }
    }
}

/// A commit that holds no payload of the file does not delay its rollback.
#[test]
fn a_cut_operation_after_an_unrelated_boundary_does_not_wait() {
    let mut s = Script::new(Some(b"ABCDEF"));
    s.run(&[Step::Commit, Step::Write(0, b"123456")]);
    s.landed(0);
    s.cut(Step::Write(1, b"zz"), 1, false);
    s.f.reopen().unwrap();
    assert_eq!(
        (s.f.overlay.readiness(), rollback_count(&s.journal())),
        (OverlayReadiness::PendingRecovery, 1)
    );
    s.replace().unwrap();
    assert_eq!(s.read(), b"ABCDEF");
}

/// While it waits, the start leaves a staged file alone whose newest bytes a
/// power loss took, for a whole-tree commit and for a projected one that
/// selects the file and has no receipt of it yet. The selection names the staged
/// file, so a later rename of it changes nothing.
#[test]
fn a_waiting_file_keeps_its_staged_bytes_until_the_replacement() {
    for (projected, moved) in [(false, false), (true, false), (true, true)] {
        let mut s = Script::new(Some(b"ABCD"));
        s.step(Step::Write(0, b"XY"));
        if projected {
            let content = local_content(&mut s.f, b"XYCD");
            let through_seq = s.f.overlay.journal_cursor().unwrap();
            let boundary = commit::projected(
                &mut s.f,
                through_seq,
                Some(codec::ProjectedSelection {
                    stage_id: s.id,
                    content,
                    size: 4,
                }),
            );
            s.commits = vec![land(&mut s.f, boundary)];
        } else {
            s.step(Step::Commit);
            s.landed(0);
        }
        if moved {
            s.rename("h");
        }
        s.step(Step::Write(0, b"123456"));
        s.cut(Step::Write(4, b"Z"), 1, false);
        s.f.io.mutate(&s.f.overlay.stage_path(s.id), |body| {
            body.truncate(codec::STAGING_HEADER_LEN);
            body.extend_from_slice(b"XYCD");
        });
        let row = format!("projected={projected} moved={moved}");
        assert_eq!(s.starts_unchanged(), waiting(), "{row}");
        s.replace().unwrap();
        for _ in 0..2 {
            if moved {
                let entries = s.f.overlay.entries(&mut s.f.store, &s.f.owner).unwrap();
                assert!(entries.iter().any(|e| e.path == [name("h")]), "{row}");
                assert!(!entries.iter().any(|e| e.path == [name("f")]), "{row}");
            }
            assert_eq!(s.read(), b"XYCD", "{row}");
            s.f.reopen().unwrap();
        }
    }
}

/// An fsync after the owed commit decides the checkpoint however the commit
/// ends, so the start rolls back at once. A conflict then finds those bytes.
/// That such a receipt is newer than the commit is held by
/// `a_commit_boundary_comes_after_the_receipt_of_an_admitted_fsync`.
#[test]
fn an_fsync_after_the_owed_commit_decides_the_checkpoint() {
    for commits in [1, 2] {
        for body in [&b"5zz8"[..], b"1zz4", b"56"] {
            let mut s = Script::new(Some(b"ABCD"));
            s.run(&[Step::Write(0, b"XY"), Step::Commit]);
            if commits == 2 {
                s.run(&[Step::Write(2, b"PQ"), Step::Commit]);
            }
            s.run(&[Step::Write(0, b"1234"), Step::Sync, Step::Write(0, b"5678")]);
            let landing = s.commits[0].clone();
            s.commits[0].entries[0].kind = OverlayKind::File {
                content: Some(local_content(&mut s.f, b"REM!")),
            };
            s.landed(0);
            s.cut(Step::Write(1, b"zz"), 1, false);
            s.f.io.mutate(&s.f.overlay.stage_path(s.id), |staged| {
                staged.truncate(codec::STAGING_HEADER_LEN);
                staged.extend_from_slice(body);
            });
            s.f.reopen().unwrap();
            assert_eq!(
                (
                    s.f.overlay.readiness(),
                    s.f.overlay.summary().rolled_back_stages
                ),
                (OverlayReadiness::PendingRecovery, 1),
                "{commits} commits, {body:?}"
            );
            assert!(matches!(s.replace(), Err(OverlayError::Conflict)));
            assert_eq!(
                (
                    staged(&s.f, s.id),
                    s.f.overlay
                        .recovery_stages()
                        .unwrap()
                        .iter()
                        .map(|row| (row.id, row.size, row.cut))
                        .collect::<Vec<_>>(),
                ),
                (b"1234".to_vec(), vec![(s.id, 4, None)]),
                "{commits} commits, {body:?}"
            );
            // The same landing without the other change installs.
            s.commits[0] = landing;
            s.replace().unwrap();
            assert_eq!(
                staged(&s.f, s.id),
                b"1234",
                "{commits} commits, {body:?}, installed"
            );
        }
    }
}

/// A projected commit of another file holds no payload of this one, also if
/// there are two of them or the staged file is lost.
#[test]
fn a_projected_commit_of_another_file_does_not_delay_a_rollback() {
    for (projected, lost) in [(1, false), (1, true), (2, false)] {
        let mut s = Script::new(Some(b"ABCD"));
        s.step(Step::Write(0, b"XY"));
        for (leaf, generation) in [("x", 1), ("y", 2)].into_iter().take(projected) {
            let other = create_at(&mut s.f, at(leaf), b"data");
            let boundary = publish(&mut s.f, Some(other), generation);
            if projected == 1 {
                s.commits = vec![land(&mut s.f, boundary)];
            }
        }
        s.cut(Step::Truncate(1), 1, false);
        if lost {
            let path = s.f.overlay.stage_path(s.id);
            s.f.io.remove(&path).unwrap();
        }
        s.f.reopen()
            .unwrap_or_else(|e| panic!("{projected} {lost}: {e}"));
        assert_eq!(
            (
                s.f.overlay.readiness(),
                staged(&s.f, s.id),
                s.f.overlay.summary().rolled_back_stages
            ),
            (OverlayReadiness::PendingRecovery, b"ABCD".to_vec(), 1),
            "{projected} {lost}"
        );
        if projected == 1 {
            s.replace().unwrap();
            for _ in 0..2 {
                assert_eq!(s.read(), b"ABCD", "{lost}");
                s.f.reopen().unwrap();
            }
        }
    }
}

/// A landing that conflicts leaves a waiting file unsettled. Its staged bytes
/// were not checked, so no list of local versions may offer them. The landing
/// replaced the captured content, so there is no published path to offer.
#[test]
fn a_conflict_offers_no_unchecked_bytes_of_a_waiting_file() {
    for (later, last, body, discarded, renamed) in [
        // `zz` and the kept `X`.
        (None, Step::Write(1, b"zz"), &b"XzzD"[..], 3, false),
        // `Z` and the kept `1234` and `6`.
        (
            Some(Step::Write(0, b"123456")),
            Step::Write(4, b"Z"),
            b"XYCD",
            6,
            true,
        ),
        // `Z` and the kept `1` and `34`, but not the published `XY`.
        (
            Some(Step::Write(2, b"1234")),
            Step::Write(3, b"Z"),
            b"XY1Z34",
            4,
            false,
        ),
        // The kept `X`. The shrink reached staging and removed the captured `Y`.
        (None, Step::Truncate(1), b"X", 1, false),
    ] {
        let mut s = Script::new(Some(b"ABCD"));
        s.run(&[Step::Write(0, b"XY"), Step::Commit]);
        if renamed {
            s.rename("h");
        }
        s.run(later.as_slice());
        s.commits[0].entries[0].kind = OverlayKind::File {
            content: Some(local_content(&mut s.f, b"REM!")),
        };
        s.cut(last, 1, false);
        s.f.io.mutate(&s.f.overlay.stage_path(s.id), |staged| {
            staged.truncate(codec::STAGING_HEADER_LEN);
            staged.extend_from_slice(body);
        });
        assert_eq!(s.starts_unchanged(), waiting(), "{last:?}");
        assert!(s.f.overlay.recovery_stages().is_none(), "{last:?}");
        s.landed(0);
        let before = s.f.journal_and_stages();
        assert!(matches!(s.replace(), Err(OverlayError::Conflict)));
        assert_eq!(s.f.journal_and_stages(), before, "{last:?}");
        let proof = s.commits[0].clone();
        let source = residual_inventory_source(&mut s.f, proof, [7; 16]);
        assert_eq!(
            (
                s.f.overlay
                    .recovery_stages()
                    .unwrap()
                    .into_iter()
                    .map(|row| (
                        row.path,
                        row.id,
                        row.cut
                            .map(|c| (c.discarded_bytes, c.landed_seq, c.landed_root))
                    ))
                    .collect::<Vec<_>>(),
                inventory_from_source(&mut s.f, &source).map(|found| found.collisions),
            ),
            (
                vec![(
                    None,
                    s.id,
                    Some((discarded, s.commits[0].landed_seq, s.commits[0].landed_root))
                )],
                Err("intent refused: RecoveryResidualUnrepresentable".to_owned())
            ),
            "{last:?}"
        );
    }
}

/// A file that replaced the projected one after the commit is not in it. Its
/// acknowledged content is nowhere else, so it is restored and offered at once.
#[test]
fn a_synced_file_moved_over_a_projected_one_keeps_its_synced_content() {
    for conflict in [false, true] {
        let mut s = Script::new(Some(b"ABCD"));
        s.run(&[Step::Write(0, b"XY"), Step::Sync]);
        let other = create_at(&mut s.f, at("a"), b"2211");
        let boundary = publish(&mut s.f, Some(other), 2);
        let mut proof = land(&mut s.f, boundary);
        if conflict {
            let entry = proof.entries.iter_mut().find(|e| e.path == [name("a")]);
            entry.unwrap().kind = OverlayKind::File {
                content: Some(local_content(&mut s.f, b"REM!")),
            };
        }
        s.commits = vec![proof];
        let record = Record::Replace {
            from: at("f"),
            to: at("a"),
        };
        ns(&mut s.f, record);
        s.step(Step::Write(0, b"123456"));
        s.cut(Step::Write(1, b"zz"), 1, false);
        s.f.reopen().unwrap();
        let rows = s.f.overlay.recovery_stages().unwrap();
        let row = rows.iter().find(|row| row.id == s.id).unwrap();
        assert_eq!(
            (
                s.f.overlay.readiness(),
                staged(&s.f, s.id),
                row.path.clone(),
                row.size,
                row.cut,
            ),
            (
                OverlayReadiness::PendingRecovery,
                b"XYCD".to_vec(),
                Some(vec![name("a")]),
                4,
                None
            ),
            "conflict={conflict}"
        );
        if conflict {
            assert!(matches!(s.replace(), Err(OverlayError::Conflict)));
            assert_eq!(staged(&s.f, s.id), b"XYCD");
        } else {
            s.replace().unwrap();
            for _ in 0..2 {
                assert_eq!(s.read(), b"XYCD");
                s.f.reopen().unwrap();
            }
        }
    }
}

/// A cut file detached before the cursor is restored and can be offered as a
/// whole stage while the commit is still pending.
#[test]
fn a_cut_file_detached_before_the_cursor_is_offered_at_once() {
    for (replaced, synced, checkpoint) in [(false, true, b"XYCD"), (true, false, b"ABCD")] {
        let mut s = Script::new(Some(b"ABCD"));
        create_at(&mut s.f, at("g"), b"other");
        hold(&mut s.f, &[name("f")]);
        s.step(Step::Write(0, b"XY"));
        if synced {
            s.step(Step::Sync);
        }
        if replaced {
            ns(
                &mut s.f,
                Record::Replace {
                    from: at("g"),
                    to: at("f"),
                },
            );
        } else {
            unlink(&mut s.f, "f", s.id);
        }
        // Exercise an admitted journal shape directly. A live capture refuses
        // while a detached stage still has a handle.
        let through_seq = s.f.overlay.journal_cursor().unwrap();
        rollback::boundary(&mut s.f, false, through_seq);
        s.cut(Step::Write(1, b"Z"), 1, false);
        s.f.reopen().unwrap();
        let rows = s.f.overlay.recovery_stages().unwrap();
        let row = rows.iter().find(|row| row.id == s.id).unwrap();
        assert_eq!(s.f.overlay.readiness(), OverlayReadiness::PendingRecovery);
        assert_eq!(s.f.overlay.summary().rolled_back_stages, 1);
        assert_eq!((row.path.as_deref(), row.size, row.cut), (None, 4, None));
        assert_eq!(staged(&s.f, s.id), checkpoint);
    }
}

/// A delete between the cursor and the boundary record leaves the file in the
/// capture of either kind of commit.
#[test]
fn a_cut_file_deleted_after_the_cursor_still_waits() {
    for projected in [false, true] {
        let mut s = Script::new(Some(b"ABCD"));
        hold(&mut s.f, &[name("f")]);
        s.step(Step::Write(0, b"XY"));
        let f = &mut s.f;
        let capture = f.overlay.capture_boundary(&mut f.store, &f.owner).unwrap();
        unlink(f, "f", s.id);
        if projected {
            let content = local_content(f, b"XYCD");
            f.overlay
                .record_projected_boundary(
                    &mut f.store,
                    &f.owner,
                    capture,
                    grain(9),
                    [9; 16],
                    Some(codec::ProjectedSelection {
                        stage_id: s.id,
                        content,
                        size: 4,
                    }),
                )
                .unwrap();
        } else {
            f.overlay
                .record_boundary(&mut f.store, &f.owner, capture, grain(9), [9; 16])
                .unwrap();
        }
        s.cut(Step::Truncate(1), 1, false);
        assert_eq!(s.starts_unchanged(), waiting(), "projected={projected}");
        assert!(s.f.overlay.recovery_stages().is_none());
    }
}

/// Unlinking or replacing an open file after the commit leaves a stage without
/// a name. A cut write to it does not block the settlement.
#[test]
fn a_cut_write_to_an_unlinked_open_file_does_not_block_the_settlement() {
    for replaced in [false, true] {
        for reject in [false, true] {
            let mut s = Script::new(Some(b"ABCD"));
            let row = format!("replaced={replaced} reject={reject}");
            if replaced {
                create_at(&mut s.f, at("g"), b"g");
            }
            hold(&mut s.f, &[name("f")]);
            s.run(&[Step::Write(0, b"XY"), Step::Commit]);
            if replaced {
                let record = Record::Replace {
                    from: at("g"),
                    to: at("f"),
                };
                ns(&mut s.f, record);
            } else {
                unlink(&mut s.f, "f", s.id);
            }
            s.step(Step::Write(0, b"1234"));
            s.cut(Step::Write(1, b"zz"), 1, false);
            assert_eq!(s.starts_unchanged(), waiting(), "{row}");
            if reject {
                let (f, boundary) = (&mut s.f, s.commits[0].boundary_seq);
                f.overlay
                    .replace_rejected(&mut f.store, &f.owner, boundary, [7; 16])
                    .unwrap_or_else(|e| panic!("{row}: {e}"));
            } else {
                s.landed(0);
                s.replace().unwrap_or_else(|e| panic!("{row}: {e}"));
            }
            s.f.reopen().unwrap_or_else(|e| panic!("{row}: {e}"));
            assert_eq!(s.f.overlay.readiness(), OverlayReadiness::Ready, "{row}");
        }
    }
}

/// A rollback replaces all payload before it, so a commit after it holds none
/// that a cut write could lose, and the file is not held up. A receipt before
/// the commit does not show which write it covers up to, so that file waits.
#[test]
fn a_rollback_before_the_owed_commit_decides_the_checkpoint_and_a_receipt_does_not() {
    for (rolled_back, rollbacks) in [(true, 1), (false, 0)] {
        let mut s = Script::new(Some(b"ABCD"));
        s.step(Step::Write(0, b"XY"));
        if rolled_back {
            s.f.io.mutate(&s.f.overlay.stage_path(s.id), |b| {
                b.truncate(codec::STAGING_HEADER_LEN);
            });
            s.f.reopen().unwrap();
        } else {
            s.step(Step::Sync);
        }
        s.run(&[Step::Commit, Step::Write(0, b"1234")]);
        let before = rollback_count(&s.journal());
        s.cut(Step::Write(1, b"zz"), 1, false);
        s.f.reopen().unwrap();
        assert_eq!(
            rollback_count(&s.journal()) - before,
            rollbacks,
            "rolled_back={rolled_back}"
        );
        s.landed(0);
        s.replace().unwrap();
        let content = if rolled_back { b"ABCD" } else { b"XYCD" };
        for _ in 0..2 {
            assert_eq!(s.read(), content, "rolled_back={rolled_back}");
            s.f.reopen().unwrap();
        }
    }
}

/// The start refuses, twice and without a change, where the settlement of one
/// commit cannot decide the checkpoint.
#[test]
fn a_cut_operation_across_two_owed_commits_refuses() {
    for landed in [0, 1, 2] {
        let mut s = Script::new(None);
        s.run(&[
            Step::Write(0, b"XY"),
            Step::Commit,
            Step::Write(2, b"PQ"),
            Step::Commit,
        ]);
        for commit in 0..landed {
            s.landed(commit);
        }
        s.step(Step::Write(0, b"1234"));
        s.cut(Step::Write(1, b"zz"), 1, false);
        assert_eq!(s.starts_unchanged(), refused(OWED), "landed={landed}");
    }
}

/// A recovery inside a process whose overlay is not poisoned refuses while
/// any file is held; a new process holds none and waits.
#[test]
fn a_cut_operation_across_an_owed_commit_refuses_beside_a_held_file() {
    for other in [false, true] {
        let mut s = Script::new(None);
        s.step(Step::Write(0, b"XYCD"));
        let held = if other {
            create_at(&mut s.f, at("g"), b"g");
            "g"
        } else {
            "f"
        };
        hold(&mut s.f, &[name(held)]);
        s.step(Step::Commit);
        s.cut(Step::Write(0, b"Z"), 1, false);
        let before = s.f.journal_and_stages();
        let f = &mut s.f;
        let recovered = f.overlay.recover(&mut f.store, &f.owner, &mut f.source);
        assert!(matches!(
            &recovered,
            Err(OverlayError::CutOperationAcrossOwedCommit(
                crate::OwedCommitBlock::FileInUse
            ))
        ));
        assert_eq!(
            recovered.map_err(|error| error.to_string()),
            Err(OWED.to_owned()),
            "other={other}"
        );
        assert_eq!(f.journal_and_stages(), before);
        assert_eq!(s.starts_unchanged(), waiting(), "other={other}");
    }
}

/// The staging header names a synced version the journal has no receipt of.
#[test]
fn a_cut_operation_beside_an_unmatched_mark_refuses() {
    for commit in [false, true] {
        let mut s = Script::new(None);
        s.run(&[Step::Write(0, b"AB"), Step::Sync]);
        if commit {
            s.step(Step::Commit);
        }
        s.step(Step::Write(0, b"ABCDEF"));
        let content = local_content(&mut s.f, b"ABCDEF");
        let f = &mut s.f;
        let capture = f.overlay.capture(&mut f.store, &f.owner, s.id).unwrap();
        f.overlay
            .flush_boundary(&mut f.store, &f.owner, &capture)
            .unwrap();
        // The process ends between the mark and its receipt.
        let faults = f.overlay.fault_control();
        faults.arm("overlay.mark.sync", "after", 1, FaultAction::Crash);
        let receipt = f.record_synced(&capture, 9, content);
        assert!(matches!(receipt, Err(OverlayError::InjectedCrash)));
        let marked = f.io.bytes(&f.overlay.stage_path(s.id));
        f.reopen().unwrap();
        let mut cut = Script::new(None);
        cut.run(&[Step::Write(0, b"AB"), Step::Sync]);
        if commit {
            cut.step(Step::Commit);
        }
        cut.step(Step::Write(0, b"ABCDEF"));
        cut.cut(Step::Write(3, b"z"), 1, false);
        cut.f.io.mutate(&cut.f.overlay.stage_path(cut.id), |body| {
            body[..codec::STAGING_HEADER_LEN].copy_from_slice(&marked[..codec::STAGING_HEADER_LEN]);
        });
        assert_eq!(cut.starts_unchanged(), refused(MARK), "commit={commit}");
    }
}

#[test]
fn a_waiting_file_without_its_staged_file_refuses() {
    for (base, last) in [
        (Some(&b"ABCD"[..]), Step::Write(0, b"Z")),
        (None, Step::Write(0, b"Z")),
        (None, Step::Truncate(1)),
    ] {
        let mut s = Script::new(base);
        s.run(&[Step::Write(0, b"XY"), Step::Commit]);
        s.cut(last, 1, false);
        let path = s.f.overlay.stage_path(s.id);
        s.f.io.remove(&path).unwrap();
        assert_eq!(s.starts_unchanged(), refused(OWED), "{base:?} {last:?}");
    }
}

/// A new file that never had a receipt cannot prove what its lost staged file
/// held; a published one returns to its base.
#[test]
fn a_lost_staged_file_after_a_cut_operation_needs_an_anchor() {
    for base in [Some(&b"ABCD"[..]), None] {
        let mut s = Script::new(base);
        s.step(Step::Write(0, b"XYZW"));
        s.cut(Step::Truncate(1), 1, false);
        let path = s.f.overlay.stage_path(s.id);
        s.f.io.remove(&path).unwrap();
        if base.is_some() {
            s.f.reopen().unwrap();
            assert_eq!(s.read(), b"ABCD");
        } else {
            assert_eq!(
                s.starts_unchanged(),
                refused("overlay refused: missing unanchored staging")
            );
        }
    }
}

/// One replacement journal holds the rollback and the landed base, and is
/// durable after the directory sync. Each crash around it leaves a journal
/// that the next start finishes to the same bytes.
#[test]
fn a_stop_during_the_replacement_loses_neither_landing_nor_rollback() {
    let stops = [
        ("overlay.replace.build", "before", FaultAction::Fail, false),
        (
            "overlay.replace.build",
            "partial",
            FaultAction::Crash,
            false,
        ),
        ("overlay.replace.build", "after", FaultAction::Crash, false),
        (
            "overlay.replace.quiesced",
            "before",
            FaultAction::Crash,
            false,
        ),
        ("overlay.replace.sync", "before", FaultAction::Crash, false),
        ("overlay.replace.sync", "after", FaultAction::Crash, false),
        (
            "overlay.replace.rename",
            "before",
            FaultAction::Crash,
            false,
        ),
        ("overlay.replace.rename", "after", FaultAction::Crash, false),
        (
            "overlay.replace.dir_sync",
            "before",
            FaultAction::Crash,
            false,
        ),
        (
            "overlay.replace.dir_sync",
            "after",
            FaultAction::Crash,
            true,
        ),
        (
            "overlay.replace.switched",
            "after",
            FaultAction::Crash,
            true,
        ),
        (
            "overlay.stage.rollback_report",
            "before",
            FaultAction::Crash,
            true,
        ),
    ];
    for (seam, phase, action, expected_switched) in stops {
        let mut s = Script::new(Some(b"ABCD"));
        s.run(&[Step::Write(0, b"XY"), Step::Commit]);
        s.landed(0);
        s.cut(Step::Write(0, b"Z"), 1, false);
        s.f.reopen_after_kill(s.id).unwrap();
        let faults = s.f.overlay.fault_control();
        faults.arm(seam, phase, 1, action);
        s.replace().unwrap_err();
        assert_eq!(faults.fired().len(), 1, "{seam} {phase}");
        s.f.io.crash();
        let journal = s.journal();
        let proof = &s.commits[0];
        let landed = (proof.landed_root, proof.landed_seq);
        let expected_base = if expected_switched {
            landed
        } else {
            (header().base_root, header().base_seq)
        };
        let actual = codec::scan_journal(&journal).unwrap().header;
        assert_eq!(
            (
                (actual.base_root, actual.base_seq),
                rollback_count(&journal)
            ),
            (expected_base, usize::from(expected_switched)),
            "{seam} {phase}"
        );
        if expected_switched {
            s.f.overlay.base.clone_from(&proof.entries);
        }
        s.f.reopen().unwrap();
        if !expected_switched {
            assert_eq!(s.f.overlay.readiness(), OverlayReadiness::PendingRecovery);
            s.replace().unwrap();
            s.f.io.crash();
            s.f.reopen().unwrap();
        }
        let actual = codec::scan_journal(&s.journal()).unwrap().header;
        assert_eq!(
            (actual.base_root, actual.base_seq),
            landed,
            "{seam} {phase}"
        );
        assert_eq!(
            (s.read(), s.f.overlay.summary().rolled_back_stages),
            (b"XYCD".to_vec(), 1),
            "{seam} {phase}"
        );
    }
}

/// A failed replacement write leaves the old journal for the next start.
#[test]
fn a_replacement_write_failure_leaves_the_cut_journal_for_the_next_start() {
    let mut s = Script::new(None);
    s.run(&[Step::Write(0, b"y-data-1"), Step::Sync]);
    s.cut(Step::Write(3, b"zz"), 1, false);
    let before = s.f.journal_and_stages();
    {
        let mut io = s.f.io.0.lock().unwrap();
        io.fail = Some("write");
        io.fail_path = Some(s.f.overlay.area.join("journal.next"));
    }
    assert!(matches!(s.f.reopen(), Err(OverlayError::Io(_))));
    assert_eq!(s.f.journal_and_stages(), before);
    s.f.reopen().unwrap();
    assert_eq!(s.read(), b"y-data-1");
}

/// A replacement drops extents that its base absorbed and keeps the later
/// write over them. The new journal does not look cut.
#[test]
fn a_complete_overwrite_after_a_landing_is_not_cut() {
    let mut s = Script::new(Some(b"ABCD"));
    s.run(&[Step::Write(0, b"XY"), Step::Commit, Step::Write(0, b"Z")]);
    s.landed(0);
    s.replace().unwrap();
    for _ in 0..2 {
        s.f.reopen().unwrap();
        assert_eq!(
            (s.read(), rollback_count(&s.journal())),
            (b"ZYCD".to_vec(), 0)
        );
    }
}

/// An append that failed and could not be cut back leaves a part of its group.
/// The next start undoes it, or returns the file to its checkpoint if the
/// staged file has the bytes of the write already.
#[test]
fn a_partial_append_that_stays_is_recovered_at_the_next_start() {
    check_partial_append(false, b"yABCDEF1");
    check_partial_append(true, b"y-data-1");
}

/// Leaves one and a half records of a write to a file with an fsync and a later
/// write, with its bytes in the staged file if `written`, and checks `content`
/// after the next start.
fn check_partial_append(written: bool, content: &[u8]) {
    let mut s = Script::new(None);
    s.run(&[
        Step::Write(0, b"y-data-1"),
        Step::Sync,
        Step::Write(1, b"ABCDEF"),
    ]);
    let before = s.journal();
    let ends = frame_ends(&before);
    let frame = ends[ends.len() - 1] - ends[ends.len() - 2];
    let first = codec::scan_journal(&before).unwrap().state.next_seq();
    let journal_path = s.f.overlay.journal_path();
    let faults = s.f.overlay.fault_control();
    faults.arm(
        "overlay.journal.append",
        "partial",
        1,
        FaultAction::Short(frame + frame / 2),
    );
    let cursor = {
        let mut io = s.f.io.0.lock().unwrap();
        io.fail = Some("resize");
        io.fail_path = Some(journal_path.clone());
        io.trace.len()
    };
    let f = &mut s.f;
    assert!(matches!(
        f.overlay.write(&mut f.store, &f.owner, s.id, 3, b"zz"),
        Err(OverlayError::Poisoned)
    ));
    assert_eq!(f.overlay.readiness(), OverlayReadiness::Poisoned);
    assert_eq!(
        faults.fired(),
        [FaultEvent {
            name: "overlay.journal.append",
            phase: "partial",
            occurrence: 1,
            record_index: first,
        }]
    );
    assert!(
        f.persistence_since(cursor)
            .contains(&("resize".to_owned(), journal_path))
    );
    assert_eq!(f.io.0.lock().unwrap().fail, None);
    let after = s.journal();
    assert!(after.starts_with(&before));
    assert_eq!(after.len() - before.len(), frame + frame / 2);
    let mut suffix = Vec::new();
    let scan = codec::scan_journal_with(&after, |seq, record| {
        if seq >= first {
            suffix.push(record.clone());
        }
    })
    .unwrap();
    assert_eq!(scan.valid_len, before.len() + frame);
    assert!(matches!(scan.end, codec::JournalEnd::Torn(_)));
    assert!(
        matches!(suffix.as_slice(), [Record::WriteExtent { stage_id, offset: 3, length: 2, .. }] if *stage_id == s.id)
    );
    if written {
        super::grouped_append::write_staged(&s.f, s.id, 3, b"zz");
    }
    s.f.reopen_after_kill(s.id).unwrap();
    assert_eq!(
        (s.read(), s.f.overlay.summary().rolled_back_stages),
        (content.to_vec(), 1)
    );
}

/// A journal cut inside a write to `f`, with a commit before it, and the staged
/// file of `g`.
fn cut_after_a_commit() -> (Script, u64) {
    let mut s = Script::new(None);
    let other = create_at(&mut s.f, at("g"), b"g");
    s.run(&[Step::Write(0, b"abcdef"), Step::Commit]);
    s.cut(Step::Write(2, b"zz"), 1, false);
    (s, other)
}

/// The file and the missing bytes of the operation that is open after `records`.
fn open_after(s: &Script, records: &[Record]) -> Option<(u64, u64)> {
    let mut bytes = s.journal();
    let scan = codec::scan_journal(&bytes).unwrap();
    for (seq, record) in (scan.state.next_seq()..).zip(records) {
        bytes.extend(codec::encode_record(&scan.header, seq, record).unwrap());
    }
    let found = super::super::cut_operation::find(&bytes, &s.f.overlay.base).unwrap();
    found.map(|cut| (cut.stage_id, cut.missing_bytes()))
}

/// Builds a `StageRollback` for `stage_id` with `old_size: 1`, `anchor: None`, and 0 discarded.
fn rollback_of(stage_id: u64) -> Record {
    Record::StageRollback {
        stage_id,
        old_size: 1,
        anchor: None,
        discarded_bytes: 0,
    }
}

/// The records that a start and a settlement append before the repair.
#[test]
fn bookkeeping_keeps_a_cut_operation_open() {
    let (s, other) = cut_after_a_commit();
    let boundary = s.commits[0].boundary_seq;
    let next = codec::scan_journal(&s.journal()).unwrap().state.next_seq();
    let records = [
        Record::CommitAttempt {
            boundary_seq: boundary,
            publication_id: [7; 16],
            attempt: 1,
        },
        Record::CommitFence {
            boundary_seq: boundary,
            publication_id: [7; 16],
        },
        Record::LandedCommit {
            boundary_seq: boundary,
            landed_root: grain(3),
            landed_seq: 2,
        },
        Record::IntentRegistered {
            generation: 1,
            prepared_root: grain(2),
            cause: codec::IntentCause::DirectorySync,
        },
        rollback_of(other),
    ];
    for record in records {
        let open = open_after(&s, std::slice::from_ref(&record));
        assert_eq!(open, Some((s.id, 4)), "{record:?}");
    }
    // A residual choice needs the settled landing before it.
    let settled = [
        Record::LandedCommit {
            boundary_seq: boundary,
            landed_root: grain(3),
            landed_seq: 2,
        },
        Record::IntentRegistered {
            generation: 1,
            prepared_root: grain(3),
            cause: codec::IntentCause::LandedRefresh,
        },
        Record::ResidualDisposition(codec::ResidualDisposition {
            boundary_seq: boundary,
            publication_id: [7; 16],
            landed_root: grain(3),
            landed_seq: 2,
            source_end: next + 1,
            disposition: codec::ResidualMode::KeepLocal,
            collision_count: 1,
            inventory_check: [0; codec::CHECK_LEN],
        }),
    ];
    assert_eq!(open_after(&s, &settled), Some((s.id, 4)));
}

/// An older version that opened such a journal went on with any of these.
#[test]
fn every_other_record_closes_a_cut_operation() {
    let (s, other) = cut_after_a_commit();
    let through_seq = codec::scan_journal(&s.journal()).unwrap().state.next_seq() - 1;
    let synced = |stage_id| Record::FileSynced {
        stage_id,
        synced_size: 1,
        generation: 1,
        content: grain(5),
        prepared_root: grain(2),
    };
    let records = [
        rollback_of(s.id),
        synced(other),
        synced(s.id),
        Record::Create {
            at: at("d"),
            kind: codec::CreateKind::Dir,
        },
        Record::CommitBoundary {
            candidate: grain(4),
            through_seq,
            publication_id: [8; 16],
        },
        Record::ProjectedBoundary {
            candidate: grain(4),
            through_seq,
            publication_id: [8; 16],
            selection: None,
        },
        Record::Move {
            from: at("g"),
            to: at("h"),
        },
        Record::Replace {
            from: at("g"),
            to: at("f"),
        },
        Record::Delete {
            at: at("g"),
            kind: codec::DeleteKind::File {
                stage_id: Some(other),
            },
        },
        Record::SetattrExec {
            at: at("g"),
            exec: true,
        },
        Record::Truncate {
            stage_id: other,
            new_size: 1,
        },
    ];
    for record in records {
        let open = open_after(&s, std::slice::from_ref(&record));
        assert_eq!(open, None, "{record:?}");
    }
    // Check the scanner before folding these records, which need a stage
    // that the journal has not bound or a published path to bind.
    let journal = s.journal();
    for record in [
        Record::RecreateFile {
            at: Some(at("h")),
            exec: false,
            stage_id: 3,
            anchor: None,
        },
        bind(b"h", 3, grain(5), 1),
    ] {
        let mut namespace = super::super::state::Namespace::base(&s.f.overlay.base).unwrap();
        let mut operations = super::super::cut_operation::OperationScan::default();
        codec::scan_journal_with(&journal, |_, record| {
            operations
                .observe(record, |id| namespace.stages.get(&id))
                .unwrap();
            namespace.fold(record).unwrap();
        })
        .unwrap();
        assert!(operations.open.is_some());
        operations
            .observe(&record, |id| namespace.stages.get(&id))
            .unwrap();
        assert!(operations.open.is_none(), "{record:?}");
    }
}

/// Finding a cut operation looks at the extents a record overlaps and at one
/// before them, however many the file has.
#[test]
fn a_scan_visits_only_the_extents_next_to_a_record() {
    use super::super::work::RANGE_VISITS;

    const FILE: u64 = 1;
    let extent = |offset, length| write(FILE, offset, &b"abcdefgh"[..length]);
    let mut namespace = super::super::state::Namespace::base(&[]).unwrap();
    let mut operations = super::super::cut_operation::OperationScan::default();
    let mut visits = |record: Record| {
        RANGE_VISITS.set(0);
        operations
            .observe(&record, |id| namespace.stages.get(&id))
            .unwrap();
        let visits = RANGE_VISITS.get();
        namespace.fold(&record).unwrap();
        visits
    };
    visits(file_create_record(b"f", FILE));
    let appended = (0..1_000).map(|i| visits(extent(i * 4, 4))).max();
    assert_eq!(
        (
            appended,
            // Each overlap also counts once when computing its surviving ranges.
            visits(extent(2_000, 8)),
            // Two overlapped, the first of them from before the write.
            visits(extent(3_002, 4)),
            visits(Record::Truncate {
                stage_id: FILE,
                new_size: 3_990,
            }),
        ),
        (Some(1), 5, 4, 6)
    );
}

/// Every sequence of one to four steps, cut after each record of its last step
/// and inside the next one. The file has its content after that step, or the
/// checkpoint if the step lost a record, before and after a landing or a
/// rejection. Two owed commits refuse instead if one of them captured changes
/// since the last checkpoint.
#[test]
fn every_cut_leaves_a_whole_content() {
    const STEPS: [Step; 5] = [
        Step::Write(0, b"abcdef"),
        Step::Write(2, b"ZZ"),
        Step::Truncate(3),
        Step::Sync,
        Step::Commit,
    ];
    // One store on disk serves all sequences; its simulated files start again.
    let mut s = Script::new(None);
    let start = (
        s.journal(),
        s.f.io.bytes(&s.f.overlay.stage_path(s.id)),
        s.f.overlay.base.clone(),
    );
    let mut sequences = vec![Vec::new()];
    let mut covered = BTreeSet::new();
    for _ in 1..=4 {
        sequences = sequences
            .iter()
            .flat_map(|steps| STEPS.map(|step| [steps.as_slice(), &[step]].concat()))
            .collect();
        for steps in &sequences {
            s.restore(&start.0, &start.1, &start.2);
            s.f.reopen().unwrap();
            (s.generation, s.commits) = (0, Vec::new());
            s.check_last_step(steps, &mut covered);
        }
    }
    let expected = ["write", "truncate"]
        .into_iter()
        .flat_map(|operation| {
            [false, true].into_iter().flat_map(move |torn| {
                ["immediate", "landed", "rejected", "refused"]
                    .map(|settlement| (operation, torn, settlement))
            })
        })
        .collect();
    assert_eq!(covered, expected);
}

/// What the journal and the file are after one step of a script.
struct State {
    records: usize,
    stage: Vec<u8>,
    content: Vec<u8>,
    /// The checkpoint, if no commit lands or if the first one lands.
    unlanded: Vec<u8>,
    landed: Vec<u8>,
    commits: usize,
    /// A commit holds payload of the file and no sync follows it.
    committed: bool,
}

impl Script {
    /// Runs `steps`, checks every clean and torn truncation of the last step
    /// via `check_cut`, and records which cut cases reached their assertions.
    fn check_last_step(
        &mut self,
        steps: &[Step],
        covered: &mut BTreeSet<(&'static str, bool, &'static str)>,
    ) {
        let mut states: Vec<State> = Vec::new();
        let mut payload = false;
        for step in [None].into_iter().chain(steps.iter().copied().map(Some)) {
            let mut next = State {
                records: 0,
                stage: Vec::new(),
                content: Vec::new(),
                unlanded: Vec::new(),
                landed: Vec::new(),
                commits: 0,
                committed: false,
            };
            if let Some(last) = states.last() {
                next.content.clone_from(&last.content);
                next.unlanded.clone_from(&last.unlanded);
                next.landed.clone_from(&last.landed);
                (next.commits, next.committed) = (last.commits, last.committed);
            }
            if let Some(step) = step {
                self.step(step);
                match step {
                    Step::Sync => {
                        next.unlanded.clone_from(&next.content);
                        next.landed.clone_from(&next.content);
                        next.committed = false;
                    }
                    Step::Commit => {
                        next.commits += 1;
                        next.landed.clone_from(&next.content);
                        next.committed |= payload;
                    }
                    Step::Write(offset, bytes) => {
                        write_model(&mut next.content, offset, bytes);
                        payload = true;
                    }
                    Step::Truncate(size) => {
                        next.content.resize(usize::try_from(size).unwrap(), 0);
                        payload = true;
                    }
                    Step::SyncBefore(..) => unreachable!("not in the generated steps"),
                }
            }
            next.records = frame_ends(&self.journal()).len();
            next.stage = self.f.io.bytes(&self.f.overlay.stage_path(self.id));
            states.push(next);
        }
        let (journal, base) = (self.journal(), self.f.overlay.base.clone());
        let ends = frame_ends(&journal);
        let [.., before, after] = states.as_slice() else {
            panic!("premise: {steps:?}");
        };
        for kept in before.records + 1..=after.records {
            let end = ends[kept - 1];
            let torn = ends.get(kept).map(|next| end + (next - end) / 2);
            for length in [Some(end), torn].into_iter().flatten() {
                // Without a commit there is nothing to reject.
                for reject in [false, true].into_iter().take(1 + after.commits) {
                    self.restore(&journal[..length], &after.stage, &base);
                    let cut = kept < after.records;
                    let row = format!("{steps:?}, {length} bytes, {kept} records, reject={reject}");
                    let settlement = self.check_cut(after, cut, reject, &row);
                    if cut {
                        let operation = match steps.last().unwrap() {
                            Step::Write(..) => "write",
                            Step::Truncate(..) => "truncate",
                            step => panic!("unexpected cut: {step:?}"),
                        };
                        covered.insert((operation, length != end, settlement));
                    }
                }
            }
        }
    }

    /// Rewrites journal and stage (creating if absent) and `overlay.base` without reopening.
    fn restore(&mut self, journal: &[u8], stage: &[u8], base: &[OverlayEntry]) {
        let path = self.f.overlay.stage_path(self.id);
        if self.f.io.length(&path).unwrap().is_none() {
            self.f.io.create(&path).unwrap();
        }
        self.f.io.mutate(&path, |b| *b = stage.to_vec());
        self.f
            .io
            .mutate(&self.f.overlay.journal_path(), |b| *b = journal.to_vec());
        self.f.overlay.base = base.to_vec();
    }

    /// Verifies reopen behaviour for one restored journal cut: refusal across
    /// multiple owed commits, readiness, rollback count, and staged bytes with
    /// multiple commits, or settlement and two-start `read()` checks otherwise.
    fn check_cut(&mut self, state: &State, cut: bool, reject: bool, row: &str) -> &'static str {
        if cut && state.committed && state.commits > 1 {
            assert_eq!(self.starts_unchanged(), refused(OWED), "{row}");
            return "refused";
        }
        self.f.reopen().unwrap_or_else(|e| panic!("{row}: {e}"));
        let mut expected = if cut { &state.unlanded } else { &state.content };
        if state.commits > 1 {
            // No single settlement opens this journal.
            assert_eq!(
                (
                    self.f.overlay.readiness(),
                    rollback_count(&self.journal()),
                    staged(&self.f, self.id).as_slice(),
                ),
                (
                    OverlayReadiness::PendingRecovery,
                    usize::from(cut),
                    expected.as_slice()
                ),
                "{row}"
            );
            return "immediate";
        }
        let mut settlement = "immediate";
        if state.commits == 1 {
            let waits = cut && state.committed;
            assert_eq!(
                rollback_count(&self.journal()),
                usize::from(cut && !waits),
                "{row}"
            );
            if waits {
                settlement = if reject { "rejected" } else { "landed" };
            }
            if reject {
                let (f, boundary) = (&mut self.f, self.commits[0].boundary_seq);
                f.overlay
                    .replace_rejected(&mut f.store, &f.owner, boundary, [7; 16])
                    .unwrap_or_else(|e| panic!("{row}: {e}"));
            } else {
                self.landed(0);
                self.replace().unwrap_or_else(|e| panic!("{row}: {e}"));
                if cut {
                    expected = &state.landed;
                }
            }
        }
        for start in 1..=2 {
            assert_eq!(&self.read(), expected, "{row}, start {start}");
            self.f.reopen().unwrap_or_else(|e| panic!("{row}: {e}"));
        }
        settlement
    }
}
