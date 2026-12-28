// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran publish` in a store whose mount state a mount or a recovery left.

use super::release::carrier;
use super::*;
use crate::{
    LocalWorkRefusal, MayLandAcknowledgement, PublicationJournal as _, PublicationStore,
    PublicationStoreError, PublicationStoreErrorKind, RecoveryRule,
};
use granary_core::history_point::{HistoryBinding, HistoryPoint};
use granary_core::retained_submission::{Scope, Submission};
use granary_core::root::VolumeName;

mod released;
mod stops;
mod takeovers;

/// The journal that `gran publish` hands to the coordinator.
struct Journal<'a, 's> {
    store: &'a mut PublicationStore<'s>,
    new: bool,
    stop: Stop,
}

/// Where `gran publish` ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Never,
    /// Its record is stored, and nothing is sent.
    Stored,
    /// Saves the dispatch record but interrupts the next save.
    Answer {
        started: bool,
    },
}

impl granary_core::grainsource::GrainSource for Journal<'_, '_> {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, granary_core::grainsource::GrainSourceError> {
        self.store.get(id)
    }
    fn has(&self, id: &GrainId) -> bool {
        self.store.has(id)
    }
}

impl crate::PublicationJournal for Journal<'_, '_> {
    /// Selects the journal for a begin, with the archive policy of `--new` when requested.
    fn load(
        &mut self,
        scope: &Scope,
        volume: &VolumeName,
    ) -> Result<Option<Submission>, PublicationStoreError> {
        if matches!(self.stop, Stop::Answer { .. }) {
            // Exercise finishing with a publication record beside mount history.
            self.store.load(scope, volume)
        } else if self.new {
            let acknowledged = MayLandAcknowledgement::Acknowledged;
            self.store.load_for_new(scope, volume, acknowledged)
        } else {
            self.store.load_for_begin(scope, volume)
        }
    }
    fn check_generic_resume(&mut self, record: &Submission) -> Result<(), PublicationStoreError> {
        self.store.check_generic_resume(record)
    }
    fn begin(&mut self, record: &Submission) -> Result<(), PublicationStoreError> {
        self.store.begin(record)?;
        if self.stop == Stop::Stored {
            return Err(PublicationStoreError {
                path: std::path::PathBuf::new(),
                reason: STOPPED.into(),
                kind: PublicationStoreErrorKind::Io,
            });
        }
        Ok(())
    }
    async fn replace(
        &mut self,
        generation: u64,
        record: &Submission,
    ) -> Result<(), PublicationStoreError> {
        if let Stop::Answer { started } = &mut self.stop {
            if *started {
                return Err(PublicationStoreError {
                    path: std::path::PathBuf::new(),
                    reason: STOPPED.into(),
                    kind: PublicationStoreErrorKind::Io,
                });
            }
            *started = matches!(
                record.phase,
                retained_submission::Phase::AwaitingAnswer { .. }
            );
        }
        self.store.replace(generation, record)
    }
    fn now(&self) -> tokio::time::Instant {
        self.store.now()
    }
    async fn load_history(&mut self, binding: HistoryBinding) -> Option<HistoryPoint> {
        self.store.load_history(binding).await
    }
    async fn put_history(&mut self, binding: HistoryBinding, point: HistoryPoint) {
        self.store.put_history(binding, point).await;
    }
}

const STOPPED: &str = "stopped by the test";

/// Write the mounted tree, `a`, and each of `names`, which holds its own name.
fn write_source(source: &std::path::Path, names: &[&str]) {
    write_operation_source(source, FILE_CONTENT);
    std::fs::write(source.join("a"), DIRTY).unwrap();
    for name in names {
        std::fs::write(source.join(name), name.as_bytes()).unwrap();
    }
}

/// `gran publish --new` of `names`: the new version's seq, or [`refused`].
fn publish_new(stopped: &Stopped, names: &[&str]) -> Result<u64, String> {
    publish_until(stopped, names, Stop::Never, true)
}

/// `gran publish` of `names`, with or without `--new`, ended at `stop`.
fn publish_until(stopped: &Stopped, names: &[&str], stop: Stop, new: bool) -> Result<u64, String> {
    let scope = input(&stopped.tree, &stopped.paths).scope.unwrap();
    if !new && let Some(saved) = record(stopped) {
        return resume_saved(
            stopped,
            saved.publication_id,
            crate::RecoveryIntent::Continue,
        );
    }
    publish_in(stopped, scope, names, stop, new)
}

/// Begins a publication of `names` under `scope`, ended at `stop`.
fn publish_in(
    stopped: &Stopped,
    scope: Scope,
    names: &[&str],
    stop: Stop,
    new: bool,
) -> Result<u64, String> {
    let input = input(&stopped.tree, &stopped.paths);
    let scratch = ScratchDir::new();
    let source = scratch.0.join("tree");
    write_source(&source, names);
    let mut store = Store::open(&stopped.paths.store).unwrap();
    let (manifest, _) = crate::harvest(&source, &store).unwrap();
    let mut journal = store.publications(input.euid).unwrap();
    let authority = Authority::new(&stopped.tree, &stopped.state).with_publication();
    let result = runtime()
        .block_on(crate::begin_publication(
            crate::RecoveryParts {
                transport: &authority,
                journal: &mut Journal {
                    store: &mut journal,
                    new,
                    stop,
                },
                publisher_keys: &trusted(&stopped.tree),
                signer: &stopped.tree.key,
                secure: &mut Entropy(100 + names[0].as_bytes()[0]),
                clock: &Time(stopped.state.clone()),
                delay: &mut NoDelay,
            },
            scope,
            input.volume.clone(),
            manifest,
            Policy::default(),
        ))
        .map_err(|error| match error {
            crate::RecoveryError::Journal(error) => refused(stopped, &error),
            error => error.to_string(),
        })?;
    landed_seq(result)
}

/// Mount finishing reports the waiting publication from its real saved record.
#[test]
fn clean_mount_finish_reports_an_unanswered_publication() {
    let stopped = semantic_clean_fixture(true);
    stopped.state.lock().unwrap().publish_timeouts = 1;
    let before = publications(&stopped);
    let cut = publish_until(&stopped, &["later"], Stop::Answer { started: false }, true);
    assert!(cut.is_err(), "{cut:?}");
    assert_eq!(publications(&stopped), before + 1);
    let pending = record(&stopped).unwrap();
    assert!(matches!(
        pending.phase,
        retained_submission::Phase::AwaitingAnswer { .. }
    ));
    let events = Events::default();
    let result = restart(&stopped, &events);
    assert!(
        matches!(
            result,
            Err(WritableStartError::RefusedBecause { ref reason, .. }) if reason == "publication-answer"
        ),
        "{}: {:?}",
        outcome(&result),
        events.lines_of("mount.unmount")
    );
    assert_eq!(publications(&stopped), before + 1);
}

/// Returns the landed sequence or formats the outcome and diagnostic as an error.
fn landed_seq(result: crate::PublicationResult) -> Result<u64, String> {
    match result.outcome {
        PublicationOutcome::Landed(done) => Ok(done.seq),
        other => Err(format!("{other:?}: {:?}", result.diagnostic)),
    }
}

/// A short name for a refusal, with the file that it names. A refusal that
/// names a writer must name the one in the area's `writer` file.
fn refused(stopped: &Stopped, error: &PublicationStoreError) -> String {
    let PublicationStoreErrorKind::LocalWork(refusal) = &error.kind else {
        return error.to_string();
    };
    let file = error.path.file_name().unwrap().to_str().unwrap();
    let (name, writer) = match refusal {
        LocalWorkRefusal::Unfinished { writer } => ("unfinished".into(), Some(writer)),
        LocalWorkRefusal::GivenUp { writer } => ("given up".into(), Some(writer)),
        LocalWorkRefusal::OwnershipMissing { writer } => (format!("missing {file}"), Some(writer)),
        LocalWorkRefusal::Damaged => (format!("damaged {file}"), None),
        LocalWorkRefusal::OtherPins { writer, .. } => (format!("other pins {file}"), Some(writer)),
    };
    if let Some(writer) = writer {
        assert_eq!(*writer, writer_of(stopped), "{name}");
    }
    name
}

/// What `gran publish` answered: `published`, or its refusal.
fn answer(result: Result<u64, String>) -> String {
    result.map_or_else(|refusal| refusal, |_| "published".into())
}

/// The store's saved publication.
fn record(stopped: &Stopped) -> Option<Submission> {
    let input = input(&stopped.tree, &stopped.paths);
    let mut store = Store::open(&stopped.paths.store).unwrap();
    store
        .publications(input.euid)
        .unwrap()
        .observe(&input.scope.unwrap(), &input.volume)
        .unwrap()
}

/// `gran publish --recover` of the store's record.
fn publish_recover(stopped: &Stopped) -> Result<u64, String> {
    resume_saved(
        stopped,
        record(stopped).unwrap().publication_id,
        crate::RecoveryIntent::ExplicitRecovery,
    )
}

/// Drives the saved publication with ordinary or explicit recovery intent.
fn resume_saved(
    stopped: &Stopped,
    publication_id: [u8; 16],
    intent: crate::RecoveryIntent,
) -> Result<u64, String> {
    let input = input(&stopped.tree, &stopped.paths);
    let mut store = Store::open(&stopped.paths.store).unwrap();
    let authority = Authority::new(&stopped.tree, &stopped.state).with_publication();
    let result = runtime()
        .block_on(crate::resume_publication(
            crate::RecoveryParts {
                transport: &authority,
                journal: &mut store.publications(input.euid).unwrap(),
                publisher_keys: &trusted(&stopped.tree),
                signer: &stopped.tree.key,
                secure: &mut Entropy(240),
                clock: &Time(stopped.state.clone()),
                delay: &mut NoDelay,
            },
            &crate::PublicationHandle {
                scope: input.scope.clone().unwrap(),
                volume: input.volume.clone(),
                publication_id,
            },
            intent,
        ))
        .map_err(|error| error.to_string())?;
    landed_seq(result)
}

/// The tree that `gran publish` would make of `names`.
fn tree_of(names: &[&str]) -> GrainId {
    let scratch = ScratchDir::new();
    let store = Store::open(&scratch.0.join("store")).unwrap();
    write_source(&scratch.0.join("tree"), names);
    crate::harvest(&scratch.0.join("tree"), &store).unwrap().0
}

/// The newest version: its seq, and its tree.
fn newest(stopped: &Stopped) -> (u64, GrainId) {
    let runtime = runtime();
    let seq = remote_seq(&stopped.tree, &runtime);
    (seq, root_doc(&stopped.tree, &runtime, seq).1.manifest_root)
}

/// A mount whose registered root, which was not published, changes `f.txt` of
/// version 2, and a version 3 from another store that adds `b`. With it, the
/// mount's own version and the registered root.
fn registered_change() -> (EngineMount, u64, Vec<u8>) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    create(fixture.ready.backend_for_test(), "a", DIRTY);
    let _object = fixture
        .ready
        .backend_for_test()
        .overlay_open(&handler_path(b"a"))
        .unwrap()
        .unwrap();
    let lane = construct_commit(&fixture.engine, &fixture.runtime, 70).unwrap();
    let result = drive_commit(&fixture.engine, &fixture.runtime, &lane, 80).unwrap();
    let PublicationOutcome::Landed(done) = result.outcome else {
        panic!("fixture landing: {result:?}");
    };
    // The content of the registered root, uploaded under a version that is
    // then taken away: only its objects stay.
    let seq = publish_source(&fixture.tree, &fixture.runtime, |source| {
        write_source(source, &["f.txt"]);
    });
    let volume = fixture.tree.volume.as_str().to_owned();
    let (_, mut doc) = root_doc(&fixture.tree, &fixture.runtime, seq);
    let (parent, parent_doc) = root_doc(&fixture.tree, &fixture.runtime, done.seq);
    doc.writer_uuid = parent_doc.writer_uuid;
    let path = object_store::path::Path::from(format!(
        "root/{volume}/{}",
        granary_core::rootstore::format_hint_body(seq)
    ));
    fixture
        .runtime
        .block_on(object_store::ObjectStoreExt::delete(
            fixture.tree.mem.as_ref(),
            &path,
        ))
        .unwrap();
    let prepared = super::super::carry_forward::signed(&fixture.tree.key, doc, seq, Some(parent));
    super::super::carry_forward::plant_registered_root(
        &mut fixture.ready,
        &fixture.state,
        prepared.clone(),
    );
    let head = publish_source(&fixture.tree, &fixture.runtime, |source| {
        write_source(source, &["b"]);
    });
    fixture.state.lock().unwrap().head_seq = head;
    (fixture, done.seq, prepared)
}

/// The store's next mount.
fn remount(stopped: Stopped) -> EngineMount {
    release::remount(stopped, 40).unwrap()
}

/// Shuts down the mount and asserts that it released its registration.
fn unmount(fixture: EngineMount) -> Stopped {
    let (outcome, stopped) = shut_down(fixture, HANG, no_shutdown_change);
    assert!(outcome.released(), "premise: {outcome:?}");
    stopped
}

/// A mount that wrote a file, or only started.
fn mounted(write: bool) -> EngineMount {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    if write {
        create(fixture.ready.backend_for_test(), "a", DIRTY);
    }
    fixture
}

/// Where a start or a recovery ends: the fault that ends it, and at which hit.
/// Its first request takes the registration, and its second one registers or
/// releases.
type Cut = (&'static str, u64);

const UNSENT_OWNERSHIP: Cut = ("intent.send", 1);

const UNANSWERED_OWNERSHIP: Cut = ("intent.reply", 1);

/// The registration is granted, and no Register is saved.
const UNREGISTERED: Cut = ("intent.ceiling", 1);

const UNSENT_REGISTER: Cut = ("intent.send", 2);

const UNANSWERED_REGISTER: Cut = ("intent.reply", 2);

/// Arms a crash before the specified occurrence of a fault point.
fn armed(cut: Cut) -> crate::FaultControl {
    let faults = crate::FaultControl::default();
    faults.arm(cut.0, "before", cut.1, crate::FaultAction::Crash);
    faults
}

/// Another store of the same user, in a folder that the fixture owns.
fn second_store(stopped: &Stopped) -> std::path::PathBuf {
    stopped.paths.store.with_file_name("second-store")
}

/// A store with a finished record whose next start ends at `cut`: its first
/// mount, or a mount after a clean unmount.
fn start_cut(first: bool, cut: Cut) -> Stopped {
    let mut stopped = unmount(mounted(!first));
    if first {
        fresh_store(&mut stopped);
        stopped.state.lock().unwrap().row = None;
        publish_new(&stopped, &["b"]).unwrap();
    }
    cut_start(&stopped, cut);
    stopped
}

/// Restarts the mount and checks that it stops at the requested fault.
fn cut_start(stopped: &Stopped, cut: Cut) {
    let faults = armed(cut);
    start_faults_for_test(faults.clone());
    let started = restart(stopped, &Events::default());
    start_faults_for_test(crate::FaultControl::default());
    assert_eq!(
        (started.is_err(), faults.fired().len()),
        (true, 1),
        "premise: {cut:?}"
    );
}

/// Let every open request expire.
fn expire(stopped: &Stopped) {
    stopped.state.lock().unwrap().tick += 100_000_000;
}

/// `gran recover` of `writer`, with or without `--acknowledge-takeover`.
fn recover_as(stopped: &Stopped, writer: [u8; 16], consent: bool) -> Result<String, String> {
    recover_with_faults(
        stopped,
        writer,
        consent.then_some(writer),
        130,
        crate::FaultControl::default(),
    )
    .map(|outcome| format!("{outcome:?}"))
    .map_err(|error| error.to_string())
}

/// What `--new` answers, what `gran recover` then answers, and what a second
/// `--new` answers.
type Seen = [String; 3];

/// `gran recover`, and with consent if it fails without: both answers.
fn way_out(stopped: &Stopped, writer: [u8; 16]) -> String {
    let short = |error: String| error.split(['/', ';']).next().unwrap().to_owned();
    match recover_as(stopped, writer, false) {
        Ok(done) => done,
        Err(first) => format!(
            "{} | with consent {}",
            short(first),
            recover_as(stopped, writer, true).unwrap_or_else(short)
        ),
    }
}

/// `gran publish --new` of `c`, then [`way_out`], then `gran publish --new` of
/// `d`: what each answers. Each may change the store and the server.
fn publish_recover_then_publish(stopped: &Stopped, writer: [u8; 16]) -> Seen {
    let new = answer(publish_new(stopped, &["c"]));
    let recovered = way_out(stopped, writer);
    let again = answer(publish_new(stopped, &["d"]));
    [new, recovered, again]
}

/// The expected answers of [`publish_recover_then_publish`].
fn row(new: &str, recovered: &str, again: &str) -> Seen {
    [new, recovered, again].map(String::from)
}

/// The server has no live row of the writer, and refused the recovery's request.
const GONE: &str =
    "IntentSelectionChanged | with consent intent refused: IntentSelectedWriterMissing";

/// Another instance has the registration.
const DISPLACED: &str = "IntentSelectionChanged";

/// The takeover was given up, and consent is needed.
const UNACKNOWLEDGED: &str = "IntentSelectionBinding: --acknowledge-takeover must name --writer";

/// What [`way_out`] says of a recovery that needs consent.
fn consented(first: &str, second: &str) -> String {
    format!("{first} | with consent {second}")
}

/// Another instance takes the registration over on the server.
fn displace(stopped: &Stopped) {
    let mut state = stopped.state.lock().unwrap();
    state.ownership_strict = true;
    let row = state.row.as_mut().unwrap();
    row.epoch += 1;
    row.instance = [9; 16];
    let epoch = row.epoch;
    state.cursor = state.cursor.max(epoch);
}

/// A lost writer whose registered change of `f.txt` was never published, and a
/// second store with its own finished record, which adds `b`.
fn lost_writer() -> (Stopped, [u8; 16]) {
    let mut stopped = stop(registered_change().0);
    let writer = carrier(&stopped).writer;
    fresh_store(&mut stopped);
    publish_new(&stopped, &["b"]).unwrap();
    (stopped, writer)
}

/// The takeover is stored, and its first attempt is not.
const UNSTARTED: Cut = ("intent.pending", 2);

/// The second store's recovery of the lost writer, ended at `cut`.
fn adoption_cut(cut: Cut) -> (Stopped, [u8; 16]) {
    let (stopped, writer) = lost_writer();
    let faults = armed(cut);
    let ended = recover_with_faults(&stopped, writer, Some(writer), 130, faults.clone());
    assert_eq!(
        (ended.is_err(), faults.fired().len()),
        (true, 1),
        "premise: {cut:?} {ended:?}"
    );
    (stopped, writer)
}

/// `gran publish --abandon` of the store's record.
fn abandon(stopped: &Stopped) {
    let input = input(&stopped.tree, &stopped.paths);
    let scope = input.scope.clone().unwrap();
    let mut store = Store::open(&stopped.paths.store).unwrap();
    let mut journal = store.publications(input.euid).unwrap();
    let id = journal
        .inspect_selected(&scope, &input.volume)
        .unwrap()
        .unwrap()
        .publication_id;
    journal
        .abandon(
            &scope,
            &input.volume,
            id,
            MayLandAcknowledgement::Acknowledged,
        )
        .unwrap();
}

/// The directory of the store's mount state for the volume.
fn area(stopped: &Stopped) -> std::path::PathBuf {
    overlay_area(&stopped.paths, &input(&stopped.tree, &stopped.paths))
}

/// The writer in the area's `writer` file.
fn writer_of(stopped: &Stopped) -> [u8; 16] {
    let input = input(&stopped.tree, &stopped.paths);
    let mut disk = crate::OverlayDisk::new(&stopped.paths.store, input.euid);
    crate::overlay_store::read_writer(&mut disk, &area(stopped).join("writer"))
        .unwrap()
        .writer
}

/// Give the volume's next commands a store that never published.
fn fresh_store(stopped: &mut Stopped) {
    stopped.paths.store = second_store(stopped);
}
