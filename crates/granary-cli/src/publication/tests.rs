// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

mod finished;
mod mount_state;
mod refusals;

use super::*;
use crate::cache_size::CacheSize;
use crate::{
    admission::process_credentials, publication_report::hex, terminal::shell_command_args,
};
use granary_client::{
    Prepared, PublishRequest, PublishResponse, harvest_excluding_files, validate_publish_answer,
    validate_status_observation,
};
use granary_core::{
    authlog::Epoch,
    authority_answer::{self, Position, PublishAnswer, Receipt, VolumeStatus},
    retained_submission::{
        Candidate, Evidence, FrozenIntent, Phase, Probe, ProbeReason, RequestIdentity, Role,
    },
    root::Timestamp,
    rootstore::{HintRead, HintToken, RootStoreError},
};
use granary_store::{backend::GranaryStore, testkit::sign_root};
use object_store::memory::InMemory;
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[expect(
    clippy::disallowed_methods,
    reason = "create a test-owned source directory below the private fixture root"
)]
fn mkdir(path: &Path) {
    std::fs::create_dir(path).unwrap();
}
#[expect(
    clippy::disallowed_methods,
    reason = "write generated test material in the private fixture root"
)]
fn write(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
}
#[expect(
    clippy::disallowed_methods,
    reason = "open generated test material to capture its descriptor identity"
)]
fn identity(path: &Path) -> FileIdentity {
    FileIdentity::from_file(&std::fs::File::open(path).unwrap()).unwrap()
}
#[expect(
    clippy::disallowed_methods,
    reason = "plant a protected-inode alias in the test-owned source"
)]
fn link(from: &Path, to: &Path) {
    std::fs::hard_link(from, to).unwrap();
}
#[expect(
    clippy::disallowed_methods,
    reason = "plant a source/key-directory symlink alias under the private fixture root"
)]
fn alias(from: &Path, to: &Path) {
    std::os::unix::fs::symlink(from, to).unwrap();
}
#[expect(
    clippy::disallowed_methods,
    reason = "remove a test-owned source to prove retained recovery is source independent"
)]
fn remove(path: &Path) {
    std::fs::remove_dir_all(path).unwrap();
}
#[expect(
    clippy::disallowed_methods,
    reason = "replace generated test material by rename to exercise configured-location protection"
)]
fn rename(from: &Path, to: &Path) {
    std::fs::rename(from, to).unwrap();
}

struct Scratch(PathBuf);
impl Scratch {
    #[expect(
        clippy::disallowed_methods,
        reason = "canonicalize the platform temp directory and create only this private test-owned fixture"
    )]
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut nonce = [0; 16];
        granary_core::secure_random::SecureRandom::fill(&mut OsSecureRandom::new(), &mut nonce)
            .unwrap();
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("publication-unit-{}", hex(&nonce)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        remove(&self.0);
    }
}

struct Peer {
    remote: GranaryStore<InMemory>,
    status: Mutex<VecDeque<StatusResponse>>,
    posts: AtomicUsize,
    operations: Mutex<Vec<Vec<u8>>>,
    puts: AtomicUsize,
    uploads: AtomicUsize,
    fail_bin_upload: AtomicBool,
    probes: AtomicUsize,
    root_reads: AtomicUsize,
    hints: Mutex<Vec<u64>>,
    fail_hint: bool,
    status_unreachable: bool,
    lock_path: Option<PathBuf>,
    /// Root bytes that another publisher writes just before our direct write.
    rival_root: Option<Vec<u8>>,
    /// Time spent on each of the listing and root reads.
    head_read_delay: Option<std::time::Duration>,
    /// A competing publication to commit when the next candidate is submitted.
    rival_on_publish: Mutex<Option<Prepared>>,
}
impl Peer {
    /// Waits as long as a slow store would. A test that sets a delay starts with
    /// a paused clock.
    async fn delay_head_read(&self) {
        if let Some(delay) = self.head_read_delay {
            granary_client::SyncRuntime::sleep(&granary_client::TokioSyncRuntime, delay).await;
        }
    }
    /// Creates a fresh peer with queued status answers and empty request counts.
    fn new(statuses: Vec<StatusResponse>) -> Self {
        Self {
            remote: GranaryStore::new(InMemory::new()),
            status: Mutex::new(statuses.into()),
            posts: AtomicUsize::new(0),
            operations: Mutex::new(Vec::new()),
            puts: AtomicUsize::new(0),
            uploads: AtomicUsize::new(0),
            fail_bin_upload: AtomicBool::new(false),
            probes: AtomicUsize::new(0),
            root_reads: AtomicUsize::new(0),
            hints: Mutex::new(Vec::new()),
            fail_hint: false,
            status_unreachable: false,
            lock_path: None,
            rival_root: None,
            head_read_delay: None,
            rival_on_publish: Mutex::new(None),
        }
    }
}
impl RootStore for Peer {
    /// Counts the write, checks lock custody, and lets a scripted rival write first.
    async fn put_root(&self, volume: &str, seq: u64, bytes: Vec<u8>) -> Result<(), RootStoreError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        if let Some(path) = &self.lock_path {
            let path = path.clone();
            assert!(
                std::thread::spawn(move || Store::open(&path).is_err())
                    .join()
                    .unwrap(),
                "the selected Store lock must remain held through direct commit"
            );
        }
        if let Some(rival) = &self.rival_root {
            self.remote.put_root(volume, seq, rival.clone()).await?;
        }
        self.remote.put_root(volume, seq, bytes).await
    }
    async fn get_root(&self, volume: &str, seq: u64) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.root_reads.fetch_add(1, Ordering::SeqCst);
        self.delay_head_read().await;
        self.remote.get_root(volume, seq).await
    }
    async fn read_hint(
        &self,
        volume: &str,
        cached: Option<&HintToken>,
    ) -> Result<HintRead, RootStoreError> {
        self.remote.read_hint(volume, cached).await
    }
    /// Records each hint attempt, then injects a failure or forwards the write.
    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.hints.lock().unwrap().push(seq);
        if self.fail_hint {
            return Err(RootStoreError::Backend("TEST_SENTINEL".into()));
        }
        self.remote.write_hint(volume, seq).await
    }
    async fn max_seq(&self, volume: &str) -> Result<Option<u64>, RootStoreError> {
        self.delay_head_read().await;
        self.remote.max_seq(volume).await
    }

    async fn max_seq_above(&self, volume: &str, floor: u64) -> Result<Option<u64>, RootStoreError> {
        self.remote.max_seq_above(volume, floor).await
    }
}
impl BinStore for Peer {
    /// Counts bin upload attempts and fails them when the fixture requests it.
    async fn put_bin(&self, digest: &[u8; 32], bytes: Vec<u8>) -> Result<bool, RootStoreError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
        if self.fail_bin_upload.load(Ordering::SeqCst) {
            return Err(RootStoreError::Backend("fixture bin upload failed".into()));
        }
        self.remote.put_bin(digest, bytes).await
    }
    /// Counts metadata uploads before forwarding them to the fixture store.
    async fn put_meta(
        &self,
        volume: &str,
        id: &GrainId,
        bytes: Vec<u8>,
    ) -> Result<bool, RootStoreError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
        self.remote.put_meta(volume, id, bytes).await
    }
    async fn get_meta(&self, volume: &str, id: &GrainId) -> Result<Vec<u8>, RootStoreError> {
        self.remote.get_meta(volume, id).await
    }
    async fn get_bin_range(
        &self,
        digest: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, RootStoreError> {
        self.remote.get_bin_range(digest, offset, len).await
    }
}
impl AuthorityTransport for Peer {
    /// Answers the next status read or reports an unreachable fixture peer.
    async fn status_once(&self, _: &str) -> Result<StatusResponse, AuthorityError> {
        if self.status_unreachable {
            return Err(AuthorityError::Elapsed);
        }
        Ok(self
            .status
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected status"))
    }
    async fn probe_root_once(
        &self,
        volume: &str,
        seq: u64,
    ) -> Result<Option<Vec<u8>>, RootStoreError> {
        self.probes.fetch_add(1, Ordering::SeqCst);
        self.get_root(volume, seq).await
    }
    /// Lands any scheduled rival before applying the candidate's sequence check.
    async fn publish_once(
        &self,
        request: &PublishRequest,
    ) -> Result<PublishResponse, AuthorityError> {
        self.posts.fetch_add(1, Ordering::SeqCst);
        self.operations
            .lock()
            .unwrap()
            .push(request.operation().to_vec());
        if let Some(path) = &self.lock_path {
            assert!(
                Store::open(path).is_err(),
                "the original Store lock must remain held through POST"
            );
        }
        let candidate = request.candidate();
        let rival = self.rival_on_publish.lock().unwrap().take();
        if let Some(rival) = rival {
            assert_eq!(candidate.seq(), rival.seq());
            let id = GrainId::of(&rival.root_bytes);
            let seq = commit(&self.remote, rival).await.unwrap().seq;
            let head = authority_answer::Head::new(Some((seq, id)));
            return validate_publish_answer(
                request,
                409,
                Some("stale-base"),
                &authority_answer::encode(PublishAnswer::StaleBase(head)).unwrap(),
            );
        }
        self.remote
            .put_root(
                request.volume(),
                candidate.seq(),
                candidate.bytes().to_vec(),
            )
            .await
            .unwrap();
        let answer = PublishAnswer::Landed {
            receipt: Receipt {
                position: Position {
                    epoch: request.epoch(),
                    entry_seq: 77,
                },
                root_seq: candidate.seq(),
                stored_id: candidate.id(),
            },
            head: None,
        };
        validate_publish_answer(
            request,
            200,
            None,
            &authority_answer::encode(answer).unwrap(),
        )
    }
}
fn observed() -> StatusResponse {
    validate_status_observation(
        &authority_answer::encode_status(VolumeStatus {
            epoch: Epoch::from_bytes([1; 16]),
            head: None,
            open: None,
        })
        .unwrap(),
    )
    .unwrap()
}
/// The volume every test publishes to.
fn volume() -> VolumeName {
    VolumeName::new("vol".into()).unwrap()
}
/// A saved publication to the test volume under this call's scope.
fn handle(args: &PublishArgs) -> PublicationHandle {
    PublicationHandle {
        scope: scope(args).unwrap().unwrap(),
        volume: args.volume.clone(),
        publication_id: [7; 16],
    }
}
/// Default publication arguments for a scratch store and source.
fn args(dir: &Path) -> PublishArgs {
    let context = granary_client::publication_config::CredentialContext::new("writer").unwrap();
    PublishArgs {
        logging: crate::logging::Flags::default(),
        store_dir: dir.join("store"),
        source: dir.join("source"),
        volume: volume(),
        endpoint: "https://test.invalid".into(),
        bucket: None,
        key_seed: dir.join("seed"),
        tls_pins: Some(vec![[1; 32]]),
        direct_s3: false,
        cache_dir: None,
        cache_size: CacheSize::default(),
        wire: None,
        json: false,
        mode: PublishMode::Auto,
        selection: Selection::Ordinary,
        replace: Replace::Unstated,
        words: PublishWords::default(),
        configuration: PublishConfiguration {
            certificate: Some(dir.join("test-cert")),
            key: Some(dir.join("test-key")),
            context: Some(context),
            ..PublishConfiguration::default()
        },
    }
}
fn setup() -> (Scratch, PublishArgs, Store, SigningKey, Vec<FileIdentity>) {
    let dir = Scratch::new();
    let args = args(&dir.0);
    mkdir(&args.source);
    write(&args.source.join("file"), b"test content");
    write(&args.key_seed, &[9; 32]);
    write(
        args.configuration.key.as_deref().unwrap(),
        b"generated key test material",
    );
    let protected = PublishConfiguration::protected_files(
        identity(&args.key_seed),
        Some(identity(args.configuration.key.as_deref().unwrap())),
    );
    let store = Store::open(&args.store_dir).unwrap();
    let key = SigningKey::from_seed(&[9; 32]).unwrap();
    (dir, args, store, key, protected)
}
/// Runs the server route with the head read from the fixture store.
async fn run(
    args: &PublishArgs,
    peer: &Peer,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    retained: Option<Submission>,
) -> InvocationReport {
    let start = async { Ok(stored_head(args, peer).await) };
    run_from(args, peer, store, signer, protected, retained, start).await
}
/// The newest stored version, without a check of its signature.
async fn stored_head(args: &PublishArgs, peer: &Peer) -> Option<VolumeVersion> {
    let volume = args.volume.as_str();
    let seq = peer.remote.max_seq(volume).await.unwrap()?;
    let root = peer.remote.get_root(volume, seq).await.unwrap().unwrap();
    Some(VolumeVersion {
        seq,
        id: GrainId::of(&root),
    })
}
/// As [`run`], with `start` as the read of the newest version.
async fn run_from(
    args: &PublishArgs,
    peer: &Peer,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    retained: Option<Submission>,
    start: impl HeadRead,
) -> InvocationReport {
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    note_selected_publication(args, retained.as_ref(), &mut report);
    let mut cache = CacheOnDrop(None);
    let served = server(
        args,
        process_credentials().euid,
        peer,
        store,
        signer,
        protected,
        scope(args).unwrap(),
        retained,
        None,
        start,
        &mut cache,
        &mut report,
    );
    Box::pin(served).await;
    report
}
/// As [`run_from`], with a direct write to the store.
async fn run_direct(
    args: &PublishArgs,
    peer: &Peer,
    store: &mut Store,
    signer: &SigningKey,
    protected: &[FileIdentity],
    start: impl HeadRead,
) -> InvocationReport {
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    direct(
        args,
        process_credentials().euid,
        peer,
        store,
        signer,
        protected,
        &mut CacheOnDrop(None),
        &mut report,
        start,
    )
    .await;
    report
}
fn signed_root(key: &SigningKey, seq: u64, stamp: i64) -> Vec<u8> {
    crate::tests::signed_root(volume(), key, seq, stamp)
}

fn record(args: &PublishArgs, key: &SigningKey, phase: Option<Phase>) -> Submission {
    record_at(args, key, phase, 1)
}
/// A [`record`] whose version has this sequence number.
fn record_at(args: &PublishArgs, key: &SigningKey, phase: Option<Phase>, seq: u64) -> Submission {
    let root = signed_root(key, seq, 1);
    let request = RequestIdentity {
        epoch: [1; 16],
        operation: [2; 16],
    };
    let done = Completion {
        seq,
        id: GrainId::of(&root),
        root: root.clone(),
        receipt: None,
    };
    Submission {
        generation: 1,
        publication_id: [7; 16],
        scope: scope(args).unwrap().unwrap(),
        volume: args.volume.clone(),
        frozen: FrozenIntent {
            source_directory: None,
            writer_identity: [3; 16],
            min_prefix_bits: 0,
            initial_root: root.clone(),
        },
        current: if phase.is_none() { None } else { Some(request) },
        candidates: vec![Candidate {
            number: 1,
            role: Role::Active,
            request,
            seq,
            id: GrainId::of(&root),
            root,
            evidence: Evidence {
                started: 1,
                ..Evidence::default()
            },
        }],
        phase: phase.unwrap_or(Phase::Complete(done)),
        last_response: None,
        unavailable_exemptions: 0,
    }
}
fn persist(store: &mut Store, r: &Submission) {
    store
        .publications(process_credentials().euid)
        .unwrap()
        .begin(r)
        .unwrap();
}

thread_local! {
    static AFTER_FINISHED_COMPARISON: std::cell::RefCell<Option<PathBuf>> = const {
        std::cell::RefCell::new(None)
    };
}

/// Applies the fixture edit between comparison and preparing the replacement.
pub(super) fn after_finished_comparison() {
    if let Some(file) = AFTER_FINISHED_COMPARISON.take() {
        write(&file, b"edited after harvest");
    }
}

/// Reads the selected scope's canonical record without advancing its generation.
fn saved_record(store: &mut Store, scope: &Scope, volume: &VolumeName) -> Option<Submission> {
    store
        .publications(process_credentials().euid)
        .unwrap()
        .observe(scope, volume)
        .unwrap()
}

/// The source sentinel requires a live record and never initializes a fresh store.
#[test]
fn dash_without_a_saved_publication_is_a_usage_error() {
    let dir = Scratch::new();
    let mut args = args(&dir.0);
    args.source = "-".into();
    let report = invoke(&args, &process_credentials());
    assert_eq!(report.outcome, Outcome::UsageError);
    assert!(std::fs::symlink_metadata(&args.store_dir).is_err());

    let mut store = Store::open(&args.store_dir).unwrap();
    let scope = scope(&args).unwrap();
    let mut report = InvocationReport::new(None);
    assert!(
        select(
            &args,
            &mut store,
            process_credentials().euid,
            scope.as_ref(),
            &mut report
        )
        .is_err()
    );
    assert_eq!(report.outcome, Outcome::UsageError);
}

/// The source sentinel reports a marker read failure as a local store error.
#[test]
fn dash_with_an_unreadable_marker_reports_a_store_error() {
    let dir = Scratch::new();
    let mut args = args(&dir.0);
    args.source = "-".into();
    mkdir(&args.store_dir);
    mkdir(&args.store_dir.join(granary_client::MARKER_NAME));
    let report = invoke(&args, &process_credentials());
    assert_eq!(report.outcome, Outcome::LocalError);
    assert_ne!(report.diagnostic.as_deref(), Some(SAVED_SOURCE_REQUIRED));
}

/// Explicit new needs a source folder even when an archive blocks ordinary selection.
#[test]
fn dash_with_new_requires_a_folder_before_store_selection() {
    let (_dir, mut args, mut store, key, _) = setup();
    let saved = record(&args, &key, Some(Phase::Ready));
    persist(&mut store, &saved);
    store
        .publications(process_credentials().euid)
        .unwrap()
        .abandon(
            &saved.scope,
            &saved.volume,
            saved.publication_id,
            MayLandAcknowledgement::Acknowledged,
        )
        .unwrap();
    drop(store);
    args.source = "-".into();
    args.selection = Selection::New;
    let report = invoke(&args, &process_credentials());
    assert_eq!(report.outcome, Outcome::UsageError);
    assert_eq!(
        report.diagnostic.as_deref(),
        Some("--new requires a source folder")
    );
}

#[test]
fn mode_status_matrix_and_configured_pair_gate() {
    use granary_client::StatusServiceReason;
    for mode in [
        PublishMode::Auto,
        PublishMode::Authority,
        PublishMode::LegacyServer,
    ] {
        for (status, expected) in [
            (
                observed(),
                if mode == PublishMode::LegacyServer {
                    Preflight::Stop
                } else {
                    Preflight::Coordinator
                },
            ),
            (
                StatusResponse::Refused(StatusRefusal::UnknownVolume),
                match mode {
                    PublishMode::Auto => Preflight::Coordinator,
                    PublishMode::LegacyServer => Preflight::Seam,
                    PublishMode::Authority => Preflight::Stop,
                },
            ),
            (
                StatusResponse::Refused(StatusRefusal::UnknownTarget),
                if mode == PublishMode::LegacyServer {
                    Preflight::Seam
                } else {
                    Preflight::Stop
                },
            ),
            (
                StatusResponse::Refused(StatusRefusal::NoLog),
                Preflight::Stop,
            ),
            (
                StatusResponse::ServiceUnavailable(StatusServiceReason::Fenced),
                Preflight::Stop,
            ),
            (StatusResponse::Internal, Preflight::Stop),
        ] {
            assert_eq!(preflight(mode, &status), expected, "{mode:?} {status:?}");
        }
    }
    let mut a = args(Path::new("/nonexistent/unused"));
    a.configuration.certificate = None;
    a.configuration.key = None;
    assert!(write_admission(&a, true, false).is_err());
    assert!(write_admission(&a, false, false).is_ok());
    a.configuration.context = None;
    assert!(write_admission(&a, false, true).is_err());
}
#[tokio::test]
async fn served_publication_uses_coordinator_post_and_holds_store_lock() {
    let (_dir, a, mut store, key, protected) = setup();
    let mut peer = Peer::new(vec![observed(), observed()]);
    peer.lock_path = Some(a.store_dir.clone());
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.route, Some(Route::Authority));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
    assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
    assert_eq!(
        report
            .completion
            .unwrap()
            .receipt
            .unwrap()
            .position
            .entry_seq,
        77
    );
}
/// A fresh publication with an older saved point reads the head and that
/// point's root. Without the point it reads every version.
#[tokio::test]
async fn publication_root_reads_do_not_grow_with_recorded_history() {
    let (dir, mut a, store, key, protected) = setup();
    drop(store);
    let peer = Peer::new((0..32).map(|_| observed()).collect());
    let mut reads = Vec::new();
    for run_index in 0..14 {
        if run_index == 10 {
            rename(&a.store_dir.join("history"), &dir.0.join("history.old"));
        }
        if run_index == 12 {
            // Something else at that name costs the whole check, no refusal.
            rename(&a.store_dir.join("history"), &dir.0.join("history.older"));
            write(&a.store_dir.join("history"), b"foreign");
        }
        // The first ordinary invocation has no completion to resume.
        a.selection = if run_index == 0 {
            Selection::Ordinary
        } else {
            a.replace = Replace::Newest;
            Selection::New
        };
        write(
            &a.source.join("file"),
            format!("content {run_index}").as_bytes(),
        );
        let mut store = Store::open(&a.store_dir).unwrap();
        let retained = select(
            &a,
            &mut store,
            process_credentials().euid,
            scope(&a).unwrap().as_ref(),
            &mut InvocationReport::new(Some(a.volume.clone())),
        )
        .unwrap();
        assert_eq!(
            retained.as_ref().map(Submission::is_complete),
            (run_index > 0).then_some(true)
        );
        let before = peer.root_reads.load(Ordering::SeqCst);
        let report = run(&a, &peer, &mut store, &key, &protected, retained).await;
        assert_eq!(report.outcome, Outcome::Landed, "run {run_index}");
        assert_eq!(report.completion.unwrap().seq, run_index + 1);
        reads.push(peer.root_reads.load(Ordering::SeqCst) - before);
    }
    assert_eq!(reads[2..10], [reads[2]; 8], "{reads:?}");
    assert_eq!(reads[10], reads[2] + 8, "{reads:?}");
    assert_eq!(reads[11], reads[2], "{reads:?}");
    assert_eq!(reads[12], reads[2] + 10, "{reads:?}");
    assert_eq!(reads[13], reads[2] + 11, "{reads:?}");
}
/// The one publish a `gran publish` run sends is named by `op.publish_bound`
/// under the session's id, with the identity the authority received. The wrong
/// implementations this catches: no emission, an identity other than the
/// wire's, and an emission outside the session's span.
#[tokio::test]
async fn served_publication_binds_the_wire_identity_under_the_session_id() {
    #[derive(Clone, Default)]
    struct Buffer(std::sync::Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (_dir, a, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(), observed()]);
    let out = Buffer::default();
    let (sink, mut worker) = crate::sink::sink_to_writer(out.clone());
    let guard = tracing::subscriber::set_default(granary_client::subscriber(
        granary_client::LogFormat::Json,
        tracing_subscriber::EnvFilter::new("debug"),
        sink,
    ));
    let session = crate::logging::session_span().expect("the test host has entropy");
    let entered = session.enter();
    granary_client::log_config(
        granary_client::LogFormat::Json,
        granary_client::LogDestination::Stderr,
    );
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    drop(entered);
    drop(guard);
    worker.close();
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    let events = |name: &str| -> Vec<&str> {
        text.lines()
            .filter(|l| l.contains(&format!("\"event\":\"{name}\"")))
            .collect()
    };
    let field = |line: &str, key: &str| -> Option<String> {
        line.split(key)
            .nth(1)
            .and_then(|rest| rest.split_once('"'))
            .map(|(value, _)| value.to_owned())
    };
    let wire: Vec<_> = peer
        .operations
        .lock()
        .unwrap()
        .iter()
        .map(|operation| hex(operation))
        .collect();
    let bound = events("op.publish_bound");
    assert_eq!(
        (
            report.outcome,
            wire.len(),
            bound
                .iter()
                .map(|l| field(l, "\"publish_operation\":\""))
                .collect::<Vec<_>>(),
        ),
        (
            Outcome::Landed,
            1,
            wire.iter().cloned().map(Some).collect::<Vec<_>>()
        ),
        "{text}"
    );
    let ids = |lines: &[&str]| -> Vec<Option<String>> {
        lines.iter().map(|l| field(l, "\"op\":\"")).collect()
    };
    let session_id = ids(&events("log.config"));
    assert!(
        matches!(session_id.as_slice(), [Some(id)] if id.starts_with("cor-")),
        "{text}"
    );
    assert_eq!(ids(&bound), session_id, "{text}");
    assert!(bound[0].contains("\"kind\":\"session\""), "{text}");
}
#[tokio::test]
async fn auto_seam_only_from_fresh_bootstrap_unknown_volume() {
    let (_dir, a, mut store, key, protected) = setup();
    let unknown = StatusResponse::Refused(StatusRefusal::UnknownVolume);
    let peer = Peer::new(vec![unknown, observed()]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.route, Some(Route::Authority));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
    for resuming in [false, true] {
        for preflight_unknown in [false, true] {
            for status in [
                observed(),
                unknown,
                StatusResponse::Refused(StatusRefusal::UnknownTarget),
                StatusResponse::Internal,
            ] {
                assert_eq!(
                    bootstrap_seam(PublishMode::Auto, resuming, preflight_unknown, &status),
                    !resuming && preflight_unknown && status == unknown
                );
            }
        }
    }
    let (_dir, a, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(), unknown]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
    assert!(report.publication_id.is_none());
    let (_dir, a, mut store, key, protected) = setup();
    let peer = Peer::new(vec![unknown, unknown]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.route, Some(Route::ServerSeam));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(peer.puts.load(Ordering::SeqCst), 1);
    assert!(report.json().contains("\"token\":\"unknown-volume\""));
    let mut out = Vec::new();
    assert_eq!(
        report.render(false, &mut out, &mut Vec::new()),
        std::process::ExitCode::from(report.outcome.code())
    );
    let human = String::from_utf8(out).unwrap();
    assert!(human.starts_with("published vol seq 1 epoch 1 route=server-seam\n"));
    assert!(human.contains("novel objects "));
    assert!(report.summary.is_some());
    let (_dir, mut a, mut store, key, protected) = setup();
    a.configuration.context = None;
    let peer = Peer::new(vec![observed(), unknown]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn direct_and_seam_keep_exclusive_store_lock_through_commit() {
    for seam_route in [false, true] {
        let (_dir, mut a, mut store, key, protected) = setup();
        let mut peer = Peer::new(vec![StatusResponse::Refused(StatusRefusal::UnknownTarget)]);
        peer.lock_path = Some(a.store_dir.clone());
        let report = if seam_route {
            a.mode = PublishMode::LegacyServer;
            run(&a, &peer, &mut store, &key, &protected, None).await
        } else {
            run_direct(&a, &peer, &mut store, &key, &protected, ready(Ok(None))).await
        };
        assert_eq!(report.outcome, Outcome::Landed);
        assert_eq!(peer.puts.load(Ordering::SeqCst), 1);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    }
}
/// A lost direct write verifies the newest version before printing a retry.
#[tokio::test]
async fn a_direct_write_that_loses_the_race_gives_the_next_command() {
    for (direct_s3, verified) in [(false, true), (false, false), (true, true)] {
        let (_dir, mut a, mut store, key, protected) = setup();
        let mut original = if direct_s3 {
            [
                "it's a $(store)",
                "source",
                "vol",
                "--endpoint",
                "https://test.invalid",
                "--direct-s3",
                "--bucket",
                "fixture",
                "--key-seed",
                "a \"seed\"",
                "--new",
                "--replace",
            ]
            .map(OsString::from)
            .to_vec()
        } else {
            let mut words = call_words(&["--publish-mode", "legacy-server", "--new", "--replace"]);
            // Explicit publisher trust is only accepted on the authority route.
            let publisher = words
                .iter()
                .position(|word| word == "--publisher-key")
                .unwrap();
            drop(words.drain(publisher..publisher + 2));
            words
        };
        let call = parse_words(&original).unwrap();
        a.words = call.words;
        a.replace = call.replace;
        a.mode = call.mode;
        a.selection = call.selection;
        a.direct_s3 = call.direct_s3;
        let mut peer = Peer::new(vec![StatusResponse::Refused(StatusRefusal::UnknownVolume)]);
        let other_key = SigningKey::from_seed(&[8; 32]).unwrap();
        let rival = signed_root(if verified { &key } else { &other_key }, 1, 1);
        let newest = GrainId::of(&rival);
        peer.rival_root = Some(rival);
        let report = if direct_s3 {
            a.configuration = call.configuration;
            a.tls_pins = call.tls_pins;
            a.bucket = call.bucket;
            run_direct(&a, &peer, &mut store, &key, &protected, ready(Ok(None))).await
        } else {
            run(&a, &peer, &mut store, &key, &protected, None).await
        };
        assert_eq!(report.outcome, Outcome::Refused, "{:?}", report.diagnostic);
        let mut err = Vec::new();
        report.render(false, &mut Vec::new(), &mut err);
        let text = String::from_utf8(err).unwrap();
        assert!(
            text.contains("the attempted sequence is occupied by other data"),
            "{text}"
        );
        if !verified {
            assert!(
                text.contains("The newest version could not be verified."),
                "{text}"
            );
            assert!(!text.contains(&newest.to_string()), "{text}");
            assert!(
                !text.lines().any(|line| line.starts_with("  gran publish ")),
                "{text}"
            );
            continue;
        }
        let command = text.lines().next_back().unwrap().trim();
        let mut words = shell_command_args(command, "publish");
        assert!(
            text.contains(&format!("vol has moved on to seq=1 id={newest}.")),
            "{text}"
        );
        assert!(text.contains("After the update, run:"), "{text}");
        // Nothing was saved, so the retry keeps the selection of this call.
        assert_eq!(original.pop().unwrap(), "--replace");
        assert_eq!(words.pop().unwrap(), "--expect-root");
        assert_eq!(words, original);
        let retry = parse_words(&words).unwrap();
        assert_eq!(retry.mode, a.mode);
        assert_eq!(retry.direct_s3, direct_s3);
        assert_eq!(retry.bucket, a.bucket);
        assert_eq!(retry.selection, Selection::New);
        assert_eq!(retry.replace, Replace::Unstated);
    }
}

/// A harvest refusal retains the store reason without exposing marker contents.
#[test]
fn direct_error_reports_harvest_store_reason() {
    let dir = Scratch::new();
    write(
        &dir.0.join(granary_client::MARKER_NAME),
        b"granary-store-version 1\nHARVEST_STORE_MARKER_SENTINEL\n",
    );
    let mismatch = Store::open(&dir.0).expect_err("the incompatible marker must be refused");
    for (error, diagnostic) in [
        (
            StoreError::Incompatible {
                detail: "objects present with no marker (not a GranaryFS store)".into(),
            },
            "harvest: store: incompatible store: objects present with no marker (not a GranaryFS store)",
        ),
        (
            mismatch,
            "harvest: store: incompatible store: marker mismatch; use a store compatible with this build",
        ),
    ] {
        let error = PublishError::Harvest(granary_client::HarvestError::Store(error));
        let mut report = InvocationReport::new(None);
        direct_error(&mut report, &error, false);
        assert_eq!(report.outcome, Outcome::LocalError);
        assert_eq!(report.diagnostic.as_deref(), Some(diagnostic));
    }
}

/// The extra head read must find a verified version at or above the attempted
/// sequence within one budget for both reads.
#[tokio::test(start_paused = true)]
async fn a_lost_race_with_no_usable_head_gives_no_retry_command() {
    use std::time::Duration;

    let call = args(Path::new(""));
    let key = SigningKey::from_seed(&[9; 32]).unwrap();
    let root = signed_root(&key, 1, 1);
    for (attempted, stored, delay) in [
        (1, false, None),
        (2, true, None),
        // Each read alone would fit into the limit of 45 seconds.
        (1, true, Some(Duration::from_secs(23))),
    ] {
        let mut peer = Peer::new(vec![]);
        peer.head_read_delay = delay;
        if stored {
            peer.remote.put_root("vol", 1, root.clone()).await.unwrap();
        }
        let mut report = InvocationReport::new(Some(call.volume.clone()));
        direct_error(
            &mut report,
            &PublishError::LostRace {
                volume: "vol".into(),
                attempted,
                head: attempted,
            },
            true,
        );
        let refusal = report.diagnostic.clone().unwrap();
        report_lost_race(&call, &peer, &key, &mut report, attempted).await;
        assert_eq!(peer.root_reads.load(Ordering::SeqCst), usize::from(stored));
        assert_eq!(report.outcome, Outcome::Refused);
        assert_eq!(
            report.diagnostic,
            Some(format!(
                "{refusal} The newest version could not be verified."
            ))
        );
        let step = report.next_step.as_deref().unwrap();
        assert!(step.starts_with("Check the endpoint and signing key"));
        assert_publish_steps(step, &[]);
    }
}

#[tokio::test]
async fn bootstrap_seam_reuses_coordinator_cache() {
    let (_dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(a.store_dir.parent().unwrap().join("cache"));
    let unknown = StatusResponse::Refused(StatusRefusal::UnknownVolume);
    let peer = Peer::new(vec![unknown, unknown]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
    assert_eq!(report.route, Some(Route::ServerSeam));
    assert_eq!(report.cache.result, "written");
    assert_eq!(peer.puts.load(Ordering::SeqCst), 1);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

#[test]
fn refused_fresh_paths_and_swapped_operands_create_no_files() {
    for case in [
        "swapped",
        "store-in-source",
        "seed-in-store",
        "seed-in-source",
        "cache-in-source",
    ] {
        let (_dir, mut a, store, _, _) = setup();
        drop(store);
        match case {
            "swapped" => std::mem::swap(&mut a.store_dir, &mut a.source),
            "store-in-source" => a.store_dir = a.source.join("new-store"),
            "seed-in-store" => {
                a.store_dir = a.store_dir.with_file_name("new-store");
                a.key_seed = a.store_dir.join("txn/seed");
            }
            "seed-in-source" => {
                a.store_dir = a.store_dir.with_file_name("new-store");
                a.key_seed = a.source.join("seed");
            }
            "cache-in-source" => {
                a.store_dir = a.store_dir.with_file_name("new-store");
                a.cache_dir = Some(a.source.join("new-cache"));
            }
            _ => unreachable!(),
        }
        let before = if case == "swapped" {
            Some(directory_entries(&a.store_dir))
        } else {
            None
        };
        let report = invoke(&a, &process_credentials());
        assert_eq!(report.outcome, Outcome::LocalError, "{case}");
        if let Some(before) = before {
            assert_eq!(directory_entries(&a.store_dir), before, "{case}");
            assert!(report.diagnostic.unwrap().contains("argument order"));
        } else {
            assert!(
                std::fs::symlink_metadata(&a.store_dir).is_err(),
                "{case}: refused invocation created a store"
            );
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "list only fixture directories to detect files created by a refused invocation"
)]
fn directory_entries(path: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

#[test]
fn tls_key_in_store_or_cache_refuses_before_sweep_even_on_resume() {
    for cache_root in [false, true] {
        for aliased in [false, true] {
            let (dir, mut a, mut store, key, _) = setup();
            persist(&mut store, &record(&a, &key, Some(Phase::Ready)));
            drop(store);
            remove(&a.source);
            let root = if cache_root {
                let path = dir.0.join("cache");
                mkdir(&path);
                mkdir(&path.join("txn"));
                a.cache_dir = Some(path.clone());
                path
            } else {
                a.store_dir.clone()
            };
            let tls = root.join("txn/test-key");
            write(&tls, b"GENERATED_TLS_SENTINEL");
            a.configuration.key = Some(if aliased {
                let path = dir.0.join("managed-alias");
                alias(&root, &path);
                path.join("txn/test-key")
            } else {
                tls.clone()
            });
            let report = invoke(&a, &process_credentials());
            assert_eq!(report.outcome, Outcome::LocalError);
            let diagnostic = report.diagnostic.unwrap();
            assert!(diagnostic.contains("client TLS key"), "{diagnostic}");
            assert!(diagnostic.contains(&root.display().to_string()));
            assert_eq!(read_fixture(&tls), b"GENERATED_TLS_SENTINEL");
        }
    }
}

/// Reads a generated fixture to check whether an invocation preserved its bytes.
#[expect(
    clippy::disallowed_methods,
    reason = "inspect only test-owned fixture files after a refusal"
)]
fn read_fixture(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "make only a test-owned seed parent unsafe to exercise the custody diagnostic and remedy"
)]
fn local_diagnostics_preserve_seed_remedy_store_error_and_colliding_roots() {
    let (_dir, mut a, mut store, key, _) = setup();
    persist(&mut store, &record(&a, &key, Some(Phase::Ready)));
    drop(store);
    let unsafe_parent = a.key_seed.with_file_name("unsafe-seed-parent");
    mkdir(&unsafe_parent);
    std::fs::set_permissions(
        &unsafe_parent,
        std::os::unix::fs::PermissionsExt::from_mode(0o777),
    )
    .unwrap();
    a.key_seed = unsafe_parent.join("seed");
    a.configuration.certificate = None;
    a.configuration.key = None;
    let diagnostic = invoke(&a, &process_credentials()).diagnostic.unwrap();
    assert!(diagnostic.contains("unsafe seed ancestor"), "{diagnostic}");
    assert!(diagnostic.contains("Run: chmod g-w"));
    assert!(diagnostic.contains(&unsafe_parent.display().to_string()));
    a.key_seed = unsafe_parent.with_file_name("unused-seed");
    let held = Store::open(&a.store_dir).unwrap();
    let diagnostic = invoke(&a, &process_credentials()).diagnostic.unwrap();
    assert!(
        diagnostic.contains("store is in use by another gran process"),
        "{diagnostic}"
    );
    drop(held);
    a.key_seed = a.store_dir.join("txn/seed");
    let diagnostic = invoke(&a, &process_credentials()).diagnostic.unwrap();
    assert!(diagnostic.contains(&a.key_seed.display().to_string()));
    assert!(diagnostic.contains(&a.store_dir.display().to_string()));
    a.key_seed = unsafe_parent.with_file_name("unused-seed");
    a.cache_dir = Some(a.store_dir.join("cache"));
    let diagnostic = invoke(&a, &process_credentials()).diagnostic.unwrap();
    assert!(diagnostic.contains(&a.cache_dir.as_ref().unwrap().display().to_string()));
    assert!(diagnostic.contains(&a.store_dir.display().to_string()));
    a.cache_dir = None;
    a.store_dir = a.source.join("store");
    let diagnostic = invoke(&a, &process_credentials()).diagnostic.unwrap();
    assert!(diagnostic.contains("must not nest"), "{diagnostic}");
    assert!(diagnostic.contains(&a.store_dir.display().to_string()));
    assert!(diagnostic.contains(&a.source.display().to_string()));
}

#[test]
fn route_diagnostics_name_missing_aws_configuration_without_values() {
    for (provided, missing) in [
        ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
        ("AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID"),
    ] {
        let error = open_publish_route_with_client_credential(
            "https://test.invalid",
            None,
            true,
            Some("test-bucket"),
            None,
            &|name| (name == provided).then(|| "GENERATED_SENTINEL".into()),
        )
        .unwrap_err();
        let diagnostic = route_diagnostic(&error);
        assert!(diagnostic.contains(missing), "{error}: {diagnostic}");
        assert!(!diagnostic.contains("GENERATED_SENTINEL"));
    }
    let error = open_publish_route_with_client_credential(
        "https://userinfo:PRIVATE_SENTINEL@test.invalid",
        Some(vec![[1; 32]]),
        false,
        None,
        None,
        &|_| panic!("server route must not read environment"),
    )
    .unwrap_err();
    let diagnostic = route_diagnostic(&error);
    assert!(diagnostic.contains("userinfo"));
    assert!(!diagnostic.contains("PRIVATE_SENTINEL"));
    assert!(
        !route_diagnostic(&RouteError::Store("PRIVATE_SENTINEL".into()))
            .contains("PRIVATE_SENTINEL")
    );
}

/// An unmarked cache needs safe advice in both text and JSON reports.
#[test]
fn an_unmarked_cache_refusal_explains_how_to_start_fresh() {
    let (dir, mut a, _store, key, _) = setup();
    let path = dir.0.join("cache");
    mkdir(&path);
    write(&path.join("PRIVATE_SENTINEL"), b"keep");
    a.cache_dir = Some(path);
    let mut report = InvocationReport::new(Some(a.volume.clone()));
    assert!(open_cache(&a, &key, &mut CacheOnDrop(None), &mut report).is_err());
    assert_eq!(report.outcome, Outcome::LocalError);
    let diagnostic = report.diagnostic.as_deref().unwrap();
    assert!(diagnostic.contains("empty folder"), "{diagnostic}");
    assert!(
        diagnostic.contains("saved minimum versions"),
        "{diagnostic}"
    );
    let json = report.json();
    assert!(json.contains(diagnostic));
    assert!(!json.contains("PRIVATE_SENTINEL"));
    let mut err = Vec::new();
    assert_eq!(
        report.render(false, &mut Vec::new(), &mut err),
        std::process::ExitCode::FAILURE
    );
    assert!(String::from_utf8(err).unwrap().contains(diagnostic));
}

#[test]
fn local_marker_diagnostics_never_echo_private_contents_or_url_userinfo() {
    let (dir, mut a, store, key, _) = setup();
    drop(store);
    rename(
        &a.store_dir.join(granary_client::MARKER_NAME),
        &dir.0.join("saved-store-marker"),
    );
    write(&a.store_dir.join(granary_client::MARKER_NAME),
        b"granary-store-version 1\n-----BEGIN PRIVATE KEY-----\nPRIVATE_SENTINEL\nhttps://user:PRIVATE_SENTINEL@test.invalid\n");
    let diagnostic = invoke(&a, &process_credentials()).diagnostic.unwrap();
    assert!(diagnostic.contains("incompatible store"), "{diagnostic}");
    assert!(!diagnostic.contains("PRIVATE_SENTINEL"));
    assert!(!diagnostic.contains("BEGIN PRIVATE KEY"));
    a.cache_dir = Some(a.store_dir.with_file_name("cache"));
    let mut cache = CacheOnDrop(None);
    let mut report = InvocationReport::new(Some(a.volume.clone()));
    open_cache(&a, &key, &mut cache, &mut report).unwrap();
    drop(cache);
    rename(
        &a.cache_dir.as_ref().unwrap().join("granary-cache"),
        &dir.0.join("saved-cache-marker"),
    );
    write(&a.cache_dir.as_ref().unwrap().join("granary-cache"),
        b"-----BEGIN PRIVATE KEY-----\nPRIVATE_SENTINEL\nhttps://user:PRIVATE_SENTINEL@test.invalid\n");
    assert!(open_cache(&a, &key, &mut CacheOnDrop(None), &mut report).is_err());
    let diagnostic = report.diagnostic.unwrap();
    assert!(diagnostic.contains("incompatible cache"));
    assert!(!diagnostic.contains("PRIVATE_SENTINEL"));
    assert!(!diagnostic.contains("BEGIN PRIVATE KEY"));
}
#[tokio::test]
async fn fresh_stop_has_no_record_and_pending_remedy_is_rerun() {
    let (_dir, a, mut store, key, protected) = setup();
    for status in [
        StatusResponse::ServiceUnavailable(granary_client::StatusServiceReason::Stopped),
        StatusResponse::Refused(StatusRefusal::NoLog),
        StatusResponse::Internal,
    ] {
        let peer = Peer::new(vec![status]);
        let report = run(&a, &peer, &mut store, &key, &protected, None).await;
        assert!(report.publication_id.is_none());
        assert_eq!(report.retention, Retention::None);
        let mut err = Vec::new();
        assert_eq!(
            report.render(false, &mut Vec::new(), &mut err),
            std::process::ExitCode::from(report.outcome.code())
        );
        let err = String::from_utf8(err).unwrap();
        assert!(!err.contains("submission retained"));
        if matches!(status, StatusResponse::ServiceUnavailable(_)) {
            assert!(err.contains("re-run the invocation"));
            assert!(!err.contains("--recover"));
        }
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn selection_precedes_source_and_continue_differs_from_explicit_recovery() {
    let (_dir, mut a, mut store, key, protected) = setup();
    let probe = Probe {
        cycle: 1,
        seq: 1,
        reason: ProbeReason::Interrupted,
    };
    let r = record(&a, &key, Some(Phase::Unresolved(probe)));
    persist(&mut store, &r);
    remove(&a.source);
    let mut report = InvocationReport::new(Some(a.volume.clone()));
    let selected = select(
        &a,
        &mut store,
        process_credentials().euid,
        scope(&a).unwrap().as_ref(),
        &mut report,
    )
    .unwrap();
    assert!(selected.is_some());
    let peer = Peer::new(vec![]);
    let report = run(&a, &peer, &mut store, &key, &protected, selected.clone()).await;
    assert_eq!(report.outcome, Outcome::Unresolved);
    assert_eq!(peer.probes.load(Ordering::SeqCst), 0);
    assert!(peer.hints.lock().unwrap().is_empty());
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    peer.remote
        .put_root("vol", 1, r.frozen.initial_root.clone())
        .await
        .unwrap();
    a.selection = Selection::Recover(r.publication_id);
    let report = run(&a, &peer, &mut store, &key, &protected, selected).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert!(peer.probes.load(Ordering::SeqCst) > 0);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    a.selection = Selection::Recover([8; 16]);
    assert!(
        select(
            &a,
            &mut store,
            process_credentials().euid,
            scope(&a).unwrap().as_ref(),
            &mut InvocationReport::new(Some(a.volume.clone()))
        )
        .is_err()
    );
}
#[test]
fn new_refuses_incomplete_and_all_direct_routes_guard_foreign_state() {
    let (_dir, mut a, mut store, key, _) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    a.selection = Selection::New;
    let mut report = InvocationReport::new(Some(a.volume.clone()));
    assert!(
        select(
            &a,
            &mut store,
            process_credentials().euid,
            scope(&a).unwrap().as_ref(),
            &mut report
        )
        .is_err()
    );
    assert_eq!(report.publication_id, Some(r.publication_id));
    assert_eq!(report.retention, Retention::Live);
    a.configuration.context = None;
    a.direct_s3 = true;
    assert!(
        select(
            &a,
            &mut store,
            process_credentials().euid,
            None,
            &mut report
        )
        .is_err()
    );
    assert_eq!(
        store
            .publications(process_credentials().euid)
            .unwrap()
            .load(&r.scope, &r.volume)
            .unwrap()
            .unwrap()
            .candidates,
        r.candidates
    );
}
/// An unsettled archive blocks ordinary selection and explicit new can begin.
#[tokio::test]
async fn archive_refusal_and_explicit_new_adapter_reaches_begin() {
    let (_dir, mut a, mut store, key, protected) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    store
        .publications(process_credentials().euid)
        .unwrap()
        .abandon(
            &r.scope,
            &r.volume,
            r.publication_id,
            MayLandAcknowledgement::Acknowledged,
        )
        .unwrap();
    let mut report = InvocationReport::new(Some(a.volume.clone()));
    assert!(
        select(
            &a,
            &mut store,
            process_credentials().euid,
            Some(&r.scope),
            &mut report
        )
        .is_err()
    );
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(report.outcome.code(), 4);
    assert_eq!(report.retention, Retention::Archive);
    assert_eq!(
        report.next_action.as_ref().unwrap().action,
        "to publish again, use --new only if you accept that the archived publication may still land"
    );
    let source = std::mem::replace(&mut a.source, PathBuf::from("-"));
    let mut saved_only = InvocationReport::new(Some(a.volume.clone()));
    assert!(
        select(
            &a,
            &mut store,
            process_credentials().euid,
            Some(&r.scope),
            &mut saved_only
        )
        .is_err()
    );
    assert_eq!(saved_only.outcome, Outcome::Refused);
    assert_eq!(
        saved_only.next_action.unwrap().action,
        "to publish again, use --new only if you accept that the archived publication may still land"
    );
    a.source = source;
    // The no-context CLI checks the same archive before loading a signer or
    // opening a transport, even though the auto fallback checks again.
    let context = a.configuration.context.take();
    drop(store);
    let mut report = invoke(&a, &process_credentials());
    assert_eq!(report.outcome, Outcome::Refused, "{:?}", report.diagnostic);
    assert_eq!(report.retention, Retention::Archive);
    assert!(report.routing_evidence.is_none());
    let mut store = Store::open(&a.store_dir).unwrap();
    a.configuration.context = context;
    a.selection = Selection::New;
    assert!(
        select(
            &a,
            &mut store,
            process_credentials().euid,
            Some(&r.scope),
            &mut report
        )
        .unwrap()
        .is_none()
    );
    let peer = Peer::new(vec![observed(), observed()]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_ne!(report.publication_id, Some(r.publication_id));
    assert_eq!(
        store
            .publications(process_credentials().euid)
            .unwrap()
            .list_archives(&a.volume)
            .unwrap()
            .len(),
        1
    );
}
/// Explicit trust permits a saved signer to be redisplayed and still disallows direct fallback.
#[tokio::test]
async fn explicit_trust_reaches_coordinator_and_refuses_every_seam() {
    let (_dir, mut a, mut store, key, protected) = setup();
    let old = SigningKey::from_seed(&[8; 32]).unwrap();
    let r = record(&a, &old, None);
    persist(&mut store, &r);
    a.source = "-".into();
    let peer = Peer::new(vec![]);
    let refused = run(&a, &peer, &mut store, &key, &protected, Some(r.clone())).await;
    assert_eq!(refused.outcome, Outcome::Refused);
    assert_eq!(
        refused.diagnostic.as_deref(),
        Some("the saved publication was signed by a key that is not trusted now")
    );
    assert!(refused.completion.is_none());
    assert!(refused.next_action.is_none() && refused.next_step.is_none());
    for key in [&key, &old] {
        a.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(key.public_key())))
            .unwrap();
    }
    let winner = r.candidates[0].id;
    let report = run(&a, &peer, &mut store, &key, &protected, Some(r)).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.completion.unwrap().id, winner);
    assert_eq!(report.hint.result, "not-attempted");
    assert!(peer.hints.lock().unwrap().is_empty());
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    let (_dir, mut a, mut store, key, protected) = setup();
    a.configuration
        .publishers
        .push(&format!("ed25519:{}", hex(key.public_key())))
        .unwrap();
    for mode in [PublishMode::Auto, PublishMode::LegacyServer] {
        a.mode = mode;
        let peer = Peer::new(vec![
            StatusResponse::Refused(StatusRefusal::UnknownVolume),
            StatusResponse::Refused(StatusRefusal::UnknownVolume),
        ]);
        let report = run(&a, &peer, &mut store, &key, &protected, None).await;
        assert_eq!(report.outcome, Outcome::LocalError);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn both_protected_identities_reach_authority_and_direct_harvest() {
    for which in [0, 1] {
        for authority in [true, false] {
            let (_dir, mut a, mut store, key, protected) = setup();
            link(
                if which == 0 {
                    &a.key_seed
                } else {
                    a.configuration.key.as_deref().unwrap()
                },
                &a.source.join("ordinary.bin"),
            );
            let peer = Peer::new(vec![observed(), observed()]);
            let report = if authority {
                run(&a, &peer, &mut store, &key, &protected, None).await
            } else {
                a.configuration.key = None;
                a.configuration.certificate = None;
                let mut report = InvocationReport::new(Some(a.volume.clone()));
                let mut cache = CacheOnDrop(None);
                direct(
                    &a,
                    process_credentials().euid,
                    &peer,
                    &mut store,
                    &key,
                    &protected,
                    &mut cache,
                    &mut report,
                    ready(Ok(None)),
                )
                .await;
                report
            };
            assert_eq!(
                report.outcome,
                Outcome::LocalError,
                "identity={which} authority={authority}"
            );
            let diagnostic = report.diagnostic.unwrap();
            assert!(
                diagnostic.contains("protected private key material"),
                "{diagnostic}"
            );
            assert!(diagnostic.contains(&a.source.join("ordinary.bin").display().to_string()));
            assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
            assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
        }
    }
}
#[test]
fn configured_tls_directory_and_symlink_alias_refuse_rename_replacement() {
    let (dir, mut a, _store, _key, _protected) = setup();
    let nested = a.source.join("private");
    mkdir(&nested);
    let key = nested.join("key");
    write(&key, b"generated test key");
    let replacement = dir.0.join("replacement");
    write(&replacement, b"generated replacement");
    rename(&replacement, &key);
    a.configuration.key = Some(key.clone());
    assert!(fresh_source_checks(&a).is_err());
    let aliased = dir.0.join("alias");
    alias(&nested, &aliased);
    a.configuration.key = Some(aliased.join("key"));
    assert!(fresh_source_checks(&a).is_err());
    let source_alias = dir.0.join("source-alias");
    alias(&a.source, &source_alias);
    a.source = source_alias;
    assert!(fresh_source_checks(&a).is_err());
    a.configuration.key = Some(dir.0.join("test-key"));
    assert!(fresh_source_checks(&a).is_ok());
}
#[tokio::test]
async fn completion_winner_drives_cache_anchor_and_redisplay_without_writing_hint() {
    let (_dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(a.store_dir.parent().unwrap().join("cache"));
    let mut r = record(&a, &key, None);
    r.frozen.initial_root = signed_root(&key, 1, 0);
    let winner = signed_root(&key, 4, 1);
    let loser = signed_root(&key, 8, 2);
    assert_ne!(winner, loser);
    assert_ne!(GrainId::of(&winner), GrainId::of(&loser));
    r.candidates.first_mut().unwrap().role = Role::Retired;
    r.candidates.first_mut().unwrap().seq = 4;
    r.candidates.first_mut().unwrap().root.clone_from(&winner);
    r.candidates.first_mut().unwrap().id = GrainId::of(&winner);
    r.candidates.push(Candidate {
        number: 2,
        role: Role::Active,
        request: RequestIdentity {
            epoch: [2; 16],
            operation: [3; 16],
        },
        seq: 8,
        id: GrainId::of(&loser),
        root: loser,
        evidence: Evidence {
            started: 1,
            ..Evidence::default()
        },
    });
    r.phase = Phase::Complete(Completion {
        seq: 4,
        id: GrainId::of(&winner),
        root: winner.clone(),
        receipt: None,
    });
    persist(&mut store, &r);
    a.source = "-".into();
    let mut initial_cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    initial_cache.raise_anchor(&a.volume, Some(2), HintUpdate::Unchanged);
    initial_cache.close().unwrap();
    let peer = Peer::new(vec![]);
    for _ in 0..2 {
        let selected = select(
            &a,
            &mut store,
            process_credentials().euid,
            Some(&r.scope),
            &mut InvocationReport::new(Some(a.volume.clone())),
        )
        .unwrap();
        let report = run(&a, &peer, &mut store, &key, &protected, selected).await;
        assert_eq!(report.outcome, Outcome::Landed);
        assert_eq!(report.completion.as_ref().unwrap().seq, 4);
        assert_eq!(report.completion.unwrap().id, GrainId::of(&winner));
    }
    let cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    assert_eq!(cache.get_root_bytes(&a.volume, 4).unwrap(), winner);
    assert_eq!(cache.read_anchor(&a.volume).unwrap().unwrap().seq, 4);
    cache.close().unwrap();
    assert!(peer.hints.lock().unwrap().is_empty());
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(peer.probes.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn excluded_old_winner_skips_cache_and_hint_and_keeps_higher_floor() {
    let (dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(dir.0.join("cache"));
    let old = SigningKey::from_seed(&[8; 32]).unwrap();
    for k in [&key, &old] {
        a.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(k.public_key())))
            .unwrap();
    }
    let r = record(&a, &old, None);
    persist(&mut store, &r);
    a.source = "-".into();
    let mut cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    cache.raise_anchor(&a.volume, Some(99), HintUpdate::Unchanged);
    cache.close().unwrap();
    let peer = Peer::new(vec![]);
    let report = run(&a, &peer, &mut store, &key, &protected, Some(r)).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.cache.result, "skipped");
    assert_eq!(report.hint.result, "not-attempted");
    assert!(peer.hints.lock().unwrap().is_empty());
    let cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    assert!(cache.get_root_bytes(&a.volume, 1).is_none());
    assert_eq!(cache.read_anchor(&a.volume).unwrap().unwrap().seq, 99);
    cache.close().unwrap();
}
#[test]
fn local_abandon_survives_pin_change_without_loading_credentials_or_source() {
    let (_dir, mut a, mut store, key, _) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    drop(store);
    a.tls_pins = Some(vec![[2; 32]]);
    a.selection = Selection::Abandon(r.publication_id);
    a.key_seed = PathBuf::from("/no-signing-key");
    a.configuration.key = Some(PathBuf::from("/no-client-key"));
    a.configuration.certificate = Some(PathBuf::from("/no-certificate"));
    a.source = PathBuf::from("/no-source");
    let report = invoke(&a, &process_credentials());
    assert_eq!(report.outcome, Outcome::Abandoned);
    assert!(report.pin_difference.is_some());
    let mut store = Store::open(&a.store_dir).unwrap();
    let archives = store
        .publications(process_credentials().euid)
        .unwrap()
        .list_archives(&a.volume)
        .unwrap();
    assert_eq!(
        archives.first().unwrap().submission.candidates,
        r.candidates
    );
    let mut out = Vec::new();
    assert_eq!(
        report.render(false, &mut out, &mut Vec::new()),
        std::process::ExitCode::from(report.outcome.code())
    );
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("wedged volume remains unavailable"));
    assert!(text.contains("all candidates retained"));
}

/// Explicit selections require a store and exclude another process.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect and set the generated lock file's bytes and mode under the scratch root"
)]
fn explicit_selection_requires_an_existing_store() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let bytes = b"user file";
    let (dir, mut a, mut store, key, _) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    a.selection = Selection::Abandon(r.publication_id);
    if granary_client::test_child::in_test_child(
        "publication::tests::explicit_selection_requires_an_existing_store",
        |child| {
            child.env("GRANARY_TEST_LOCKED_STORE", &a.store_dir);
        },
    ) {
        a.store_dir = std::env::var_os("GRANARY_TEST_LOCKED_STORE")
            .unwrap()
            .into();
        for selection in [
            Selection::Abandon(r.publication_id),
            Selection::Recover(r.publication_id),
        ] {
            a.selection = selection;
            let report = invoke(&a, &process_credentials());
            assert_eq!(report.outcome, Outcome::LocalError);
            assert_eq!(
                report.diagnostic,
                Some("store is in use by another gran process".into())
            );
        }
        return;
    }
    drop(store);
    assert_eq!(
        invoke(&a, &process_credentials()).outcome,
        Outcome::Abandoned
    );
    a.selection = Selection::Recover(r.publication_id);
    let report = invoke(&a, &process_credentials());
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(
        report.diagnostic.as_deref(),
        Some("publishing again after abandonment requires explicit acknowledgement")
    );

    let mut failures = Vec::new();
    for (label, selection) in [
        ("abandon", Selection::Abandon(r.publication_id)),
        ("recover", Selection::Recover(r.publication_id)),
    ] {
        a.selection = selection;
        for case in ["missing", "empty", "user-lock"] {
            a.store_dir = dir.0.join(format!("{label}-{case}"));
            let lock = a.store_dir.join("lock");
            if case != "missing" {
                mkdir(&a.store_dir);
            }
            if case == "user-lock" {
                write(&lock, bytes);
                fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
            }
            let report = invoke(&a, &process_credentials());
            let diagnostic = report.diagnostic.as_deref().unwrap_or_default();
            let unchanged = match case {
                "missing" => fs::symlink_metadata(&a.store_dir)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "empty" => directory_entries(&a.store_dir).is_empty(),
                _ => {
                    fs::read(&lock).unwrap() == bytes
                        && fs::metadata(&lock).unwrap().permissions().mode() & 0o777 == 0o644
                        && directory_entries(&a.store_dir) == ["lock"]
                }
            };
            if report.outcome != Outcome::LocalError
                || !diagnostic.contains("no store was found")
                || !diagnostic.contains(a.store_dir.to_str().unwrap())
                || !unchanged
            {
                failures.push((
                    label,
                    case,
                    report.outcome,
                    diagnostic.to_owned(),
                    unchanged,
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(selection, path, outcome, diagnostic, unchanged): {failures:?}"
    );
}

/// Explicit recovery reports a missing store even when the source overlaps it.
#[test]
fn explicit_recovery_reports_a_missing_store_at_the_source() {
    let (_dir, mut a, store, key, _) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    drop(store);
    a.store_dir = a.source.clone();
    write(&a.store_dir.join(granary_client::MARKER_NAME), b"user file");
    let entries = directory_entries(&a.store_dir);
    let credentials = process_credentials();
    let ordinary = invoke(&a, &credentials);
    assert_eq!(ordinary.outcome, Outcome::LocalError);
    assert!(ordinary.diagnostic.unwrap().contains("must not nest"));
    assert_eq!(directory_entries(&a.store_dir), entries);

    a.selection = Selection::Recover(r.publication_id);
    let recovery = invoke(&a, &credentials);
    assert_eq!(recovery.outcome, Outcome::LocalError);
    assert_eq!(
        (recovery.diagnostic, directory_entries(&a.store_dir)),
        (
            Some(format!("no store was found at {}", a.store_dir.display())),
            entries,
        )
    );
}

/// Explicit selections normalize the writer lock and sweep established stores.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "vary the lock file and inspect staging files under the scratch root"
)]
fn explicit_selection_repairs_and_sweeps_the_store() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let mut failures = Vec::new();
    for abandon in [true, false] {
        for case in ["clean", "public-lock", "missing-lock", "staged"] {
            let (_dir, mut a, mut store, key, _) = setup();
            let r = record(&a, &key, Some(Phase::Ready));
            persist(&mut store, &r);
            drop(store);
            let lock = a.store_dir.join("lock");
            let staged = a.store_dir.join("txn/staged");
            match case {
                "public-lock" => {
                    write(&lock, b"old lock contents");
                    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
                }
                "missing-lock" => fs::remove_file(&lock).unwrap(),
                "staged" => write(&staged, b"orphan staging"),
                _ => {}
            }
            remove(&a.source);
            let expected = if abandon {
                a.selection = Selection::Abandon(r.publication_id);
                Outcome::Abandoned
            } else {
                a.selection = Selection::Recover(r.publication_id);
                a.mode = PublishMode::LegacyServer;
                Outcome::Refused
            };
            let report = invoke(&a, &process_credentials());
            let mode = fs::metadata(&lock)
                .ok()
                .map(|m| m.permissions().mode() & 0o777);
            let swept = fs::symlink_metadata(&staged)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            if report.outcome != expected
                || (!abandon
                    && report.diagnostic.as_deref()
                        != Some("retained publication requires authority recovery"))
                || mode != Some(0o600)
                || !fs::read(&lock).is_ok_and(|bytes| bytes.is_empty())
                || !swept
            {
                failures.push((
                    a.selection,
                    case,
                    report.outcome,
                    report.diagnostic,
                    mode,
                    swept,
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn parser_ids_modes_acknowledgement_and_json_option_position() {
    assert_eq!(
        parse_id("00000000000000000000000000000000").unwrap(),
        [0; 16]
    );
    for invalid in [
        "",
        "00",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "gggggggggggggggggggggggggggggggg",
    ] {
        assert!(parse_id(invalid).is_err());
    }
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let base = [
        "store",
        "-",
        "vol",
        "--endpoint",
        "https://test.invalid",
        "--pin",
        &pin,
        "--key-seed",
        "seed",
        "--credential-context",
        "writer",
    ];
    for (extra, want_json) in [
        (vec!["--json", "--unregistered"], true),
        (vec!["--unregistered", "--json"], true),
        (vec!["--client-key", "--json"], false),
        (vec!["--endpoint", "--json"], false),
        (
            vec!["--abandon", "07070707070707070707070707070707", "--json"],
            true,
        ),
        (vec!["--acknowledge-may-land", "--json"], true),
        (
            vec![
                "--new",
                "--recover",
                "07070707070707070707070707070707",
                "--json",
            ],
            true,
        ),
    ] {
        let input: Vec<OsString> = base
            .iter()
            .copied()
            .chain(extra)
            .map(OsString::from)
            .collect();
        let mut json = false;
        let result = crate::parse_publish_checked(
            &input,
            &|_| None,
            &mut PublishConfiguration::default(),
            &mut json,
        );
        if let Ok(parsed) = result {
            assert_eq!(parsed.endpoint, "--json");
        }
        assert_eq!(json, want_json);
    }
    let input: Vec<OsString> = base
        .iter()
        .copied()
        .chain([
            "--abandon",
            "07070707070707070707070707070707",
            "--acknowledge-may-land",
        ])
        .map(OsString::from)
        .collect();
    assert!(crate::tests::parse_publish(&input, &|_| None).is_ok());
    for extra in [
        vec!["--abandon", "07070707070707070707070707070707"],
        vec!["--acknowledge-may-land"],
        vec!["--new", "--recover", "07070707070707070707070707070707"],
    ] {
        let input: Vec<OsString> = base
            .iter()
            .copied()
            .chain(extra)
            .map(OsString::from)
            .collect();
        assert!(crate::tests::parse_publish(&input, &|_| None).is_err());
    }
}
/// Parses a `gran publish` command with these arguments.
fn parse_words(words: &[OsString]) -> Result<PublishArgs, String> {
    crate::tests::parse_publish(words, &|_| None)
}
/// Checks the commands in a next step with the publish parser.
#[track_caller]
fn assert_publish_steps(step: &str, expected: &[(Selection, Replace)]) {
    let mut commands = step.lines().filter(|line| line.starts_with("  gran "));
    for &(selection, replace) in expected {
        let mut words = shell_command_args(commands.next().unwrap().trim(), "publish");
        if matches!(selection, Selection::Abandon(_)) {
            assert_eq!(
                parse_words(&words).unwrap_err(),
                "--abandon requires --acknowledge-may-land"
            );
            words.push("--acknowledge-may-land".into());
        }
        let call = parse_words(&words).unwrap();
        assert_eq!((call.selection, call.replace), (selection, replace));
    }
    assert_eq!(commands.next(), None);
}
/// The arguments of a complete `gran publish` call, whose store path and key
/// path need quotes, with these options after them.
fn call_words(extra: &[&str]) -> Vec<OsString> {
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let publisher = format!("ed25519:{}", "ab".repeat(32));
    [
        "it's a $(store)",
        "source",
        "vol",
        "--endpoint",
        "https://test.invalid",
        "--pin",
        &pin,
        "--key-seed",
        "a \"seed\"",
        "--credential-context",
        "writer",
        "--client-cert",
        "a certificate",
        "--client-key",
        "a key",
        "--publisher-key",
        &publisher,
        "--publish-mode",
        "authority",
    ]
    .iter()
    .chain(extra)
    .map(OsString::from)
    .collect()
}
/// A legacy call with client files can use the scope from its saved publication.
#[test]
fn a_retained_publication_refused_by_legacy_mode_gives_the_recovery_command() {
    let (_dir, a, mut store, key, _) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    for context in [false, true] {
        let mut words = call_words(&["--replace"]);
        *words.iter_mut().find(|word| *word == "authority").unwrap() = "legacy-server".into();
        if !context {
            let context = words
                .iter()
                .position(|word| word == "--credential-context")
                .unwrap();
            drop(words.drain(context..context + 2));
        }
        let call = parse_words(&words).unwrap();
        let mut report = InvocationReport::new(Some(call.volume.clone()));
        assert!(
            select(
                &call,
                &mut store,
                process_credentials().euid,
                scope(&call).unwrap().as_ref(),
                &mut report,
            )
            .is_err()
        );
        assert_eq!(report.outcome, Outcome::Refused);
        assert_eq!(report.retention, Retention::Live);
        let mut err = Vec::new();
        report.render(false, &mut Vec::new(), &mut err);
        let text = String::from_utf8(err).unwrap();
        let command = text.lines().next_back().unwrap().trim();
        let words = shell_command_args(command, "publish");
        let retry = parse_words(&words).unwrap();
        assert_eq!(retry.mode, PublishMode::Authority);
        assert_eq!(retry.selection, Selection::Recover(r.publication_id));
        assert_eq!(retry.replace, Replace::Unstated);
        assert_eq!(scope(&retry).unwrap(), Some(r.scope.clone()));
        assert_eq!(
            retry.configuration.certificate,
            call.configuration.certificate
        );
        assert_eq!(retry.configuration.key, call.configuration.key);

        let mut call_without_key = call;
        call_without_key.configuration.key = None;
        assert_eq!(
            call_without_key.retained_route_step(&r.scope, r.publication_id),
            "Supply --client-cert and --client-key to recover the saved publication through its authority."
        );
    }
    // The saved publication can belong to another context than the one given,
    // and a cache folder can belong to another endpoint than the saved one.
    let mut words = call_words(&[
        "--cache-dir",
        "cache",
        "--cache-size",
        "20GiB",
        "--expect-root",
        "none",
    ]);
    *words.iter_mut().find(|word| *word == "writer").unwrap() = "other".into();
    let call = parse_words(&words).unwrap();
    assert_ne!(scope(&call).unwrap(), Some(r.scope.clone()));
    let command = call.retained_route_step(&r.scope, r.publication_id);
    let retry = parse_words(&shell_command_args(&command, "publish")).unwrap();
    assert_eq!(scope(&retry).unwrap(), Some(r.scope));
    assert_eq!(retry.cache_dir, None);
    assert_eq!(retry.cache_size, CacheSize::default());
    assert_eq!(retry.replace, Replace::Unstated);
}

/// A bucket call lacks the client files for recovery but can give up a local record.
#[test]
fn a_retained_publication_refused_by_direct_s3_names_the_missing_client_files() {
    let (_dir, a, mut store, key, _) = setup();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    let mut words = [
        "store",
        "source",
        "vol",
        "--direct-s3",
        "--endpoint",
        "https://s3.invalid",
        "--bucket",
        "bucket",
        "--key-seed",
        "seed",
        "--replace",
    ]
    .map(OsString::from)
    .to_vec();
    for new in [false, true] {
        if new {
            words.push("--new".into());
        }
        let call = parse_words(&words).unwrap();
        let mut report = InvocationReport::new(Some(call.volume.clone()));
        assert!(
            select(
                &call,
                &mut store,
                process_credentials().euid,
                None,
                &mut report
            )
            .is_err()
        );
        assert_eq!(report.outcome, Outcome::Refused);
        let step = report.next_step.unwrap();
        assert!(step.starts_with("Supply --client-cert and --client-key to recover"));
        assert!(!step.contains("--recover"), "{step}");
        let command = step
            .lines()
            .find(|line| line.starts_with("  gran publish "));
        if new {
            let mut words = shell_command_args(command.unwrap().trim(), "publish");
            assert_eq!(
                parse_words(&words).unwrap_err(),
                "--abandon requires --acknowledge-may-land"
            );
            words.push("--acknowledge-may-land".into());
            let abandon = parse_words(&words).unwrap();
            assert_eq!(abandon.mode, PublishMode::Auto);
            assert_eq!(abandon.replace, Replace::Unstated);
            assert_eq!(abandon.selection, Selection::Abandon(r.publication_id));
            assert_eq!(scope(&abandon).unwrap(), Some(r.scope.clone()));
        } else {
            assert_eq!(step.lines().count(), 1);
        }
    }
}
/// The guide covers recovery after the last attempt of a run was refused.
#[test]
fn publication_guide_describes_recovery_after_exit_three() {
    let guide = include_str!("../../../../docs/client-publication-configuration.md");
    let section = guide
        .split_once("## When another version arrives first")
        .unwrap()
        .1
        .split_once("## Recovery and local abandonment")
        .unwrap()
        .0;
    assert!(section.contains(
        "| In the answer to the last attempt of a run | 3 | Run the printed recovery command"
    ));
    assert!(section.contains("Every row gives the next commands"));
    assert!(section.contains("a plain rerun can exit with 5 before checking the newest"));
}

/// `--expect-root` and `--replace` say which version a publication may replace.
/// They exclude each other, and a local abandonment takes neither.
#[test]
fn parser_takes_one_statement_about_the_version_to_replace() {
    let root = GrainId::of(b"root");
    let (id, other) = (root.to_string(), GrainId::of(b"other").to_string());
    for (extra, expected) in [
        (vec![], Replace::Unstated),
        (vec!["--replace"], Replace::Newest),
        (vec!["--expect-root", "none"], Replace::Expected(None)),
        (vec!["--expect-root", &id], Replace::Expected(Some(root))),
        (
            vec!["--new", "--expect-root", &id, "--expect-root", &id],
            Replace::Expected(Some(root)),
        ),
    ] {
        assert_eq!(parse_words(&call_words(&extra)).unwrap().replace, expected);
    }
    for extra in [
        vec!["--expect-root"],
        vec!["--expect-root", "blake3:00"],
        vec!["--expect-root", &id, "--expect-root", &other],
        vec!["--expect-root", &id, "--replace"],
        vec!["--replace", "--expect-root", "none"],
        vec![
            "--abandon",
            "07070707070707070707070707070707",
            "--acknowledge-may-land",
            "--replace",
        ],
    ] {
        assert!(parse_words(&call_words(&extra)).is_err(), "{extra:?}");
    }
}
/// A next command repeats the call word for word, except for the options that
/// must change. The parser takes it, for `--abandon` once consent is added.
#[test]
fn a_next_command_repeats_the_call_with_other_options() {
    let id = "07070707070707070707070707070707";
    let root_id = GrainId::of(b"root");
    let root = root_id.to_string();
    let named = ["--expect-root", root.as_str()];
    let cache = ["--cache-dir", "a cache", "--cache-size", "20GiB"];
    let wire = [
        "--wire-snapshot",
        "a snapshot",
        "--wire-run-id",
        "run",
        "--wire-role",
        "publisher",
    ];
    let output = [&cache[..], &wire].concat();
    for (given, start, kept) in [
        (&["--new"][..], &named[..], Replace::Expected(Some(root_id))),
        (&["--recover", id], &["--replace"], Replace::Newest),
    ] {
        let mut call =
            parse_words(&call_words(&[output.as_slice(), given, start].concat())).unwrap();
        (call.logging, _) =
            crate::logging::Flags::split(["--log-format", "json"].map(OsString::from)).unwrap();
        for (command, extra, selection, replace) in [
            (
                call.recover_command(id),
                [output.as_slice(), &["--recover", id]].concat(),
                Selection::Recover([7; 16]),
                Replace::Unstated,
            ),
            (
                call.abandon_command(id),
                vec!["--abandon", id],
                Selection::Abandon([7; 16]),
                Replace::Unstated,
            ),
            (
                call.next_command(&[SELECTION, START], &format!("--expect-root {root}")),
                [output.as_slice(), &named].concat(),
                Selection::Ordinary,
                Replace::Expected(Some(root_id)),
            ),
            (
                call.next_command(&[SELECTION], ""),
                [output.as_slice(), start].concat(),
                Selection::Ordinary,
                kept,
            ),
        ] {
            assert_eq!(command.lines().count(), 1, "{command:?}");
            assert!(command.starts_with("gran --log-format 'json' publish "));
            let mut words = shell_command_args(&command, "publish");
            assert_eq!(words, call_words(&extra), "{command}");
            if matches!(selection, Selection::Abandon(_)) {
                assert_eq!(
                    parse_words(&words).unwrap_err(),
                    "--abandon requires --acknowledge-may-land"
                );
                words.push("--acknowledge-may-land".into());
            }
            let parsed = parse_words(&words).unwrap();
            assert_eq!((parsed.selection, parsed.replace), (selection, replace));
        }
    }
    // The options that the command for giving up leaves out are refused beside it.
    for left_out in [
        &["--new"][..],
        &["--recover", id],
        &["--expect-root", "none"],
        &["--replace"],
        &cache,
        &["--cache-size", "20GiB"],
        &["--wire-snapshot", "file"],
        &["--wire-run-id", "run"],
        &["--wire-role", "role"],
    ] {
        let extra = [&["--abandon", id, "--acknowledge-may-land"], left_out].concat();
        assert!(parse_words(&call_words(&extra)).is_err(), "{extra:?}");
    }
}

/// An exhausted upload reports exit 6 with a pasteable command for either retention state.
#[test]
fn upload_retry_exhaustion_gives_the_command_to_continue() {
    let words = call_words(&["--replace"]);
    let args = parse_words(&words).unwrap();
    for id in [None, Some([7; 16])] {
        let mut report = InvocationReport::new(Some(args.volume.clone()));
        report.publication_id = id;
        if id.is_some() {
            report.retention = Retention::Live;
        }
        report_upload_retry_exhausted(&args, &mut report, std::time::Duration::from_secs(298));
        assert_eq!(report.outcome.code(), 6);
        let diagnostic = report.diagnostic.unwrap();
        assert!(diagnostic.contains("at least 5 minutes"));
        assert!(diagnostic.contains("298.0s"));
        assert!(diagnostic.contains("no version was published"));
        let command = report
            .next_step
            .as_deref()
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .trim();
        let expected = if let Some(id) = id {
            call_words(&["--recover", &hex(&id)])
        } else {
            words.clone()
        };
        assert_eq!(shell_command_args(command, "publish"), expected);
    }
}
/// A variable set only for this call is gone when its next command runs, so the
/// command carries the pins that came from the variable.
#[test]
fn a_next_command_includes_pins_from_the_environment() {
    let mut words = call_words(&[]);
    let option = words.iter().position(|word| word == "--pin").unwrap();
    drop(words.drain(option..option + 2));
    let pins = [[1; 32], [2; 32]].map(|pin| granary_net::config::render_tls_pin(&pin));
    // The variable may hold line breaks, which a printed command cannot.
    let raw = pins.join(",\n");
    let call = crate::tests::parse_publish(&words, &|name| {
        (name == granary_net::config::ENV_TLS_PINS).then(|| raw.clone())
    })
    .unwrap();
    let command = call.next_command(&[], "--new");
    for pin in pins {
        words.extend(["--pin".into(), pin.into()]);
    }
    words.push("--new".into());
    assert_eq!(shell_command_args(&command, "publish"), words);
}
/// An input that does not fit on a line as text is named and not shown.
#[test]
fn a_next_command_names_an_input_it_cannot_show() {
    use std::os::unix::ffi::OsStringExt as _;
    let replace = |index: usize, value: OsString| {
        let mut words = call_words(&[]);
        words[index] = value;
        words
    };
    for (words, input) in [
        (
            replace(0, OsString::from_vec(b"store \xff".to_vec())),
            "the store path",
        ),
        (replace(1, "new\nline".into()), "the source folder"),
        (replace(8, "new\nline".into()), "--key-seed"),
    ] {
        let call = parse_words(&words).unwrap();
        assert_eq!(
            call.recover_command("07"),
            format!(
                "Supply {input} when running gran publish --recover 07; \
                 its value cannot be included in a terminal command."
            )
        );
    }
}
/// The note on the earlier publication does not end up in the printed command.
#[test]
fn a_previous_completion_is_noted_before_the_next_command() {
    let mut report = InvocationReport::new(None);
    report.previous_completion_id = Some([7; 16]);
    let newest = VolumeVersion {
        seq: 2,
        id: GrainId::of(b"theirs"),
    };
    recovery_error(
        &mut report,
        &parse_words(&call_words(&["--new"])).unwrap(),
        &RecoveryError::ParentChanged(Some(newest)),
    );
    let first = report.diagnostic.as_deref().unwrap();
    assert!(
        first.ends_with("; previously completed publication=07070707070707070707070707070707"),
        "{first}"
    );
    assert!(!report.json().contains("gran publish"));
    let step = report.next_step.unwrap();
    let mut words = shell_command_args(step.lines().next_back().unwrap().trim(), "publish");
    assert_eq!(words, call_words(&["--new", "--expect-root"]));
    words.push(newest.id.to_string().into());
    let retry = parse_words(&words).unwrap();
    assert_eq!(retry.selection, Selection::New);
    assert_eq!(retry.replace, Replace::Expected(Some(newest.id)));
}

/// Supplying the verified root to a refused fresh call's retry publishes the updated tree even when
/// the store still holds a completed publication.
#[tokio::test]
async fn a_retry_before_saving_publishes_the_updated_source() {
    let (_dir, a, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(), observed()]);
    let first = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(first.outcome, Outcome::Landed, "{:?}", first.diagnostic);

    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let words = [
        a.store_dir.to_str().unwrap(),
        a.source.to_str().unwrap(),
        a.volume.as_str(),
        "--endpoint",
        &a.endpoint,
        "--pin",
        &pin,
        "--key-seed",
        a.key_seed.to_str().unwrap(),
        "--credential-context",
        "writer",
        "--client-cert",
        a.configuration
            .certificate
            .as_ref()
            .unwrap()
            .to_str()
            .unwrap(),
        "--client-key",
        a.configuration.key.as_ref().unwrap().to_str().unwrap(),
        "--new",
    ]
    .map(OsString::from);
    let first_root = first.completion.as_ref().unwrap().id;
    let mut words = words.to_vec();
    words.extend(["--expect-root".into(), first_root.to_string().into()]);
    let call = parse_words(&words).unwrap();
    let (_rival_dir, mut rival, mut rival_store, ..) = setup();
    rival.mode = PublishMode::LegacyServer;
    rival.replace = Replace::Expected(Some(first_root));
    let unserved = StatusResponse::Refused(StatusRefusal::UnknownVolume);
    *peer.status.lock().unwrap() = vec![observed(), unserved, observed()].into();
    let start = async {
        let newest = stored_head(&call, &peer).await;
        let theirs = run(&rival, &peer, &mut rival_store, &key, &protected, None);
        let landed = Box::pin(theirs).await;
        assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
        assert_eq!(landed.completion.unwrap().seq, 2);
        Ok(newest)
    };
    let refused = run_from(&call, &peer, &mut store, &key, &protected, None, start).await;
    assert_eq!(
        refused.outcome,
        Outcome::Refused,
        "{:?}",
        refused.diagnostic
    );
    let step = refused.next_step.unwrap();
    let mut words = shell_command_args(step.lines().next_back().unwrap().trim(), "publish");
    assert_eq!(words.last().unwrap(), "--expect-root");
    words.push(
        stored_head(&call, &peer)
            .await
            .unwrap()
            .id
            .to_string()
            .into(),
    );
    let retry = parse_words(&words).unwrap();
    let retained = select(
        &retry,
        &mut store,
        process_credentials().euid,
        scope(&retry).unwrap().as_ref(),
        &mut InvocationReport::new(Some(retry.volume.clone())),
    )
    .unwrap()
    .unwrap();
    assert!(retained.is_complete());
    assert_eq!(Some(retained.publication_id), first.publication_id);

    write(&retry.source.join("file"), b"updated source");
    *peer.status.lock().unwrap() = vec![observed(), observed()].into();
    let again = run(&retry, &peer, &mut store, &key, &protected, Some(retained)).await;
    assert_eq!(again.outcome, Outcome::Landed, "{:?}", again.diagnostic);
    let winner = again.completion.unwrap();
    assert_eq!(winner.seq, 3);
    assert_eq!(stored_head(&retry, &peer).await.unwrap().id, winner.id);
    let (updated, _) = harvest_excluding_files(&retry.source, &store, &protected).unwrap();
    assert_ne!(Some(updated), first.completion.unwrap().manifest_root);
    assert_eq!(winner.manifest_root, Some(updated));
}

/// A retry leaves out an endpoint that a later one replaced, and is withheld
/// when the endpoint in use can hold a secret.
#[test]
fn a_retry_shows_only_the_endpoint_in_use() {
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    for (route, endpoint) in [
        (&["--pin", pin.as_str()][..], "https://test.invalid"),
        (
            &["--direct-s3", "--bucket", "bucket"][..],
            "http://s3.invalid/",
        ),
    ] {
        let operands = ["store", "source", "vol", "--key-seed", "seed"];
        let mut words: Vec<OsString> = operands
            .into_iter()
            .chain(route.iter().copied())
            .chain(["--endpoint", endpoint])
            .map(OsString::from)
            .collect();
        let call = parse_words(&words).unwrap();
        let mut report = InvocationReport::new(Some(call.volume.clone()));
        moved_before_saving(&call, &mut report, None);
        let step = report.next_step.as_deref().unwrap();
        assert_eq!(
            shell_command_args(step.lines().next_back().unwrap().trim(), "publish"),
            words
        );

        let last_endpoint = words.len() - 2;
        for replaced in [
            "https://test.invalid?token=TEST_SENTINEL",
            "https:/name:TEST_SENTINEL@test.invalid",
            "https://test.invalid/",
        ] {
            let mut repeated = words.clone();
            drop(repeated.splice(
                last_endpoint..last_endpoint,
                ["--endpoint", replaced].map(OsString::from),
            ));
            let call = parse_words(&repeated).unwrap();
            assert_eq!(call.endpoint, endpoint);
            moved_before_saving(&call, &mut report, None);
            let step = report.next_step.as_deref().unwrap();
            assert_eq!(
                shell_command_args(step.lines().next_back().unwrap().trim(), "publish"),
                words
            );
        }

        *words.last_mut().unwrap() = "https:/name:TEST_SENTINEL@test.invalid".into();
        let call = parse_words(&words).unwrap();
        moved_before_saving(&call, &mut report, None);
        let mut err = Vec::new();
        report.render(false, &mut Vec::new(), &mut err);
        let text = String::from_utf8(err).unwrap();
        assert!(
            text.contains("Supply --endpoint when running gran publish"),
            "{text}"
        );
        assert!(!text.contains("TEST_SENTINEL"), "{text}");
        assert!(!text.lines().any(|line| line.starts_with("  gran publish ")));
    }
}
#[tokio::test]
async fn source_nesting_refuses_before_seed_creation_with_valid_control() {
    let (_dir, mut a, mut store, key, protected) = setup();
    let original = a.key_seed.clone();
    a.key_seed = a.source.join("new-seed");
    let peer = Peer::new(vec![observed(), observed(), observed()]);
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::LocalError);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    a.key_seed = original;
    let report = run(&a, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
}

/// A held cache lock leaves cache state alone on landing and on redisplay.
#[tokio::test]
async fn degraded_cache_skips_winner_writes_but_keeps_landing_and_hint() {
    let (dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(dir.0.join("cache"));
    let origin = cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key()));
    let held = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &origin,
    )
    .unwrap();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    a.source = "-".into();
    let peer = Peer::new(vec![]);
    let scope = r.scope.clone();
    let winner = r.candidates[0].id;
    let mut selected = Some(r);
    for hint in ["written", "not-attempted"] {
        let report = run(&a, &peer, &mut store, &key, &protected, selected).await;
        assert_eq!(report.outcome, Outcome::Landed);
        assert_eq!(report.completion.unwrap().id, winner);
        assert_eq!(report.cache.result, "skipped");
        assert_eq!(report.hint.result, hint);
        assert!(held.get_root_bytes(&a.volume, 1).is_none());
        assert!(held.read_anchor(&a.volume).unwrap().is_none());
        assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        selected = saved_record(&mut store, &scope, &a.volume);
        assert!(selected.as_ref().unwrap().is_complete());
    }
    held.close().unwrap();
}

#[tokio::test]
async fn auto_without_context_bootstraps_before_seam_or_context_refusal() {
    for (status, outcome, route, puts) in [
        (
            StatusResponse::Refused(StatusRefusal::UnknownVolume),
            Outcome::Landed,
            Some(Route::ServerSeam),
            1,
        ),
        (observed(), Outcome::LocalError, None, 0),
    ] {
        let (_dir, mut a, mut store, key, protected) = setup();
        a.configuration.context = None;
        let peer = Peer::new(vec![
            StatusResponse::Refused(StatusRefusal::UnknownVolume),
            status,
        ]);
        let report = run(&a, &peer, &mut store, &key, &protected, None).await;
        assert_eq!(report.outcome, outcome);
        assert_eq!(report.route, route);
        assert_eq!(peer.puts.load(Ordering::SeqCst), puts);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert!(peer.status.lock().unwrap().is_empty());
    }
}

#[test]
fn failed_new_keeps_previous_completion_identity_separate_from_attempt_retention() {
    let (_dir, mut a, mut store, key, _) = setup();
    let r = record(&a, &key, None);
    persist(&mut store, &r);
    drop(store);
    a.selection = Selection::New;
    let report = invoke(&a, &process_credentials());
    assert_eq!(report.outcome, Outcome::LocalError);
    assert_eq!(report.previous_completion_id, Some(r.publication_id));
    assert!(report.publication_id.is_none());
    assert_eq!(report.retention, Retention::None);
    assert!(
        report
            .diagnostic
            .as_ref()
            .unwrap()
            .contains(&hex(&r.publication_id))
    );
}

#[test]
fn invoke_reports_retained_id_without_advancing_generation_on_admission_failure() {
    let (_dir, a, mut store, key, _) = setup();
    let r = record(
        &a,
        &key,
        Some(Phase::Unresolved(Probe {
            cycle: 1,
            seq: 1,
            reason: ProbeReason::Interrupted,
        })),
    );
    persist(&mut store, &r);
    drop(store);
    remove(&a.source);
    let report = invoke(&a, &process_credentials());
    assert_eq!(report.outcome, Outcome::LocalError);
    assert_eq!(report.publication_id, Some(r.publication_id));
    assert_eq!(report.retention, Retention::Live);
    let mut store = Store::open(&a.store_dir).unwrap();
    let loaded = store
        .publications(process_credentials().euid)
        .unwrap()
        .observe(&r.scope, &r.volume)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.generation, r.generation);
    assert_eq!(loaded.candidates, r.candidates);
}

/// Cache admission failure is advisory both when landing and when redisplaying.
#[tokio::test]
async fn cache_admission_failure_is_advisory_and_hint_still_repairs() {
    let (dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(dir.0.join("cache"));
    let cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    let volume_dir = a
        .cache_dir
        .as_ref()
        .unwrap()
        .join("roots")
        .join(a.volume.as_str());
    mkdir(&volume_dir);
    mkdir(&volume_dir.join("00000000000000000001"));
    cache.close().unwrap();
    let r = record(&a, &key, Some(Phase::Ready));
    persist(&mut store, &r);
    a.source = "-".into();
    let peer = Peer::new(vec![]);
    let scope = r.scope.clone();
    let winner = r.candidates[0].id;
    let mut selected = Some(r);
    for hint in ["written", "not-attempted"] {
        let report = run(&a, &peer, &mut store, &key, &protected, selected).await;
        assert_eq!(report.outcome, Outcome::Landed);
        assert_eq!(report.completion.as_ref().unwrap().id, winner);
        assert_eq!(report.cache.result, "failed");
        assert_eq!(report.cache.reason, Some("root or anchor admission failed"));
        assert_eq!(report.hint.result, hint);
        assert!(
            report
                .next_step
                .as_deref()
                .unwrap()
                .ends_with("\n  gran publish")
        );
        assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        assert_eq!(
            report.render(true, &mut Vec::new(), &mut Vec::new()),
            std::process::ExitCode::SUCCESS
        );
        selected = saved_record(&mut store, &scope, &a.volume);
        assert!(selected.as_ref().unwrap().is_complete());
    }
}

#[tokio::test]
async fn ready_resume_ignores_changed_and_deleted_source() {
    for deleted in [false, true] {
        let (_dir, a, mut store, key, protected) = setup();
        let r = record(&a, &key, Some(Phase::Ready));
        persist(&mut store, &r);
        if deleted {
            remove(&a.source);
        } else {
            write(&a.source.join("file"), b"different content");
        }
        let peer = Peer::new(vec![]);
        let report = run(&a, &peer, &mut store, &key, &protected, Some(r.clone())).await;
        assert_eq!(
            report.outcome,
            Outcome::Landed,
            "retained Ready must bypass source harvesting"
        );
        assert_eq!(report.publication_id, Some(r.publication_id));
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        assert_eq!(peer.probes.load(Ordering::SeqCst), 1);
        assert_eq!(
            peer.remote.get_root("vol", 1).await.unwrap(),
            Some(r.frozen.initial_root.clone())
        );
        let saved = store
            .publications(process_credentials().euid)
            .unwrap()
            .load(&r.scope, &r.volume)
            .unwrap()
            .unwrap();
        assert_eq!(saved.frozen, r.frozen);
    }
}

/// A valid seed reaches write admission. A linked or missing seed leaves the record unchanged.
#[track_caller]
fn check_missing_resume_seed(selection: Selection, phase: Option<Phase>) {
    let dir = crate::keys::SeedScratchDir::new();
    let mut a = args(&dir.0);
    a.configuration.certificate = None;
    a.configuration.key = None;
    let credentials = process_credentials();
    let key = load_or_create_key_with_identity(&a.key_seed, &credentials, false).unwrap();
    let retained = record(&a, &key.key, phase);
    a.selection = selection;
    let mut store = Store::open(&a.store_dir).unwrap();
    persist(&mut store, &retained);
    drop(store);
    let control = invoke(&a, &credentials);
    assert!(control.diagnostic.unwrap().contains("--client-cert"));
    let observe = || {
        Store::open(&a.store_dir)
            .unwrap()
            .publications(credentials.euid)
            .unwrap()
            .observe(&retained.scope, &retained.volume)
            .unwrap()
            .unwrap()
    };
    let before = observe();
    link(&a.key_seed, &dir.0.join("second-link"));
    let refusal = invoke(&a, &credentials).diagnostic.unwrap();
    assert!(
        refusal.contains("cannot load an existing signing seed") && refusal.contains("has 2 links"),
        "{refusal}"
    );
    let names = directory_entries(&dir.0);
    a.key_seed = dir.0.join("missing");
    let report = invoke(&a, &credentials);
    assert_eq!(report.outcome, Outcome::LocalError);
    let saved_only = matches!(selection, Selection::Recover(_));
    let can_resume = saved_only || !retained.is_complete();
    assert_eq!(
        report.publication_id,
        can_resume.then_some(retained.publication_id)
    );
    assert_eq!(
        report.retention,
        if can_resume {
            Retention::Live
        } else {
            Retention::None
        }
    );
    assert_eq!(
        directory_entries(&dir.0),
        names,
        "retained publication created a seed or sidecar"
    );
    let diagnostic = report.diagnostic.unwrap();
    assert!(
        diagnostic.contains("missing") && diagnostic.contains("existing signing seed"),
        "{diagnostic}"
    );
    assert_eq!(observe(), before);
}

#[test]
fn resume_missing_seed_preserves_record() {
    check_missing_resume_seed(Selection::Ordinary, Some(Phase::Ready));
}

#[test]
fn recover_missing_seed_preserves_record() {
    check_missing_resume_seed(Selection::Recover([7; 16]), Some(Phase::Ready));
}

#[test]
fn completed_missing_seed_preserves_record() {
    check_missing_resume_seed(Selection::Ordinary, None);
    check_missing_resume_seed(Selection::Recover([7; 16]), None);
}

/// Explicit new may create after abandonment but must reuse a key after completion.
#[test]
fn new_requires_an_existing_seed_after_completion() {
    let credentials = process_credentials();
    for completed in [false, true] {
        let dir = crate::keys::SeedScratchDir::new();
        let mut a = args(&dir.0);
        a.selection = Selection::New;
        let (key, _) = SigningKey::generate().unwrap();
        let r = record(&a, &key, (!completed).then_some(Phase::Ready));
        let mut store = Store::open(&a.store_dir).unwrap();
        persist(&mut store, &r);
        if !completed {
            store
                .publications(credentials.euid)
                .unwrap()
                .abandon(
                    &r.scope,
                    &r.volume,
                    r.publication_id,
                    MayLandAcknowledgement::Acknowledged,
                )
                .unwrap();
        }
        let mut report = InvocationReport::new(Some(a.volume.clone()));
        let retained = select(
            &a,
            &mut store,
            credentials.euid,
            Some(&r.scope),
            &mut report,
        )
        .unwrap();
        assert_eq!(retained.is_some(), completed);
        let names = directory_entries(&dir.0);
        let result = load_publication_key(&a, &credentials, retained.as_ref());
        if completed {
            assert!(result.is_err(), "--new created a seed after completion");
            assert_eq!(directory_entries(&dir.0), names);
        } else {
            let loaded = result.unwrap();
            assert_eq!(loaded.seed_identity, identity(&a.key_seed));
        }
    }
}
