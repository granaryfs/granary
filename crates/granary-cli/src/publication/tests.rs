// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::{
    admission::process_credentials, publication_report::hex, terminal::shell_command_args,
};
use granary_client::{
    PublishRequest, PublishResponse, validate_publish_answer, validate_status_observation,
};
use granary_core::{
    authlog::Epoch,
    authority_answer::{self, Position, PublishAnswer, Receipt, VolumeStatus},
    retained_submission::{
        Candidate, Evidence, FrozenIntent, Phase, Probe, ProbeReason, RequestIdentity, Role,
    },
    root::{RootDoc, Timestamp},
    rootstore::{HintRead, HintToken, RootStoreError},
};
use granary_store::{backend::GranaryStore, testkit::sign_root};
use object_store::memory::InMemory;
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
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
    probes: AtomicUsize,
    root_reads: AtomicUsize,
    hints: Mutex<Vec<u64>>,
    fail_hint: bool,
    lock_path: Option<PathBuf>,
    /// Root bytes that another publisher writes just before our direct write.
    rival_root: Option<Vec<u8>>,
    /// Time spent on each of the listing and root reads.
    head_read_delay: Option<std::time::Duration>,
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
            probes: AtomicUsize::new(0),
            root_reads: AtomicUsize::new(0),
            hints: Mutex::new(Vec::new()),
            fail_hint: false,
            lock_path: None,
            rival_root: None,
            head_read_delay: None,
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
    async fn write_hint(&self, volume: &str, seq: u64) -> Result<(), RootStoreError> {
        self.hints.lock().unwrap().push(seq);
        if self.fail_hint {
            Err(RootStoreError::Backend("TEST_SENTINEL".into()))
        } else {
            self.remote.write_hint(volume, seq).await
        }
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
    /// Counts bin uploads before forwarding them to the fixture store.
    async fn put_bin(&self, digest: &[u8; 32], bytes: Vec<u8>) -> Result<bool, RootStoreError> {
        self.uploads.fetch_add(1, Ordering::SeqCst);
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
    async fn status_once(&self, _: &str) -> Result<StatusResponse, AuthorityError> {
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
    let doc = RootDoc {
        volume: volume(),
        seq,
        parent: (seq > 1).then(|| GrainId::of(b"fixture parent")),
        writer_uuid: [3; 16],
        epoch: 2,
        timestamp: Timestamp {
            secs: stamp,
            nanos: 0,
        },
        chunker_spec: granary_core::thresh::CHUNKER_SPEC.to_string(),
        manifest_root: GrainId::of(&1_i64.to_le_bytes()),
        binmap_index: GrainId::of(b"index"),
        sheaf_head: GrainId::of(b"sheaf"),
        sigs: Vec::new(),
    };
    sign_root(doc, key)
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
        let words = shell_command_args(command, "publish");
        assert!(
            text.contains(&format!("vol has moved on to seq=1 id={newest}.")),
            "{text}"
        );
        assert!(text.contains("After the update, run:"), "{text}");
        // Nothing was saved, so the retry keeps the selection of this call.
        assert_eq!(original.pop().unwrap(), "--replace");
        original.extend(["--expect-root".into(), newest.to_string().into()]);
        assert_eq!(words, original);
        let retry = parse_words(&words).unwrap();
        assert_eq!(retry.mode, a.mode);
        assert_eq!(retry.direct_s3, direct_s3);
        assert_eq!(retry.bucket, a.bucket);
        assert_eq!(retry.selection, Selection::New);
        assert_eq!(retry.replace, Replace::Expected(Some(newest)));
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

#[expect(
    clippy::disallowed_methods,
    reason = "read only a generated sentinel to check the refused invocation did not sweep it"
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
    assert!(
        report
            .next_action
            .as_ref()
            .unwrap()
            .action
            .contains("--new")
    );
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
#[tokio::test]
async fn explicit_trust_reaches_coordinator_and_refuses_every_seam() {
    let (_dir, mut a, mut store, key, protected) = setup();
    let old = SigningKey::from_seed(&[8; 32]).unwrap();
    for key in [&key, &old] {
        a.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(key.public_key())))
            .unwrap();
    }
    let r = record(&a, &old, None);
    persist(&mut store, &r);
    let peer = Peer::new(vec![]);
    let report = run(&a, &peer, &mut store, &key, &protected, Some(r.clone())).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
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
async fn completion_winner_drives_cache_anchor_hint_and_redisplay_without_post() {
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
    let mut initial_cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        DEFAULT_CACHE_QUOTA_BYTES,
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
        DEFAULT_CACHE_QUOTA_BYTES,
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    assert_eq!(cache.get_root_bytes(&a.volume, 4).unwrap(), winner);
    assert_eq!(cache.read_anchor(&a.volume).unwrap().unwrap().seq, 4);
    cache.close().unwrap();
    assert_eq!(*peer.hints.lock().unwrap(), vec![4, 4]);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(peer.probes.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn excluded_old_winner_skips_cache_and_keeps_higher_floor_but_repairs_hint() {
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
    let mut cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        DEFAULT_CACHE_QUOTA_BYTES,
        &cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    cache.raise_anchor(&a.volume, Some(99), HintUpdate::Unchanged);
    cache.close().unwrap();
    let mut peer = Peer::new(vec![]);
    peer.fail_hint = true;
    let report = run(&a, &peer, &mut store, &key, &protected, Some(r)).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.cache.result, "skipped");
    assert_eq!(report.hint.result, "failed");
    assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
    assert!(!report.json().contains("TEST_SENTINEL"));
    let cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        DEFAULT_CACHE_QUOTA_BYTES,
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
    if crate::tests::in_test_child(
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
        Some("abandoned or missing publication; explicit new acknowledgement required")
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
    let mut words = call_words(&["--cache-dir", "cache", "--expect-root", "none"]);
    *words.iter_mut().find(|word| *word == "writer").unwrap() = "other".into();
    let call = parse_words(&words).unwrap();
    assert_ne!(scope(&call).unwrap(), Some(r.scope.clone()));
    let command = call.retained_route_step(&r.scope, r.publication_id);
    let retry = parse_words(&shell_command_args(&command, "publish")).unwrap();
    assert_eq!(scope(&retry).unwrap(), Some(r.scope));
    assert_eq!(retry.cache_dir, None);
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
    let cache = ["--cache-dir", "a cache"];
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
    let words = shell_command_args(step.lines().next_back().unwrap().trim(), "publish");
    assert_eq!(
        words,
        call_words(&["--new", "--expect-root", &newest.id.to_string()])
    );
    let retry = parse_words(&words).unwrap();
    assert_eq!(retry.selection, Selection::New);
    assert_eq!(retry.replace, Replace::Expected(Some(newest.id)));
}

/// Pasting a refused fresh call's retry publishes the updated tree even when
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
    let words = shell_command_args(step.lines().next_back().unwrap().trim(), "publish");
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
#[test]
fn capacity_and_open_pending_preserve_diagnostics_uncertainty_and_abandon_remedy() {
    for (outcome, code, diagnostic) in [
        (
            PublicationOutcome::Exhausted,
            5,
            "candidate capacity exhausted",
        ),
        (
            PublicationOutcome::Unresolved,
            5,
            "candidate capacity exhausted",
        ),
        (
            PublicationOutcome::Pending,
            3,
            "open entry under foreign occupancy: possible wedge, repaired out of band",
        ),
    ] {
        let handle = handle(&args(Path::new("")));
        let mut report = InvocationReport::new(Some(handle.volume.clone()));
        apply_result(
            &args(Path::new("")),
            &mut report,
            PublicationResult::new(
                handle.clone(),
                outcome.clone(),
                None,
                true,
                Some(diagnostic.into()),
            ),
        );
        assert_eq!(report.outcome.code(), code);
        assert!(report.uncertain);
        assert_eq!(report.diagnostic.as_deref(), Some(diagnostic));
        let mut err = Vec::new();
        assert_eq!(
            report.render(false, &mut Vec::new(), &mut err),
            std::process::ExitCode::from(report.outcome.code())
        );
        let text = String::from_utf8(err).unwrap();
        assert!(text.contains(diagnostic));
        let id = "07070707070707070707070707070707";
        let commands = format!(
            "To check it, and finish it if that is possible, run:\n  gran publish --recover {id}\n\
             Only if you want to give it up, run:\n  gran publish --abandon {id}\n\
             {ABANDON_CONSENT_NOTE}\n"
        );
        assert!(text.contains(&commands), "{text}");
        let mut untrusted = InvocationReport::new(Some(handle.volume.clone()));
        apply_result(
            &args(Path::new("")),
            &mut untrusted,
            PublicationResult::new(
                handle,
                outcome,
                None,
                true,
                Some(format!("{diagnostic}; TEST_SENTINEL")),
            ),
        );
        assert_eq!(untrusted.outcome.code(), code);
        assert_eq!(
            untrusted.diagnostic.as_deref(),
            Some(
                "publication work stopped; inspect checked response and explicitly recover retained content"
            )
        );
        assert!(!untrusted.json().contains("TEST_SENTINEL"));
    }
}
/// A rival publishes right after the read of the newest version, before the
/// source is read. Its version stays the newest one: through the authority, on
/// the server seam that the automatic mode falls back to, on the selected seam
/// and with direct S3 (`None`). Nothing is saved, so there is nothing to give up.
#[tokio::test]
async fn a_version_that_arrives_after_the_first_read_is_never_replaced() {
    for mode in [
        Some(PublishMode::Authority),
        Some(PublishMode::Auto),
        Some(PublishMode::LegacyServer),
        None,
    ] {
        let (dir, mut a, mut store, key, protected) = setup();
        a.mode = mode.unwrap_or(PublishMode::LegacyServer);
        let fifo = a.source.join("unreadable");
        crate::keys::mkfifo(&fifo);
        let (_rival_dir, mut rival, mut rival_store, ..) = setup();
        rival.mode = PublishMode::LegacyServer;
        let unserved = StatusResponse::Refused(StatusRefusal::UnknownVolume);
        // The rival asks for the status between our two requests.
        let status = if mode == Some(PublishMode::Authority) {
            observed()
        } else {
            unserved
        };
        let peer = Peer::new(match mode {
            Some(_) => vec![status, unserved, status],
            None => vec![unserved],
        });
        let start = async {
            let newest = stored_head(&a, &peer).await;
            let theirs = run(&rival, &peer, &mut rival_store, &key, &protected, None);
            let landed = Box::pin(theirs).await;
            assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
            // Reading the source before the rival lands would refuse this FIFO.
            rename(&fifo, &dir.0.join("unreadable"));
            Ok(newest)
        };
        let report = if mode.is_some() {
            run_from(&a, &peer, &mut store, &key, &protected, None, start).await
        } else {
            run_direct(&a, &peer, &mut store, &key, &protected, start).await
        };
        assert_eq!(
            (report.outcome, report.retention, report.publication_id),
            (Outcome::Refused, Retention::None, None),
            "{mode:?}: {:?}",
            report.diagnostic
        );
        let theirs = stored_head(&a, &peer).await.unwrap();
        assert_eq!(theirs.seq, 1);
        assert_eq!(
            report.diagnostic,
            Some(format!(
                "vol has moved on to seq=1 id={}. Nothing was published.",
                theirs.id
            ))
        );
        assert_eq!(
            report.next_step,
            Some(format!(
                "Update your source from that version. Then run:\n  gran publish --expect-root {}",
                theirs.id
            ))
        );
        assert!(!report.json().contains("gran publish"));
        assert_eq!(
            store
                .publications(process_credentials().euid)
                .unwrap()
                .load(&scope(&a).unwrap().unwrap(), &a.volume)
                .unwrap(),
            None
        );

        *peer.status.lock().unwrap() = vec![status; 2].into();
        a.replace = Replace::Expected(Some(theirs.id));
        let again = if mode.is_some() {
            run(&a, &peer, &mut store, &key, &protected, None).await
        } else {
            run_direct(&a, &peer, &mut store, &key, &protected, async {
                Ok(stored_head(&a, &peer).await)
            })
            .await
        };
        assert_eq!(again.outcome, Outcome::Landed, "{:?}", again.diagnostic);
        assert_eq!(again.completion.unwrap().seq, 2);
    }
}

/// A source operand, and what a printed command that reads the source says of it.
const SOURCES: [(&str, &str); 2] = [("source", ""), ("-", " with its folder instead of '-'")];

#[test]
fn an_overtaken_publication_names_the_newer_version_and_the_next_commands() {
    let id = "07070707070707070707070707070707";
    let newest = VolumeVersion {
        seq: 2,
        id: GrainId::of(b"theirs"),
    };
    for (source, folder) in SOURCES {
        let mut base = call_words(&[]);
        base[1] = source.into();
        let command = parse_words(&base).unwrap().next_command(&[], "");
        let abandon = format!("{command} --abandon {id}");
        for (outcome, code, rest) in [
            (
                PublicationOutcome::Refused,
                4,
                format!(
                    "To give it up, run:\n  {abandon}\n\
                     Add --acknowledge-may-land to confirm that an earlier attempt may still land.\n\
                     Then update your source from that version and run{folder}:\n  {command} --expect-root {}\n\
                     Add --new if --abandon says that the publication may still land: it reads only the saved answers.\n",
                    newest.id
                ),
            ),
            (
                PublicationOutcome::Unresolved,
                5,
                format!(
                    "To check it, and finish it if that is possible, run:\n  {command} --recover {id}\n\
                     Only if you want to give it up, run:\n  {abandon}\n\
                     Add --acknowledge-may-land to confirm that an earlier attempt may still land.\n"
                ),
            ),
        ] {
            let mut call = base.clone();
            call.extend(["--recover".into(), id.into(), "--replace".into()]);
            let call = parse_words(&call).unwrap();
            let handle = handle(&call);
            let mut report = InvocationReport::new(Some(handle.volume.clone()));
            apply_result(
                &call,
                &mut report,
                PublicationResult {
                    overtaken_by: Some(Overtaken {
                        newest: Some(newest),
                    }),
                    ..PublicationResult::new(handle, outcome, None, code == 5, None)
                },
            );
            assert_eq!(report.outcome.code(), code);
            assert!(report.next_action.is_none());
            let mut err = Vec::new();
            report.render(false, &mut Vec::new(), &mut err);
            let text = String::from_utf8(err).unwrap();
            let (kind, diagnostic) = if code == 4 {
                ("refused", "This publication was not published.")
            } else {
                (
                    "unresolved",
                    "An earlier attempt may have landed or may still land.",
                )
            };
            let expected = format!(
                "gran publish: {kind}: vol has moved on to seq=2 id={}. {diagnostic}\n",
                newest.id
            );
            assert!(text.starts_with(&expected), "{text}");
            assert!(text.ends_with(&rest), "{text}");
            let abandon = (Selection::Abandon([7; 16]), Replace::Unstated);
            if code == 4 {
                assert_publish_steps(
                    &rest,
                    &[
                        abandon,
                        (Selection::Ordinary, Replace::Expected(Some(newest.id))),
                    ],
                );
            } else {
                assert_publish_steps(
                    &rest,
                    &[(Selection::Recover([7; 16]), Replace::Unstated), abandon],
                );
            }
            if code == 5 {
                assert!(
                    text[..text.len() - rest.len()].contains("the publication may have landed"),
                    "{text}"
                );
            }
            assert!(!report.json().contains("--abandon"));
            assert!(!report.json().contains("--recover"));
        }
    }
}

/// A volume that lost its versions cannot take the saved publication, so the
/// message does not offer to continue it.
#[test]
fn a_volume_without_a_version_gives_the_commands_to_publish_again() {
    let args = parse_words(&call_words(&["--replace"])).unwrap();
    let command = args.next_command(&[START], "");
    let mut report = InvocationReport::new(None);
    apply_result(
        &args,
        &mut report,
        PublicationResult {
            overtaken_by: Some(Overtaken { newest: None }),
            ..PublicationResult::new(
                handle(&args),
                PublicationOutcome::Refused,
                None,
                false,
                None,
            )
        },
    );
    let mut err = Vec::new();
    report.render(false, &mut Vec::new(), &mut err);
    let text = String::from_utf8(err).unwrap();
    assert!(
        text.contains("the volume has no version any more"),
        "{text}"
    );
    let commands = format!(
        "next action: give up the saved publication, then publish again\n\
         To give it up, run:\n  {command} --abandon 07070707070707070707070707070707\n\
         {ABANDON_CONSENT_NOTE}\n\
         Then publish your source:\n  {command}\n\
         {NEW_AFTER_ABANDON_NOTE}\n"
    );
    assert!(text.contains(&commands), "{text}");
    assert!(!text.contains("--recover"), "{text}");
    assert_publish_steps(
        report.next_step.as_deref().unwrap(),
        &[
            (Selection::Abandon([7; 16]), Replace::Unstated),
            (Selection::Ordinary, Replace::Unstated),
        ],
    );
}

/// Only an empty volume, the named version or an explicit replacement may be
/// published to. Each refusal names the newest version and the next command.
#[test]
fn a_version_is_replaced_only_when_the_caller_allows_it() {
    let newest = VolumeVersion {
        seq: 2,
        id: GrainId::of(b"newest"),
    };
    let id = newest.id;
    let command = parse_words(&call_words(&[])).unwrap().next_command(&[], "");
    let not_empty = format!(
        "vol is not empty. Its newest version is seq=2 id={id}. Nothing was published.\n\
         Use --replace only if your source is the complete new content, whatever the volume holds.\n\
         If your source was made from that version, run:\n  {command} --expect-root {id}"
    );
    let moved = format!(
        "vol has moved on to seq=2 id={id}. Nothing was published.\n\
         Update your source from that version. Then run:\n  {command} --expect-root {id}"
    );
    let no_version = format!(
        "vol has no version. Nothing was published.\n\
         To publish its first version, run:\n  {command}"
    );
    let id = id.to_string();
    let other_id = GrainId::of(b"other").to_string();
    for (options, start, expected) in [
        (&[][..], None, Ok(())),
        (&["--expect-root", "none"], None, Ok(())),
        (&["--replace"], None, Ok(())),
        (
            &["--expect-root", id.as_str()],
            None,
            Err(no_version.as_str()),
        ),
        (&[], Some(newest), Err(not_empty.as_str())),
        (
            &["--expect-root", "none"],
            Some(newest),
            Err(not_empty.as_str()),
        ),
        (&["--replace"], Some(newest), Ok(())),
        (&["--expect-root", id.as_str()], Some(newest), Ok(())),
        (
            &["--expect-root", other_id.as_str()],
            Some(newest),
            Err(moved.as_str()),
        ),
    ] {
        let call = parse_words(&call_words(options)).unwrap();
        let mut report = InvocationReport::new(None);
        assert_eq!(
            check_parent(&call, &mut report, start),
            expected.map_err(|_| ()),
            "{options:?} {start:?}"
        );
        if let Err(expected) = expected {
            assert_eq!(report.outcome, Outcome::Refused);
            let step = report.next_step.unwrap();
            assert_eq!(format!("{}\n{step}", report.diagnostic.unwrap()), expected);
            let words = shell_command_args(step.lines().next_back().unwrap().trim(), "publish");
            assert_eq!(
                parse_words(&words).unwrap().replace,
                start.map_or(Replace::Unstated, |version| Replace::Expected(Some(
                    version.id
                )))
            );
        }
    }
}

/// A saved publication keeps the version it was started on. Another expected
/// version refuses it without a change to the record.
#[test]
fn a_saved_publication_continues_only_on_the_version_it_was_started_on() {
    let other = GrainId::of(b"other");
    let parent = GrainId::of(b"fixture parent");
    for (seq, text) in [(1, "an empty volume".to_owned()), (2, parent.to_string())] {
        for (source, folder) in SOURCES {
            let mut base = call_words(&[]);
            base[1] = source.into();
            let command = parse_words(&base).unwrap().next_command(&[], "");
            let id = "07070707070707070707070707070707";
            for (phase, next) in [
                (
                    None,
                    format!(
                        "It is finished. To publish your source, run{folder}:\n  {command} --expect-root '{{expected}}' --new"
                    ),
                ),
                (
                    Some(Phase::Ready),
                    format!(
                        "It is not finished. To check it, and finish it if that is possible, run:\n  \
             {command} --recover {id}\n\
             Only if you want to give it up, run:\n  \
             {command} --abandon {id}\n\
             Add --acknowledge-may-land to confirm that an earlier attempt may still land.\n\
             Then publish your source{folder}:\n  {command} --expect-root '{{expected}}'\n\
             Add --new if --recover finishes the saved publication.\n\
             Add --new if --abandon says that the publication may still land: it reads only the saved answers."
                    ),
                ),
            ] {
                for selection in [Selection::Ordinary, Selection::Recover([7; 16])] {
                    let (_dir, mut a, mut store, key, _) = setup();
                    let saved = record_at(&a, &key, phase.clone(), seq);
                    persist(&mut store, &saved);
                    a.selection = selection;
                    a.source = source.into();
                    let scope = scope(&a).unwrap().unwrap();
                    let euid = process_credentials().euid;
                    for (replace, accepted) in [
                        (Replace::Unstated, true),
                        (Replace::Newest, true),
                        (Replace::Expected(None), seq == 1),
                        (Replace::Expected(Some(parent)), seq == 2),
                        (Replace::Expected(Some(other)), false),
                    ] {
                        a.replace = replace;
                        let expected_value = if let Replace::Expected(expected_root) = replace {
                            let expected =
                                expected_root.map_or_else(|| "none".into(), |id| id.to_string());
                            let mut words = base.clone();
                            if matches!(selection, Selection::Recover(_)) {
                                words.extend(["--recover".into(), id.into()]);
                            }
                            words.extend(["--expect-root".into(), expected.as_str().into()]);
                            a.words = parse_words(&words).unwrap().words;
                            expected
                        } else {
                            String::new()
                        };
                        let mut report = InvocationReport::new(None);
                        let selected = select(&a, &mut store, euid, Some(&scope), &mut report);
                        let expected = accepted.then(|| Some(saved.clone())).ok_or(());
                        assert_eq!(selected, expected, "{replace:?}");
                        if !accepted {
                            assert_eq!(
                                (report.outcome, report.retention, report.publication_id),
                                (Outcome::Refused, Retention::Live, Some([7; 16]))
                            );
                            assert_eq!(
                                report.diagnostic,
                                Some(format!(
                                    "this store holds publication 07070707070707070707070707070707, which \
                             was started on {text}, not on the version in --expect-root. \
                             The source was not read."
                                ))
                            );
                            let step = report.next_step.unwrap();
                            assert_eq!(step, next.replace("{expected}", &expected_value));
                            if phase.is_some() {
                                assert_publish_steps(
                                    &step,
                                    &[
                                        (Selection::Recover([7; 16]), Replace::Unstated),
                                        (Selection::Abandon([7; 16]), Replace::Unstated),
                                        (Selection::Ordinary, replace),
                                    ],
                                );
                            } else {
                                assert_publish_steps(&step, &[(Selection::New, replace)]);
                            }
                        }
                    }
                    let journal = store.publications(euid).unwrap();
                    let after = journal.observe(&scope, &a.volume).unwrap();
                    assert_eq!(after, Some(saved));
                }
            }
        }
    }
}

/// The id is checked before the version: the record is not the one asked for.
#[test]
fn another_publication_id_is_refused_before_the_expected_version_is_checked() {
    let (_dir, mut a, mut store, key, _) = setup();
    persist(&mut store, &record(&a, &key, None));
    a.selection = Selection::Recover([8; 16]);
    a.replace = Replace::Expected(Some(GrainId::of(b"other")));
    let scope = scope(&a).unwrap().unwrap();
    let mut report = InvocationReport::new(None);
    let euid = process_credentials().euid;
    assert_eq!(
        select(&a, &mut store, euid, Some(&scope), &mut report),
        Err(())
    );
    assert_eq!(report.publication_id, Some([8; 16]));
    assert_eq!(
        report.diagnostic.as_deref(),
        Some("no matching live publication; archived IDs cannot be resumed")
    );
}

#[test]
fn direct_error_categories_use_typed_variants() {
    for (error, expected, uncertain) in [
        (
            PublishError::LostRace {
                volume: "vol".into(),
                attempted: 1,
                head: 1,
            },
            Outcome::Refused,
            false,
        ),
        (
            PublishError::Unresolved {
                put_error: RootStoreError::Backend("test lost reply".into()),
            },
            Outcome::Unresolved,
            true,
        ),
        (
            PublishError::Remote(RootStoreError::Backend("TEST_SENTINEL".into())),
            Outcome::BackendError,
            false,
        ),
    ] {
        let mut report = InvocationReport::new(None);
        direct_error(&mut report, &error, true);
        assert_eq!(report.outcome, expected);
        assert_eq!(report.uncertain, uncertain);
        assert!(!report.json().contains("TEST_SENTINEL"));
    }
}

/// A failed remote store call is a backend error (exit 6), the same class as
/// a failed remote call during recovery, and names the call and its status.
#[test]
fn a_failed_remote_call_is_a_backend_error_naming_the_call() {
    let mut report = InvocationReport::new(None);
    direct_error(
        &mut report,
        &PublishError::Remote(RootStoreError::UnexpectedStatus {
            operation: "PUT bin",
            status: 500,
            token: Some("no-principal".into()),
        }),
        false,
    );
    assert_eq!(report.outcome, Outcome::BackendError);
    assert_eq!(report.outcome.code(), 6);
    let text = report.diagnostic.clone().unwrap();
    assert!(
        text.contains("publication failed at a remote store call (PUT bin: status 500)"),
        "{text}"
    );
    assert!(!text.contains("no-principal"), "{text}");
    assert!(report.json().contains(r#""outcome":"backend-error""#));
    assert!(report.json().contains(r#""exit_code":6"#));
}

/// Every `PublishError` variant the router once folded into one generic
/// sentence names its own cause and carries the outcome of its class.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table naming every variant is the point of the row"
)]
fn every_publish_error_variant_has_its_own_classified_text() {
    use granary_core::encoding::DecodeError;
    let id = GrainId::of(b"x");
    for (error, outcome, wanted) in [
        (
            PublishError::Decode {
                what: "head root",
                source: DecodeError::Truncated,
            },
            Outcome::BackendError,
            "head root failed to decode",
        ),
        (
            PublishError::MissingRoot { seq: 3 },
            Outcome::BackendError,
            "a listed root is missing",
        ),
        (
            PublishError::MissingMeta {
                what: "sheaf",
                id,
                volume: "vol".into(),
                seq: 3,
            },
            Outcome::BackendError,
            "a metadata object is missing",
        ),
        (
            PublishError::VolumeMismatch {
                want: "vol".into(),
                got: "other".into(),
            },
            Outcome::BackendError,
            "the head root names another volume",
        ),
        (
            PublishError::SeqMismatch {
                key_seq: 1,
                doc_seq: 2,
            },
            Outcome::BackendError,
            "a root's seq differs from its key",
        ),
        (
            PublishError::UnknownSigner { seq: 1 },
            Outcome::BackendError,
            "carries no signature by this key",
        ),
        (
            PublishError::BadSignature { seq: 1 },
            Outcome::BackendError,
            "a root signature failed verification",
        ),
        (
            PublishError::CorruptMeta { id },
            Outcome::BackendError,
            "does not hash to its id",
        ),
        (
            PublishError::NotAManifestNode { id },
            Outcome::BackendError,
            "is not a manifest node",
        ),
        (
            PublishError::LostRace {
                volume: "vol".into(),
                attempted: 2,
                head: 1,
            },
            Outcome::Refused,
            "publication lost the race",
        ),
        (
            PublishError::Unresolved {
                put_error: RootStoreError::Precondition,
            },
            Outcome::Unresolved,
            "the put failed (precondition) and the settling probe found nothing",
        ),
        (
            PublishError::ProbeUnresolved {
                put_error: RootStoreError::Precondition,
                probe_error: RootStoreError::NotFound,
            },
            Outcome::Unresolved,
            "the put failed (precondition) and the settling probe failed (not-found)",
        ),
    ] {
        let mut report = InvocationReport::new(None);
        direct_error(&mut report, &error, false);
        let text = report.diagnostic.clone().unwrap();
        assert_eq!(report.outcome, outcome, "{error:?}: {text}");
        assert!(
            text.contains(wanted),
            "{error:?}: wanted {wanted:?}: {text}"
        );
        assert!(
            !text.contains("direct publication") && !text.contains("failed; inspect verified"),
            "{text}"
        );
        assert!(!text.contains("vol\""), "no volume name echoed: {text}");
    }
}

/// A diagnostic names its step and kind, never the raw backend text (an
/// endpoint, a key, server bytes), and stays bounded.
#[test]
fn publication_failures_name_their_cause_without_peer_text() {
    const LEAK: &str = "http://user:LEAK_SENTINEL@minio.invalid:9000/bucket/key";
    let diagnostic = |error: &RecoveryError| {
        let mut report = InvocationReport::new(None);
        recovery_error(&mut report, &args(Path::new("/unit")), error);
        let text = report.diagnostic.clone().unwrap();
        assert!(!report.json().contains("LEAK_SENTINEL"), "{text}");
        assert!(text.len() < 220, "{text}");
        (report.outcome, text)
    };
    let direct = |error: PublishError| diagnostic(&RecoveryError::Preparation(error));
    for (error, outcome, wanted) in [
        (
            PublishError::Remote(RootStoreError::Backend(LEAK.into())),
            Outcome::BackendError,
            "remote store call (backend error)",
        ),
        (
            PublishError::Remote(RootStoreError::Unavailable {
                operation: "PUT bin",
                status: 503,
            }),
            Outcome::BackendError,
            "remote store call (PUT bin: status 503)",
        ),
        (
            PublishError::Remote(RootStoreError::UnexpectedStatus {
                operation: "GET root",
                status: 500,
                token: None,
            }),
            Outcome::BackendError,
            "remote store call (GET root: status 500)",
        ),
        (
            PublishError::Remote(RootStoreError::Elapsed {
                operation: "PUT meta",
                after: std::time::Duration::from_mins(1),
            }),
            Outcome::BackendError,
            "remote store call (PUT meta: no answer within 60s)",
        ),
        (
            PublishError::Remote(RootStoreError::NotFound),
            Outcome::BackendError,
            "remote store call (not-found)",
        ),
        (
            PublishError::Source(GrainSourceError::Backend(LEAK.into())),
            Outcome::LocalError,
            "reading the local store (backend error)",
        ),
        (
            PublishError::MetadataBudgetExceeded {
                attempted: 268_435_457,
            },
            Outcome::LocalError,
            "reached 268435457 bytes of metadata, over every reader's budget of 268435456; it was not published",
        ),
        (
            PublishError::BadPlan,
            Outcome::LocalError,
            "bin plan does not cover its frames",
        ),
        (
            PublishError::ReservedVolumeName {
                volume: LEAK.into(),
            },
            Outcome::LocalError,
            "name is reserved; nothing was uploaded, but the source tree was already harvested into the local store",
        ),
    ] {
        let (got, text) = direct(error);
        assert_eq!(got, outcome, "{text}");
        assert!(text.contains(wanted), "wanted {wanted:?}, got {text:?}");
        assert!(!text.contains("direct publication"), "{text}");
    }
    for (error, wanted) in [
        (
            RecoveryError::Record(granary_core::retained_submission::Error::Exhausted),
            "retained submission capacity exhausted",
        ),
        (
            RecoveryError::Record(granary_core::retained_submission::Error::Decode(
                granary_core::encoding::DecodeError::Truncated,
            )),
            "retained submission could not be decoded",
        ),
        (
            RecoveryError::Entropy(granary_core::secure_random::EntropyUnavailable),
            "no cryptographic randomness was available",
        ),
        (
            RecoveryError::Invalid("candidate set is empty"),
            "invalid state: candidate set is empty",
        ),
    ] {
        let (outcome, text) = diagnostic(&error);
        assert_eq!(outcome, Outcome::LocalError, "{text}");
        assert!(text.contains(wanted), "wanted {wanted:?}, got {text:?}");
    }
}

/// A rule raised while verifying the remote history is the peer's evidence
/// failing (backend error, rule named); a local-state rule stays local.
#[test]
fn remote_integrity_rules_are_backend_errors_and_local_rules_stay_local() {
    let mut report = InvocationReport::new(None);
    recovery_error(
        &mut report,
        &args(Path::new("/unit")),
        &RecoveryError::Refused("SyncWorkspaceExhausted"),
    );
    let text = report.diagnostic.clone().unwrap();
    assert_eq!(
        (report.outcome, text.contains("SyncWorkspaceExhausted")),
        (Outcome::Refused, true),
        "{text}"
    );
    for rule in [
        "untrusted head",
        "root ancestry mismatch",
        "listed head missing",
        "sheaf hash mismatch",
    ] {
        let mut report = InvocationReport::new(None);
        recovery_error(
            &mut report,
            &args(Path::new("/unit")),
            &RecoveryError::RemoteIntegrity(rule),
        );
        assert_eq!(report.outcome, Outcome::BackendError, "{rule}");
        assert_eq!(report.outcome.code(), 6);
        let text = report.diagnostic.clone().unwrap();
        assert!(text.contains(rule), "{text}");
        assert!(!text.contains("persisted"), "{text}");
    }
    let mut report = InvocationReport::new(None);
    recovery_error(
        &mut report,
        &args(Path::new("/unit")),
        &RecoveryError::Invalid("frozen root"),
    );
    assert_eq!(report.outcome, Outcome::LocalError);
    assert_eq!(report.outcome.code(), 1);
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

#[tokio::test]
async fn degraded_cache_skips_winner_writes_but_keeps_landing_and_hint() {
    let (dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(dir.0.join("cache"));
    let origin = cache_origin(&a.endpoint, &[[1; 32]], Some(key.public_key()));
    let held = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        DEFAULT_CACHE_QUOTA_BYTES,
        &origin,
    )
    .unwrap();
    let r = record(&a, &key, None);
    persist(&mut store, &r);
    let peer = Peer::new(vec![]);
    let report = run(&a, &peer, &mut store, &key, &protected, Some(r)).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.cache.result, "skipped");
    assert_eq!(report.hint.result, "written");
    assert!(held.get_root_bytes(&a.volume, 1).is_none());
    assert!(held.read_anchor(&a.volume).unwrap().is_none());
    assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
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

#[tokio::test]
async fn cache_admission_failure_is_advisory_and_hint_still_repairs() {
    let (dir, mut a, mut store, key, protected) = setup();
    a.cache_dir = Some(dir.0.join("cache"));
    let cache = Cache::open(
        a.cache_dir.as_ref().unwrap(),
        DEFAULT_CACHE_QUOTA_BYTES,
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
    let r = record(&a, &key, None);
    persist(&mut store, &r);
    let peer = Peer::new(vec![]);
    let report = run(&a, &peer, &mut store, &key, &protected, Some(r)).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.cache.result, "failed");
    assert_eq!(report.hint.result, "written");
    let root = report.completion.as_ref().unwrap().id;
    assert!(
        report
            .next_step
            .as_deref()
            .unwrap()
            .ends_with(&format!("\n  gran publish --new --expect-root {root}"))
    );
    assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
    assert_eq!(
        report.render(true, &mut Vec::new(), &mut Vec::new()),
        std::process::ExitCode::SUCCESS
    );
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
    assert_eq!(report.publication_id, Some(retained.publication_id));
    assert_eq!(report.retention, Retention::Live);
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

/// A file of the volume's mount state in the store of `args`, beside an empty
/// staging folder.
#[expect(
    clippy::disallowed_methods,
    reason = "write generated mount state below the private fixture root"
)]
fn plant_mount_state(args: &PublishArgs, name: &str, bytes: &[u8]) -> PathBuf {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let area = args
        .store_dir
        .join("overlay")
        .join(scope(args).unwrap().unwrap().digest().unwrap())
        .join(args.volume.as_str());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(area.join("staging"))
        .unwrap();
    let path = area.join(name);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    path
}

/// The writer record of a mount that may have sent a change.
fn mounted_writer() -> Vec<u8> {
    granary_core::overlay_journal::WriterRecord {
        writer: [4; 16],
        ceiling: 1,
        volume: VolumeName::new("vol".into()).unwrap(),
    }
    .encode()
    .unwrap()
}

/// The early check refuses before trying the missing source or signing seed.
#[test]
fn unfinished_mount_state_refuses_before_the_source_is_read() {
    for selection in [Selection::Ordinary, Selection::New] {
        for (name, bytes) in [
            ("writer", mounted_writer()),
            ("ownership", b"no carrier".to_vec()),
        ] {
            let (dir, mut a, store, _, _) = setup();
            drop(store);
            let planted = plant_mount_state(&a, name, &bytes);
            // Without an ownership file the text names that file; a carrier
            // without its writer record names the record.
            let named = planted.with_file_name(if name == "writer" {
                "ownership"
            } else {
                "writer"
            });
            a.selection = selection;
            a.source = dir.0.join("no-source");
            a.key_seed = dir.0.join("no-seed");
            let report = invoke(&a, &process_credentials());
            assert_eq!(report.outcome, Outcome::Refused, "{selection:?} {name}");
            assert_eq!(report.outcome.code(), 4);
            let diagnostic = report.diagnostic.as_deref().unwrap();
            if name == "writer" {
                assert!(diagnostic.starts_with(&format!("{} is missing", named.display())));
                assert!(report.next_step.is_some());
            } else {
                assert!(diagnostic.starts_with(&format!(
                    "publication stopped while checking mount state at {}: overlay refused: writer missing.",
                    named.display()
                )));
                assert!(report.next_step.is_none());
            }
            assert_eq!(report.retention, Retention::None);
            assert_eq!(report.archive, None);
            assert_eq!(report.publication_id, None);
            assert!(!report.uncertain);
            assert!(report.json().contains("\"outcome\":\"refused\""));
        }
    }
}

/// The check before the first save can follow a status read. It refuses
/// without uploading, sending a publication POST, or changing the saved record.
#[tokio::test]
async fn unfinished_mount_state_refuses_without_upload_post_or_save() {
    for (direct_route, completed) in [(false, false), (false, true), (true, true)] {
        let (_dir, mut a, mut store, key, protected) = setup();
        let complete = completed.then(|| record(&a, &key, None));
        if let Some(complete) = &complete {
            persist(&mut store, complete);
            a.selection = Selection::New;
        }
        let ownership =
            plant_mount_state(&a, "writer", &mounted_writer()).with_file_name("ownership");
        let peer = Peer::new(vec![observed(), observed()]);
        let report = if direct_route {
            run_direct(&a, &peer, &mut store, &key, &protected, ready(Ok(None))).await
        } else {
            run(&a, &peer, &mut store, &key, &protected, None).await
        };
        assert_eq!(report.outcome, Outcome::Refused);
        assert!(report.diagnostic.as_deref().unwrap().starts_with(&format!(
            "{} is missing; run recovery to inspect the writer registration before any takeover.",
            ownership.display()
        )));
        let step = report.next_step.as_deref().unwrap();
        assert!(step.starts_with("gran recover "));
        let mut err = Vec::new();
        assert_eq!(
            report.render(false, &mut Vec::new(), &mut err),
            std::process::ExitCode::from(4)
        );
        assert_eq!(
            std::str::from_utf8(&err).unwrap().lines().last(),
            Some(step)
        );
        assert_eq!(report.retention, Retention::None);
        assert!(!report.uncertain);
        assert_eq!(
            peer.status.lock().unwrap().len(),
            if direct_route { 2 } else { 1 }
        );
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert_eq!(peer.puts.load(Ordering::SeqCst), 0);
        assert_eq!(peer.uploads.load(Ordering::SeqCst), 0);
        let kept = store
            .publications(process_credentials().euid)
            .unwrap()
            .observe(&scope(&a).unwrap().unwrap(), &a.volume)
            .unwrap();
        assert_eq!(kept, complete);
    }
}

/// A refusal identifies the custody check that rejects a publicly readable writer file.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "change only the generated writer file's mode to exercise disk custody admission"
)]
fn mount_state_with_invalid_mode_exits_with_refusal() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_dir, args, store, _, _) = setup();
    drop(store);
    let path = plant_mount_state(&args, "writer", &mounted_writer());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let report = invoke(&args, &process_credentials());
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(
        report.render(false, &mut Vec::new(), &mut Vec::new()),
        std::process::ExitCode::from(4)
    );
    let diagnostic = report.diagnostic.as_deref().unwrap();
    assert!(diagnostic.starts_with(&format!(
        "publication stopped while checking mount state at {}: overlay I/O: overlay custody owner/mode refused.",
        path.display()
    )));
    assert!(diagnostic.contains("keep this store"));
    assert!(!diagnostic.contains("chmod"));
    assert!(report.next_step.is_none());
}

/// Mount state can block a new publication while ordinary and explicit resume finish the saved one.
#[tokio::test]
async fn saved_publication_resumes_beside_unfinished_mount_state() {
    for explicit in [false, true] {
        let (_dir, mut a, mut store, key, protected) = setup();
        let saved = record(&a, &key, Some(Phase::Ready));
        persist(&mut store, &saved);
        let header = granary_core::overlay_journal::JournalHeader {
            version: granary_core::overlay_journal::JournalVersion::CURRENT,
            writer: [4; 16],
            base_root: GrainId::of(b"mount base"),
            base_seq: 1,
            next_stage_id: 1,
            receipt_generation: 0,
        };
        let journal = plant_mount_state(&a, "journal", &header.encode().unwrap());
        let euid = process_credentials().euid;
        let error = store
            .publications(euid)
            .unwrap()
            .check_no_local_work(&saved.scope, &a.volume)
            .unwrap_err();
        assert_eq!(
            error.kind,
            PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged)
        );
        assert_eq!(error.path, journal.with_file_name("ownership"));
        remove(&a.source);
        if explicit {
            a.selection = Selection::Recover(saved.publication_id);
        }
        let mut selection = InvocationReport::new(Some(a.volume.clone()));
        let retained = select(&a, &mut store, euid, Some(&saved.scope), &mut selection).unwrap();
        assert_eq!(retained.as_ref(), Some(&saved));
        let peer = Peer::new(vec![]);
        let report = run(&a, &peer, &mut store, &key, &protected, retained).await;
        assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
        assert_eq!(report.publication_id, Some(saved.publication_id));
        assert_eq!(
            peer.remote.get_root("vol", 1).await.unwrap(),
            Some(saved.frozen.initial_root)
        );
    }
}

/// Both refusal paths report a mount-state I/O failure as local and name the failed path and reason.
#[test]
fn mount_state_io_reports_the_failed_path_without_landing_uncertainty() {
    let a = args(Path::new("/fixture"));
    for second_check in [false, true] {
        let mut report = InvocationReport::new(Some(a.volume.clone()));
        let error = PublicationStoreError {
            path: PathBuf::from("/fixture/store/overlay/scope\n/vol/journal"),
            kind: PublicationStoreErrorKind::MountStateIo,
            reason: "Permission denied\r".into(),
        };
        if second_check {
            recovery_error(&mut report, &a, &RecoveryError::Journal(error));
        } else {
            selected_store_error(&mut report, &a, &error);
        }
        let mut err = Vec::new();
        assert_eq!(
            report.render(false, &mut Vec::new(), &mut err),
            std::process::ExitCode::from(1)
        );
        let text = std::str::from_utf8(&err).unwrap();
        assert!(text.contains(
            r"mount state I/O failed at /fixture/store/overlay/scope\n/vol/journal: Permission denied\r"
        ));
        assert!(!text.contains("archive=") && !text.contains("may have landed"));
    }
}

/// Mount-state refusals tell terminal and JSON callers how to publish again safely.
#[test]
fn each_mount_state_refusal_names_its_own_next_step() {
    let writer = [0xab; 16];
    let keep = "keep this store. Publish from a fresh one only if you can go on without the unfinished changes in this one.";
    let args = args(Path::new("/a user's"));
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let command = format!(
        "gran recover '/a user'\\''s/store' 'vol' --writer '{}' --endpoint 'https://test.invalid' --pin '{pin}' --key-seed '/a user'\\''s/seed' --credential-context 'writer' --client-cert '/a user'\\''s/test-cert' --client-key '/a user'\\''s/test-key'",
        "ab".repeat(16)
    );
    let id = "abababababababababababababababab";
    for (refusal, opening, fallback) in [
        (
            LocalWorkRefusal::Unfinished { writer },
            "this store has unfinished work of a mount or recovery; stop any mount using it before running recovery.",
            "If publishing is still refused",
        ),
        (
            LocalWorkRefusal::GivenUp { writer },
            "a writer recovery was started in this store and not finished; run recovery to inspect the registration before any takeover.",
            "If publishing is still refused or the writer was recovered elsewhere",
        ),
        (
            LocalWorkRefusal::OwnershipMissing { writer },
            r"/store/overlay/file\\n is missing; run recovery to inspect the writer registration before any takeover. If a recovery was interrupted in this store, finish it.",
            "If publishing is still refused or no recovery was interrupted in this store",
        ),
    ] {
        let error = PublicationStoreError {
            path: PathBuf::from("/store/overlay/file\n"),
            kind: PublicationStoreErrorKind::LocalWork(refusal),
            reason: String::new(),
        };
        let mut report = InvocationReport::new(Some(args.volume.clone()));
        selected_store_error(&mut report, &args, &error);
        assert_eq!(report.next_step.as_deref(), Some(command.as_str()));
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            report.render(true, &mut out, &mut err),
            std::process::ExitCode::from(4)
        );
        assert!(err.is_empty());
        let json = std::str::from_utf8(&out).unwrap();
        assert!(json.contains(&format!(
            r#""diagnostic":"{opening} Nothing was published. Writer {id}.\n"#
        )));
        assert!(json.contains("When it is safe to publish, publish again with --new."));
        assert!(json.contains(
            "That replaces the newest version, which can then hold changes that are not in your source"
        ));
        assert!(json.contains(&format!("{fallback}, {keep}")));
        assert!(!json.contains("--key-seed"));
        assert!(!json.contains("--acknowledge-takeover"));
        assert!(!json.contains("gran recover"));
    }
    let error = PublicationStoreError {
        path: PathBuf::from("/store/overlay/file"),
        kind: PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged),
        reason: "missing".into(),
    };
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    selected_store_error(&mut report, &args, &error);
    assert_eq!(
        report.diagnostic.as_deref(),
        Some(format!("publication stopped while checking mount state at /store/overlay/file: missing.\nTo go on, {keep}").as_str())
    );
    assert!(report.next_step.is_none());
}

/// The last terminal line round-trips writer recovery with effective or recorded pins.
#[test]
fn printed_writer_recovery_round_trips_through_its_parser() {
    let mut args = args(Path::new("/a user's $store"));
    (args.logging, _) =
        crate::logging::Flags::split(["--log-paths", "redacted"].map(std::ffi::OsString::from))
            .unwrap();
    args.endpoint = "https://test.invalid:8443/prefix".into();
    args.tls_pins = Some(vec![[1; 32], [2; 32]]);
    for byte in [0x11, 0x22] {
        args.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(&[byte; 32])))
            .unwrap();
    }
    let writer = [0xab; 16];
    let mut recorded = scope(&args).unwrap().unwrap();
    recorded.pins = vec![[3; 32], [4; 32]];
    for refusal in [
        LocalWorkRefusal::GivenUp { writer },
        LocalWorkRefusal::OtherPins {
            recorded: Box::new(recorded.clone()),
            writer,
        },
    ] {
        let other_pins = matches!(refusal, LocalWorkRefusal::OtherPins { .. });
        let error = PublicationStoreError {
            path: PathBuf::from("/store/overlay/ownership"),
            kind: PublicationStoreErrorKind::LocalWork(refusal),
            reason: String::new(),
        };
        let mut report = InvocationReport::new(Some(args.volume.clone()));
        selected_store_error(&mut report, &args, &error);
        let mut err = Vec::new();
        assert_eq!(
            report.render(false, &mut Vec::new(), &mut err),
            std::process::ExitCode::from(4)
        );
        let text = String::from_utf8(err).unwrap();
        let (flags, words) = crate::terminal::shell_command(&text, "recover");
        assert_eq!(flags.command("recover"), args.logging.command("recover"));
        let expected_pins = if other_pins {
            recorded.pins.as_slice()
        } else {
            args.tls_pins.as_deref().unwrap()
        };
        if other_pins {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                report.render(true, &mut out, &mut err),
                std::process::ExitCode::from(4)
            );
            assert!(err.is_empty());
            let json = std::str::from_utf8(&out).unwrap();
            assert!(json.contains("recorded in this store by an earlier use"));
            assert!(json.contains("If you recognise these values"));
            assert!(json.contains("Otherwise, keep this store"));
            assert!(json.contains(&format!("Writer {}.", hex(&writer))));
            assert!(json.contains(
                "After successful recovery, publish from this store with the recorded TLS pins and --new."
            ));
            assert!(json.contains(
                "That replaces the newest version, which can then hold changes that are not in your source"
            ));
            assert!(json.contains(
                "If the server no longer accepts the recorded pins, publish from a fresh store"
            ));
            for pin in &recorded.pins {
                assert!(json.contains(&granary_net::config::render_tls_pin(pin)));
            }
            for pin in args.tls_pins.as_deref().unwrap() {
                assert!(!json.contains(&granary_net::config::render_tls_pin(pin)));
            }
            assert!(!json.contains("gran recover"));
            assert!(!json.contains("gran overlay discard"));
        }
        crate::recover::assert_recovery_arguments(&words, &args, writer, expected_pins);
        assert!(!text.contains("--acknowledge-"));
    }
}

/// Values unsafe to quote are named without emitting an incomplete command.
#[test]
fn writer_recovery_withholds_unsafe_values() {
    let writer = [0xab; 16];
    let withheld = |change: &dyn Fn(&mut PublishArgs)| {
        let mut args = args(Path::new("/fixture"));
        change(&mut args);
        writer_recovery_command(&args, writer, args.tls_pins.as_deref().unwrap())
    };
    for endpoint in [
        "https://operator:secret@test.invalid",
        "https://test.invalid?token=secret",
    ] {
        assert_eq!(
            withheld(&|args| args.endpoint = endpoint.into()),
            "Supply --endpoint when running gran recover; its value cannot be included in a terminal command."
        );
    }
    assert_eq!(
        withheld(&|args| args.store_dir = PathBuf::from("/store\nwith-linebreak")),
        "Supply the store path when running gran recover; its value cannot be included in a terminal command."
    );
    assert_eq!(
        withheld(&|args| args.configuration.key = Some(PathBuf::from("/file\nwith-linebreak"))),
        "Supply --client-key when running gran recover; its value cannot be included in a terminal command."
    );
}

/// Unusable recorded pins have no recovery command. Unsafe shell values get
/// the input remedy when the recorded pins are usable.
#[test]
fn other_pins_withhold_incomplete_recovery_commands() {
    let mut args = args(Path::new("/fixture"));
    let mut recorded = scope(&args).unwrap().unwrap();
    for (pins, path, input) in [
        (vec![], "/store", None),
        (vec![[0; 32]], "/store", None),
        (
            vec![[2; 32]],
            "/store\nwith-linebreak",
            Some("the store path"),
        ),
    ] {
        args.store_dir = path.into();
        recorded.pins = pins;
        let error = PublicationStoreError {
            path: args.store_dir.join("ownership"),
            kind: PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::OtherPins {
                recorded: Box::new(recorded.clone()),
                writer: [0xab; 16],
            }),
            reason: "written with other TLS pins".into(),
        };
        let mut report = InvocationReport::new(Some(args.volume.clone()));
        selected_store_error(&mut report, &args, &error);
        let diagnostic = report.diagnostic.as_deref().unwrap();
        assert!(diagnostic.contains("keep this store"));
        assert!(diagnostic.contains("Writer abababababababababababababababab."));
        assert!(diagnostic.contains("That replaces the newest version"));
        assert!(!diagnostic.contains("with-linebreak"));
        if let Some(input) = input {
            assert_eq!(
                report.next_step.as_deref(),
                Some(format!("Supply {input} when running gran recover; its value cannot be included in a terminal command.").as_str())
            );
        } else {
            assert!(report.next_step.is_none());
            assert!(diagnostic.contains(
                "No usable TLS pins were recorded in this store, so recovery from this store cannot proceed."
            ));
        }
    }
}
