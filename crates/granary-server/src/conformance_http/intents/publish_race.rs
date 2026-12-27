// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whole-tree publications that meet another publisher's landing, against the
//! real authority over HTTP. The competing publisher can also write directly
//! to the object store.

use super::sync_loss::{Cut, signer};
use super::*;
use granary_client::{
    AuthorityTransport, CheckedConflict, MayLandAcknowledgement, Overtaken, Policy,
    PublicationOutcome, PublicationResult, PublishResponse, RecoveryBackoff, RecoveryError,
    RecoveryParts, Store, VolumeVersion, begin_publication_on_parent, read_head_version,
    resolve_at_collecting,
};
use granary_core::{encoding, hash::GrainId, identity::WriterIdentity, manifest};
use granary_store::crypto::TrustedKeys;
use std::task::Poll;
use tokio::sync::oneshot;

/// Keeps every publication's random identities distinct within the process.
static NEXT_RUN: AtomicU64 = AtomicU64::new(0);
const BASE: &[&str] = &["a"];
const MINE: &[&str] = &["a", "mine"];
const THEIRS: &[&str] = &["a", "theirs"];

/// A publication can land after the real authority exhausts its byte allowance.
#[tokio::test]
async fn publication_lands_after_the_authority_limits_bin_bytes() {
    use granary_core::{binfmt::BIN_MAX_BYTES, rng::Rng as _};
    use std::sync::atomic::AtomicBool;
    static WAITING: AtomicBool = AtomicBool::new(false);

    let fx = Fixture::new(None);
    // The minimum accepted burst is a full bin. Debit it without sending
    // 256 MiB on the wire, so an 8 MiB tree encounters the same refusal.
    let config = ControlsConfig::parse("1000,1000,268435456,268435456,4").unwrap();
    let server = fx.start(1, config, true, None).await;
    server
        .controls
        .admit(fx.principals[0], false)
        .unwrap()
        .charge_bytes(BIN_MAX_BYTES)
        .unwrap();

    let mut rng = SeededRng::new(52);
    let bytes: Vec<_> = (0..(1024 * 1024))
        .flat_map(|_| rng.next_u64().to_le_bytes())
        .collect();
    let mut tree = harvested_files(&fx, "rate-limited", &[("a", &bytes)]);
    let remote = fx.client(server.addr, 0).with_upload_retry(|| {
        WAITING.store(true, Ordering::Release);
    });
    let clock = fx.clock.clone();
    let refill = tokio::spawn(async move {
        while !WAITING.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        clock.0.fetch_add(1, Ordering::Relaxed);
    });
    let result = publish(&fx, server.addr, &remote, 0, &mut tree, &signer()).await;
    refill.abort();
    let _ = refill.await;
    assert!(WAITING.load(Ordering::Acquire));
    assert_eq!(plain_success(result), 1);
    assert_eq!(head(&remote, &fx.volume()).await.seq, 1);
    server.stop().await;
}

/// Write `names`, each with its name as content, and harvest them.
fn harvested(fx: &Fixture, label: &str, names: &[&str]) -> (Store, GrainId) {
    let files: Vec<_> = names.iter().map(|name| (*name, name.as_bytes())).collect();
    harvested_files(fx, label, &files)
}

/// Write `files` as one source directory and harvest it into its own store.
fn harvested_files(fx: &Fixture, label: &str, files: &[(&str, &[u8])]) -> (Store, GrainId) {
    let source = fx.dir.join(format!("{label}-source"));
    std::fs::create_dir(&source).unwrap();
    for (name, bytes) in files {
        std::fs::write(source.join(name), bytes).unwrap();
    }
    let store = Store::open(&fx.dir.join(format!("{label}-store"))).unwrap();
    let (manifest, _) = granary_client::harvest(&source, &store).unwrap();
    (store, manifest)
}

/// Publish a harvested tree on the version that is newest now, through the calls
/// `gran publish` makes.
async fn publish(
    fx: &Fixture,
    addr: SocketAddr,
    remote: &impl AuthorityTransport,
    principal: usize,
    (store, manifest): &mut (Store, GrainId),
    (key, keys): &(SigningKey, TrustedKeys),
) -> Result<PublicationResult, RecoveryError> {
    let euid = std::fs::metadata(&fx.dir).unwrap().uid();
    let head = read_head_version(remote, &fx.volume(), keys).await?;
    begin_publication_on_parent(
        RecoveryParts {
            transport: remote,
            journal: &mut store.publications(euid).unwrap(),
            publisher_keys: keys,
            signer: key,
            secure: &mut SeededSecureRandom::for_incarnation(
                73,
                u32::try_from(NEXT_RUN.fetch_add(1, Ordering::Relaxed)).unwrap(),
            ),
            clock: &fx.clock,
            delay: &mut RecoveryBackoff {
                rng: SeededRng::new(2),
            },
        },
        fx.scope(addr, principal),
        fx.volume(),
        *manifest,
        Policy::default(),
        head.map(|version| version.id),
    )
    .await
}

/// The landed sequence of a result that carries no diagnostic or uncertainty.
#[track_caller]
fn plain_success(result: Result<PublicationResult, RecoveryError>) -> u64 {
    let result = result.unwrap();
    let PublicationOutcome::Landed(done) = &result.outcome else {
        panic!("publication did not land: {result:?}");
    };
    assert_eq!(result.diagnostic, None);
    assert!(!result.uncertain);
    // The authority's last answer names our own submission, as after any landing.
    assert!(
        matches!(&result.response, Some(PublishResponse::Accepted(decision))
            if decision.candidate_id() == done.id),
        "{result:?}"
    );
    done.seq
}

/// The names in the root directory of one published version.
async fn names(client: &HttpStore, volume: &VolumeName, seq: u64) -> Vec<String> {
    let (outcome, objects) = resolve_at_collecting(client, volume.as_str(), seq)
        .await
        .unwrap();
    let (_, cursor) = encoding::open_envelope(&objects[&outcome.doc.manifest_root]).unwrap();
    manifest::decode_dir_leaf(cursor)
        .unwrap()
        .iter()
        .map(|entry| String::from_utf8(entry.name.as_bytes().to_vec()).unwrap())
        .collect()
}

/// The newest version, checked with both publishers' keys.
async fn head(client: &HttpStore, volume: &VolumeName) -> VolumeVersion {
    read_head_version(client, volume, &trusted())
        .await
        .unwrap()
        .unwrap()
}
/// The signing key of the second publisher.
fn second() -> SigningKey {
    SigningKey::from_seed(&[24; 32]).unwrap()
}
/// The trust set containing both publishers' signing keys.
fn trusted() -> TrustedKeys {
    TrustedKeys::new([*signer().0.public_key(), *second().public_key()]).unwrap()
}

/// Publish `MINE` while another publisher lands `THEIRS` just before the send.
/// Returns our store and tree, the result and the authority's answers.
async fn overtaken(
    fx: &Fixture,
    server: &Server,
    theirs: &(SigningKey, TrustedKeys),
) -> (
    (Store, GrainId),
    Result<PublicationResult, RecoveryError>,
    Vec<PublishResponse>,
) {
    let rival = fx.client(server.addr, 1);
    let mut base = harvested(fx, "base", BASE);
    let landed = publish(fx, server.addr, &rival, 1, &mut base, &signer()).await;
    assert_eq!(plain_success(landed), 1);

    let remote = Cut::new(fx.client(server.addr, 0));
    let (arrived, arrival) = oneshot::channel();
    let (go, release) = oneshot::channel();
    *remote.rendezvous.lock().unwrap() = Some((arrived, release));
    let mut ours = harvested(fx, "mine", MINE);
    let mut other = harvested(fx, "theirs", THEIRS);
    let mine = (signer().0, trusted());
    let mut publication = Box::pin(publish(fx, server.addr, &remote, 0, &mut ours, &mine));
    // Run ours up to its send, then leave it there while the other one lands.
    let mut arrival = std::pin::pin!(arrival);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(early) = publication.as_mut().poll(cx) {
            panic!("publication ended before its send: {early:?}");
        }
        arrival.as_mut().poll(cx).map(Result::unwrap)
    })
    .await;
    let landed = publish(fx, server.addr, &rival, 1, &mut other, theirs).await;
    assert_eq!(plain_success(landed), 2);
    go.send(()).unwrap();
    let result = publication.await;
    let answers = remote.answers.lock().unwrap().clone();
    (ours, result, answers)
}

/// The refused publication can be given up with proof, and the tree can then be
/// published on the version that overtook it.
#[tokio::test]
async fn a_version_that_lands_before_the_send_is_not_replaced() {
    for second_key in [false, true] {
        let mut fx = Fixture::new(None);
        fx.additional_publisher = Some(*second().public_key());
        let server = fx.start(1, roomy(), true, None).await;
        let theirs = if second_key { second() } else { signer().0 };
        let (mut ours, result, answers) =
            Box::pin(overtaken(&fx, &server, &(theirs, trusted()))).await;
        assert!(
            matches!(
                answers[..],
                [PublishResponse::Conflict(CheckedConflict::StaleBase(_))]
            ),
            "{answers:?}"
        );
        let client = fx.client(server.addr, 0);
        let result = result.unwrap();
        assert_eq!(result.outcome, PublicationOutcome::Refused);
        assert!(!result.uncertain);
        let head = head(&client, &fx.volume()).await;
        assert_eq!(
            (result.overtaken_by, head.seq),
            (Some(Overtaken { newest: Some(head) }), 2)
        );
        assert_eq!(names(&client, &fx.volume(), 2).await, THEIRS);

        let abandoned = ours
            .0
            .publications(std::fs::metadata(&fx.dir).unwrap().uid())
            .unwrap()
            .abandon_and_settle(
                &result.handle.scope,
                &result.handle.volume,
                result.handle.publication_id,
                MayLandAcknowledgement::Acknowledged,
            )
            .unwrap();
        assert!(abandoned.archive.settled);
        let mine = (signer().0, trusted());
        let landed = publish(&fx, server.addr, &client, 0, &mut ours, &mine).await;
        assert_eq!(plain_success(landed), 3);
        assert_eq!(names(&client, &fx.volume(), 3).await, MINE);
        drop(client);
        server.stop().await;
    }
}

/// The authority reports one loss when a direct write takes the accepted slot.
#[tokio::test]
async fn a_version_that_takes_the_slot_after_acceptance_is_not_replaced() {
    let backend = Arc::new(ReadCountingStore::default());
    let fx = Fixture::new(Some(backend.clone()));
    let server = fx.start(1, roomy(), true, None).await;
    let mut base = harvested(&fx, "base", BASE);
    let client = fx.client(server.addr, 1);
    let landed = publish(&fx, server.addr, &client, 1, &mut base, &signer()).await;
    assert_eq!(plain_success(landed), 1);

    // The other publisher writes to storage directly, after the authority has
    // accepted our candidate and before it stores our root.
    let (store, manifest) = harvested(&fx, "theirs", THEIRS);
    let prepared = granary_client::prepare_from_manifest(
        &*fx.objects,
        &store,
        manifest,
        granary_client::HarvestStats::default(),
        &fx.volume(),
        &signer().0,
        &WriterIdentity::from_bytes([99; 16]),
        fx.clock.now(),
        Policy::default(),
    )
    .await
    .unwrap();
    *backend.overtaken.lock().unwrap() = Some((
        ObjectPath::from(format!("root/{}/{:020}", fx.volume().as_str(), 2)),
        prepared.root_bytes.into(),
    ));

    let remote = Cut::new(fx.client(server.addr, 0));
    let mut ours = harvested(&fx, "mine", MINE);
    let result = publish(&fx, server.addr, &remote, 0, &mut ours, &signer()).await;
    let answers = remote.answers.into_inner().unwrap();
    // It can answer that it accepted the candidate before it knows the outcome.
    assert!(
        matches!(answers.as_slice(), [accepted @ .., PublishResponse::Lost(_)]
            if accepted.iter().all(|answer| matches!(answer, PublishResponse::Accepted(_)))),
        "{answers:?}"
    );
    // The authority had accepted this candidate, but the lost answer proves that
    // it can never land.
    let result = result.unwrap();
    assert_eq!(result.outcome, PublicationOutcome::Refused);
    assert!(!result.uncertain);
    let head = head(&client, &fx.volume()).await;
    assert_eq!(
        (result.overtaken_by, head.seq),
        (Some(Overtaken { newest: Some(head) }), 2)
    );
    assert_eq!(names(&client, &fx.volume(), 2).await, THEIRS);
    drop(client);
    server.stop().await;
}
