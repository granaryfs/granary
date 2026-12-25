// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A live intent root whose publisher key the volume no longer trusts.

use super::{
    EventLayer, Recording, check, enrollment_of, initialise_and_enroll, recording, scratch,
    start_trusting,
};
use crate::authority::intent::tests as fixture;
use crate::authority::tests::{RunEnd, signed_root};
use crate::authority::{AuthorityHandle, IntentOperation};
use crate::wire::{ErrorToken, Outcome};
use granary_core::enrollment::PrincipalId;
use granary_core::intent::{self as wire, Release};
use granary_store::crypto::{SigningKey, TrustedKeys};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

fn old_key() -> SigningKey {
    SigningKey::from_seed(&[23; 32]).unwrap()
}

fn new_key() -> SigningKey {
    SigningKey::from_seed(&[24; 32]).unwrap()
}

fn trusting(signers: &[SigningKey]) -> TrustedKeys {
    TrustedKeys::new(signers.iter().map(|key| *key.public_key())).unwrap()
}

/// A registration by `writer` under its first grant (instance `[2; 16]`), of
/// a root signed by `signers`.
fn register(writer: u8, epoch: u64, generation: u64, signers: &[&SigningKey]) -> Vec<u8> {
    let root = signed_root(&fixture::volume(), 1, None, writer, signers);
    wire::encode_register(&[writer; 16], epoch, &[2; 16], generation, &root).unwrap()
}

fn release(writer: u8, epoch: u64, generation: u64) -> Vec<u8> {
    wire::encode_release(Release {
        writer: [writer; 16],
        epoch,
        instance: [2; 16],
        generation,
    })
    .unwrap()
}

/// A running engine over the state directory `path`.
struct Running {
    files: Recording,
    handle: AuthorityHandle,
    driving: JoinHandle<RunEnd>,
}

impl Running {
    #[expect(
        clippy::disallowed_methods,
        reason = "Real filesystem starts drive each engine in a runtime task"
    )]
    async fn start(path: &Path, keys: TrustedKeys) -> Self {
        let files = recording(path);
        let (handle, driver) = start_trusting(files.clone(), 1, keys).await;
        Self {
            files,
            handle,
            driving: tokio::spawn(driver),
        }
    }

    async fn ask(&self, principal: u8, operation: IntentOperation, bytes: Vec<u8>) -> Outcome {
        let principal = PrincipalId::from_bytes([principal; 16]);
        self.handle
            .intent(&fixture::volume(), principal, operation, bytes)
            .await
    }

    async fn readback(&self, principal: u8) -> Outcome {
        self.ask(principal, IntentOperation::Readback, Vec::new())
            .await
    }

    async fn stop(self) {
        assert_eq!(self.handle.stop().await, RunEnd::Stopped);
        assert_eq!(self.driving.await.unwrap(), RunEnd::Stopped);
    }
}

/// A state directory where principal 1 holds a live root of the old key
/// under writer 1 and, with `mixed`, one of the new key under writer 2.
/// Principal 2 holds a live root of the new key under writer 7.
async fn with_old_root(mixed: bool) -> std::path::PathBuf {
    let path = scratch();
    let run = Running::start(&path, trusting(&[old_key(), new_key()])).await;
    check(&initialise_and_enroll(&run.handle).await, 200, None);
    let mut steps = vec![
        (IntentOperation::Ownership, fixture::acquire(1, 2, 0)),
        (IntentOperation::Register, register(1, 1, 1, &[&old_key()])),
    ];
    if mixed {
        steps.push((IntentOperation::Ownership, fixture::acquire(2, 2, 1)));
        steps.push((IntentOperation::Register, register(2, 2, 1, &[&new_key()])));
    }
    for (operation, bytes) in steps {
        check(&run.ask(1, operation, bytes).await, 200, None);
    }
    for (operation, bytes) in [
        (IntentOperation::Ownership, fixture::acquire(7, 2, 0)),
        (IntentOperation::Register, register(7, 1, 1, &[&new_key()])),
    ] {
        check(&run.ask(2, operation, bytes).await, 200, None);
    }
    run.stop().await;
    path
}

/// The roots in a readback that was served.
fn readback_roots(outcome: &Outcome) -> Vec<Vec<u8>> {
    let read = wire::decode_readback(outcome.body(), &fixture::volume(), |_, _| true).unwrap();
    read.rows.iter().map(|row| row.root.to_vec()).collect()
}

const UNAVAILABLE: Option<ErrorToken> = Some(ErrorToken::Unavailable);

/// With the old key removed, the other principal reads, acquires, registers
/// and releases. The root's principal gets 503, a listing fails, the root
/// outlives both the other principal's commits and maintenance, and it is
/// served again, byte for byte, once the old key is trusted.
#[tokio::test]
async fn a_live_root_of_a_removed_key_leaves_other_principals_served() {
    let path = with_old_root(false).await;
    let both = || trusting(&[old_key(), new_key()]);
    let run = Running::start(&path, both()).await;
    let before = run.readback(1).await;
    check(&before, 200, None);
    assert_eq!(
        run.handle
            .intent_roots(&fixture::volume())
            .await
            .unwrap()
            .len(),
        2
    );
    run.stop().await;

    let run = Running::start(&path, trusting(&[new_key()])).await;
    let other = run.readback(2).await;
    check(&other, 200, None);
    assert_eq!(
        readback_roots(&other),
        [signed_root(&fixture::volume(), 1, None, 7, &[&new_key()])]
    );
    for (operation, bytes) in [
        (IntentOperation::Ownership, fixture::acquire(5, 2, 1)),
        (IntentOperation::Register, register(5, 2, 1, &[&new_key()])),
        (IntentOperation::Readback, Vec::new()),
        (IntentOperation::Release, release(5, 2, 2)),
    ] {
        check(&run.ask(2, operation, bytes).await, 200, None);
    }
    check(&run.readback(1).await, 503, UNAVAILABLE);
    assert_eq!(
        run.handle.intent_roots(&fixture::volume()).await,
        Err(ErrorToken::Unavailable)
    );
    // The removed key registers nothing, and cannot repeat its registration.
    for generation in [1, 2] {
        let bytes = register(1, 1, generation, &[&old_key()]);
        let answer = run.ask(1, IntentOperation::Register, bytes).await;
        check(&answer, 400, Some(ErrorToken::InvalidCandidate));
    }
    // A new enrollment makes maintenance store the state again.
    let more = enrollment_of(&[1, 2, 3]);
    run.files.clear();
    let maintained = run
        .handle
        .maintain_intents(&fixture::volume(), &more, 0)
        .await;
    check(&maintained, 200, None);
    assert!(run.files.calls().contains(&"rename"));
    check(&run.readback(1).await, 503, UNAVAILABLE);
    run.stop().await;

    let run = Running::start(&path, both()).await;
    let after = run.readback(1).await;
    check(&after, 200, None);
    assert_eq!(after.body(), before.body());
    run.stop().await;
    std::fs::remove_dir_all(path).unwrap();
}

/// One root that cannot be checked refuses its principal's whole readback,
/// beside a root that can. The other principal shows that the state loaded.
#[tokio::test]
async fn a_readback_with_one_unverified_root_is_refused_whole() {
    let path = with_old_root(true).await;
    let run = Running::start(&path, trusting(&[new_key()])).await;
    check(&run.readback(1).await, 503, UNAVAILABLE);
    check(&run.readback(2).await, 200, None);
    // With the old root released, the other one is served.
    let released = run.ask(1, IntentOperation::Release, release(1, 1, 2)).await;
    check(&released, 200, None);
    let kept = run.readback(1).await;
    check(&kept, 200, None);
    let kept = readback_roots(&kept);
    assert_eq!(
        kept,
        [signed_root(&fixture::volume(), 1, None, 2, &[&new_key()])]
    );
    run.stop().await;
    std::fs::remove_dir_all(path).unwrap();
}

/// The owner of the root ends its state without the old key: by a later
/// registration under the new key, or by a release.
#[tokio::test]
async fn a_new_registration_or_a_release_restores_the_readback() {
    let replacement = signed_root(&fixture::volume(), 1, None, 1, &[&new_key()]);
    for (operation, bytes, roots) in [
        (
            IntentOperation::Register,
            register(1, 1, 2, &[&new_key()]),
            vec![replacement],
        ),
        (IntentOperation::Release, release(1, 1, 2), vec![]),
    ] {
        let path = with_old_root(false).await;
        let run = Running::start(&path, trusting(&[new_key()])).await;
        check(&run.readback(1).await, 503, UNAVAILABLE);
        check(&run.ask(1, operation, bytes).await, 200, None);
        let restored = run.readback(1).await;
        check(&restored, 200, None);
        assert_eq!(readback_roots(&restored), roots);
        assert!(run.handle.intent_roots(&fixture::volume()).await.is_ok());
        run.stop().await;
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// Neither an acquire nor a takeover hands out the root. A takeover leaves it
/// stored for the new owner, who is served it once the old key is trusted.
#[tokio::test]
async fn ownership_answers_never_contain_the_unverified_root() {
    let path = with_old_root(false).await;
    let root = signed_root(&fixture::volume(), 1, None, 1, &[&old_key()]);
    let run = Running::start(&path, trusting(&[new_key()])).await;
    let taken = wire::encode_ownership(wire::Ownership {
        writer: [1; 16],
        instance: [9; 16],
        mode: wire::OwnershipMode::Takeover {
            expected_epoch: 1,
            generation: 1,
            state: wire::ReceiptState::Live {
                prepared_root_id: granary_core::hash::GrainId::of(&root),
            },
            recovery_ack: true,
        },
    })
    .unwrap();
    let acquire = fixture::acquire(1, 9, 1);
    let refused = run
        .ask(1, IntentOperation::Ownership, acquire.clone())
        .await;
    check(&refused, 409, Some(ErrorToken::IntentChanged));
    assert!(matches!(
        wire::judge_ownership(&acquire, &fixture::reply(&refused)).unwrap(),
        wire::Verdict::Changed(_)
    ));
    let granted = run.ask(1, IntentOperation::Ownership, taken.clone()).await;
    fixture::judge_success(IntentOperation::Ownership, &taken, &granted);
    for answer in [refused, granted] {
        assert!(!answer.body().windows(root.len()).any(|part| part == root));
    }
    check(&run.readback(1).await, 503, UNAVAILABLE);
    run.stop().await;

    let run = Running::start(&path, trusting(&[old_key(), new_key()])).await;
    let after = run.readback(1).await;
    check(&after, 200, None);
    assert_eq!(readback_roots(&after), [root]);
    // The first owner's instance lost the row, the new one can release it.
    let mut by_new = Release {
        writer: [1; 16],
        epoch: 1,
        instance: [2; 16],
        generation: 2,
    };
    for (epoch, instance, status, token) in [
        (1, [2; 16], 409, Some(ErrorToken::IntentSuperseded)),
        (2, [9; 16], 200, None),
    ] {
        (by_new.epoch, by_new.instance) = (epoch, instance);
        let bytes = wire::encode_release(by_new).unwrap();
        let answer = run.ask(1, IntentOperation::Release, bytes).await;
        check(&answer, status, token);
    }
    run.stop().await;
    std::fs::remove_dir_all(path).unwrap();
}

/// The start names the volume and the affected principal, and not the other
/// one, whose root a trusted key signed.
#[tokio::test]
async fn the_start_names_the_principal_of_an_unverified_root() {
    use tracing_subscriber::prelude::*;
    let path = with_old_root(false).await;
    let observed = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(EventLayer(Arc::clone(&observed)));
    let _default = tracing::subscriber::set_default(subscriber);
    let run = Running::start(&path, trusting(&[new_key()])).await;
    let named: Vec<_> = observed
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.contains_key("principal"))
        .map(|event| {
            (
                event["event"].clone(),
                event["class"].clone(),
                event["volume"].clone(),
                event["principal"].clone(),
            )
        })
        .collect();
    let principal = PrincipalId::from_bytes([1; 16]).to_string();
    assert_eq!(
        named,
        [(
            "op.failed".into(),
            "unavailable".into(),
            "intent-test".into(),
            principal
        )]
    );
    run.stop().await;
    std::fs::remove_dir_all(path).unwrap();
}
