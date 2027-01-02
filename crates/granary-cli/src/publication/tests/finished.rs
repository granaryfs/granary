// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// Applies the option table to the captured tree, including an originally empty volume.
#[test]
fn finished_source_options() {
    use FinishedDecision::{Publish, Refuse, Repeat};

    let completion = VolumeVersion {
        seq: 2,
        id: GrainId::of(b"finished"),
    };
    let later = VolumeVersion {
        seq: 3,
        id: GrainId::of(b"later"),
    };
    for started_on in [None, Some(GrainId::of(b"parent"))] {
        for (newest, is_latest) in [(completion, true), (later, false)] {
            let replace_same = if is_latest { Repeat } else { Publish };
            for (option, same, changed) in [
                (Replace::Unstated, Repeat, Refuse),
                (Replace::Expected(started_on), Repeat, Refuse),
                (Replace::Expected(Some(newest.id)), replace_same, Publish),
                (Replace::Newest, replace_same, Publish),
                (
                    Replace::Expected(Some(GrainId::of(b"other"))),
                    Refuse,
                    Refuse,
                ),
                (
                    Replace::Expected(None),
                    if started_on.is_none() { Repeat } else { Refuse },
                    Refuse,
                ),
                (
                    Replace::Expected(Some(completion.id)),
                    if is_latest { Repeat } else { Refuse },
                    if is_latest { Publish } else { Refuse },
                ),
            ] {
                for same_source in [true, false] {
                    let changed = if same_source && is_latest && option == Replace::Unstated {
                        Publish
                    } else {
                        changed
                    };
                    assert_eq!(
                        finished_decision(
                            option,
                            true,
                            option == Replace::Expected(started_on),
                            completion,
                            Some(newest),
                            same_source
                        ),
                        same
                    );
                    assert_eq!(
                        finished_decision(
                            option,
                            false,
                            option == Replace::Expected(started_on),
                            completion,
                            Some(newest),
                            same_source
                        ),
                        changed
                    );
                }
            }
        }
    }
}

/// Records the current fixture arguments so retry messages carry the real inputs.
pub(super) fn record_words(args: &mut PublishArgs) {
    let mut words = PublishWords::default();
    for word in [
        args.store_dir.as_os_str().to_owned(),
        args.source.as_os_str().to_owned(),
        args.volume.as_str().into(),
    ] {
        words.push(&word, None);
    }
    let context = scope(args).unwrap().unwrap().credential_context;
    for (name, value) in [
        ("--endpoint", OsString::from(&args.endpoint)),
        ("--key-seed", args.key_seed.as_os_str().to_owned()),
        (
            "--client-cert",
            args.configuration
                .certificate
                .as_ref()
                .unwrap()
                .as_os_str()
                .to_owned(),
        ),
        (
            "--client-key",
            args.configuration
                .key
                .as_ref()
                .unwrap()
                .as_os_str()
                .to_owned(),
        ),
        (
            "--credential-context",
            String::from_utf8(context).unwrap().into(),
        ),
    ] {
        words.push(&name.into(), Some(&value));
    }
    for pin in args.tls_pins.as_deref().unwrap_or_default() {
        words.push(
            &"--pin".into(),
            Some(&granary_net::config::render_tls_pin(pin).into()),
        );
    }
    for key in args.configuration.publishers.explicit_keys() {
        words.push(
            &"--publisher-key".into(),
            Some(&format!("ed25519:{}", hex(key)).into()),
        );
    }
    if args.selection == Selection::New {
        words.push(&"--new".into(), None);
    }
    match args.replace {
        Replace::Expected(parent) => {
            let root = parent.map_or_else(|| "none".into(), |id| id.to_string());
            words.push(&"--expect-root".into(), Some(&root.into()));
        }
        Replace::Newest => words.push(&"--replace".into(), None),
        Replace::Unstated => {}
    }
    args.words = words;
}

/// Checks the reason, exit status and complete retry command for a refusal.
#[track_caller]
fn assert_finished_refusal(
    report: &InvocationReport,
    args: &PublishArgs,
    reason: &str,
    selection: Selection,
    replace: Replace,
    open_parent: bool,
) {
    assert_eq!(report.outcome, Outcome::Refused, "{:?}", report.diagnostic);
    assert_eq!(report.outcome.code(), 4);
    assert!(report.completion.is_none());
    assert!(!report.uncertain);
    assert!(
        report.diagnostic.as_deref().unwrap().contains(reason),
        "{:?}",
        report.diagnostic
    );
    let step = report.next_step.as_deref().unwrap();
    let command = step
        .lines()
        .rev()
        .find(|line| line.starts_with("  gran "))
        .unwrap()
        .trim();
    let mut words = shell_command_args(command, "publish");
    if open_parent {
        assert_eq!(words.pop().unwrap(), "--expect-root");
    }
    let parsed = parse_words(&words).unwrap();
    assert_eq!((parsed.selection, parsed.replace), (selection, replace));
    assert_eq!(
        (&parsed.store_dir, &parsed.source, &parsed.volume),
        (&args.store_dir, &args.source, &args.volume)
    );
    assert_publish_connection(&parsed, args);
    assert_eq!(scope(&parsed).unwrap(), scope(args).unwrap());
    assert!(!step.contains("generated key test material"));
    assert!(!report.json().contains("generated key test material"));
}

const SOURCE_EVIDENCE_REFUSAL: &str =
    "the source changed and the store cannot verify the same folder";

/// Reports a real landing even when the advisory hint write fails.
#[tokio::test]
async fn failed_hint_write_does_not_hide_a_landing() {
    let (_dir, args, mut store, key, protected) = setup();
    let mut peer = Peer::new(vec![observed(), observed()]);
    peer.fail_hint = true;
    let report = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.hint.result, "failed");
    assert!(!report.json().contains("TEST_SENTINEL"));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    let completion = report.completion.unwrap();
    assert_eq!(*peer.hints.lock().unwrap(), vec![completion.seq]);
    assert_eq!(
        stored_head(&args, &peer).await,
        Some(VolumeVersion {
            seq: completion.seq,
            id: completion.id
        })
    );
}

/// Builds a pending publication and a numbered envelope with a fresh fixture signature.
fn cosigned_publication(
    args: &mut PublishArgs,
    store: &Store,
    key: &SigningKey,
    protected: &[FileIdentity],
    reverse: bool,
) -> (Submission, Vec<u8>) {
    let co_signer = granary_store::testkit::cosigner();
    let mut signers = [key, &co_signer];
    for signer in signers {
        args.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(signer.public_key())))
            .unwrap();
    }
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    let harvested = harvest_source(args, store, protected, &mut report).unwrap();
    let mut record = record(args, key, Some(Phase::Ready));
    let mut doc = decode_root(&record.candidates[0].root).unwrap();
    doc.manifest_root = harvested.manifest;
    if reverse {
        signers.reverse();
    }
    let [first, second] = signers;
    let retained = granary_store::testkit::cosign_root(&sign_root(doc, first), second);
    let stored = granary_store::testkit::resign_cosigned_root(&retained);
    record.frozen.initial_root.clone_from(&retained);
    record.frozen.source_directory = harvested.directory;
    record.candidates[0].id = GrainId::of(&retained);
    record.candidates[0].root = retained;
    (record, stored)
}

/// Completes the first retained candidate using chain evidence alone.
fn complete_without_receipt(record: &mut Submission) {
    let candidate = &record.candidates[0];
    record.current = None;
    record.phase = Phase::Complete(Completion {
        id: candidate.id,
        root: candidate.root.clone(),
        seq: candidate.seq,
        receipt: None,
    });
}

/// The retained candidate remains distinct from the recovered, numbered winner.
#[tokio::test]
async fn equivalent_landing_reports_and_caches_the_stored_envelope() {
    let (dir, mut args, mut store, key, protected) = setup();
    args.cache_dir = Some(dir.0.join("cache"));
    let (record, stored) = cosigned_publication(&mut args, &store, &key, &protected, false);
    let retained = &record.frozen.initial_root;
    persist(&mut store, &record);
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, stored.clone())
        .await
        .unwrap();
    let mut cache = fixed_space_cache(&args, &key);
    cache
        .0
        .as_mut()
        .unwrap()
        .put_root_bytes(&args.volume, 1, retained);
    let mut first = InvocationReport::new(Some(args.volume.clone()));
    Box::pin(server(
        &args,
        process_credentials().euid,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(record.scope.clone()),
        Some(record.clone()),
        None,
        ready(Ok(None)),
        &mut cache,
        &mut first,
    ))
    .await;
    assert_eq!(first.completion.as_ref().unwrap().id, GrainId::of(&stored));
    let mut cache = cache.0.take().unwrap();
    assert_eq!(
        cache.get_root_bytes(&args.volume, 1).as_deref(),
        Some(stored.as_slice())
    );
    let mut foreign = decode_root(&stored).unwrap();
    foreign.writer_uuid = [99; 16];
    let foreign = sign_root(foreign, &key);
    let trust = args
        .configuration
        .publishers
        .build(*key.public_key())
        .unwrap();
    cache_winner(
        Some(&mut cache),
        &args.volume,
        1,
        &foreign,
        Some(&trust),
        &mut first,
    );
    assert_eq!(cache.get_root_bytes(&args.volume, 1).unwrap(), stored);
    cache.close().unwrap();
    let saved = saved_record(&mut store, &record.scope, &args.volume).unwrap();
    assert!(matches!(&saved.phase, Phase::Complete(done) if done.root == stored));
    let source = std::mem::replace(&mut args.source, "-".into());
    peer.fail_root_read.store(true, Ordering::SeqCst);
    let local = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(local.outcome, Outcome::Landed);
    assert!(
        local
            .diagnostic
            .as_deref()
            .unwrap()
            .contains("the ID is from the saved copy and was not compared with the store")
    );
    assert_eq!(local.completion.unwrap().id, GrainId::of(&stored));
    args.source = source;
    let repeat = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    assert_eq!(repeat.source_result, Some("unchanged"));
    assert_eq!(repeat.completion.unwrap().id, GrainId::of(&stored));
    let cache = Cache::open(
        args.cache_dir.as_ref().unwrap(),
        CacheSize::default().bytes(),
        &cache_origin(&args.endpoint, &[[1; 32]], Some(key.public_key())),
    )
    .unwrap();
    assert_eq!(
        cache.get_root_bytes(&args.volume, 1).as_deref(),
        Some(stored.as_slice())
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

/// A durable completion can survive a cut before its first cache write.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the cut and subsequent reads share one saved completion"
)]
async fn receiptless_redisplay_checks_the_chain_before_filling_an_empty_cache() {
    let (dir, mut args, mut store, key, protected) = setup();
    let (record, stored) = cosigned_publication(&mut args, &store, &key, &protected, false);
    persist(&mut store, &record);
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, stored.clone())
        .await
        .unwrap();
    let source = std::mem::replace(&mut args.source, "-".into());
    let trust = args
        .configuration
        .publishers
        .build(*key.public_key())
        .unwrap();
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    // Stop at the caller boundary between saving the landing and repairing the cache.
    let landed = drive_authority(
        &args,
        process_credentials().euid,
        &peer,
        &mut store,
        &key,
        &trust,
        &record.scope,
        Some(record.clone()),
        &AuthoritySource::Saved {
            unchanged: false,
            redisplay: false,
            stored_root: None,
        },
        &mut report,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(landed.outcome, PublicationOutcome::Landed(_)));
    assert_eq!(
        landed.stored_root.as_deref().map(GrainId::of),
        Some(GrainId::of(&stored))
    );
    assert!(peer.hints.lock().unwrap().is_empty());
    let saved = saved_record(&mut store, &record.scope, &args.volume).unwrap();
    assert!(
        matches!(&saved.phase, Phase::Complete(done) if done.receipt.is_none() && done.id == GrainId::of(&stored))
    );
    drop(store);
    let mut store = Store::open(&args.store_dir).unwrap();

    let mut successor = decode_root(&stored).unwrap();
    successor.seq = 2;
    successor.parent = Some(GrainId::of(&stored));
    for (case, newest, unreadable) in [
        ("dash", false, false),
        ("newer", true, false),
        ("unreadable", true, true),
        ("unreadable-head", true, true),
    ] {
        if case == "newer" {
            peer.remote
                .put_root(args.volume.as_str(), 2, sign_root(successor.clone(), &key))
                .await
                .unwrap();
        }
        if newest {
            args.source.clone_from(&source);
        }
        args.cache_dir = Some(dir.0.join(case));
        peer.fail_root_read.store(unreadable, Ordering::SeqCst);
        let mut cache = fixed_space_cache(&args, &key);
        assert!(
            cache
                .0
                .as_ref()
                .unwrap()
                .get_root_bytes(&args.volume, 1)
                .is_none()
        );
        let newest = if case == "unreadable-head" {
            Err(HeadReadError::Read(PublishError::Remote(
                RootStoreError::Backend("fixture head read".into()),
            )))
        } else {
            let trust = args.configuration.publishers.build(*key.public_key());
            read_head_verified(&peer.remote, &args.volume, trust).await
        };
        let mut report = InvocationReport::new(Some(args.volume.clone()));
        Box::pin(server(
            &args,
            process_credentials().euid,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.scope.clone()),
            Some(saved.clone()),
            None,
            ready(newest),
            &mut cache,
            &mut report,
        ))
        .await;
        if case == "unreadable-head" {
            assert_eq!(report.outcome.code(), 6, "{:?}", report.diagnostic);
            assert!(report.completion.is_none());
            assert_eq!(
                saved_record(&mut store, &saved.scope, &args.volume),
                Some(saved.clone())
            );
            continue;
        }
        assert_eq!(
            report.outcome,
            Outcome::Landed,
            "{case}: {:?}",
            report.diagnostic
        );
        let expected = &stored;
        assert_eq!(
            report.completion.unwrap().id,
            GrainId::of(expected),
            "{case}"
        );
        let cache = cache.0.take().unwrap();
        assert_eq!(
            cache
                .get_root_bytes(&args.volume, 1)
                .as_deref()
                .map(GrainId::of),
            (!unreadable).then(|| GrainId::of(expected)),
            "{case}"
        );
        if unreadable {
            assert!(
                report
                    .diagnostic
                    .as_deref()
                    .unwrap()
                    .contains("the ID is from the saved copy and was not compared with the store")
            );
        }
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

/// A receiptless redisplay offers inspection when the numbered chain cannot authenticate it.
#[tokio::test]
async fn receiptless_redisplay_offers_inspection_when_the_chain_is_malformed() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let saved = record(&args, &key, None);
    persist(&mut store, &saved);
    args.source = "-".into();
    let peer = Peer::new(vec![]);
    let mut newest = decode_root(&saved.frozen.initial_root).unwrap();
    newest.seq = 2;
    newest.parent = Some(GrainId::of(b"missing parent"));
    peer.remote
        .put_root(args.volume.as_str(), 2, sign_root(newest, &key))
        .await
        .unwrap();
    let report = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(
        report.diagnostic.as_deref(),
        Some("the store could not verify the envelope for the saved publication")
    );
    shell_command_args(
        report.next_step.unwrap().lines().last().unwrap().trim(),
        "newest",
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

/// A current chain that authenticates other content rules out the saved landing.
#[tokio::test]
async fn receiptless_redisplay_names_the_conflicting_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let saved = record(&args, &key, None);
    assert!(matches!(&saved.phase, Phase::Complete(done) if done.receipt.is_none()));
    persist(&mut store, &saved);
    let peer = Peer::new(vec![]);
    let source = std::mem::replace(&mut args.source, "-".into());
    let empty = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(empty.outcome, Outcome::Refused);
    assert_eq!(
        empty.diagnostic.as_deref(),
        Some("the store does not list the saved version")
    );
    assert!(empty.completion.is_none());
    assert_eq!(
        saved_record(&mut store, &saved.scope, &args.volume),
        Some(saved.clone())
    );
    args.source = source;
    let mut foreign = decode_root(&saved.frozen.initial_root).unwrap();
    foreign.writer_uuid = [99; 16];
    peer.remote
        .put_root(args.volume.as_str(), 1, sign_root(foreign, &key))
        .await
        .unwrap();
    for (source, unreadable) in [
        (args.source.clone(), false),
        (args.source.clone(), true),
        ("-".into(), false),
    ] {
        args.source = source;
        let head = read_head_verified(
            &peer.remote,
            &args.volume,
            Ok(TrustedKeys::new([*key.public_key()]).unwrap()),
        )
        .await;
        peer.fail_root_read.store(unreadable, Ordering::SeqCst);
        let report = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
            std::future::ready(head),
        )
        .await;
        assert_eq!(report.outcome, Outcome::Refused);
        assert_eq!(
            report.diagnostic.as_deref(),
            Some("the store has a conflicting root at version 1")
        );
        assert_eq!(
            peer.fail_root_read.swap(false, Ordering::SeqCst),
            unreadable
        );
        let step = report.next_step.unwrap();
        let command = step.lines().last().unwrap().trim();
        let words = shell_command_args(command, "newest");
        assert_eq!(
            words.first().map(OsString::as_os_str),
            Some(std::ffi::OsStr::new(args.volume.as_str()))
        );
        assert_eq!(
            words.get(2).map(OsString::as_os_str),
            Some(std::ffi::OsStr::new(&args.endpoint))
        );
        assert!(command.ends_with(&format!(
            "--publisher-key ed25519:{}",
            hex(key.public_key())
        )));
        assert!(report.completion.is_none());
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

/// Creates a completed publication whose receipt pins its stored root.
fn record_with_receipt(args: &PublishArgs, signer: &SigningKey) -> Submission {
    use granary_core::authority_answer::{Position, Receipt};

    let mut saved = record(args, signer, None);
    let Phase::Complete(done) = &mut saved.phase else {
        unreachable!()
    };
    done.receipt = Some(Receipt {
        position: Position {
            epoch: granary_core::authlog::Epoch::from_bytes(saved.candidates[0].request.epoch),
            entry_seq: 1,
        },
        root_seq: done.seq,
        stored_id: done.id,
    });
    saved
}

/// Receipt redisplay uses the numbered chain when the saved signer is missing.
#[tokio::test]
async fn receipt_redisplay_names_a_verified_conflicting_version() {
    let (_dir, args, _store, key, _) = setup();
    let removed = SigningKey::from_seed(&[98; 32]).unwrap();
    let saved = record_with_receipt(&args, &removed);
    let Phase::Complete(done) = &saved.phase else {
        unreachable!()
    };
    let done = done.clone();
    let peer = Peer::new(vec![]);
    let mut foreign = decode_root(&done.root).unwrap();
    foreign.writer_uuid = [99; 16];
    peer.remote
        .put_root(args.volume.as_str(), done.seq, sign_root(foreign, &key))
        .await
        .unwrap();
    let trust = TrustedKeys::new([*key.public_key()]).unwrap();
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    assert!(
        verify_saved_completion(&peer, &saved, &done, None, &trust, &args, &mut report)
            .await
            .is_err()
    );
    assert_eq!(
        report.diagnostic.as_deref(),
        Some("the store has a conflicting root at version 1")
    );
    assert!(report.next_step.is_some());
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);

    let peer = Peer::new(vec![]);
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    assert!(
        verify_saved_completion(&peer, &saved, &done, None, &trust, &args, &mut report)
            .await
            .is_err()
    );
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(
        report.diagnostic.as_deref(),
        Some(CompletionError::Untrusted.diagnostic())
    );
    let mut successor = decode_root(&done.root).unwrap();
    successor.seq = 2;
    successor.parent = Some(done.id);
    peer.remote
        .put_root(args.volume.as_str(), 1, done.root.clone())
        .await
        .unwrap();
    peer.remote
        .put_root(args.volume.as_str(), 2, sign_root(successor, &key))
        .await
        .unwrap();
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    assert_eq!(
        verify_saved_completion(&peer, &saved, &done, None, &trust, &args, &mut report)
            .await
            .unwrap(),
        Some(done),
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert!(peer.hints.lock().unwrap().is_empty());
}

#[test]
fn cache_winner_names_the_conflicting_version() {
    let (dir, mut args, _store, key, _) = setup();
    args.cache_dir = Some(dir.0.join("cache"));
    let saved = record(&args, &key, None);
    let mut foreign = decode_root(&saved.frozen.initial_root).unwrap();
    foreign.writer_uuid = [99; 16];
    let foreign = sign_root(foreign, &key);
    let trust = TrustedKeys::new([*key.public_key()]).unwrap();
    let mut cache = fixed_space_cache(&args, &key);
    let cache = cache.0.as_mut().unwrap();
    cache.put_root_bytes(&args.volume, 1, &foreign);
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    cache_winner(
        Some(cache),
        &args.volume,
        1,
        &saved.frozen.initial_root,
        Some(&trust),
        &mut report,
    );
    assert_eq!(
        report.cache.reason.as_deref(),
        Some("the cache has a different root at version 1")
    );
    assert_eq!(cache.get_root_bytes(&args.volume, 1), Some(foreign));
}

/// Keeps the test's cache admission independent of the host volume's watermark.
struct FixedFreeSpace;

/// Opens the fixture cache with enough space to admit published roots.
fn fixed_space_cache(args: &PublishArgs, key: &SigningKey) -> CacheOnDrop {
    CacheOnDrop(Some(
        Cache::open_with_free_space(
            args.cache_dir.as_ref().unwrap(),
            CacheSize::default().bytes(),
            &cache_origin(&args.endpoint, &[[1; 32]], Some(key.public_key())),
            Box::new(FixedFreeSpace),
        )
        .unwrap(),
    ))
}

impl granary_client::FreeSpace for FixedFreeSpace {
    fn free_space(&self) -> std::io::Result<granary_client::FreeSpaceInfo> {
        Ok(granary_client::FreeSpaceInfo {
            free_bytes: 1 << 30,
            capacity_bytes: 1 << 30,
        })
    }
}

/// Repeats an unchanged tree and publishes the captured change from the same folder.
#[tokio::test]
async fn finished_publication_compares_and_reuses_the_harvest() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(), observed(), observed()]);
    let scope = scope(&args).unwrap().unwrap();
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(first.outcome, Outcome::Landed, "{:?}", first.diagnostic);
    let winner = first.completion.unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    assert!(saved.as_ref().unwrap().frozen.source_directory.is_some());
    let repeat = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
    assert_eq!(repeat.outcome, Outcome::Landed);
    assert_eq!(repeat.publication_id, first.publication_id);
    assert_eq!(repeat.completion.as_ref().unwrap().seq, winner.seq);
    assert!(repeat.json().contains("\"source_result\":\"unchanged\""));
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        repeat.render(false, &mut out, &mut err),
        std::process::ExitCode::SUCCESS
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains(&winner.id.to_string())
    );
    let text = String::from_utf8(err).unwrap();
    assert!(text.contains("this repeats an earlier publication; the source is unchanged."));
    assert!(!text.contains("newest"));
    args.replace = Replace::Expected(None);
    let repeat = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
    assert_eq!(repeat.publication_id, first.publication_id);
    assert_eq!(repeat.completion.as_ref().unwrap().seq, winner.seq);
    assert!(repeat.json().contains("\"source_result\":\"unchanged\""));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);

    let renamed = args.source.with_file_name("renamed-source");
    rename(&args.source, &renamed);
    args.source = renamed;
    record_words(&mut args);
    let file = args.source.join("file");
    write(&file, b"next version");
    let (manifest, _) = harvest_excluding_files(&args.source, &store, &protected).unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    let refusal = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
    assert_finished_refusal(
        &refusal,
        &args,
        "the version in --expect-root does not permit",
        Selection::Ordinary,
        Replace::Expected(Some(winner.id)),
        false,
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);

    args.replace = Replace::Unstated;
    AFTER_FINISHED_COMPARISON.set(Some(file));
    let next = run(&args, &peer, &mut store, &key, &protected, saved).await;
    assert_eq!(next.outcome, Outcome::Landed, "{:?}", next.diagnostic);
    assert!(next.json().contains("\"source_result\":\"published\""));
    let next = next.completion.unwrap();
    assert_eq!(next.seq, winner.seq + 1);
    assert_eq!(next.manifest_root, Some(manifest));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
    let (current, _) = harvest_excluding_files(&args.source, &store, &protected).unwrap();
    assert_ne!(current, manifest);
}

/// A different or recreated folder cannot implicitly replace the saved version.
#[tokio::test]
async fn differing_source_folders_require_a_starting_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 5]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(first.outcome, Outcome::Landed, "{:?}", first.diagnostic);
    let winner = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    let original = args.source.clone();
    let different = original.with_file_name("other-source");
    remove(&original);
    for source in [different, original] {
        mkdir(&source);
        write(&source.join("file"), b"new contents");
        args.source = source;
        record_words(&mut args);
        let refused = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
        assert_finished_refusal(
            &refused,
            &args,
            SOURCE_EVIDENCE_REFUSAL,
            Selection::Ordinary,
            Replace::Expected(Some(winner.id)),
            false,
        );
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
    }
}

/// Changing the key, server or named context requires separate replacement admission.
#[tokio::test]
async fn changed_publication_identity_requires_a_starting_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    args.tls_pins = Some(vec![[1; 32], [2; 32]]);
    let other_key = SigningKey::from_seed(&[8; 32]).unwrap();
    for signer in [&key, &other_key] {
        args.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(signer.public_key())))
            .unwrap();
    }
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 5]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(first.outcome, Outcome::Landed, "{:?}", first.diagnostic);
    let winner = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    assert!(saved.as_ref().unwrap().frozen.source_directory.is_some());
    write(&args.source.join("file"), b"changed in the original folder");
    let trust = args.configuration.publishers.build(*other_key.public_key());
    let refused = run_from(
        &args,
        &peer,
        &mut store,
        &other_key,
        &protected,
        saved.clone(),
        read_head_verified(&peer, &args.volume, trust),
    )
    .await;
    assert_finished_refusal(
        &refused,
        &args,
        "the signing key differs from the saved publication",
        Selection::Ordinary,
        Replace::Expected(Some(winner.id)),
        false,
    );

    for (endpoint, context, reason) in [
        (
            "https://other.test.invalid",
            "writer",
            "the server address differs from the saved publication",
        ),
        (
            "https://test.invalid",
            "another-context",
            "the credential context differs from the saved publication",
        ),
    ] {
        args.endpoint = endpoint.into();
        args.configuration.context =
            Some(granary_client::publication_config::CredentialContext::new(context).unwrap());
        record_words(&mut args);
        let mut report = InvocationReport::new(None);
        let selected = select(
            &args,
            &mut store,
            process_credentials().euid,
            super::scope(&args).unwrap().as_ref(),
            &mut report,
        )
        .unwrap();
        assert!(selected.is_none());
        let refused = run(&args, &peer, &mut store, &key, &protected, selected).await;
        assert_finished_refusal(
            &refused,
            &args,
            reason,
            Selection::Ordinary,
            Replace::Expected(Some(winner.id)),
            false,
        );
        assert_eq!(refused.diagnostic.as_deref(), Some(reason));
        assert!(!refused.json().contains("another-context"));
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
}

/// A changed pin set is refused during local selection.
#[test]
fn changed_tls_pins_name_the_saved_pins_requirement() {
    let (_dir, mut args, mut store, key, _) = setup();
    let saved = record(&args, &key, None);
    persist(&mut store, &saved);
    args.tls_pins = Some(vec![[2; 32], [3; 32]]);
    let mut report = InvocationReport::new(None);
    assert!(
        select(
            &args,
            &mut store,
            process_credentials().euid,
            scope(&args).unwrap().as_ref(),
            &mut report,
        )
        .is_err()
    );
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(
        report.diagnostic.as_deref(),
        Some(
            "the TLS pins differ from the saved publication; this command needs the saved publication's TLS pins"
        )
    );
}

/// A newer completion in this store supplies the expected root on either scope.
#[tokio::test]
async fn a_newer_completion_in_this_store_supplies_the_expected_root() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(); 7]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    let first = first.completion.unwrap();
    let original_context = args.configuration.context.clone();
    let original_scope = scope(&args).unwrap().unwrap();
    let older = saved_record(&mut store, &original_scope, &args.volume);
    args.configuration.context =
        Some(granary_client::publication_config::CredentialContext::new("other-writer").unwrap());
    args.replace = Replace::Expected(Some(first.id));
    write(
        &args.source.join("file"),
        b"second version under another context",
    );
    let second = run(&args, &peer, &mut store, &key, &protected, None).await;
    let second = second.completion.unwrap();
    let second_scope = scope(&args).unwrap().unwrap();
    let newer = saved_record(&mut store, &second_scope, &args.volume);
    for (selection, replace, context, retained, reason) in [
        (
            Selection::New,
            Replace::Unstated,
            args.configuration.context.clone(),
            newer.clone(),
            "is not empty",
        ),
        (
            Selection::New,
            Replace::Expected(Some(first.id)),
            args.configuration.context.clone(),
            newer,
            "the version in --expect-root does not permit this publication",
        ),
        (
            Selection::Ordinary,
            Replace::Unstated,
            original_context,
            older.clone(),
            "the credential context differs from the saved publication",
        ),
    ] {
        args.selection = selection;
        args.replace = replace;
        args.configuration.context = context;
        record_words(&mut args);
        let refused = run(&args, &peer, &mut store, &key, &protected, retained).await;
        assert_finished_refusal(
            &refused,
            &args,
            reason,
            selection,
            Replace::Expected(Some(second.id)),
            false,
        );
    }
    // The first read can be behind the verified read immediately before saving.
    let late = run_from(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        older,
        ready(Ok(Some((
            VolumeVersion {
                seq: first.seq,
                id: first.id,
            },
            peer.remote
                .get_root(args.volume.as_str(), first.seq)
                .await
                .unwrap()
                .unwrap(),
        )))),
    )
    .await;
    assert_finished_refusal(
        &late,
        &args,
        "the credential context differs from the saved publication",
        Selection::Ordinary,
        Replace::Expected(Some(second.id)),
        false,
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
}

/// Inspection uses current trust until the caller explicitly trusts the prior key.
#[tokio::test]
async fn a_rotated_key_needs_the_callers_verified_old_public_key() {
    let (_dir, mut args, mut store, old_key, protected) = setup();
    let peer = Peer::new(vec![observed(); 5]);
    let first = run(&args, &peer, &mut store, &old_key, &protected, None)
        .await
        .completion
        .unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    let new_key = SigningKey::from_seed(&[8; 32]).unwrap();
    for (selection, replace) in [
        (Selection::Ordinary, Replace::Newest),
        (Selection::Ordinary, Replace::Expected(Some(first.id))),
        (Selection::New, Replace::Expected(Some(first.id))),
    ] {
        args.selection = selection;
        args.replace = replace;
        record_words(&mut args);
        let trust = args.configuration.publishers.build(*new_key.public_key());
        let report = run_from(
            &args,
            &peer,
            &mut store,
            &new_key,
            &protected,
            saved.clone(),
            read_head_verified(&peer, &args.volume, trust),
        )
        .await;
        assert_eq!(report.outcome, Outcome::Refused);
        assert_eq!(report.diagnostic.as_deref(), Some(UNTRUSTED_HEAD));
        assert!(report.diagnostic.unwrap().contains("volume administrator"));
        let step = report.next_step.unwrap();
        let command = step.lines().last().unwrap().trim();
        let words = shell_command_args(command, "newest");
        assert!(words.ends_with(&[
            "--publisher-key".into(),
            format!("ed25519:{}", hex(new_key.public_key())).into()
        ]));
        assert!(!command.contains(&hex(old_key.public_key())), "{step}");
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        if selection == Selection::New {
            args.configuration
                .publishers
                .push(&format!("ed25519:{}", hex(old_key.public_key())))
                .unwrap();
            record_words(&mut args);
            let trust = args.configuration.publishers.build(*new_key.public_key());
            let mut report = InvocationReport::new(None);
            let retained = select(
                &args,
                &mut store,
                process_credentials().euid,
                Some(&scope),
                &mut report,
            )
            .unwrap();
            let landed = run_from(
                &args,
                &peer,
                &mut store,
                &new_key,
                &protected,
                retained,
                read_head_verified(&peer, &args.volume, trust),
            )
            .await;
            assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
            assert_eq!(landed.source_result, Some("published"));
            assert_eq!(landed.completion.unwrap().seq, first.seq + 1);
        } else if replace == Replace::Newest {
            args.configuration
                .publishers
                .push(&format!("ed25519:{}", hex(new_key.public_key())))
                .unwrap();
        }
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
}

/// Pasting changed-source advice for a saved-only call must ask for a folder.
#[test]
fn a_saved_only_repeat_command_requires_a_source_folder() {
    let mut words = call_words(&[]);
    words[1] = "-".into();
    let args = parse_words(&words).unwrap();
    let mut report = InvocationReport::new(None);
    note_saved_source(&args, &mut report, false, false);
    let step = report.next_step.unwrap();
    assert!(step.contains("in place of SOURCE_FOLDER"), "{step}");
    let command = step.lines().last().unwrap().trim();
    let pasted = parse_words(&shell_command_args(command, "publish")).unwrap();
    assert_eq!(pasted.source, Path::new("SOURCE_FOLDER"));
    let refused = invoke(&pasted, &process_credentials());
    assert_eq!(refused.outcome, Outcome::UsageError);
    assert!(
        refused
            .diagnostic
            .unwrap()
            .contains("replace SOURCE_FOLDER")
    );
}

/// A legacy call with changed files needs authority publication of that source.
#[test]
fn a_legacy_call_with_a_finished_record_retries_the_source() {
    let (_dir, args, mut store, key, _) = setup();
    let saved = record(&args, &key, None);
    persist(&mut store, &saved);
    let mut words = call_words(&["--replace"]);
    *words.iter_mut().find(|word| *word == "authority").unwrap() = "legacy-server".into();
    let call = parse_words(&words).unwrap();
    let mut report = InvocationReport::new(None);
    assert!(
        select(
            &call,
            &mut store,
            process_credentials().euid,
            Some(&saved.scope),
            &mut report
        )
        .is_err()
    );
    assert_eq!(report.outcome, Outcome::Refused);
    let step = report.next_step.unwrap();
    let command = step.lines().last().unwrap().trim();
    let retry = parse_words(&shell_command_args(command, "publish")).unwrap();
    assert_eq!(retry.mode, PublishMode::Authority);
    assert_eq!(retry.selection, Selection::Ordinary);
    assert_eq!(retry.replace, Replace::Newest);
    assert_eq!(retry.source, call.source);
    assert_eq!(report.publication_id, None);
}

/// The legacy refusal preserves new selection and the retry publishes changed files.
#[tokio::test]
async fn legacy_new_with_a_finished_record_publishes_the_source_on_retry() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(); 4]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    let first = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    write(&args.source.join("file"), b"changed before the legacy call");
    args.selection = Selection::New;
    args.replace = Replace::Expected(Some(first.id));
    record_words(&mut args);
    let words = args.next_command(&[], "--publish-mode legacy-server");
    let call = parse_words(&shell_command_args(&words, "publish")).unwrap();
    let euid = process_credentials().euid;
    let mut report = InvocationReport::new(None);
    assert!(select(&call, &mut store, euid, Some(&scope), &mut report).is_err());
    assert_eq!(report.outcome, Outcome::Refused);
    let step = report.next_step.as_deref().unwrap();
    let command = step.lines().last().unwrap().trim();
    let retry = parse_words(&shell_command_args(command, "publish")).unwrap();
    assert_eq!(retry.mode, PublishMode::Authority);
    assert_eq!(retry.selection, Selection::New);
    assert_eq!(retry.replace, args.replace);
    assert_eq!(retry.source, args.source);
    let retained = select(&retry, &mut store, euid, Some(&scope), &mut report).unwrap();
    let landed = run(&retry, &peer, &mut store, &key, &protected, retained).await;
    assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
    assert_eq!(landed.source_result, Some("published"));
    let landed = landed.completion.unwrap();
    assert_ne!(landed.manifest_root, first.manifest_root);
    assert_eq!(landed.seq, first.seq + 1);
}

/// Recovering an exact writer root leaves no CLI source evidence to authorize replacement.
#[tokio::test]
async fn a_recovered_writer_requires_a_starting_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 3]);
    let scope = scope(&args).unwrap().unwrap();
    let writer = [6; 16];
    let prepared = prepare_excluding_files(
        &peer,
        &store,
        &args.source,
        &protected,
        &args.volume,
        &key,
        &granary_core::identity::WriterIdentity::from_bytes(writer),
        Timestamp { secs: 1, nanos: 0 },
        Policy::default(),
    )
    .await
    .unwrap();
    // Whole-tree preparation derives its writer UUID. An adopted writer has
    // an assigned UUID that must be part of the signed root.
    let mut doc = granary_core::root::decode_root(&prepared.root_bytes).unwrap();
    doc.writer_uuid = writer;
    let exact = sign_root(doc, &key);
    let mut secure = OsSecureRandom::new();
    let mut delay = RecoveryBackoff {
        rng: granary_core::rng::ProcessRng::new(),
    };
    let trust = TrustedKeys::new([*key.public_key()]).unwrap();
    let result = granary_client::begin_exact_publication(
        RecoveryParts {
            transport: &peer,
            journal: &mut store.publications(process_credentials().euid).unwrap(),
            publisher_keys: &trust,
            signer: &key,
            secure: &mut secure,
            clock: &WallClock,
            delay: &mut delay,
        },
        scope.clone(),
        args.volume.clone(),
        writer,
        exact.clone(),
    )
    .await
    .unwrap();
    assert!(matches!(result.outcome, PublicationOutcome::Landed(done) if done.root == exact));
    let saved = saved_record(&mut store, &scope, &args.volume).unwrap();
    assert!(saved.is_complete());
    assert_eq!(saved.frozen.source_directory, None);

    write(&args.source.join("file"), b"changed after writer recovery");
    let refused = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    let newest = stored_head(&args, &peer).await.unwrap();
    assert_finished_refusal(
        &refused,
        &args,
        SOURCE_EVIDENCE_REFUSAL,
        Selection::Ordinary,
        Replace::Expected(Some(newest.id)),
        false,
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(
        saved_record(&mut store, &scope, &args.volume),
        Some(saved.clone())
    );
    args.replace = Replace::Newest;
    let next = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    assert_eq!(next.outcome, Outcome::Landed, "{:?}", next.diagnostic);
    assert_eq!(next.completion.unwrap().seq, 2);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
}

/// A newer publication stays in place until the caller authorises replacing it.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the later write, saved repeat and replacement share one ordered fixture"
)]
async fn a_later_version_requires_explicit_replacement_even_for_the_saved_tree() {
    for expect in [true, false] {
        let (_dir, mut args, mut store, key, protected) = setup();
        record_words(&mut args);
        let peer = Peer::new(vec![observed(), observed(), observed()]);
        let scope = scope(&args).unwrap().unwrap();
        let first = run(&args, &peer, &mut store, &key, &protected, None).await;
        assert_eq!(first.outcome, Outcome::Landed, "{:?}", first.diagnostic);
        let saved = saved_record(&mut store, &scope, &args.volume);
        let first = first.completion.unwrap();
        let (_other_dir, mut other_args, mut other_store, _, other_protected) = setup();
        other_args.replace = Replace::Expected(Some(first.id));
        let later = run_direct(
            &other_args,
            &peer,
            &mut other_store,
            &key,
            &other_protected,
            read_head_verified(
                &peer.remote,
                &other_args.volume,
                other_args.configuration.publishers.build(*key.public_key()),
            ),
        )
        .await;
        assert_eq!(later.outcome, Outcome::Landed, "{:?}", later.diagnostic);
        let later_id = later.completion.unwrap().id;
        let other = args.source.join("file");
        let first_manifest = first.manifest_root;
        write(&other, b"independent changes");
        let refusal = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
        // The Nix release tool tells this from a call without a saved publication.
        assert!(refusal.routing_evidence.is_none());
        assert_finished_refusal(
            &refusal,
            &args,
            &later_id.to_string(),
            Selection::Ordinary,
            Replace::Unstated,
            true,
        );
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        assert_eq!(
            saved_record(&mut store, &scope, &args.volume),
            saved.clone()
        );

        args.selection = Selection::Recover(saved.as_ref().unwrap().publication_id);
        let recovered = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
        assert!(recovered.json().contains("\"source_result\":\"not-read\""));
        assert_eq!(recovered.completion.unwrap().seq, 1);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);

        write(&other, b"test content");
        args.selection = Selection::Ordinary;
        let comparison_head = if expect {
            read_head_verified(
                &peer.remote,
                &args.volume,
                args.configuration.publishers.build(*key.public_key()),
            )
            .await
            .unwrap()
        } else {
            // The rival can write its hint after the comparison head was read.
            let bytes = peer
                .remote
                .get_root(args.volume.as_str(), first.seq)
                .await
                .unwrap()
                .unwrap();
            Some((
                VolumeVersion {
                    seq: first.seq,
                    id: first.id,
                },
                bytes,
            ))
        };
        let repeat = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            saved.clone(),
            ready(Ok(comparison_head)),
        )
        .await;
        assert_eq!(repeat.outcome, Outcome::Landed);
        assert_eq!(repeat.source_result, Some("unchanged"));
        assert_eq!(repeat.completion.unwrap().id, first.id);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        assert_eq!(*peer.hints.lock().unwrap(), vec![1, 2]);

        args.replace = if expect {
            Replace::Expected(Some(later_id))
        } else {
            Replace::Newest
        };
        let replaced = run(&args, &peer, &mut store, &key, &protected, saved).await;
        assert_eq!(
            replaced.outcome,
            Outcome::Landed,
            "{:?}",
            replaced.diagnostic
        );
        assert!(replaced.json().contains("\"source_result\":\"published\""));
        let winner = replaced.completion.unwrap();
        assert_eq!(winner.seq, 3);
        assert_eq!(winner.manifest_root, first_manifest);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
    }
}

/// A rival that lands after the comparison head was read blocks implicit replacement.
#[tokio::test]
async fn implicit_replacement_rechecks_the_exact_parent() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(), observed(), observed()]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(first.outcome, Outcome::Landed, "{:?}", first.diagnostic);
    let first = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    let record_path = args
        .store_dir
        .join("publications")
        .join(scope.digest().unwrap())
        .join(format!("{}.sub", args.volume.as_str()));
    let bytes = read_fixture(&record_path);
    write(&args.source.join("file"), b"same folder with changes");
    let (_rival_dir, mut rival, mut rival_store, _, rival_files) = setup();
    rival.replace = Replace::Expected(Some(first.id));
    let start = async {
        let newest = read_head_verified(
            &peer.remote,
            &args.volume,
            args.configuration.publishers.build(*key.public_key()),
        )
        .await;
        let other = run_direct(
            &rival,
            &peer,
            &mut rival_store,
            &key,
            &rival_files,
            read_head_verified(
                &peer.remote,
                &rival.volume,
                rival.configuration.publishers.build(*key.public_key()),
            ),
        )
        .await;
        assert_eq!(other.outcome, Outcome::Landed, "{:?}", other.diagnostic);
        newest
    };
    let refused = run_from(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        saved.clone(),
        std::pin::pin!(start),
    )
    .await;
    let newest = stored_head(&args, &peer).await.unwrap();
    assert_eq!(newest.seq, 2);
    assert_finished_refusal(
        &refused,
        &args,
        &newest.id.to_string(),
        Selection::Ordinary,
        Replace::Unstated,
        true,
    );
    let mut err = Vec::new();
    assert_eq!(
        refused.render(false, &mut Vec::new(), &mut err),
        std::process::ExitCode::from(4)
    );
    assert!(!String::from_utf8(err).unwrap().contains("may have landed"));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
    assert_eq!(read_fixture(&record_path), bytes);
}

/// A failed preparation leaves the finished record available under its saved ID.
#[tokio::test]
async fn failed_replacement_preparation_preserves_the_finished_publication() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 5]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    let completion = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume).unwrap();
    let uploads = peer.uploads.load(Ordering::SeqCst);

    write(
        &args.source.join("file"),
        b"new content with a failed upload",
    );
    peer.fail_bin_upload.store(true, Ordering::SeqCst);
    let mut failed = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(
        failed.outcome,
        Outcome::BackendError,
        "{:?}",
        failed.diagnostic
    );
    assert!(peer.uploads.load(Ordering::SeqCst) > uploads);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    let kept = saved_record(&mut store, &scope, &args.volume);
    assert_eq!(kept.as_ref(), Some(&saved));
    report_upload_retry_exhausted(&args, &mut failed, std::time::Duration::from_secs(298));
    assert_eq!(failed.publication_id, None);
    assert_eq!(failed.retention, Retention::None);
    assert!(failed.json().contains("\"next_action\":{\"action\":\"run the same publication command again\",\"publication_id\":null}"));
    let step = failed.next_step.unwrap();
    let command = step.lines().last().unwrap().trim();
    let retry = parse_words(&shell_command_args(command, "publish")).unwrap();
    assert_eq!(retry.selection, Selection::Ordinary);
    assert_eq!(retry.source, args.source);

    args.selection = Selection::Recover(saved.publication_id);
    let selected = select(
        &args,
        &mut store,
        process_credentials().euid,
        Some(&scope),
        &mut InvocationReport::new(None),
    )
    .unwrap();
    let report = run(&args, &peer, &mut store, &key, &protected, selected).await;
    assert_eq!(report.outcome, Outcome::Landed);
    assert_eq!(report.publication_id, Some(saved.publication_id));
    assert_eq!(report.source_result, Some("not-read"));
    assert_eq!(report.completion.unwrap().id, completion.id);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);

    peer.fail_bin_upload.store(false, Ordering::SeqCst);
    let retained = saved_record(&mut store, &scope, &retry.volume);
    let published = run(&retry, &peer, &mut store, &key, &protected, retained).await;
    assert_eq!(published.source_result, Some("published"));
    assert_eq!(published.completion.unwrap().seq, completion.seq + 1);
}

/// Each saved directory field is required for an implicit replacement.
#[tokio::test]
async fn changed_directory_evidence_requires_a_starting_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 2]);
    let report = run(&args, &peer, &mut store, &key, &protected, None).await;
    let winner = report.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume).unwrap();
    let evidence = saved.frozen.source_directory.unwrap();
    write(&args.source.join("file"), b"changed in place");
    for evidence in [
        granary_core::retained_submission::SourceDirectoryIdentity {
            dev: evidence.dev ^ 1,
            ..evidence
        },
        granary_core::retained_submission::SourceDirectoryIdentity {
            ino: evidence.ino ^ 1,
            ..evidence
        },
        granary_core::retained_submission::SourceDirectoryIdentity {
            created_ns: evidence.created_ns ^ 1,
            ..evidence
        },
    ] {
        let mut selected = saved.clone();
        selected.frozen.source_directory = Some(evidence);
        let refusal = run(&args, &peer, &mut store, &key, &protected, Some(selected)).await;
        assert_finished_refusal(
            &refusal,
            &args,
            SOURCE_EVIDENCE_REFUSAL,
            Selection::Ordinary,
            Replace::Expected(Some(winner.id)),
            false,
        );
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(saved_record(&mut store, &scope, &args.volume), Some(saved));
}

/// A rival landing during the POST keeps its slot. The printed commands allow
/// a fresh publication after the losing attempt's archive is settled.
#[tokio::test]
async fn implicit_replacement_loses_to_a_rival_during_submission() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 5]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    let first = first.completion.unwrap();
    let original_scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &original_scope, &args.volume);
    let (_rival_dir, rival, rival_store, _, rival_files) = setup();
    write(&rival.source.join("file"), b"rival content");
    let writer = granary_core::identity::WriterIdentity::from_bytes([6; 16]);
    let prepared = prepare_excluding_files(
        &peer,
        &rival_store,
        &rival.source,
        &rival_files,
        &args.volume,
        &key,
        &writer,
        WallClock.now(),
        Policy::default(),
    )
    .await
    .unwrap();
    assert_eq!(prepared.parent().unwrap().id, first.id);
    let winner = VolumeVersion {
        seq: prepared.seq(),
        id: GrainId::of(&prepared.root_bytes),
    };
    *peer.rival_on_publish.lock().unwrap() = Some(prepared);

    write(&args.source.join("file"), b"our change");
    let refused = run(&args, &peer, &mut store, &key, &protected, saved).await;
    assert_finished_refusal(
        &refused,
        &args,
        &format!("seq={} id={}", winner.seq, winner.id),
        Selection::Ordinary,
        Replace::Unstated,
        true,
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
    assert_eq!(stored_head(&args, &peer).await, Some(winner));

    let selected = select(
        &args,
        &mut store,
        process_credentials().euid,
        Some(&original_scope),
        &mut InvocationReport::new(None),
    )
    .unwrap();
    let publication_id = selected.as_ref().unwrap().publication_id;
    let repeat = run(&args, &peer, &mut store, &key, &protected, selected).await;
    assert_eq!(repeat.outcome, Outcome::Unresolved);
    assert_eq!(
        repeat.diagnostic.as_deref(),
        Some("loaded rebase; explicit recovery required")
    );
    assert_eq!(repeat.publication_id, Some(publication_id));
    assert!(repeat.completion.is_none());
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
    assert_eq!(stored_head(&args, &peer).await, Some(winner));

    let mut err = Vec::new();
    refused.render(false, &mut Vec::new(), &mut err);
    let advice = String::from_utf8(err).unwrap();
    let mut commands = advice
        .lines()
        .filter(|line| line.starts_with("  gran publish "));
    let mut abandon = shell_command_args(commands.next().unwrap().trim(), "publish");
    assert!(advice.contains("Add --acknowledge-may-land to confirm"));
    abandon.push("--acknowledge-may-land".into());
    let abandon = parse_words(&abandon).unwrap();
    assert_eq!(abandon.selection, Selection::Abandon(publication_id));
    drop(store);
    let abandoned = invoke(&abandon, &process_credentials());
    assert_eq!(abandoned.outcome, Outcome::Abandoned, "{abandoned:?}");
    assert!(abandoned.settled, "{abandoned:?}");

    let mut retry = shell_command_args(commands.next().unwrap().trim(), "publish");
    assert_eq!(retry.last().unwrap(), "--expect-root");
    retry.push(winner.id.to_string().into());
    let retry = parse_words(&retry).unwrap();
    assert_eq!(retry.selection, Selection::Ordinary);
    let mut store = Store::open(&args.store_dir).unwrap();
    let mut admission = InvocationReport::new(None);
    let selected = select(
        &retry,
        &mut store,
        process_credentials().euid,
        scope(&retry).unwrap().as_ref(),
        &mut admission,
    )
    .unwrap_or_else(|()| panic!("{admission:?}"));
    let published = run(&retry, &peer, &mut store, &key, &protected, selected).await;
    assert_eq!(published.outcome, Outcome::Landed, "{published:?}");
    assert_eq!(published.completion.unwrap().seq, winner.seq + 1);
}

/// A finished publication on a nonempty chain retries only on its own starting version.
#[tokio::test]
async fn an_unchanged_finished_tree_retries_on_its_saved_parent() {
    let (_dir, mut args, mut store, key, protected) = setup();
    record_words(&mut args);
    let peer = Peer::new(vec![observed(); 3]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    let first = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    write(&args.source.join("file"), b"second version");
    let second = run(&args, &peer, &mut store, &key, &protected, saved).await;
    let second = second.completion.unwrap();
    assert_eq!(second.seq, 2);
    let saved = saved_record(&mut store, &scope, &args.volume);
    args.replace = Replace::Expected(Some(first.id));
    let repeat = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
    assert_eq!(repeat.outcome, Outcome::Landed);
    assert_eq!(repeat.source_result, Some("unchanged"));
    assert_eq!(repeat.completion.unwrap().id, second.id);

    let saved = saved_record(&mut store, &scope, &args.volume);
    for parent in [None, Some(GrainId::of(b"unrelated"))] {
        args.replace = Replace::Expected(parent);
        let refusal = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
        assert_finished_refusal(
            &refusal,
            &args,
            "the version in --expect-root does not permit",
            Selection::Ordinary,
            Replace::Expected(Some(second.id)),
            false,
        );
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
    assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
}

/// An explicit replacement can use a newer verified head without redisplaying a receiptless completion.
#[tokio::test]
async fn receiptless_completion_allows_explicit_replacement_of_newer_head() {
    for (replace_newest, missing_slot) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let (_dir, mut args, mut store, key, protected) = setup();
        let old_key = SigningKey::from_seed(&[8; 32]).unwrap();
        let saved = record(&args, if missing_slot { &key } else { &old_key }, None);
        let Phase::Complete(done) = &saved.phase else {
            unreachable!()
        };
        persist(&mut store, &saved);
        let peer = Peer::new(vec![]);
        let mut successor = decode_root(&done.root).unwrap();
        successor.seq = 2;
        if missing_slot {
            successor.parent = Some(done.id);
        } else {
            let mut foreign = successor.clone();
            foreign.seq = 1;
            foreign.timestamp.secs += 1;
            let foreign = sign_root(foreign, &old_key);
            successor.parent = Some(GrainId::of(&foreign));
            peer.remote
                .put_root(args.volume.as_str(), 1, foreign)
                .await
                .unwrap();
        }
        let successor = sign_root(successor, &key);
        let newest = GrainId::of(&successor);
        peer.remote
            .put_root(args.volume.as_str(), 2, successor)
            .await
            .unwrap();
        write(&args.source.join("file"), b"replacement content");

        let refused = run(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
        )
        .await;
        assert_eq!(refused.outcome, Outcome::Refused);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);

        args.replace = if replace_newest {
            Replace::Newest
        } else {
            Replace::Expected(Some(newest))
        };
        let trust = args
            .configuration
            .publishers
            .build(*key.public_key())
            .unwrap();
        let mut invalid = saved.clone();
        let Phase::Complete(done) = &mut invalid.phase else {
            unreachable!()
        };
        done.id = GrainId::of(b"incorrect completion ID");
        for (record, valid) in [(&saved, true), (&invalid, false)] {
            let mut report = InvocationReport::new(Some(args.volume.clone()));
            let start = read_head_verified(&peer, &args.volume, Ok(&trust));
            let selection = select_authority_source(
                &args,
                process_credentials().euid,
                &peer,
                &mut store,
                &protected,
                &trust,
                &key,
                &record.scope,
                Some(record),
                start,
                &mut report,
            )
            .await;
            if valid {
                assert!(
                    matches!(selection, Some(AuthoritySource::Publish { parent: Some(parent), .. }) if (parent.seq, parent.id) == (2, newest)),
                    "{:?}",
                    report.diagnostic
                );
            } else {
                assert!(selection.is_none());
                assert_eq!(
                    report.diagnostic.as_deref(),
                    Some(CompletionError::Invalid.diagnostic())
                );
            }
        }
    }
}

/// A failed first head read cannot make a folder invocation skip its expectation.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the same saved versions exercise refusal, repeat, and replacement after a failed read"
)]
async fn ordinary_publish_checks_expectations_after_a_failed_head_read() {
    let mut outcomes = Vec::new();
    for receipt in [false, true] {
        let (dir, mut args, mut store, key, protected) = setup();
        let peer = Peer::new(vec![observed(); 5]);
        let first = run(&args, &peer, &mut store, &key, &protected, None).await;
        let parent = first.completion.unwrap().id;
        let scope = scope(&args).unwrap().unwrap();
        let saved = saved_record(&mut store, &scope, &args.volume);
        write(&args.source.join("file"), b"version two");
        let second = run(&args, &peer, &mut store, &key, &protected, saved).await;
        assert_eq!(second.outcome, Outcome::Landed);
        let newest = second.completion.as_ref().unwrap().id;
        assert_eq!(second.completion.unwrap().seq, 2);
        let mut saved = saved_record(&mut store, &scope, &args.volume).unwrap();
        let Phase::Complete(done) = &mut saved.phase else {
            unreachable!()
        };
        assert!(done.receipt.is_some());
        if !receipt {
            done.receipt = None;
        }
        saved.generation = 1;
        args.store_dir = dir.0.join("retained-store");
        let mut store = Store::open(&args.store_dir).unwrap();
        persist(&mut store, &saved);
        let trust = || Ok(TrustedKeys::new([*key.public_key()]).unwrap());

        args.replace = Replace::Expected(Some(parent));
        let reads = peer.root_reads.load(Ordering::SeqCst);
        peer.fail_root_read.store(true, Ordering::SeqCst);
        let repeat = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
            read_head_verified(&peer, &args.volume, trust()),
        )
        .await;
        outcomes.push((receipt, repeat.outcome.code(), repeat.source_result));
        assert_eq!(
            repeat.diagnostic.as_deref(),
            Some("this repeats an earlier publication; the source is unchanged.")
        );
        assert_eq!(peer.root_reads.load(Ordering::SeqCst), reads + 2);

        for changed in [false, true] {
            if changed {
                write(&args.source.join("file"), b"changed since version two");
            }
            for (parent, second_fails) in [
                (None, false),
                (None, true),
                (Some(GrainId::of(b"unrelated")), false),
                (Some(GrainId::of(b"unrelated")), true),
            ] {
                args.replace = Replace::Expected(parent);
                record_words(&mut args);
                let reads = peer.root_reads.load(Ordering::SeqCst);
                let first_read = async {
                    peer.fail_root_read.store(true, Ordering::SeqCst);
                    let result = read_head_verified(&peer, &args.volume, trust()).await;
                    assert!(result.is_err());
                    peer.fail_root_read.store(second_fails, Ordering::SeqCst);
                    result
                };
                let report = run_from(
                    &args,
                    &peer,
                    &mut store,
                    &key,
                    &protected,
                    Some(saved.clone()),
                    first_read,
                )
                .await;
                assert_eq!(report.outcome, Outcome::Refused);
                assert!(report.completion.is_none());
                let diagnostic = if second_fails {
                    "the newest version is unavailable, so --expect-root could not be checked"
                } else {
                    "the version in --expect-root does not permit this publication"
                };
                assert_eq!(report.diagnostic.as_deref(), Some(diagnostic));
                assert!(report.next_step.is_some());
                assert_eq!(peer.root_reads.load(Ordering::SeqCst), reads + 2);
                assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
                assert_eq!(
                    saved_record(&mut store, &scope, &args.volume),
                    Some(saved.clone())
                );
            }
        }
        args.replace = Replace::Expected(Some(newest));
        record_words(&mut args);
        peer.fail_root_read.store(true, Ordering::SeqCst);
        let first_read = read_head_verified(&peer, &args.volume, trust()).await;
        assert!(first_read.is_err());
        let report = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved),
            ready(first_read),
        )
        .await;
        assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
        assert_eq!(report.source_result, Some("published"));
        assert_eq!(report.completion.unwrap().seq, 3);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 3);
    }
    assert_eq!(
        outcomes,
        [(false, 0, Some("unchanged")), (true, 0, Some("unchanged"))]
    );
}

/// A saved-only redisplay identifies the untrusted slot by its version number.
#[tokio::test]
async fn receiptless_redisplay_names_the_untrusted_numbered_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let retained = record(&args, &key, None);
    let mut doc = decode_root(&retained.frozen.initial_root).unwrap();
    doc.timestamp.secs += 1;
    let other = SigningKey::from_seed(&[8; 32]).unwrap();
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, sign_root(doc, &other))
        .await
        .unwrap();
    persist(&mut store, &retained);
    args.source = "-".into();
    let refusal = run(&args, &peer, &mut store, &key, &protected, Some(retained)).await;
    assert_eq!(refusal.outcome, Outcome::Refused);
    assert_eq!(
        refusal.diagnostic.as_deref(),
        Some(format!(
            "publisher key ID {} is needed to verify version 1, so ask the volume administrator for the matching verified public key",
            hex(&other.key_id())
        ).as_str())
    );
}

/// An ordinary folder invocation names a verified version that conflicts with its receipt.
#[tokio::test]
async fn ordinary_receipt_conflict_names_the_version() {
    let (_dir, args, mut store, key, protected) = setup();
    let saved = record_with_receipt(&args, &key);
    let Phase::Complete(done) = &saved.phase else {
        unreachable!()
    };
    let mut foreign = decode_root(&done.root).unwrap();
    foreign.writer_uuid = [99; 16];
    persist(&mut store, &saved);
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, sign_root(foreign, &key))
        .await
        .unwrap();
    for first_fails in [false, true] {
        peer.fail_root_read.store(first_fails, Ordering::SeqCst);
        let trusted = TrustedKeys::new([*key.public_key()]).unwrap();
        let report = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
            read_head_verified(&peer, &args.volume, Ok(trusted)),
        )
        .await;
        assert_eq!(report.outcome.code(), 4);
        assert_eq!(
            report.diagnostic.as_deref(),
            Some("the store has a conflicting root at version 1")
        );
        assert!(report.next_step.is_some());
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert_eq!(
            saved_record(&mut store, &saved.scope, &args.volume),
            Some(saved.clone())
        );
    }
}

/// Explicit replacement uses the trusted head even if the saved signer was removed.
#[tokio::test]
async fn an_untrusted_saved_signer_requires_explicit_replacement() {
    for expect in [true, false] {
        let (_dir, mut args, mut store, old_key, protected) = setup();
        record_words(&mut args);
        let peer = Peer::new(vec![observed(); 5]);
        let first = run(&args, &peer, &mut store, &old_key, &protected, None).await;
        let first = first.completion.unwrap();
        let scope = scope(&args).unwrap().unwrap();
        let saved = saved_record(&mut store, &scope, &args.volume);
        let (_other_dir, mut other, mut other_store, _, other_files) = setup();
        let new_key = SigningKey::from_seed(&[8; 32]).unwrap();
        other.replace = Replace::Expected(Some(first.id));
        for signer in [&old_key, &new_key] {
            other
                .configuration
                .publishers
                .push(&format!("ed25519:{}", hex(signer.public_key())))
                .unwrap();
        }
        let trust = other.configuration.publishers.build(*new_key.public_key());
        let head = run_from(
            &other,
            &peer,
            &mut other_store,
            &new_key,
            &other_files,
            None,
            read_head_verified(&peer, &other.volume, trust),
        )
        .await
        .completion
        .unwrap();

        write(&args.key_seed, &[8; 32]);
        // The unchanged source still cannot report the old saved publication.
        let trust = args.configuration.publishers.build(*new_key.public_key());
        let refusal = run_from(
            &args,
            &peer,
            &mut store,
            &new_key,
            &protected,
            saved.clone(),
            read_head_verified(&peer, &args.volume, trust),
        )
        .await;
        assert_finished_refusal(
            &refusal,
            &args,
            "the saved publication was signed by a key that is not trusted now",
            Selection::Ordinary,
            Replace::Unstated,
            true,
        );
        let diagnostic = refusal.diagnostic.as_deref().unwrap();
        assert!(diagnostic.contains(&format!("seq={} id={}", head.seq, head.id)));
        assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
        assert_eq!(peer.posts.load(Ordering::SeqCst), 2);

        write(&args.source.join("file"), b"changes under the trusted key");
        args.replace = if expect {
            Replace::Expected(Some(head.id))
        } else {
            Replace::Newest
        };
        let trust = args.configuration.publishers.build(*new_key.public_key());
        let next = run_from(
            &args,
            &peer,
            &mut store,
            &new_key,
            &protected,
            saved,
            read_head_verified(&peer, &args.volume, trust),
        )
        .await;
        assert_eq!(next.outcome, Outcome::Landed, "{:?}", next.diagnostic);
        assert_eq!(next.source_result, Some("published"));
        let next = next.completion.unwrap();
        assert_eq!(next.seq, head.seq + 1);
        assert_eq!(
            next.replaced,
            Some(crate::publication_report::Replaced::Version(head.id))
        );
    }
}

/// A refused cache path or source type cannot create a cache on the finished route.
#[tokio::test]
async fn finished_source_checks_precede_cache_creation() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(); 2]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(first.outcome, Outcome::Landed);
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume);
    let nested = args.source.join("cache");
    args.cache_dir = Some(nested.clone());
    let refused = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
    assert_eq!(refused.outcome, Outcome::LocalError);
    assert!(refused.diagnostic.unwrap().contains("must not nest"));
    assert_eq!(
        std::fs::symlink_metadata(&nested).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );

    let cache = args.source.with_file_name("cache");
    args.cache_dir = Some(cache.clone());
    args.source = args.source.join("file");
    let refused = run(&args, &peer, &mut store, &key, &protected, saved.clone()).await;
    assert_eq!(refused.outcome, Outcome::LocalError);
    assert!(refused.diagnostic.unwrap().contains("not a directory"));
    assert_eq!(
        std::fs::symlink_metadata(&cache).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
}

/// A format 2 record in the store supplies no basis for implicit replacement.
#[tokio::test]
async fn a_legacy_finished_record_requires_a_starting_version() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(); 2]);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    let first = first.completion.unwrap();
    let scope = scope(&args).unwrap().unwrap();
    let mut legacy = saved_record(&mut store, &scope, &args.volume).unwrap();
    legacy.generation = 1;
    legacy.frozen.source_directory = None;
    let codec = granary_core::retained_submission::encode(&legacy).unwrap();
    assert_eq!(&codec[8..10], &2_u16.to_be_bytes());

    args.store_dir = args.store_dir.with_file_name("legacy-store");
    record_words(&mut args);
    let mut legacy_store = Store::open(&args.store_dir).unwrap();
    persist(&mut legacy_store, &legacy);
    write(&args.source.join("file"), b"changed in place");
    let saved = saved_record(&mut legacy_store, &scope, &args.volume);
    let refused = run(&args, &peer, &mut legacy_store, &key, &protected, saved).await;
    assert_finished_refusal(
        &refused,
        &args,
        SOURCE_EVIDENCE_REFUSAL,
        Selection::Ordinary,
        Replace::Expected(Some(first.id)),
        false,
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    assert_eq!(
        saved_record(&mut legacy_store, &scope, &args.volume),
        Some(legacy)
    );
}

/// Both empty-head refusals give a complete command that publishes the source.
#[tokio::test]
async fn empty_server_refuses_to_reuse_a_finished_record() {
    for lost_race in [false, true] {
        let (_dir, mut args, mut store, key, protected) = setup();
        let peer = Peer::new(vec![observed(); 2]);
        let first = run(&args, &peer, &mut store, &key, &protected, None).await;
        assert_eq!(first.outcome, Outcome::Landed);
        let trust = args.configuration.publishers.build(*key.public_key());
        let head = read_head_verified(&peer.remote, &args.volume, trust)
            .await
            .unwrap();
        let scope = scope(&args).unwrap().unwrap();
        let saved = saved_record(&mut store, &scope, &args.volume);
        let empty = Peer::new(vec![observed(); if lost_race { 3 } else { 2 }]);
        if lost_race {
            args.replace = Replace::Expected(head.as_ref().map(|(version, _)| version.id));
        }
        record_words(&mut args);
        write(
            &args.source.join("file"),
            b"changed before reading the empty head",
        );
        let refused = run_from(
            &args,
            &empty,
            &mut store,
            &key,
            &protected,
            saved.clone(),
            ready(Ok(if lost_race { head } else { None })),
        )
        .await;
        assert_eq!(refused.outcome, Outcome::Refused);
        let reason = if lost_race {
            "vol has no version. Nothing was published."
        } else {
            "the server does not show the saved publication or a later version"
        };
        assert_eq!(refused.diagnostic.as_deref(), Some(reason));
        assert!(refused.routing_evidence.is_none());
        assert_finished_refusal(
            &refused,
            &args,
            reason,
            Selection::New,
            Replace::Expected(None),
            false,
        );
        let step = refused.next_step.unwrap();
        assert!(
            step.contains("a publication you gave up earlier may still land"),
            "{step}"
        );
        let command = step.lines().last().unwrap().trim();
        assert!(command.ends_with("--new --expect-root none"), "{step}");
        let retry = parse_words(&shell_command_args(command, "publish")).unwrap();
        assert_eq!(empty.posts.load(Ordering::SeqCst), 0);
        assert_eq!(saved_record(&mut store, &scope, &args.volume), saved);
        let euid = process_credentials().euid;
        let mut report = InvocationReport::new(None);
        let retained = select(&retry, &mut store, euid, Some(&scope), &mut report).unwrap();
        let landed = run(&retry, &empty, &mut store, &key, &protected, retained).await;
        assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
        assert_eq!(landed.source_result, Some("published"));
        assert_ne!(landed.publication_id, first.publication_id);
        assert_eq!(landed.completion.unwrap().seq, 1);
    }
}

#[tokio::test]
async fn rotated_signer_recovers_and_redisplays_an_authenticated_ancestor() {
    let (_dir, mut args, mut store, signer, protected) = setup();
    let old = SigningKey::from_seed(&[8; 32]).unwrap();
    let mut record = record(&args, &old, Some(Phase::Ready));
    let mut report = InvocationReport::new(Some(args.volume.clone()));
    let harvested = harvest_source(&args, &store, &protected, &mut report).unwrap();
    let mut initial = decode_root(&record.frozen.initial_root).unwrap();
    initial.manifest_root = harvested.manifest;
    let root = sign_root(initial, &old);
    record.frozen.initial_root.clone_from(&root);
    record.frozen.source_directory = harvested.directory;
    record.candidates[0].id = GrainId::of(&root);
    record.candidates[0].root = root;
    persist(&mut store, &record);
    let first = &record.frozen.initial_root;
    let mut next = decode_root(first).unwrap();
    next.seq += 1;
    next.parent = Some(GrainId::of(first));
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, first.clone())
        .await
        .unwrap();
    peer.remote
        .put_root(args.volume.as_str(), 2, sign_root(next, &signer))
        .await
        .unwrap();
    let source = std::mem::replace(&mut args.source, "-".into());
    args.selection = Selection::Recover(record.publication_id);
    let recovered = run(
        &args,
        &peer,
        &mut store,
        &signer,
        &protected,
        Some(record.clone()),
    )
    .await;
    assert_eq!(
        recovered.outcome,
        Outcome::Landed,
        "{:?}",
        recovered.diagnostic
    );
    assert_eq!(recovered.completion.unwrap().id, GrainId::of(first));
    assert_eq!(peer.root_reads.load(Ordering::SeqCst), 2);
    let saved = saved_record(&mut store, &record.scope, &args.volume).unwrap();
    args.selection = Selection::Ordinary;
    let again = run(
        &args,
        &peer,
        &mut store,
        &signer,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(again.outcome, Outcome::Landed, "{:?}", again.diagnostic);
    assert_eq!(again.completion.unwrap().id, GrainId::of(first));
    assert_eq!(peer.root_reads.load(Ordering::SeqCst), 4);
    args.source = source;
    let repeat = run(
        &args,
        &peer,
        &mut store,
        &signer,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(repeat.outcome, Outcome::Landed, "{:?}", repeat.diagnostic);
    assert_eq!(repeat.source_result, Some("unchanged"));
    assert_eq!(repeat.completion.unwrap().id, GrainId::of(first));
    assert_eq!(peer.root_reads.load(Ordering::SeqCst), 6);
    assert_eq!(*peer.hints.lock().unwrap(), vec![1]);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(
        saved_record(&mut store, &record.scope, &args.volume),
        Some(saved)
    );
}

#[tokio::test]
async fn transient_completed_root_read_keeps_the_saved_record() {
    for current_signer in [true, false] {
        let (_dir, mut args, mut store, key, protected) = setup();
        let old = SigningKey::from_seed(&[8; 32]).unwrap();
        let signer = if current_signer { &key } else { &old };
        args.source = "-".into();
        let saved = record(&args, signer, None);
        persist(&mut store, &saved);
        let peer = Peer::new(vec![]);
        peer.remote
            .put_root(args.volume.as_str(), 1, saved.frozen.initial_root.clone())
            .await
            .unwrap();
        peer.fail_root_read.store(true, Ordering::SeqCst);
        let report = run(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
        )
        .await;
        if current_signer {
            assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
            assert_eq!(
                report.completion.unwrap().id,
                GrainId::of(&saved.frozen.initial_root)
            );
            assert!(
                report
                    .diagnostic
                    .as_deref()
                    .unwrap()
                    .contains("the ID is from the saved copy and was not compared with the store")
            );
        } else {
            assert_eq!(report.outcome, Outcome::Refused, "{:?}", report.diagnostic);
            assert_eq!(
                report.diagnostic.as_deref(),
                Some(CompletionError::Untrusted.diagnostic())
            );
            assert!(report.completion.is_none());
            assert!(report.next_step.is_none());
        }
        assert_eq!(report.retention, Retention::Live);
        assert_eq!(peer.root_reads.load(Ordering::SeqCst), 1);
        if current_signer {
            let retry = run(
                &args,
                &peer,
                &mut store,
                &key,
                &protected,
                Some(saved.clone()),
            )
            .await;
            assert_eq!(retry.outcome, Outcome::Landed, "{:?}", retry.diagnostic);
            assert_eq!(
                retry.completion.unwrap().id,
                GrainId::of(&saved.frozen.initial_root)
            );
            assert_eq!(
                retry.diagnostic.as_deref(),
                Some("this is an earlier publication; the source was not read.")
            );
            assert_eq!(peer.root_reads.load(Ordering::SeqCst), 2);
        }
        assert_eq!(
            saved_record(&mut store, &saved.scope, &args.volume),
            Some(saved)
        );
    }
}

#[tokio::test]
async fn co_signed_completion_requires_explicit_replacement_in_either_order() {
    for reverse in [false, true] {
        let (_dir, mut args, mut store, key, protected) = setup();
        let (mut record, stored) =
            cosigned_publication(&mut args, &store, &key, &protected, reverse);
        complete_without_receipt(&mut record);
        persist(&mut store, &record);
        let peer = Peer::new(vec![observed(); 2]);
        peer.remote
            .put_root(args.volume.as_str(), 1, stored)
            .await
            .unwrap();
        write(&args.source.join("file"), b"changed source");
        let report = run(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(record.clone()),
        )
        .await;
        assert_eq!(report.outcome, Outcome::Refused, "{:?}", report.diagnostic);
        assert_eq!(
            report.diagnostic.as_deref(),
            Some(
                "automatic replacement requires the current signing key to be the sole signer of both saved roots"
            )
        );
        assert!(report.source_result.is_none());
        assert!(
            report
                .next_step
                .as_deref()
                .unwrap()
                .contains("--expect-root")
        );
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert_eq!(
            saved_record(&mut store, &record.scope, &args.volume),
            Some(record)
        );
    }
}

/// A rebased landing cannot repeat against its original base, even with the original manifest.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture exercises both rebase and receipt forms through all three selections"
)]
async fn merged_completion_checks_the_expected_root() {
    use granary_core::authority_answer::{Position, Receipt};

    let mut outcomes = Vec::new();
    for (merged_manifest, receipt) in [(true, false), (true, true), (false, false), (false, true)] {
        let (_dir, mut args, mut store, key, protected) = setup();
        let peer = Peer::new(vec![observed(); 9]);
        let folder = args.source.clone();
        let volume = args.volume.clone();
        let mut report = InvocationReport::new(Some(volume.clone()));
        let mut base = decode_root(&record(&args, &key, None).frozen.initial_root).unwrap();
        base.manifest_root = harvest_source(&args, &store, &protected, &mut report)
            .unwrap()
            .manifest;
        let base = sign_root(base, &key);
        let base_id = GrainId::of(&base);
        peer.remote
            .put_root(volume.as_str(), 1, base)
            .await
            .unwrap();

        let mut saved = record_at(&args, &key, None, 2);
        let mut doc = decode_root(&saved.frozen.initial_root).unwrap();
        write(&folder.join("file"), b"local change");
        doc.manifest_root = harvest_source(&args, &store, &protected, &mut report)
            .unwrap()
            .manifest;
        doc.parent = Some(base_id);
        let initial = sign_root(doc.clone(), &key);
        saved.frozen.initial_root.clone_from(&initial);
        saved.candidates[0].id = GrainId::of(&initial);
        saved.candidates[0].root = initial;
        saved.candidates[0].role = Role::History;

        write(&folder.join("file"), b"test content");
        if merged_manifest {
            write(&folder.join("remote"), b"other publisher's change");
        }
        doc.manifest_root = harvest_source(&args, &store, &protected, &mut report)
            .unwrap()
            .manifest;
        let rival = sign_root(doc.clone(), &key);
        let parent = GrainId::of(&rival);
        peer.remote
            .put_root(volume.as_str(), 2, rival)
            .await
            .unwrap();

        write(&folder.join("file"), b"local change");
        doc.manifest_root = harvest_source(&args, &store, &protected, &mut report)
            .unwrap()
            .manifest;
        assert_eq!(
            doc.manifest_root
                != decode_root(&saved.frozen.initial_root)
                    .unwrap()
                    .manifest_root,
            merged_manifest,
        );
        doc.seq = 3;
        doc.parent = Some(parent);
        let root = sign_root(doc, &key);
        let id = GrainId::of(&root);
        let mut merged = saved.candidates[0].clone();
        merged.number = 2;
        merged.role = Role::Active;
        merged.seq = 3;
        merged.id = id;
        merged.root.clone_from(&root);
        saved.phase = Phase::Complete(Completion {
            seq: merged.seq,
            id,
            root: root.clone(),
            receipt: receipt.then_some(Receipt {
                position: Position {
                    epoch: granary_core::authlog::Epoch::from_bytes(merged.request.epoch),
                    entry_seq: 3,
                },
                root_seq: merged.seq,
                stored_id: id,
            }),
        });
        saved.candidates.push(merged);
        persist(&mut store, &saved);
        peer.remote
            .put_root(volume.as_str(), 3, root)
            .await
            .unwrap();

        let recover = Selection::Recover(saved.publication_id);
        for (source, selection, source_result) in [
            (folder.clone(), Selection::Ordinary, "unchanged"),
            (folder, recover, "not-read"),
            ("-".into(), Selection::Ordinary, "not-read"),
        ] {
            args.source = source;
            args.selection = selection;
            for (replace, expected) in [
                (Replace::Expected(Some(base_id)), Outcome::Refused),
                (Replace::Expected(Some(parent)), Outcome::Refused),
                (Replace::Unstated, Outcome::Landed),
                (Replace::Expected(Some(id)), Outcome::Landed),
            ] {
                args.replace = replace;
                record_words(&mut args);
                let mut report = InvocationReport::new(Some(volume.clone()));
                let result = match select(
                    &args,
                    &mut store,
                    process_credentials().euid,
                    Some(&saved.scope),
                    &mut report,
                ) {
                    Ok(selected) => run(&args, &peer, &mut store, &key, &protected, selected).await,
                    Err(()) => report,
                };
                outcomes.push((
                    merged_manifest,
                    receipt,
                    source_result,
                    replace,
                    result.outcome,
                    expected,
                ));
                if result.outcome == expected && expected == Outcome::Landed {
                    assert_eq!(result.source_result, Some(source_result));
                    assert_eq!(result.completion.as_ref().unwrap().id, id);
                }
                if result.outcome == expected && expected == Outcome::Refused {
                    if source_result == "unchanged" {
                        assert_finished_refusal(
                            &result,
                            &args,
                            "the version in --expect-root does not permit this publication",
                            Selection::Ordinary,
                            Replace::Expected(Some(id)),
                            false,
                        );
                    } else {
                        assert_eq!(result.outcome.code(), 4);
                        assert!(result.completion.is_none());
                        assert_eq!(
                            result.diagnostic.as_deref(),
                            Some(
                                "the version in --expect-root does not permit reporting the saved publication"
                            )
                        );
                        let step = result.next_step.unwrap();
                        let command = step.lines().last().unwrap().trim();
                        let words = shell_command_args(command, "newest");
                        assert_eq!(words.first(), Some(&OsString::from(volume.as_str())));
                        assert!(words.ends_with(&[
                            "--publisher-key".into(),
                            format!("ed25519:{}", hex(key.public_key())).into(),
                        ]));
                    }
                }
                assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
                assert_eq!(
                    saved_record(&mut store, &saved.scope, &volume),
                    Some(saved.clone())
                );
            }
        }
    }
    assert!(
        outcomes.iter().all(|(_, _, _, _, got, want)| got == want),
        "{outcomes:?}"
    );
}

/// A matching parent alone does not allow repeating with a different manifest.
#[test]
fn finished_parent_check_requires_the_original_manifest() {
    let (_dir, args, _store, key, _) = setup();
    let initial = decode_root(&record(&args, &key, None).frozen.initial_root).unwrap();
    let expected = Replace::Expected(initial.parent);
    let mut completed = initial.clone();
    assert!(matches_finished_parent(expected, &initial, &completed));
    completed.manifest_root = GrainId::of(b"different manifest");
    assert!(!matches_finished_parent(expected, &initial, &completed));
}

/// A saved-only retry accepts the original parent after a successor has landed.
#[tokio::test]
async fn saved_only_repeats_on_the_original_parent_after_a_successor() {
    let (dir, mut args, mut store, key, protected) = setup();
    let peer = Peer::new(vec![observed(); 4]);
    let scope = scope(&args).unwrap().unwrap();
    let mut saved = None;
    let mut history = Vec::new();
    for seq in 1..=3 {
        write(
            &args.source.join("file"),
            format!("version {seq}").as_bytes(),
        );
        let report = run(&args, &peer, &mut store, &key, &protected, saved.take()).await;
        assert_eq!(report.completion.unwrap().seq, seq);
        saved = saved_record(&mut store, &scope, &args.volume);
        history.push(saved.clone().unwrap());
    }
    let folder = args.source.clone();
    for (mut saved, expected) in history.into_iter().zip([None, Some(1)]) {
        saved.generation = 1;
        let Phase::Complete(done) = &saved.phase else {
            unreachable!()
        };
        let parent = if let Some(seq) = expected {
            Some(GrainId::of(
                &peer
                    .remote
                    .get_root(args.volume.as_str(), seq)
                    .await
                    .unwrap()
                    .unwrap(),
            ))
        } else {
            None
        };
        args.store_dir = dir.0.join(format!("completion-{}", done.seq));
        let mut store = Store::open(&args.store_dir).unwrap();
        persist(&mut store, &saved);
        args.replace = Replace::Expected(parent);
        for (source, selection) in [
            (folder.clone(), Selection::Recover(saved.publication_id)),
            ("-".into(), Selection::Ordinary),
        ] {
            args.source = source;
            args.selection = selection;
            let report = run(
                &args,
                &peer,
                &mut store,
                &key,
                &protected,
                Some(saved.clone()),
            )
            .await;
            assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
            assert_eq!(report.completion.unwrap().id, done.id);
        }
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 3);
}

/// Saved-only selections retry an unavailable head once and report why a check failed.
#[tokio::test]
async fn saved_only_checks_expectations_after_a_failed_head_read() {
    for (second_fails, unknown_signer) in [(false, false), (true, false), (false, true)] {
        let (_dir, mut args, mut store, key, protected) = setup();
        let saved = record(&args, &key, None);
        let Phase::Complete(done) = &saved.phase else {
            unreachable!()
        };
        let peer = Peer::new(vec![]);
        persist(&mut store, &saved);
        peer.remote
            .put_root(args.volume.as_str(), done.seq, done.root.clone())
            .await
            .unwrap();
        if unknown_signer {
            let removed = SigningKey::from_seed(&[98; 32]).unwrap();
            let mut successor = decode_root(&done.root).unwrap();
            successor.seq = 2;
            successor.parent = Some(done.id);
            peer.remote
                .put_root(args.volume.as_str(), 2, sign_root(successor, &removed))
                .await
                .unwrap();
        }
        args.replace = Replace::Expected(Some(done.id));
        for (source, selection) in [
            (
                args.source.clone(),
                Selection::Recover(saved.publication_id),
            ),
            ("-".into(), Selection::Ordinary),
        ] {
            args.source = source;
            args.selection = selection;
            record_words(&mut args);
            if let Selection::Recover(id) = selection {
                args.words.push(&"--recover".into(), Some(&hex(&id).into()));
            }
            let reads = peer.root_reads.load(Ordering::SeqCst);
            let first_read = async {
                peer.fail_root_read.store(true, Ordering::SeqCst);
                let trust = args.configuration.publishers.build(*key.public_key());
                let result = read_head_verified(&peer, &args.volume, trust).await;
                assert!(
                    matches!(result, Err(HeadReadError::Read(ref error)) if unreadable_head(error))
                );
                peer.fail_root_read.store(second_fails, Ordering::SeqCst);
                result
            };
            let report = run_from(
                &args,
                &peer,
                &mut store,
                &key,
                &protected,
                Some(saved.clone()),
                first_read,
            )
            .await;
            if second_fails || unknown_signer {
                let diagnostic = if second_fails {
                    "the newest version is unavailable, so --expect-root could not be checked"
                } else {
                    "the newest version was signed by an unknown publisher, so ask the volume administrator for the matching verified publisher public key"
                };
                assert_eq!(report.outcome, Outcome::Refused, "{:?}", report.diagnostic);
                assert_eq!(report.diagnostic.as_deref(), Some(diagnostic));
                assert!(report.completion.is_none());
            } else {
                assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
                assert_eq!(report.source_result, Some("not-read"));
                assert_eq!(report.completion.unwrap().id, done.id);
            }
            if second_fails {
                let step = report.next_step.unwrap();
                let command = step
                    .strip_prefix("When the store is available, run:\n  ")
                    .unwrap();
                let words = shell_command_args(command, "publish");
                assert_eq!(words[1], args.source.as_os_str());
                if let Selection::Recover(id) = selection {
                    assert!(words.ends_with(&["--recover".into(), hex(&id).into()]));
                }
            }
            assert_eq!(peer.root_reads.load(Ordering::SeqCst), reads + 2);
            assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
            assert_eq!(
                saved_record(&mut store, &saved.scope, &args.volume),
                Some(saved.clone())
            );
        }
    }
}

/// Finished selections report a failed head verification before redisplay.
#[tokio::test]
async fn saved_only_reports_corrupt_head_when_checking_expected_root() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let saved = record_with_receipt(&args, &key);
    let peer = Peer::new(vec![]);
    persist(&mut store, &saved);
    peer.remote
        .put_root(args.volume.as_str(), 2, b"malformed root".to_vec())
        .await
        .unwrap();
    args.replace = Replace::Expected(Some(saved.candidates[0].id));
    for (index, source) in [args.source.clone(), "-".into()].into_iter().enumerate() {
        args.source = source;
        let trust = args.configuration.publishers.build(*key.public_key());
        let report = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
            read_head_verified(&peer, &args.volume, trust),
        )
        .await;
        assert_eq!(
            report.outcome,
            Outcome::BackendError,
            "{:?}",
            report.diagnostic
        );
        assert!(report.diagnostic.unwrap().contains("failed to decode"));
        shell_command_args(
            report
                .next_step
                .expect("inspection advice")
                .lines()
                .last()
                .unwrap()
                .trim(),
            "newest",
        );
        assert_eq!(peer.root_reads.load(Ordering::SeqCst), index + 1);
    }
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

/// A trusted successor does not supply the missing keys for comparing its ancestor.
#[tokio::test]
async fn receiptless_redisplay_uses_authenticated_history_after_complete_rotation() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let (mut saved, stored) = cosigned_publication(&mut args, &store, &key, &protected, false);
    complete_without_receipt(&mut saved);
    persist(&mut store, &saved);
    let peer = Peer::new(vec![]);
    let newest_key = SigningKey::from_seed(&[8; 32]).unwrap();
    let mut successor = decode_root(&stored).unwrap();
    let stored_id = GrainId::of(&stored);
    successor.seq = 2;
    successor.parent = Some(GrainId::of(&stored));
    peer.remote
        .put_root(args.volume.as_str(), 1, stored)
        .await
        .unwrap();
    peer.remote
        .put_root(args.volume.as_str(), 2, sign_root(successor, &newest_key))
        .await
        .unwrap();
    args.source = "-".into();
    args.configuration.publishers = granary_client::publication_config::PublisherTrust::default();
    let report = run(
        &args,
        &peer,
        &mut store,
        &newest_key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(report.outcome, Outcome::Landed);
    let winner = report.completion.unwrap();
    assert_eq!(winner.id, stored_id);
    assert!(winner.signers.is_empty());
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(
        saved_record(&mut store, &saved.scope, &args.volume),
        Some(saved)
    );
}

/// Reports the numbered envelope and uses it as the next publication's parent.
#[tokio::test]
async fn a_stored_envelope_with_more_signers_is_reported_and_used_next() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let cosigner = granary_store::testkit::cosigner();
    let signer_ids = [hex(&key.key_id()), hex(&cosigner.key_id())];
    for signer in [&key, &cosigner] {
        args.configuration
            .publishers
            .push(&format!("ed25519:{}", hex(signer.public_key())))
            .unwrap();
    }
    let peer = Peer::new(vec![observed(); 4]);
    *peer.cosigner_on_publish.lock().unwrap() = Some(cosigner);

    let report = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume).unwrap();
    let Phase::Complete(done) = &saved.phase else {
        panic!("expected a durable completion");
    };
    let stored = peer
        .remote
        .get_root(args.volume.as_str(), 1)
        .await
        .unwrap()
        .unwrap();
    let stored_id = GrainId::of(&stored);
    assert_eq!((done.id, &done.root), (stored_id, &stored));
    assert_ne!(saved.candidates[0].id, stored_id);
    assert_eq!(report.completion.as_ref().unwrap().id, stored_id);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    let mut human = Vec::new();
    assert_eq!(
        report.render(false, &mut human, &mut Vec::new()),
        std::process::ExitCode::SUCCESS
    );
    let human = String::from_utf8(human).unwrap();
    let json = report.json();
    assert!(human.contains(&stored_id.to_string()));
    assert!(json.contains(&stored_id.to_string()));
    for signer in signer_ids {
        assert!(human.contains(&signer));
        assert!(json.contains(&signer));
    }
    write(
        &args.source.join("file"),
        b"changed after the stored landing",
    );
    let next = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    assert_eq!(next.outcome, Outcome::Landed, "{:?}", next.diagnostic);
    let next = next.completion.unwrap();
    assert_eq!(next.seq, 2);
    assert_eq!(
        next.replaced,
        Some(crate::publication_report::Replaced::Version(stored_id))
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
}

/// An unrelated unknown newest signer is needed to verify the head, before any comparison.
#[tokio::test]
async fn unfinished_unknown_head_signer_reports_the_verification_reason() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let (saved, _) = cosigned_publication(&mut args, &store, &key, &protected, false);
    args.configuration.publishers = granary_client::publication_config::PublisherTrust::default();
    persist(&mut store, &saved);
    let mut head = decode_root(&saved.candidates[0].root).unwrap();
    let other = SigningKey::from_seed(&[98; 32]).unwrap();
    head.seq = 2;
    head.parent = Some(saved.candidates[0].id);
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, saved.candidates[0].root.clone())
        .await
        .unwrap();
    peer.remote
        .put_root(args.volume.as_str(), 2, sign_root(head, &other))
        .await
        .unwrap();
    let report = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(report.outcome, Outcome::Unresolved);
    let diagnostic = report.diagnostic.unwrap();
    assert!(
        diagnostic.contains(&format!(
            "publisher key ID {} is needed to verify the newest version",
            hex(&other.key_id())
        )),
        "{diagnostic}"
    );
    shell_command_args(
        report.next_step.unwrap().lines().last().unwrap().trim(),
        "newest",
    );
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    let retained = saved_record(&mut store, &saved.scope, &args.volume).unwrap();
    assert_eq!(retained.candidates, saved.candidates);
}

/// An ordinary folder repeat with an unknown head signer offers inspection.
#[tokio::test]
async fn ordinary_finished_unknown_head_signer_offers_inspection() {
    let (_dir, args, mut store, key, protected) = setup();
    let saved = record_with_receipt(&args, &key);
    persist(&mut store, &saved);
    let peer = Peer::new(vec![]);
    let root = decode_root(&saved.candidates[0].root).unwrap();
    let other = SigningKey::from_seed(&[98; 32]).unwrap();
    peer.remote
        .put_root(args.volume.as_str(), 1, sign_root(root, &other))
        .await
        .unwrap();
    let report = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    assert_eq!(report.outcome, Outcome::Refused);
    assert_eq!(report.diagnostic.as_deref(), Some(UNTRUSTED_HEAD));
    let next_step = report.next_step.unwrap();
    let words = shell_command_args(next_step.lines().last().unwrap().trim(), "newest");
    assert!(words.ends_with(&[
        "--publisher-key".into(),
        format!("ed25519:{}", hex(key.public_key())).into()
    ]));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn saved_only_redisplay_names_the_untrusted_saved_signer() {
    check_saved_only_untrusted_signer(false).await;
}

#[tokio::test]
async fn saved_only_redisplay_names_the_unknown_newest_publisher() {
    check_saved_only_untrusted_signer(true).await;
}

/// Checks the refusal and one inspection command for a receiptless completion.
async fn check_saved_only_untrusted_signer(newest_is_successor: bool) {
    let (_dir, mut args, mut store, key, protected) = setup();
    let other = SigningKey::from_seed(&[8; 32]).unwrap();
    let signer = if newest_is_successor { &key } else { &other };
    let saved = record(&args, signer, None);
    let candidate = &saved.candidates[0];
    persist(&mut store, &saved);
    args.source = "-".into();
    let peer = Peer::new(vec![]);
    peer.remote
        .put_root(args.volume.as_str(), 1, candidate.root.clone())
        .await
        .unwrap();
    if newest_is_successor {
        let mut successor = decode_root(&candidate.root).unwrap();
        successor.seq = 2;
        successor.parent = Some(candidate.id);
        peer.remote
            .put_root(args.volume.as_str(), 2, sign_root(successor, &other))
            .await
            .unwrap();
    }
    let report = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(report.outcome, Outcome::Refused);
    let seq = if newest_is_successor { 2 } else { 1 };
    assert_eq!(
        report.diagnostic.as_deref(),
        Some(format!(
            "publisher key ID {} is needed to verify version {seq}, so ask the volume administrator for the matching verified public key",
            hex(&other.key_id())
        ).as_str())
    );
    assert!(report.completion.is_none());
    let mut err = Vec::new();
    assert_eq!(
        report.render(false, &mut Vec::new(), &mut err),
        std::process::ExitCode::from(4)
    );
    let advice = String::from_utf8(err).unwrap();
    assert_eq!(advice.matches("matching verified public key").count(), 1);
    assert_eq!(advice.matches("gran newest").count(), 1);
    shell_command_args(advice.lines().last().unwrap().trim(), "newest");
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(
        saved_record(&mut store, &saved.scope, &args.volume),
        Some(saved)
    );
}

/// A failed second fetch cannot hide a head already verified as equivalent.
#[tokio::test]
async fn equivalent_finished_head_needs_no_second_fetch() {
    let (_dir, mut args, mut store, key, protected) = setup();
    let (mut saved, stored) = cosigned_publication(&mut args, &store, &key, &protected, false);
    complete_without_receipt(&mut saved);
    persist(&mut store, &saved);
    let peer = Peer::new(vec![observed(); 2]);
    let id = GrainId::of(&stored);
    peer.remote
        .put_root(args.volume.as_str(), 1, stored)
        .await
        .unwrap();
    for both_trusted in [true, false] {
        if !both_trusted {
            args.configuration.publishers =
                granary_client::publication_config::PublisherTrust::default();
        }
        let trust = args.configuration.publishers.build(*key.public_key());
        let start = async {
            let head = read_head_verified(&peer, &args.volume, trust).await;
            peer.fail_root_read.store(true, Ordering::SeqCst);
            head
        };
        let reads = peer.root_reads.load(Ordering::SeqCst);
        let report = run_from(
            &args,
            &peer,
            &mut store,
            &key,
            &protected,
            Some(saved.clone()),
            start,
        )
        .await;
        assert_eq!(report.outcome, Outcome::Landed, "{:?}", report.diagnostic);
        assert_eq!(report.source_result, Some("unchanged"));
        let winner = report.completion.unwrap();
        assert_eq!(winner.id, id);
        assert!(winner.signers.contains(&hex(&key.key_id())));
        assert_eq!(winner.signers.len(), if both_trusted { 2 } else { 1 });
        assert_eq!(peer.root_reads.load(Ordering::SeqCst), reads + 1);
        assert!(peer.fail_root_read.swap(false, Ordering::SeqCst));
        assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
        assert_eq!(
            saved_record(&mut store, &saved.scope, &args.volume),
            Some(saved.clone())
        );
    }
}
