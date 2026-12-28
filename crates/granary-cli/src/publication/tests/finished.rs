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
                            started_on,
                            completion,
                            newest,
                            same_source
                        ),
                        same
                    );
                    assert_eq!(
                        finished_decision(
                            option,
                            false,
                            started_on,
                            completion,
                            newest,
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
fn record_words(args: &mut PublishArgs) {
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
    assert_eq!(parsed.key_seed, args.key_seed);
    assert_eq!(
        parsed.configuration.certificate,
        args.configuration.certificate
    );
    assert_eq!(parsed.configuration.key, args.configuration.key);
    assert_eq!(
        parsed.configuration.publishers.explicit_keys(),
        args.configuration.publishers.explicit_keys(),
    );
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
        ready(Ok(Some(VolumeVersion {
            seq: first.seq,
            id: first.id,
        }))),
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

/// When the newest signature is excluded, retry advice leaves trust for the caller.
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
        let step = report.next_step.unwrap();
        assert!(step.contains("old public key"), "{step}");
        let command = step.lines().last().unwrap().trim();
        assert!(command.ends_with("--publisher-key"), "{step}");
        let mut words = shell_command_args(command, "publish");
        assert!(parse_words(&words).is_err());
        words.push(format!("ed25519:{}", hex(old_key.public_key())).into());
        let parsed = parse_words(&words).unwrap();
        assert_eq!(parsed.selection, selection);
        assert_eq!(parsed.replace, replace);
        assert_eq!(
            parsed.configuration.publishers.explicit_keys(),
            [*new_key.public_key(), *old_key.public_key()]
        );
        let trust = parsed.configuration.publishers.build(*new_key.public_key());
        assert!(trust.is_ok());
        assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
        if selection == Selection::New {
            let mut report = InvocationReport::new(None);
            let retained = select(
                &parsed,
                &mut store,
                process_credentials().euid,
                Some(&scope),
                &mut report,
            )
            .unwrap();
            let landed = run_from(
                &parsed,
                &peer,
                &mut store,
                &new_key,
                &protected,
                retained,
                read_head_verified(&peer, &parsed.volume, trust),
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
    note_saved_source(&args, &mut report, false);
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
            async { Ok(stored_head(&other_args, &peer).await) },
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
            stored_head(&args, &peer).await
        } else {
            // The rival can write its hint after the comparison head was read.
            Some(VolumeVersion {
                seq: first.seq,
                id: first.id,
            })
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
        let newest = stored_head(&args, &peer).await;
        let other = run_direct(&rival, &peer, &mut rival_store, &key, &rival_files, async {
            Ok(stored_head(&rival, &peer).await)
        })
        .await;
        assert_eq!(other.outcome, Outcome::Landed, "{:?}", other.diagnostic);
        Ok(newest)
    };
    let refused = run_from(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        saved.clone(),
        start,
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
        let head = stored_head(&args, &peer).await;
        let scope = scope(&args).unwrap().unwrap();
        let saved = saved_record(&mut store, &scope, &args.volume);
        let empty = Peer::new(vec![observed(); if lost_race { 3 } else { 2 }]);
        if lost_race {
            args.replace = Replace::Expected(Some(head.unwrap().id));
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
