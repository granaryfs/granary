// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// Folder publication retains the alternate reply, stops dispatch and can be abandoned.
#[tokio::test]
async fn alternate_candidate_reports_abandon_and_new_for_a_folder() {
    let (_dir, mut args, mut store, key, protected) = setup();
    super::finished::record_words(&mut args);
    let peer = Peer::new(vec![observed(); 4]);
    peer.alternate_on_publish.store(true, Ordering::SeqCst);
    let report = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(
        report.outcome,
        Outcome::Unresolved,
        "{:?}",
        report.diagnostic
    );
    assert!(report.uncertain);
    let scope = scope(&args).unwrap().unwrap();
    let saved = saved_record(&mut store, &scope, &args.volume).unwrap();
    let response = saved.last_response.as_ref().unwrap();
    assert!(matches!(
        authority_answer::decode(&response.answer).unwrap(),
        PublishAnswer::Landed { receipt, .. } if receipt.stored_id == GrainId::of(b"alternate envelope")
    ));
    let repeat = run(
        &args,
        &peer,
        &mut store,
        &key,
        &protected,
        Some(saved.clone()),
    )
    .await;
    assert_eq!(repeat.outcome, Outcome::Unresolved);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    let mut error = Vec::new();
    assert_eq!(
        repeat.render(false, &mut Vec::new(), &mut error),
        std::process::ExitCode::from(5)
    );
    let output = String::from_utf8(error).unwrap();
    let mut commands = output
        .lines()
        .filter(|line| line.starts_with("  gran publish "));
    let mut abandon_words = shell_command_args(commands.next().expect(&output).trim(), "publish");
    abandon_words.push("--acknowledge-may-land".into());
    let abandon = parse_words(&abandon_words).unwrap();
    let mut new_words = shell_command_args(commands.next().expect(&output).trim(), "publish");
    assert!(!new_words.contains(&"--new".into()), "{output}");
    assert!(output.contains(NEW_AFTER_ABANDON_NOTE), "{output}");
    new_words.push("--new".into());
    let new = parse_words(&new_words).unwrap();
    assert_eq!(abandon.selection, Selection::Abandon(saved.publication_id));
    assert_eq!(new.selection, Selection::New);
    drop(store);
    assert_eq!(
        invoke(&abandon, &process_credentials()).outcome,
        Outcome::Abandoned
    );
    let mut store = Store::open(&args.store_dir).unwrap();
    let mut selected = InvocationReport::new(Some(new.volume.clone()));
    assert!(
        select(
            &new,
            &mut store,
            process_credentials().euid,
            Some(&scope),
            &mut selected
        )
        .unwrap()
        .is_none()
    );
    let landed = run(&new, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
    assert_ne!(landed.publication_id, Some(saved.publication_id));
    assert_eq!(peer.posts.load(Ordering::SeqCst), 2);
}

/// A verified foreign root rules out the retained publication at that sequence.
#[tokio::test]
async fn alternate_candidate_reports_proven_nonlanding() {
    let (_dir, mut args, mut store, key, protected) = setup();
    super::finished::record_words(&mut args);
    let peer = Peer::new(vec![observed(); 4]);
    peer.alternate_on_publish.store(true, Ordering::SeqCst);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert!(first.alternate_candidate && first.uncertain);
    let saved = saved_record(&mut store, &scope(&args).unwrap().unwrap(), &args.volume).unwrap();
    let seq = saved.candidates[0].seq;
    let (_rival_dir, rival, rival_store, _, rival_files) = setup();
    write(&rival.source.join("file"), b"rival content");
    let prepared = prepare_excluding_files(
        &peer,
        &rival_store,
        &rival.source,
        &rival_files,
        &args.volume,
        &key,
        &granary_core::identity::WriterIdentity::from_bytes([6; 16]),
        WallClock.now(),
        Policy::default(),
    )
    .await
    .unwrap();
    let newest = GrainId::of(&prepared.root_bytes);
    assert_eq!(commit(&peer.remote, prepared).await.unwrap().seq, seq);

    let report = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    let mut error = Vec::new();
    assert_eq!(
        report.render(false, &mut Vec::new(), &mut error),
        std::process::ExitCode::from(5)
    );
    let output = String::from_utf8(error).unwrap();
    assert!(output.contains("this publication did not land"), "{output}");
    assert!(!output.contains("may have landed"), "{output}");
    assert!(!report.uncertain);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    let mut commands = output
        .lines()
        .filter(|line| line.starts_with("  gran publish "));
    let mut abandon_words = shell_command_args(commands.next().unwrap().trim(), "publish");
    abandon_words.push("--acknowledge-may-land".into());
    let mut retry_words = shell_command_args(commands.next().unwrap().trim(), "publish");
    assert_eq!(retry_words.last().unwrap(), "--expect-root", "{output}");
    assert!(!retry_words.contains(&"--new".into()), "{output}");
    retry_words.extend([newest.to_string().into(), "--new".into()]);
    let retry = parse_words(&retry_words).unwrap();
    for text in ["The volume has a newer version.", NEW_AFTER_ABANDON_NOTE] {
        assert!(output.contains(text), "{output}");
    }
    drop(store);
    assert_eq!(
        invoke(
            &parse_words(&abandon_words).unwrap(),
            &process_credentials()
        )
        .outcome,
        Outcome::Abandoned
    );
    let mut store = Store::open(&args.store_dir).unwrap();
    let mut selected = InvocationReport::new(Some(retry.volume.clone()));
    assert!(
        select(
            &retry,
            &mut store,
            process_credentials().euid,
            scope(&retry).unwrap().as_ref(),
            &mut selected,
        )
        .unwrap()
        .is_none()
    );
    let landed = run(&retry, &peer, &mut store, &key, &protected, None).await;
    assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
    assert_eq!(landed.completion.unwrap().seq, seq + 1);
}

/// The saved source can be given up without supplying a source folder.
#[tokio::test]
async fn alternate_candidate_reports_abandon_without_a_folder() {
    let (_dir, mut args, mut store, key, protected) = setup();
    super::finished::record_words(&mut args);
    let peer = Peer::new(vec![observed(); 4]);
    peer.alternate_on_publish.store(true, Ordering::SeqCst);
    let first = run(&args, &peer, &mut store, &key, &protected, None).await;
    assert!(first.alternate_candidate && first.uncertain);
    let saved = saved_record(&mut store, &scope(&args).unwrap().unwrap(), &args.volume).unwrap();
    args.source = "-".into();
    super::finished::record_words(&mut args);

    let id = saved.publication_id;
    let report = run(&args, &peer, &mut store, &key, &protected, Some(saved)).await;
    let mut error = Vec::new();
    assert_eq!(
        report.render(false, &mut Vec::new(), &mut error),
        std::process::ExitCode::from(5)
    );
    let output = String::from_utf8(error).unwrap();
    let mut commands = output
        .lines()
        .filter(|line| line.starts_with("  gran publish "));
    let command = commands
        .next()
        .unwrap_or_else(|| panic!("missing give-up command: {output}"));
    assert!(
        !output
            .lines()
            .any(|line| { line.starts_with("  gran ") && line.contains("--acknowledge-may-land") }),
        "{output}"
    );
    assert!(output.contains(ABANDON_CONSENT_NOTE), "{output}");
    let mut words = shell_command_args(command.trim(), "publish");
    words.push("--acknowledge-may-land".into());
    let abandon = parse_words(&words).unwrap();
    assert_eq!(abandon.selection, Selection::Abandon(id));
    let publish = commands.next().expect(&output);
    assert!(
        publish.contains(SOURCE_FOLDER) && !publish.contains("--new"),
        "{output}"
    );
    assert!(commands.next().is_none(), "{output}");
    assert_eq!(peer.posts.load(Ordering::SeqCst), 1);
    drop(store);
    assert_eq!(
        invoke(&abandon, &process_credentials()).outcome,
        Outcome::Abandoned
    );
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
            let trust = a.configuration.publishers.build(*key.public_key());
            let newest = read_head_verified(&peer.remote, &a.volume, trust).await;
            let theirs = run(&rival, &peer, &mut rival_store, &key, &protected, None);
            let landed = Box::pin(theirs).await;
            assert_eq!(landed.outcome, Outcome::Landed, "{:?}", landed.diagnostic);
            // Reading the source before the rival lands would refuse this FIFO.
            rename(&fifo, &dir.0.join("unreadable"));
            newest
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
            Some(
                "Update your source from that version. Then run:\n  gran publish --expect-root"
                    .into()
            )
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
            let trust = a.configuration.publishers.build(*key.public_key());
            run_direct(
                &a,
                &peer,
                &mut store,
                &key,
                &protected,
                read_head_verified(&peer.remote, &a.volume, trust),
            )
            .await
        };
        assert_eq!(again.outcome, Outcome::Landed, "{:?}", again.diagnostic);
        assert_eq!(again.completion.unwrap().seq, 2);
    }
}

/// A source operand, and what a printed command that reads the source says of it.
const SOURCES: [(&str, &str); 2] = [
    ("source", ""),
    ("-", " with the folder in place of SOURCE_FOLDER"),
];

/// The printed command starts a new publication, whatever the refused call selected.
#[test]
fn a_given_up_publication_prints_the_command_that_starts_a_new_one() {
    for (source, folder) in SOURCES {
        for extra in [&[][..], &["--recover", "07070707070707070707070707070707"]] {
            let mut words = call_words(extra);
            words[1] = source.into();
            let args = parse_words(&words).unwrap();
            let mut report = InvocationReport::new(None);
            selected_store_error(
                &mut report,
                &args,
                &PublicationStoreError {
                    path: PathBuf::new(),
                    reason: String::new(),
                    kind: PublicationStoreErrorKind::Abandoned,
                },
            );
            assert_eq!(report.outcome.code(), 4);
            let step = report.next_step.unwrap();
            assert!(
                step.starts_with(&format!("If you accept that, run{folder}:\n  gran ")),
                "{step}"
            );
            assert_publish_steps(&step, &[(Selection::New, Replace::Unstated)]);
        }
    }
}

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
        let publish = parse_words(&base).unwrap().next_source_command(&[], "");
        let abandon = format!("{command} --abandon {id}");
        for (outcome, code, rest) in [
            (
                PublicationOutcome::Refused,
                4,
                format!(
                    "To give it up, run:\n  {abandon}\n\
                     Add --acknowledge-may-land to confirm that an earlier attempt may still land.\n\
                     Then update your source from that version and run{folder}:\n  {publish} --expect-root\n\
                     Add --new only if --abandon says that the publication may still land and you accept that possibility.\n"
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
                let (steps, _) = rest.split_once("\nAdd --new").unwrap();
                let steps = steps.strip_suffix(" --expect-root").unwrap();
                assert_publish_steps(steps, &[abandon, (Selection::Ordinary, Replace::Unstated)]);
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

/// Both publication routes name an object lost during a bin PUT and show how to retry.
#[tokio::test]
async fn a_lost_object_is_named_in_a_direct_and_in_a_continued_publication() {
    let id = GrainId::of(b"test content");
    let message = format!(
        "object {id} is gone from the local store or damaged. This run published no version, \
         but may have stored some data. Restore the object before the next try"
    );
    let filler = granary_core::testkit::fill(1, 68 * 1024 * 1024);
    for (mode, mode_word, kind, code) in [
        (PublishMode::LegacyServer, "legacy-server", "local-error", 1),
        (PublishMode::Authority, "authority", "unresolved", 5),
    ] {
        let saved = mode == PublishMode::Authority;
        let (_dir, mut args, mut store, key, protected) = setup();
        args.mode = mode;
        args.tls_pins.as_mut().unwrap().push([2; 32]);
        if saved {
            let previous = SigningKey::from_seed(&[8; 32]).unwrap();
            assert_ne!(previous.public_key(), key.public_key());
            for public in [previous.public_key(), key.public_key()] {
                args.configuration
                    .publishers
                    .push(&format!("ed25519:{}", hex(public)))
                    .unwrap();
            }
        }
        // Directory order packs the incompressible filler before `file`.
        write(&args.source.join("a-filler"), &filler);
        let peer = Peer::new(vec![observed(); 3]);
        let retained = if saved {
            let mut record = record(&args, &key, Some(Phase::Rebase));
            let prepared = prepare_excluding_files(
                &peer,
                &store,
                &args.source,
                &protected,
                &args.volume,
                &key,
                &granary_core::identity::WriterIdentity::from_bytes(record.frozen.writer_identity),
                WallClock.now(),
                Policy::default(),
            )
            .await
            .unwrap();
            record.frozen.initial_root.clone_from(&prepared.root_bytes);
            let candidate = &mut record.candidates[0];
            candidate.id = GrainId::of(&prepared.root_bytes);
            candidate.root = prepared.root_bytes;
            persist(&mut store, &record);
            args.selection = Selection::Recover(record.publication_id);
            let mut report = InvocationReport::new(None);
            select(
                &args,
                &mut store,
                process_credentials().euid,
                Some(&record.scope),
                &mut report,
            )
            .unwrap()
        } else {
            None
        };
        super::finished::record_words(&mut args);
        args.words
            .push(&"--publish-mode".into(), Some(&mode_word.into()));
        // Store keeps this grain under its digest and two-digit fanout.
        let digest = id.digest_hex();
        let path = store
            .publication_root()
            .join("objects")
            .join(&digest[..2])
            .join(&digest);
        *peer.lose_on_bin_upload.lock().unwrap() = Some((id, path));
        let before = peer.uploads.load(Ordering::SeqCst);
        let report = if saved {
            assert!(retained.is_some());
            run(&args, &peer, &mut store, &key, &protected, retained).await
        } else {
            run_direct(&args, &peer, &mut store, &key, &protected, async {
                Ok(None)
            })
            .await
        };
        assert_eq!(peer.uploads.load(Ordering::SeqCst), before + 1);
        assert!(stored_head(&args, &peer).await.is_none());

        assert_lost_object_retry(&report, &args, &message, kind, code.into());
    }
}

/// Checks the terminal retry and JSON diagnostic for a lost object.
#[track_caller]
fn assert_lost_object_retry(
    report: &InvocationReport,
    args: &PublishArgs,
    message: &str,
    kind: &str,
    code: std::process::ExitCode,
) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(report.render(false, &mut out, &mut err), code);
    assert!(out.is_empty());
    let shown = String::from_utf8(err).unwrap();
    assert_eq!(
        shown.lines().next().unwrap(),
        format!("gran publish: {kind}: {message}")
    );
    let command = if matches!(args.selection, Selection::Recover(_)) {
        shown.lines().find(|line| line.contains(" --recover "))
    } else {
        shown.lines().last()
    }
    .unwrap()
    .trim();
    assert!(command.starts_with("gran publish "), "{shown}");
    let retry = parse_words(&shell_command_args(command, "publish")).unwrap();
    assert_eq!(retry.selection, args.selection);
    assert_eq!(retry.source, args.source);
    assert_eq!(retry.store_dir, args.store_dir);
    assert_eq!(retry.volume, args.volume);
    assert_eq!(retry.mode, args.mode);
    assert_publish_connection(&retry, args);

    let mut err = Vec::new();
    assert_eq!(report.render(true, &mut out, &mut err), code);
    assert!(err.is_empty());
    let output = String::from_utf8(out).unwrap();
    assert!(
        output.contains(&format!("\"diagnostic\":\"{message}\"")),
        "{output}"
    );
    assert!(
        output.contains(&format!("\"outcome\":\"{kind}\"")),
        "{output}"
    );
    assert!(output.ends_with('\n'));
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
         If your source was made from that version, run:\n  {command} --expect-root"
    );
    let moved = format!(
        "vol has moved on to seq=2 id={id}. Nothing was published.\n\
         Update your source from that version. Then run:\n  {command} --expect-root"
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
            check_parent(&call, &mut report, start, false),
            expected.map_err(|_| ()),
            "{options:?} {start:?}"
        );
        if let Err(expected) = expected {
            assert_eq!(report.outcome, Outcome::Refused);
            let step = report.next_step.unwrap();
            assert_eq!(format!("{}\n{step}", report.diagnostic.unwrap()), expected);
            let command = step.lines().next_back().unwrap().trim();
            let command = if start.is_some() {
                command.strip_suffix(" --expect-root").unwrap()
            } else {
                command
            };
            assert_eq!(
                parse_words(&shell_command_args(command, "publish"))
                    .unwrap()
                    .replace,
                Replace::Unstated
            );
        }
    }
}

/// An incomplete publication keeps the version it was started on. Another expected
/// version refuses it without a change to the record.
#[test]
fn a_saved_publication_continues_only_on_the_version_it_was_started_on() {
    let other = GrainId::of(b"other");
    let parent = GrainId::of(b"fixture parent");
    for (seq, text) in [(1, "an empty volume".to_owned()), (2, parent.to_string())] {
        for (source, _) in SOURCES {
            let mut base = call_words(&[]);
            base[1] = source.into();
            let command = parse_words(&base).unwrap().next_command(&[], "");
            let id = "07070707070707070707070707070707";
            let next = format!(
                "It is not finished. Finishing it does not read the source. To check it, and finish it if that is possible, run:\n  \
                 {command} --recover {id}\n\
                 Only if you want to give it up, run:\n  \
                 {command} --abandon {id}\n\
                 Add --acknowledge-may-land to confirm that an earlier attempt may still land."
            );
            for selection in [Selection::Ordinary, Selection::Recover([7; 16])] {
                let (_dir, mut a, mut store, key, _) = setup();
                let saved = record_at(&a, &key, Some(Phase::Ready), seq);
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
                    if let Replace::Expected(expected_root) = replace {
                        let expected =
                            expected_root.map_or_else(|| "none".into(), |id| id.to_string());
                        let mut words = base.clone();
                        if matches!(selection, Selection::Recover(_)) {
                            words.extend(["--recover".into(), id.into()]);
                        }
                        words.extend(["--expect-root".into(), expected.as_str().into()]);
                        a.words = parse_words(&words).unwrap().words;
                    }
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
                        assert_eq!(step, next);
                        let saved_steps = [
                            (Selection::Recover([7; 16]), Replace::Unstated),
                            (Selection::Abandon([7; 16]), Replace::Unstated),
                        ];
                        assert_publish_steps(&step, &saved_steps);
                    }
                }
                let journal = store.publications(euid).unwrap();
                let after = journal.observe(&scope, &a.volume).unwrap();
                assert_eq!(after, Some(saved));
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
    assert!(report.next_action.is_none());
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
        direct_error(&mut report, &args(Path::new("/unit")), &error, true);
        assert_eq!(report.outcome, expected);
        assert_eq!(report.uncertain, uncertain);
        assert!(!report.json().contains("TEST_SENTINEL"));
    }
}

/// Every fixed phrase for a store or authority error keeps its text and outcome
/// after a refused handshake, adds what `GranaryFS` needs once, and leaves out
/// the server's text.
#[test]
fn a_refused_handshake_adds_the_needed_key_exchange_to_fixed_phrases() {
    let refused = || RootStoreError::HandshakeRefused("TEST_SENTINEL".into());
    let other = || RootStoreError::Backend("TEST_SENTINEL".into());
    for errors in [
        [refused(), other()].map(|error| RecoveryError::Preparation(PublishError::Remote(error))),
        [refused(), other()]
            .map(|put_error| RecoveryError::Preparation(PublishError::Unresolved { put_error })),
        [(refused(), other()), (other(), other())].map(|(put_error, probe_error)| {
            RecoveryError::Preparation(PublishError::ProbeUnresolved {
                put_error,
                probe_error,
            })
        }),
        [(other(), refused()), (other(), other())].map(|(put_error, probe_error)| {
            RecoveryError::Preparation(PublishError::ProbeUnresolved {
                put_error,
                probe_error,
            })
        }),
        [refused(), other()].map(RecoveryError::Remote),
    ] {
        let [(outcome, text), (other_outcome, other_text)] = errors.map(|error| {
            let mut report = InvocationReport::new(None);
            recovery_error(&mut report, &args(Path::new("/unit")), &error);
            assert!(!report.json().contains("TEST_SENTINEL"));
            (report.outcome, report.diagnostic.unwrap())
        });
        assert_eq!(outcome, other_outcome);
        assert_eq!(text, format!("{other_text}. {HANDSHAKE_REFUSED_REMEDY}"));
    }
}

/// A refused handshake leaves the newest version as unavailable as any other
/// failed store call does, so `--expect-root` gets the same outcome and next
/// step, and the phrase adds what `GranaryFS` needs.
#[tokio::test]
async fn an_expected_root_behind_a_refused_handshake_is_unavailable() {
    let (_dir, mut args, _store, key, _protected) = setup();
    args.replace = Replace::Expected(None);
    let trust = TrustedKeys::new([*key.public_key()]).unwrap();
    let mut reports = Vec::new();
    for error in [
        RootStoreError::HandshakeRefused("TEST_SENTINEL".into()),
        RootStoreError::Backend("TEST_SENTINEL".into()),
    ] {
        let mut report = InvocationReport::new(None);
        let start = ready(Err::<Option<VerifiedHead>, _>(HeadReadError::Read(
            PublishError::Remote(error),
        )));
        let head = read_head_before_source(&args, start, &mut report, Some(&trust)).await;
        assert!(head.is_err());
        assert!(!report.json().contains("TEST_SENTINEL"));
        reports.push((report.outcome, report.diagnostic.unwrap(), report.next_step));
    }
    let [refused, other] = reports.try_into().unwrap();
    assert!(other.1.contains("--expect-root could not be checked"));
    assert!(other.2.is_some());
    let text = format!("{}. {HANDSHAKE_REFUSED_REMEDY}", other.1);
    assert_eq!(refused, (other.0, text, other.2));
}

/// A failed remote store call is a backend error (exit 6), the same class as
/// a failed remote call during recovery, and names the call and its status.
#[test]
fn a_failed_remote_call_is_a_backend_error_naming_the_call() {
    let mut report = InvocationReport::new(None);
    direct_error(
        &mut report,
        &args(Path::new("/unit")),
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
            PublishError::LocalObjectChanged { id },
            Outcome::LocalError,
            "is gone from the local store or damaged. This run published no version, but may \
             have stored some data. Restore the object before the next try",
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
        direct_error(&mut report, &args(Path::new("/unit")), &error, false);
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
