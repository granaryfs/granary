// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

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

/// Local work blocks replacement even when authority bootstrap would time out.
#[tokio::test]
async fn replacement_checks_local_work_before_bootstrap() {
    let (_dir, args, mut store, signer, _) = setup();
    let saved = record(&args, &signer, None);
    persist(&mut store, &saved);
    plant_mount_state(&args, "writer", &mounted_writer());
    let mut peer = Peer::new(Vec::new());
    peer.status_unreachable = true;
    let source = harvest_source(&args, &store, &[], &mut InvocationReport::new(None)).unwrap();
    let mut journal = store.publications(process_credentials().euid).unwrap();
    let trust = args
        .configuration
        .publishers
        .build(*signer.public_key())
        .unwrap();
    let result = Box::pin(begin_harvested_publication_on_parent(
        RecoveryParts {
            transport: &peer,
            journal: &mut journal,
            publisher_keys: &trust,
            signer: &signer,
            secure: &mut OsSecureRandom::new(),
            clock: &WallClock,
            delay: &mut RecoveryBackoff {
                rng: granary_core::rng::ProcessRng::new(),
            },
        },
        saved.scope.clone(),
        saved.volume.clone(),
        source,
        Policy::default(),
        None,
        HarvestedPublicationStart::ReplaceCompletion,
    ))
    .await;
    assert!(
        matches!(
            result,
            Err(RecoveryError::Journal(PublicationStoreError {
                kind: PublicationStoreErrorKind::LocalWork(_),
                ..
            }))
        ),
        "{result:?}"
    );
    assert_eq!(peer.uploads.load(Ordering::SeqCst), 0);
    assert_eq!(peer.posts.load(Ordering::SeqCst), 0);
    assert_eq!(
        journal.observe(&saved.scope, &saved.volume).unwrap(),
        Some(saved)
    );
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
        assert!(json.contains(
            "When it is safe to publish, publish again with --expect-root or --replace."
        ));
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
                "After successful recovery, publish from this store with the recorded TLS pins and --expect-root or --replace."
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
