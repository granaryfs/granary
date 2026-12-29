// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn workspace_reports_escape_paths_and_fall_back_to_the_boundary() {
    let mut cases = 0;
    for (path, suffix) in [
        (PathBuf::from("name\n\""), " path=\"name\\x0a\\\"\""),
        (PathBuf::from("a".repeat(4097)), ""),
    ] {
        let report = LocalReport::workspace_exhausted(
            WorkspaceSite::Boundary(7),
            Some(&path),
            1_073_741_825,
            1_073_741_824,
        )
        .render();
        assert_eq!(
            std::str::from_utf8(report.as_bytes()).unwrap(),
            format!(
                "gran mount: warning: SyncWorkspaceExhausted: needed=1073741825 limit=1073741824 boundary=7{suffix}\n"
            )
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

use granary_core::secure_random::{EntropyUnavailable, SecureRandom};

struct Fixed;
impl SecureRandom for Fixed {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyUnavailable> {
        bytes.fill(0x73);
        Ok(())
    }
}
fn volume() -> VolumeName {
    VolumeName::new("synthetic-volume".into()).unwrap()
}
fn text(report: &LocalReport) -> String {
    String::from_utf8(report.render().0).unwrap()
}

#[test]
fn commit_stalled_reports_the_operator_action_and_cadence() {
    assert_eq!(
        text(&LocalReport::commit_stalled(&volume())),
        "gran mount: warning: COMMIT STALLED: a commit of volume=synthetic-volume has been refused eight times and is now retried every 10 minutes; fsync fails until it lands or the mount is restarted\n"
    );
}

#[test]
fn commit_stopped_reports_the_volume_and_terminal_effect() {
    assert_eq!(
        text(&LocalReport::commit_stopped(
            &volume(),
            crate::CommitStopCause::Fenced
        )),
        "gran mount: error: COMMIT STOPPED (fenced): new writes are refused; pending changes are kept in the store, but nothing more is committed while this mount runs; volume=synthetic-volume\n"
    );
    assert_eq!(
        text(&LocalReport::commit_stopped(
            &volume(),
            crate::CommitStopCause::Closed
        )),
        "gran mount: error: COMMIT STOPPED (closed): the served view is closed or its session has ended; pending changes are kept in the store, but nothing more is committed while this mount runs; volume=synthetic-volume\n"
    );
}

#[test]
fn local_state_reports_name_the_volume_and_escape_the_directory() {
    let store = Path::new("/srv/st\nore");
    let advice = "; if you expected unpublished work here, stop and check that the disk with the store is mounted";
    let reports = [
        LocalReport::opened_local_state(&volume(), store),
        LocalReport::created_local_state(&volume(), store),
        LocalReport::no_local_state(&volume(), store),
    ];
    assert_eq!(
        reports.each_ref().map(text),
        [
            "opened existing local state for volume synthetic-volume in /srv/st\\x0aore\n"
                .to_owned(),
            format!(
                "created new local state for volume synthetic-volume in /srv/st\\x0aore{advice}\n"
            ),
            format!("no local state for volume synthetic-volume in /srv/st\\x0aore{advice}\n"),
        ]
    );
    for report in reports {
        assert_eq!(format!("{report:?}"), "<local-report>");
        assert_eq!(format!("{:?}", report.render()), "<local-record>");
    }
}

#[test]
fn typed_reports_keep_required_operator_information_and_class_only_debug() {
    let root = GrainId::of(b"synthetic wire root");
    let cached = GrainId::of(b"synthetic cached root");
    let evidence = EquivocationNotice::new(volume(), 42, root, cached);
    let reports = [
        LocalReport::pinned(volume(), 42, root, cached),
        LocalReport::history(),
        LocalReport::equivocation(evidence.clone()),
        LocalReport::cache_unverified(volume(), 42),
        LocalReport::cache_degraded(),
        LocalReport::signature_unchecked(),
        LocalReport::degraded(volume(), 42, Age::Seconds(123)),
        LocalReport::degraded(volume(), 42, Age::Unknown),
        LocalReport::cat_pinned(volume(), 42, root, cached),
    ];
    let output: Vec<_> = reports.iter().map(text).collect();
    assert_eq!(
        output[0],
        format!(
            "gran mount: pinned volume=synthetic-volume seq=42 root={root} manifest-root={cached}\n"
        )
    );
    assert_eq!(output[1], "gran mount: history: not checked\n");
    assert_eq!(
        output[2],
        format!("gran mount: EQUIVOCATION: {}\n", evidence.render_finding())
    );
    assert!(
        output[3].contains("volume=synthetic-volume, seq=42") && output[3].contains("evicting")
    );
    assert!(output[4].contains("No floor is kept under --manifest-root"));
    assert!(output[5].contains("SIGNATURE is NOT checked"));
    assert!(output[6].contains("volume=synthetic-volume seq=42 age=123s"));
    assert!(output[7].contains("age=unknown"));
    assert_eq!(
        output[8],
        format!(
            "gran cat: pinned volume=synthetic-volume seq=42 root={root} manifest-root={cached}\n"
        )
    );
    assert_eq!(format!("{evidence:?}"), "<equivocation>");
    for report in reports {
        assert_eq!(format!("{report:?}"), "<local-report>");
        assert_eq!(format!("{:?}", report.render()), "<local-record>");
    }
}

#[test]
fn close_warning_projects_only_closed_class_and_optional_numeric_errno() {
    let cases = [
        (
            CacheError::Io {
                context: "synthetic-secret-context".into(),
                source: std::io::Error::from_raw_os_error(libc::ENOSPC),
            },
            Some(libc::ENOSPC),
            "io",
        ),
        (
            CacheError::Io {
                context: "synthetic-secret-context".into(),
                source: std::io::Error::other("synthetic-secret-provider-chain"),
            },
            None,
            "io",
        ),
        (
            CacheError::Incompatible {
                detail: "synthetic-secret-config".into(),
            },
            None,
            "refused",
        ),
    ];
    for (error, errno, class) in cases {
        for stage in [
            CloseStage::RefusedMount,
            CloseStage::Shutdown,
            CloseStage::Drop,
        ] {
            let report = LocalReport::cache_close_warning(stage, &error);
            let output = text(&report);
            assert!(
                !output.contains("synthetic-secret"),
                "close warning retained error text"
            );
            assert!(
                output.contains(&format!("class={class}"))
                    && output.contains("crash guard may remain")
            );
            match errno {
                Some(n) => assert!(output.contains(&format!("errno={n}"))),
                None => assert!(!output.contains("errno=")),
            }
        }
    }
}

#[test]
fn local_delivery_survives_logging_off_and_refuses_recipient_replacement() {
    let identity = "local_report::tests::local_delivery_survives_logging_off_and_refuses_recipient_replacement";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }

    let capture = Arc::new(Capture::default());
    install_local_reports(capture.clone()).unwrap();
    assert!(install_local_reports(Arc::new(Capture::default())).is_err());
    let subscriber = crate::subscriber(
        crate::LogFormat::Json,
        tracing_subscriber::EnvFilter::new("off"),
        CaptureLog::default(),
    );
    tracing::subscriber::with_default(subscriber, || {
        LocalReport::pinned(volume(), 8, GrainId::of(b"wire"), GrainId::of(b"manifest")).emit();
        LocalReport::history().emit();
        LocalReport::cache_close_warning(
            CloseStage::Shutdown,
            &CacheError::Io {
                context: "synthetic-secret".into(),
                source: std::io::Error::from_raw_os_error(libc::EACCES),
            },
        )
        .emit();
    });
    let records = capture.0.lock().unwrap();
    assert_eq!(records.len(), 3);
    assert!(records[0].starts_with(b"gran mount: pinned volume=synthetic-volume"));
    assert_eq!(records[1], b"gran mount: history: not checked\n");
    assert!(
        !records[2]
            .windows(b"synthetic-secret".len())
            .any(|part| part == b"synthetic-secret")
    );
}
#[derive(Clone, Default)]
struct CaptureLog(Arc<Mutex<Vec<u8>>>);
impl crate::RecordWriter for CaptureLog {
    fn write_record(&self, record: &crate::LogRecord) {
        self.0.lock().unwrap().extend_from_slice(record.as_bytes());
    }
}

#[test]
fn conflict_status_retains_exact_path_errno_and_operation_without_a_recipient() {
    use std::os::unix::ffi::OsStrExt as _;
    let path = Path::new(std::ffi::OsStr::from_bytes(
        b"synthetic-conflict/quoted\"\n\x1b\xff",
    ));
    let operation = CorrelationId::draw(&mut Fixed).unwrap();
    let status = LocalConflictStatus::new(path, operation).unwrap();
    assert_eq!(status.path(), path);
    assert_eq!(status.errno(), libc::ESTALE, "local conflict errno changed");
    let report = LocalReport::conflict(status.clone());
    report.emit();
    let local = text(&report);
    assert_eq!(local.lines().count(), 1);
    assert!(local.contains("synthetic-conflict/quoted\\\"\\x0a\\x1b\\xff"));
    assert!(local.contains(&format!("ESTALE op={operation}")));
    assert_eq!(format!("{status:?}"), "<local-conflict>");
    assert!(
        LocalConflictStatus::new(Path::new(&"x".repeat(4097)), operation).is_err(),
        "oversize status must refuse before copy"
    );
    assert!(LocalConflictStatus::new(Path::new(&"x".repeat(4096)), operation).is_ok());
    let logs = CaptureLog::default();
    let subscriber = crate::subscriber(
        crate::LogFormat::Json,
        tracing_subscriber::EnvFilter::new("trace"),
        logs.clone(),
    );
    tracing::subscriber::with_default(subscriber, || status.emit_telemetry());
    let rendered = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(rendered.contains("op.failed") && rendered.contains("op.conflict"));
    assert!(rendered.contains(&operation.to_string()) && rendered.contains("<file>"));
    assert!(!rendered.contains("synthetic-conflict"));
    let (projected_logs, bundles) = status.redacted_projections();
    for record in projected_logs {
        let text = std::str::from_utf8(record.as_bytes()).unwrap();
        assert!(text.contains(&operation.to_string()));
        assert!(!text.contains("synthetic-conflict"));
    }
    for record in &bundles {
        let text = std::str::from_utf8(record.as_bytes()).unwrap();
        assert!(text.contains(&operation.to_string()));
        assert!(!text.contains("synthetic-conflict"));
    }
    let bundle = &bundles[1];
    assert!(
        std::str::from_utf8(bundle.as_bytes())
            .unwrap()
            .contains("<file>")
    );
    assert!(
        !std::str::from_utf8(bundle.as_bytes())
            .unwrap()
            .contains("synthetic-conflict")
    );
}

/// The same figures are admitted once and new ones wait for the pause; without
/// a clock every change is admitted.
#[test]
fn a_refusal_warning_is_admitted_once_and_new_figures_once_a_minute() {
    let start = crate::SyncRuntime::now(&crate::TokioSyncRuntime);
    let at = |seconds| Some(start + std::time::Duration::from_secs(seconds));
    let figures = |minimum| RefusalFigures {
        names: Some(5),
        minimum: Some(minimum),
        cap: 90,
    };
    let mut live = RefusalWarningLimit::default();
    // Figures that grow by one each second, for 3 minutes.
    let admitted: Vec<u64> = (0..180)
        .filter(|&second| live.admit(figures(100 + second), at(second)))
        .collect();
    assert_eq!(admitted, [0, 60, 120]);
    let mut same = RefusalWarningLimit::default();
    let admitted: Vec<u64> = (0..180)
        .filter(|&second| same.admit(figures(100), at(second)))
        .collect();
    assert_eq!(admitted, [0]);
    let mut clockless = RefusalWarningLimit::default();
    assert_eq!(
        [100, 100, 101].map(|minimum| clockless.admit(figures(minimum), None)),
        [true, false, true]
    );
}

#[test]
fn a_path_limit_report_escapes_the_path_and_cuts_it_to_whole_folders() {
    use crate::JournalPathLimit;
    use granary_core::manifest::Name;

    let name = |bytes: Vec<u8>| Name::new(bytes).unwrap();
    let volume = volume();
    let volume_name = volume.as_str();
    let report = |names: &[Name], limit, action| {
        text(&LocalReport::path_limit(&volume, names, limit, action))
    };
    for (retry, command) in [
        (CapRetry::Mount, "gran mount"),
        (CapRetry::Recover, "gran recover"),
    ] {
        assert_eq!(
            report(
                &crate::overlay_test_support::path_names(b"d/new\nline"),
                JournalPathLimit::ParentFolders(129),
                PathLimitAction::Retry(retry),
            ),
            format!(
                "{command}: warning: path bounds: 129 parent folders, limit 128: volume={volume_name} path=\"d/new\\x0aline\". Use another store to publish a version that fits the journal limits, then run {command} again.\n"
            )
        );
    }
    // 4080 name bytes plus 16 separators fit the display, including the last name.
    let mut names = vec![name(vec![b'n'; 255]); 15];
    names.push(name(vec![b'n'; 254]));
    let kept = format!(
        "{}/{}",
        vec!["n".repeat(255); 15].join("/"),
        "n".repeat(254)
    );
    names.push(name(b"x".to_vec()));
    let limit = JournalPathLimit::ParentFolders(129);
    let action = PathLimitAction::Adopt;
    let advice = "Use another store to publish a version that fits the journal limits, so the mount can adopt it on a later view check.";
    let line = format!(
        "gran mount: warning: path bounds: 129 parent folders, limit 128: volume={volume_name} path="
    );
    assert_eq!(
        report(&names, limit, action),
        format!("{line}\"{kept}/x\". {advice}\n")
    );
    *names.last_mut().unwrap() = name(b"xx".to_vec());
    assert_eq!(
        report(&names, limit, action),
        format!("{line}\"{kept}\" (the first folders of a longer path). {advice}\n")
    );

    let mut names = vec![name(vec![b'n'; 255]); 16];
    names.extend([name(vec![b'n'; 17]), name(b"leaf".to_vec())]);
    let kept = vec!["n".repeat(255); 16].join("/");
    assert_eq!(
        report(&names, JournalPathLimit::ParentNameBytes(4097), action),
        format!(
            "gran mount: warning: path bounds: 4097 bytes of parent folder names, limit 4096: volume={volume_name} path=\"{kept}\" (the first folders of a longer path). {advice}\n"
        )
    );
}

/// Workspace advice distinguishes the default from the CLI maximum.
#[test]
fn view_attempt_workspace_warning_uses_the_configured_limit() {
    let cause = crate::sync::refused("SyncWorkspaceExhausted");
    let (seq, served) = (42, 41);
    for (mib, restart, remedy) in [
        (
            1024,
            "A larger value, up to 16384, may help after a restart, if the version can also be read at startup.",
            "If memory is uncertain, publish a version with fewer files and folders, or split the volume.",
        ),
        (
            16384,
            "This is the largest value of this option, so a restart does not help.",
            "Publish a version with fewer files and folders, or split the volume.",
        ),
        (
            16385,
            "The option accepts at most 16384, so a restart does not help.",
            "Publish a version with fewer files and folders, or split the volume.",
        ),
    ] {
        let report = LocalReport::view_attempt(
            volume(),
            seq,
            served,
            mib * 1_048_576,
            crate::ViewMode::Strict,
            ViewAttemptWarning::head_refused(seq, &cause),
        );
        assert_eq!(
            text(&report),
            format!(
                "gran mount: warning: volume \"synthetic-volume\": version 42 is not taken over because its files and folders need more memory than --construction-workspace-mib {mib} allows. This mount stays on version 41. It does not try version 42 again, but takes a newer one if it can. {restart} At startup the same limit covers only one copy of the expanded files and folders. Opening and checking the metadata can need much more memory. {remedy}\n"
            )
        );
    }
}

/// The refusal reason selects only its own remedy, even in strict mode.
#[test]
fn view_attempt_refusal_warning_uses_safe_reasons() {
    for (code, reason, remedy) in [
        (
            "ViewUnservable",
            "the mount cannot serve one of its entry types or symbolic link targets",
            " Have its publisher publish a corrected newer version.",
        ),
        (
            "ViewTimeUnrepresentable",
            "its timestamp is outside the range the mount can use",
            " Have its publisher publish a corrected newer version.",
        ),
        (
            "ViewHeadRefused",
            "it is below a version already recorded in the local cache",
            " Check that the authority is reporting the current version.",
        ),
        ("unknown cause", "the mount cannot serve its view", ""),
    ] {
        let report = LocalReport::view_attempt(
            volume(),
            42,
            41,
            0,
            crate::ViewMode::Strict,
            ViewAttemptWarning::head_refused(42, &crate::sync::refused(code)),
        );
        assert_eq!(
            text(&report),
            format!(
                "gran mount: warning: volume \"synthetic-volume\": version 42 is not taken over because {reason}. This mount stays on version 41. It does not try version 42 again, but takes a newer one if it can.{remedy}\n"
            )
        );
    }
}

/// Each failed-load reason has closed wording, with an extra sentence in strict mode.
#[test]
fn view_attempt_failed_load_warning_omits_raw_errors_and_ids() {
    use crate::sync::refused;
    use crate::{CoordinationError, OverlayError, PublishError, RecoveryError, ViewMode};
    use granary_core::rootstore::RootStoreError;

    for (error, reason) in [
        (
            refused("ViewRootUnpublished"),
            "its version record was missing",
        ),
        (
            refused("ViewRootUnavailable"),
            "its version record could not be read",
        ),
        (
            refused("SyncCommitReadback"),
            "its version record could not be read",
        ),
        (
            refused("SyncCommitSignature"),
            "its version record did not verify",
        ),
        (
            CoordinationError::Overlay(OverlayError::ContentUnavailable),
            "its metadata could not be read",
        ),
        (
            CoordinationError::Recovery(RecoveryError::Preparation(PublishError::Remote(
                RootStoreError::Backend(format!("failed object {}", GrainId::of(b"private"))),
            ))),
            "its metadata could not be read",
        ),
        (
            refused("SyncDeadline"),
            "the load reached its 30-second deadline",
        ),
        (
            refused("SyncLocalTransactionLost"),
            "the mount could not finish loading its view",
        ),
        (
            refused("SyncInjectedFault"),
            "the mount could not finish loading its view",
        ),
    ] {
        for (mode, strict) in [
            (ViewMode::Default, ""),
            (
                ViewMode::Strict,
                " With --view strict, opening files can fail with ETIMEDOUT while the mount cannot confirm its view.",
            ),
        ] {
            let report = LocalReport::view_attempt(
                volume(),
                42,
                41,
                0,
                mode,
                ViewAttemptWarning::load_failed(&error).unwrap(),
            );
            assert_eq!(
                text(&report),
                format!(
                    "gran mount: warning: volume \"synthetic-volume\": could not load version 42 while serving version 41 because {reason}. The mount can try again at a later check.{strict}\n"
                )
            );
        }
    }
}
