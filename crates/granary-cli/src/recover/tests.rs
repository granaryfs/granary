// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![expect(
    clippy::disallowed_methods,
    reason = "the guide fixture uses bare fs calls only inside its owned scratch directory"
)]

use super::*;
use crate::tests::{InventoryWriter, test_probe, test_probe_stderr};
use std::os::unix::fs::PermissionsExt as _;

/// Checks that the printed writer recovery uses the expected writer and pins
/// with publication's other effective options.
#[track_caller]
pub(crate) fn assert_recovery_arguments(
    words: &[OsString],
    original: &crate::PublishArgs,
    writer: [u8; 16],
    pins: &[SpkiPin],
) {
    let parsed = parse(words, &|_| None).unwrap();
    assert_eq!(parsed.store_dir, original.store_dir);
    assert_eq!(parsed.volume, original.volume);
    assert_eq!(parsed.endpoint, original.endpoint);
    assert_eq!(parsed.pins, pins);
    assert_eq!(parsed.writer, writer);
    assert_eq!(parsed.key_seed, original.key_seed);
    assert_eq!(parsed.configuration.context, original.configuration.context);
    assert_eq!(
        parsed.configuration.certificate,
        original.configuration.certificate
    );
    assert_eq!(parsed.configuration.key, original.configuration.key);
    assert_eq!(
        parsed.configuration.publishers.explicit_keys(),
        original.configuration.publishers.explicit_keys()
    );
    assert_eq!(parsed.acknowledge_takeover, None);
    assert_eq!(parsed.acknowledge_resend, None);
}

fn invoke_for_test(result: Result<RecoveryOutcome, String>) -> ExitCode {
    invoke_capturing_stdout(result).0
}

/// The exit code and what was written to the stdout handle.
fn invoke_capturing_stdout(result: Result<RecoveryOutcome, String>) -> (ExitCode, Vec<u8>) {
    let mut stdout = Vec::new();
    let code = invoke_result(
        result.map_err(RecoverRunError::Message),
        None,
        LogPaths::Redacted,
        &mut stdout,
        None,
    );
    (code, stdout)
}

#[test]
fn construction_workspace_recover_flag_has_checked_local_policy() {
    let mut cases = 0;
    for (value, expected) in [
        ("1024", 1_073_741_824),
        ("2048", 2_147_483_648),
        ("16384", 17_179_869_184),
    ] {
        let mut argv = arguments();
        argv.extend(["--construction-workspace-mib", value].map(OsString::from));
        assert_eq!(
            parse(&argv, &|_| None)
                .unwrap()
                .construction_workspace_bytes,
            expected
        );
        cases += 1;
    }
    for value in ["1023", "16385"] {
        let mut argv = arguments();
        argv.extend(["--construction-workspace-mib", value].map(OsString::from));
        assert_eq!(
            parse(&argv, &|_| None).err().as_deref(),
            Some("--construction-workspace-mib must be between 1024 and 16384 MiB")
        );
        cases += 1;
    }
    for value in ["bad", "18446744073709551616"] {
        let mut argv = arguments();
        argv.extend(["--construction-workspace-mib", value].map(OsString::from));
        assert_eq!(
            parse(&argv, &|_| None).err(),
            Some(format!(
                "--construction-workspace-mib: {value:?} is not a u32"
            ))
        );
        cases += 1;
    }
    assert_eq!(
        parse(&arguments(), &|_| None)
            .unwrap()
            .construction_workspace_bytes,
        1_073_741_824
    );
    assert_eq!(cases, 7);
}

/// Builds a local fixture scope for `fixture.invalid` with no TLS pins.
fn fixture_scope(context: &str) -> Scope {
    Scope {
        authority_base: b"https://fixture.invalid".to_vec(),
        pins: vec![],
        credential_context: context.as_bytes().to_vec(),
    }
}

#[test]
fn overlay_cap_recover_flag_is_runtime_only_and_checked() {
    let parse_cap = |value: Option<&str>| {
        let mut argv = arguments();
        if let Some(value) = value {
            argv.extend(["--overlay-cap-bytes", value].map(OsString::from));
        }
        parse(&argv, &|_| None)
    };
    let configured = parse_cap(Some("268435456")).unwrap();
    let config = overlay_config(&configured, fixture_scope("fixture"), 501);
    let later_default = parse_cap(None).unwrap();
    let minimum = parse_cap(Some("44938292")).unwrap();
    let below = parse_cap(Some("44938291")).err().unwrap();
    assert_eq!(
        (
            configured.overlay_cap_bytes,
            config.cap,
            later_default.overlay_cap_bytes,
            minimum.overlay_cap_bytes,
            below.as_str(),
        ),
        (
            268_435_456,
            268_435_456,
            134_217_728,
            44_938_292,
            "--overlay-cap-bytes must be at least 44938292 bytes",
        )
    );
}

/// Checks the terminal sentences and exit status through the recovery formatter.
#[test]
fn recovery_cli_and_event_contract_match_observed_completion() {
    let (success, stderr) = test_probe_stderr("recover::tests::recovery_outcome_output_probe");
    assert!(success, "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "JournalFinished: Journal recovery completed and the writer row was released. Start the writable mount with this store.",
            "gran recover: Recovery could not finish checking or publishing saved work, so keep the store and check the recovery log and disk-loss recovery guide (RecoveryJournalBlocked).",
            "gran recover: Saved and published changes conflict and the store keeps your saved files, so inspect the conflicting files before trying to resolve them (RecoveryConflict).",
            "gran recover: The writer selection changed, so inspect the new selection before approving recovery (IntentSelectionChanged).",
            "gran recover: Recovery could not take control of the writer and the store keeps your saved files, so retry when the server is reachable (IntentFreshInstanceRequired).",
            "gran recover: GranaryFS could not finish checking or publishing saved work and the store keeps your saved files, so check the disk-loss recovery guide before trying recovery (WritableRecoveryRequired).",
            "gran recover: The store has a landed commit that still needs local recovery but has no confirmed writer ownership, so keep the store, stop other processes using it and inspect the server's writer selection before approving takeover (RecoveryLandedUnowned).",
            "gran recover: The saved writer settings differ from this call and the store keeps your saved files, so check the endpoint, TLS pins, credential context and volume against the original settings (IntentCarrierBinding).",
            "gran recover: A saved request failed verification and the store keeps your saved files, so ask the volume administrator to check the request and publisher keys (IntentPendingSignature).",
            "gran recover: The saved request and the server's writer selection disagree and the store keeps your saved files, so ask the volume administrator to check the selection (IntentSelectionBinding).",
            "gran recover: An earlier request still needs to finish and the store keeps your saved files, so try again once the server and store are available (IntentReplayPending).",
            "gran recover: Recovery could not match a saved publication refusal to the changes it describes and the store keeps your saved files, so ask the volume administrator to inspect them (RefusalReportBoundaryBinding).",
            "gran recover: Recovery could not confirm the outcome of a saved publication and the store keeps your saved files, so try again once the server is reachable (SyncCommitUnresolved).",
            "gran recover: Recovery could not confirm the outcome of a saved publication and the store keeps your saved files, so try again once the server is reachable (RecoveryPublicationUnresolved).",
            "gran recover: Recovery could not find the record for a saved publication and the store keeps your saved files, so restore the matching record if you have it (SyncCommitNotRetained).",
            "gran recover: GranaryFS cannot safely settle the saved commit state, so keep the store and have the volume administrator inspect the journal and retained publication records (SyncCommitRecoveryRequired).",
            "gran recover: The publication identity does not match the saved commit state, so keep the store and have the volume administrator inspect the journal and retained publication records (SyncCommitIdentity).",
            "gran recover: Recovery could not find the record for a saved publication and the store keeps your saved files, so restore the matching record if you have it (RecoveryPublicationMissing).",
            "gran recover: Recovery could not validate the saved record of file changes and the store keeps your saved files, so ask the volume administrator to check them against a matching intact copy (journal fenced).",
            "gran recover: The published history no longer reaches the version the saved work was based on and the store keeps your saved files, so ask the volume administrator to check the volume's history (RecoveryStale).",
            "gran recover: GranaryFS could not read or write the saved work and the store keeps your saved files, so check that its disk is mounted, accessible and has free space before retrying.",
            "gran recover: Recovery could not verify the published history and the store keeps your saved files, so ask the volume administrator to check the history before retrying (RecoveryRemoteIntegrity: root ancestry mismatch).",
            "gran recover: IntentSelectionBinding: --acknowledge-takeover must name --writer; selected E=1 G=1 root=blake3:620164a225dd4d5306a48995727ef7ef28f0b2f6d78628fd0bdfb22722432f6f parent_seq=1",
        ],
        "{stderr}"
    );
    assert_eq!(
        invoke_for_test(Ok(RecoveryOutcome::NothingOwed)),
        ExitCode::SUCCESS
    );
    for landed_seq in [Some(2), None] {
        assert_eq!(
            invoke_for_test(Ok(RecoveryOutcome::Released { landed_seq })),
            ExitCode::SUCCESS
        );
    }
    assert!(HELP.contains("Use the original store after a crash or lost sync reply."));
}

#[test]
fn b5_default_refuses_all_paths() {
    let conflict = "intent refused: RecoveryConflict";
    let (code, stdout) = invoke_capturing_stdout(Err(conflict.to_owned()));
    assert_eq!(code, ExitCode::FAILURE);
    assert!(stdout.is_empty());
}

fn inventory_names() -> Vec<Vec<granary_core::manifest::Name>> {
    vec![
        vec![
            granary_core::manifest::Name::new(b"safe".to_vec()).unwrap(),
            granary_core::manifest::Name::new(b"<detached>%\t\r\n\x01\xff".to_vec()).unwrap(),
        ],
        vec![granary_core::manifest::Name::new(b"<detached>".to_vec()).unwrap()],
    ]
}

fn conflict_inventory() -> RecoveryConflictInventory {
    let mut names = inventory_names().into_iter();
    RecoveryConflictInventory::new(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        vec![
            granary_client::RecoveryConflictStage::new(names.next(), 1, 3),
            granary_client::RecoveryConflictStage::new(names.next(), 2, 17),
            granary_client::RecoveryConflictStage::new(None, 3, 29),
        ],
    )
}

#[test]
fn b5_inventory_encoding_is_complete_lossless_and_redacted_by_default() {
    let inventory = conflict_inventory();
    let full = inventory.stdout_bytes(LogPaths::Full).unwrap();
    let redacted = inventory.stdout_bytes(LogPaths::Redacted).unwrap();
    assert_eq!(
        String::from_utf8(full).unwrap(),
        concat!(
            "B5-scope\t0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "B5-stage\tsafe/%3Cdetached%3E%25%09%0D%0A%01%FF\t0000000000000001\t3\n",
            "B5-stage\t%3Cdetached%3E\t0000000000000002\t17\n",
            "B5-stage\t<detached>\t0000000000000003\t29\n",
            "B5-stages\t3\n"
        )
    );
    assert_eq!(
        String::from_utf8(redacted).unwrap(),
        concat!(
            "B5-scope\t0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "B5-stage\t<file>\t0000000000000001\t3\n",
            "B5-stage\t<file>\t0000000000000002\t17\n",
            "B5-stage\t<detached>\t0000000000000003\t29\n",
            "B5-stages\t3\n"
        )
    );
}

/// A cut file has its own row, outside the count of the files to copy.
#[test]
fn b5_inventory_names_a_cut_file_and_counts_it_apart() {
    let mut names = inventory_names().into_iter();
    let inventory = RecoveryConflictInventory::new(
        "ab".repeat(32),
        vec![
            granary_client::RecoveryConflictStage::cut(
                names.next(),
                1,
                6,
                9,
                cut_root(),
                Some([9; 32]),
            ),
            granary_client::RecoveryConflictStage::new(names.next(), 2, 17),
            granary_client::RecoveryConflictStage::cut(None, 3, 0, 9, cut_root(), Some([9; 32])),
        ],
    );
    for (paths, first, second) in [
        (
            LogPaths::Full,
            "safe/%3Cdetached%3E%25%09%0D%0A%01%FF",
            "%3Cdetached%3E",
        ),
        (LogPaths::Redacted, "<file>", "<file>"),
    ] {
        assert_eq!(
            String::from_utf8(inventory.stdout_bytes(paths).unwrap()).unwrap(),
            format!(
                "B5-scope\t{}\nB5-cut\t{first}\t0000000000000001\t6\t9\n\
                 B5-stage\t{second}\t0000000000000002\t17\n\
                 B5-cut\t<detached>\t0000000000000003\t0\t9\nB5-cuts\t2\nB5-stages\t1\n",
                "ab".repeat(32)
            )
        );
    }
}

#[test]
fn b5_conflict_error_writes_the_exact_inventory_with_the_selected_path_policy() {
    let expected = [
        (
            LogPaths::Redacted,
            concat!(
                "B5-scope\t0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                "B5-stage\t<file>\t0000000000000001\t3\n",
                "B5-stage\t<file>\t0000000000000002\t17\n",
                "B5-stage\t<detached>\t0000000000000003\t29\n",
                "B5-stages\t3\n"
            ),
        ),
        (
            LogPaths::Full,
            concat!(
                "B5-scope\t0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                "B5-stage\tsafe/%3Cdetached%3E%25%09%0D%0A%01%FF\t0000000000000001\t3\n",
                "B5-stage\t%3Cdetached%3E\t0000000000000002\t17\n",
                "B5-stage\t<detached>\t0000000000000003\t29\n",
                "B5-stages\t3\n"
            ),
        ),
    ];
    for (paths, expected) in expected {
        let mut stdout = Vec::new();
        let error = RecoverRunError::Command(RecoveryCommandError::Conflict {
            inventory: Some(conflict_inventory()),
        });
        assert_eq!(
            invoke_result(Err(error), None, paths, &mut stdout, None),
            ExitCode::FAILURE
        );
        assert_eq!(stdout, expected.as_bytes(), "paths={paths:?}");
    }

    for error in [
        RecoverRunError::Command(RecoveryCommandError::Conflict { inventory: None }),
        RecoverRunError::Message("intent refused: RecoveryConflict".to_owned()),
    ] {
        let mut stdout = Vec::new();
        assert_eq!(
            invoke_result(Err(error), None, LogPaths::Full, &mut stdout, None),
            ExitCode::FAILURE
        );
        assert!(stdout.is_empty());
    }
}

/// A cause with control characters cannot add a line or drive the terminal.
#[test]
fn refusal_line_escapes_control_characters() {
    assert_eq!(
        refusal_line("open /s\n\u{1b}[2J: refused"),
        r"gran recover: open /s\n\u{1b}[2J: refused"
    );
}

#[test]
fn b5_conflict_reports_incomplete_inventory_output() {
    let (success, stderr) = test_probe_stderr("recover::tests::b5_inventory_output_probe");
    assert!(success, "{stderr}");
    let lines: Vec<_> = stderr.lines().collect();
    assert!(
        lines.contains(&concat!(
            "gran recover: RecoveryConflictInventoryOutput: B5 inventory output failed. ",
            "Treat the capture as incomplete and preserve the store."
        )),
        "{stderr}"
    );
    assert!(
        lines.contains(&"gran recover: Saved and published changes conflict and the store keeps your saved files, so inspect the conflicting files before trying to resolve them (RecoveryConflict)."),
        "{stderr}"
    );
}

/// The inventory alone goes to standard output, the line for a cut file to
/// standard error, both under the path policy of the run.
#[test]
fn b5_cut_conflict_separates_the_inventory_from_the_command() {
    for (probe, wanted) in [
        (
            "recover::tests::b5_cut_full_probe",
            "run: gran cat 'v' 'notes'",
        ),
        (
            "recover::tests::b5_cut_redacted_probe",
            "run: gran --log-paths 'full' recover",
        ),
    ] {
        let (success, stderr) = test_probe_stderr(probe);
        assert!(success, "{stderr}");
        let cut: Vec<_> = stderr
            .lines()
            .filter(|line| line.starts_with("gran recover: ") && line.contains("run: gran "))
            .collect();
        assert!(
            matches!(&cut[..], [line] if line.contains(wanted)),
            "{stderr}"
        );
        assert_eq!(
            stderr.contains("notes"),
            probe.ends_with("full_probe"),
            "{stderr}"
        );
    }
}

#[test]
fn b5_cut_full_probe() {
    b5_cut_probe(LogPaths::Full);
}

#[test]
fn b5_cut_redacted_probe() {
    b5_cut_probe(LogPaths::Redacted);
}

/// Reports one cut-file conflict under `paths` and asserts failure and exact inventory stdout.
fn b5_cut_probe(paths: LogPaths) {
    let inventory = || {
        let name = granary_core::manifest::Name::new(b"notes".to_vec()).unwrap();
        RecoveryConflictInventory::new(
            "ab".repeat(32),
            vec![granary_client::RecoveryConflictStage::cut(
                Some(vec![name]),
                1,
                6,
                9,
                cut_root(),
                Some([9; 32]),
            )],
        )
    };
    let args = parse(&arguments(), &|_| None).unwrap();
    let mut stdout = Vec::new();
    let code = invoke_result(
        Err(RecoverRunError::Command(RecoveryCommandError::Conflict {
            inventory: Some(inventory()),
        })),
        None,
        paths,
        &mut stdout,
        Some(&args),
    );
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(stdout, inventory().stdout_bytes(paths).unwrap());
}

#[test]
fn b5_inventory_output_probe() {
    let prefix = b"B5-scope\t";
    let mut stdout = InventoryWriter {
        maximum: prefix.len(),
        fail_after: Some(prefix.len()),
        ..InventoryWriter::default()
    };
    let error = RecoverRunError::Command(RecoveryCommandError::Conflict {
        inventory: Some(conflict_inventory()),
    });
    assert_eq!(
        invoke_result(Err(error), None, LogPaths::Redacted, &mut stdout, None),
        ExitCode::FAILURE
    );
    assert_eq!(stdout.bytes, prefix);
    assert_eq!((stdout.writes, stdout.flushes), (2, 0));
}

#[test]
fn b5_inventory_writer_completes_short_writes_and_stops_on_errors() {
    let report = b"B5-scope\tabc\nB5-stages\t0\n";
    let mut short = InventoryWriter {
        maximum: 2,
        ..InventoryWriter::default()
    };
    assert!(write_inventory_buffer(&mut short, report).is_ok());
    assert_eq!(short.bytes, report);
    assert!(short.writes > 1);
    assert_eq!(short.flushes, 1);

    let mut write_error = InventoryWriter {
        maximum: 2,
        fail_after: Some(4),
        ..InventoryWriter::default()
    };
    assert!(write_inventory_buffer(&mut write_error, report).is_err());
    assert_eq!(
        (
            write_error.bytes.len(),
            write_error.writes,
            write_error.flushes
        ),
        (4, 3, 0)
    );

    let mut flush_error = InventoryWriter {
        maximum: report.len(),
        fail_flush: true,
        ..InventoryWriter::default()
    };
    assert!(write_inventory_buffer(&mut flush_error, report).is_err());
    assert_eq!(
        (flush_error.bytes, flush_error.writes, flush_error.flushes),
        (report.to_vec(), 1, 1)
    );
}

fn guide_extraction_block() -> String {
    let guide = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/operating-disk-loss-recovery.md"),
    )
    .unwrap();
    let after = guide
        .split_once("Choose an absent `$RECOVERY_DIR`, then run this complete fenced block:")
        .unwrap()
        .1;
    after
        .split_once("```sh\n")
        .unwrap()
        .1
        .lines()
        .take_while(|line| line.trim() != "```")
        .map(|line| line.strip_prefix("   ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn guide_capture_block() -> String {
    let guide = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/operating-disk-loss-recovery.md"),
    )
    .unwrap();
    guide
        .split_once("confirm exit 1 plus `RecoveryConflict` on stderr:")
        .unwrap()
        .1
        .split_once("```sh\n")
        .unwrap()
        .1
        .lines()
        .take_while(|line| line.trim() != "```")
        .map(|line| line.strip_prefix("   ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn run_guide_block(
    block: &str,
    root: &std::path::Path,
    list: &[u8],
    label: &str,
) -> std::process::Output {
    let list_path = root.join(format!("{label}.tsv"));
    std::fs::write(&list_path, list).unwrap();
    std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(block)
        .env("OLD_STORE", root.join("old"))
        .env("VOLUME", "volume")
        .env("STAGE_LIST", list_path)
        .env("RECOVERY_DIR", root.join(format!("recovered-{label}")))
        .output()
        .unwrap()
}

fn assert_guide_capture_is_private(root: &std::path::Path) {
    let captured = root.join("captured.tsv");
    let capture_script = format!(
        "gran() {{ printf 'inventory'; return 1; }}\n{}",
        guide_capture_block()
    );
    let capture = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(capture_script)
        .env("OLD_STORE", root.join("old"))
        .env("VOLUME", "volume")
        .env("STAGE_LIST", &captured)
        .output()
        .unwrap();
    assert!(!capture.status.success());
    assert_eq!(
        std::fs::metadata(captured).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

fn assert_recovered_payloads_are_private(root: &std::path::Path, payloads: &[(u64, &[u8])]) {
    for (id, payload) in payloads {
        let output = root.join(format!("recovered-valid/{id:016x}"));
        assert_eq!(std::fs::read(&output).unwrap(), *payload);
        assert_eq!(
            std::fs::metadata(output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        std::fs::metadata(root.join("recovered-valid"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

/// Writes the staging files of a preserved store, each behind its header.
fn write_staged_payloads(root: &std::path::Path, scope: &str, payloads: &[(u64, &[u8])]) {
    let staging = root.join("old/overlay").join(scope).join("volume/staging");
    std::fs::create_dir_all(&staging).unwrap();
    for (id, payload) in payloads {
        let mut staged = vec![0; 160];
        staged.extend_from_slice(payload);
        std::fs::write(staging.join(format!("{id:016x}")), staged).unwrap();
    }
}

#[test]
fn b5_guide_fence_extracts_every_stage_and_rejects_incomplete_reports() {
    let scratch = crate::tests::ScratchDir::new();
    let scope = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let payloads = [
        (1_u64, b"one".as_slice()),
        (2, b"second payload"),
        (3, b"third payload is distinct"),
    ];
    write_staged_payloads(&scratch.0, scope, &payloads);
    let mut names = inventory_names().into_iter();
    let valid = RecoveryConflictInventory::new(
        scope.to_owned(),
        vec![
            granary_client::RecoveryConflictStage::new(names.next(), 1, 3),
            granary_client::RecoveryConflictStage::new(names.next(), 2, 14),
            granary_client::RecoveryConflictStage::new(None, 3, 25),
        ],
    )
    .stdout_bytes(LogPaths::Full)
    .unwrap();
    let block = guide_extraction_block();
    assert_guide_capture_is_private(&scratch.0);
    let success = run_guide_block(&block, &scratch.0, &valid, "valid");
    assert!(success.status.success(), "{:?}", success.stderr);
    assert_recovered_payloads_are_private(&scratch.0, &payloads);

    let text = String::from_utf8(valid.clone()).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    let mutations = [
        ("cut", format!("{}\n", lines[0])),
        (
            "drop-row",
            format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], lines[4]),
        ),
        (
            "omit-trailer",
            format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], lines[3]),
        ),
        (
            "early-trailer",
            format!("{}\n{}\n{}\n", lines[0], lines[4], lines[1]),
        ),
        ("duplicate-trailer", format!("{text}{}\n", lines[4])),
        ("wrong-count", text.replace("B5-stages\t3", "B5-stages\t2")),
        (
            "wrong-id",
            text.replace("0000000000000002", "0000000000000004"),
        ),
        (
            "wrong-size",
            text.replace("0000000000000002\t14", "0000000000000002\t13"),
        ),
        ("scope-shape", text.replacen('0', "G", 1)),
        (
            "id-shape",
            text.replace("0000000000000002", "000000000000000G"),
        ),
        (
            "size-shape",
            text.replace("0000000000000002\t14", "0000000000000002\t+14"),
        ),
        ("count-shape", text.replace("B5-stages\t3", "B5-stages\t+3")),
    ];
    for (label, mutation) in mutations {
        let result = run_guide_block(&block, &scratch.0, mutation.as_bytes(), label);
        assert!(!result.status.success(), "mutation {label} passed");
    }
    let without_newline = valid.strip_suffix(b"\n").unwrap();
    assert!(
        !run_guide_block(&block, &scratch.0, without_newline, "no-newline")
            .status
            .success()
    );
    // The list ends early only after the first file is copied.
    let cut_while_copying = format!("dd() {{ command dd \"$@\" && : >\"$STAGE_LIST\"; }}\n{block}");
    let result = run_guide_block(&cut_while_copying, &scratch.0, &valid, "cut-while-copying");
    assert_eq!(result.status.code(), Some(1), "{:?}", result.stderr);
    let copied: Vec<_> = std::fs::read_dir(scratch.0.join("recovered-cut-while-copying"))
        .unwrap()
        .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
        .collect();
    assert_eq!(copied, [payloads[0].1]);
}

/// The guide's script checks the row of a cut file and copies nothing for it.
#[test]
#[expect(clippy::too_many_lines, reason = "one table of reject vectors")]
fn b5_guide_fence_skips_a_cut_file_and_checks_its_count() {
    let scratch = crate::tests::ScratchDir::new();
    let scope = "ab".repeat(32);
    write_staged_payloads(&scratch.0, &scope, &[(1, b"mix"), (2, b"whole")]);
    let mut names = inventory_names().into_iter();
    let valid = RecoveryConflictInventory::new(
        scope,
        vec![
            granary_client::RecoveryConflictStage::cut(
                names.next(),
                1,
                6,
                9,
                cut_root(),
                Some([9; 32]),
            ),
            granary_client::RecoveryConflictStage::new(names.next(), 2, 5),
        ],
    )
    .stdout_bytes(LogPaths::Full)
    .unwrap();
    let text = String::from_utf8(valid).unwrap();
    let block = guide_extraction_block();
    let success = run_guide_block(&block, &scratch.0, text.as_bytes(), "valid");
    assert!(success.status.success(), "{:?}", success.stderr);
    assert_recovered_payloads_are_private(&scratch.0, &[(2, b"whole")]);
    let copied = std::fs::read_dir(scratch.0.join("recovered-valid")).unwrap();
    assert_eq!(copied.count(), 1);

    let lines: Vec<_> = text.lines().collect();
    let [scope_row, cut, stage, cuts, stages] = lines[..] else {
        panic!("premise: {text}");
    };
    let same_id = stage.replace("0000000000000002\t5", "0000000000000001\t3");
    for (label, rows) in [
        (
            "cut-then-stage-same-id",
            vec![scope_row, cut, &same_id, cuts, stages],
        ),
        (
            "stage-then-cut-same-id",
            vec![scope_row, &same_id, cut, cuts, stages],
        ),
        ("no-cut-count", vec![scope_row, cut, stage, stages]),
        ("no-cut-row", vec![scope_row, stage, cuts, stages]),
        ("cut-after-count", vec![scope_row, stage, cuts, cut, stages]),
        (
            "two-cut-counts",
            vec![scope_row, cut, stage, cuts, cuts, stages],
        ),
        ("late-cut-count", vec![scope_row, cut, stage, stages, cuts]),
        (
            "wrong-cut-count",
            vec![scope_row, cut, cut, stage, cuts, stages],
        ),
        (
            "cut-count-shape",
            vec![scope_row, cut, stage, "B5-cuts\t+1", stages],
        ),
        (
            "cut-size-shape",
            vec![
                scope_row,
                "B5-cut\tf\t0000000000000001\t+6\t9",
                stage,
                cuts,
                stages,
            ],
        ),
        (
            "cut-id-shape",
            vec![
                scope_row,
                "B5-cut\tf\t000000000000000G\t6\t9",
                stage,
                cuts,
                stages,
            ],
        ),
        (
            "no-cut-version",
            vec![
                scope_row,
                "B5-cut\tf\t0000000000000001\t6",
                stage,
                cuts,
                stages,
            ],
        ),
        (
            "extra-cut-field",
            vec![
                scope_row,
                "B5-cut\tf\t0000000000000001\t6\t9\t9",
                stage,
                cuts,
                stages,
            ],
        ),
        (
            "no-cut-path",
            vec![
                scope_row,
                "B5-cut\t\t0000000000000001\t6\t9",
                stage,
                cuts,
                stages,
            ],
        ),
    ] {
        let report = rows.join("\n") + "\n";
        let result = run_guide_block(&block, &scratch.0, report.as_bytes(), label);
        assert!(!result.status.success(), "mutation {label} passed");
        if label.ends_with("same-id") {
            assert_eq!(
                std::fs::read_dir(scratch.0.join(format!("recovered-{label}")))
                    .unwrap()
                    .count(),
                0,
                "{label}"
            );
        }
    }
}

#[test]
/// Exercises recovery completion and named and unnamed refusals through stderr.
fn recovery_outcome_output_probe() {
    assert_eq!(
        invoke_for_test(Ok(RecoveryOutcome::JournalFinished { base_seq: 7 })),
        ExitCode::SUCCESS
    );
    for reason in [
        "RecoveryJournalBlocked",
        "RecoveryConflict",
        "IntentSelectionChanged",
        "IntentFreshInstanceRequired",
        "WritableRecoveryRequired",
        "RecoveryLandedUnowned",
        "IntentCarrierBinding",
        "IntentPendingSignature",
        "IntentSelectionBinding",
        "IntentReplayPending",
        "RefusalReportBoundaryBinding",
        "SyncCommitUnresolved",
        "RecoveryPublicationUnresolved",
        "SyncCommitNotRetained",
        "SyncCommitRecoveryRequired",
        "SyncCommitIdentity",
        "RecoveryPublicationMissing",
        "journal fenced",
        "RecoveryStale",
    ] {
        assert_eq!(
            invoke_result(
                Err(RecoverRunError::Command(
                    CoordinationError::Refused(reason).into()
                )),
                None,
                LogPaths::Redacted,
                &mut Vec::new(),
                None,
            ),
            ExitCode::FAILURE
        );
    }
    assert_eq!(
        invoke_result(
            Err(RecoverRunError::Command(
                CoordinationError::Overlay(granary_client::OverlayError::Io(
                    std::io::ErrorKind::PermissionDenied.into()
                ),)
                .into()
            )),
            None,
            LogPaths::Redacted,
            &mut Vec::new(),
            None,
        ),
        ExitCode::FAILURE
    );
    assert_eq!(
        invoke_result(
            Err(RecoverRunError::Command(
                granary_client::RecoveryError::RemoteIntegrity("root ancestry mismatch").into()
            )),
            None,
            LogPaths::Redacted,
            &mut Vec::new(),
            None,
        ),
        ExitCode::FAILURE
    );
    let args = parse(&arguments(), &|_| None).unwrap();
    assert_eq!(
        invoke_result(
            Err(RecoverRunError::Command(
                RecoveryCommandError::Acknowledgement {
                    epoch: 1,
                    generation: 1,
                    parent_seq: 1,
                    root: cut_root(),
                    no_local_state: true,
                    missing_commit_consent: None,
                }
            )),
            None,
            LogPaths::Redacted,
            &mut Vec::new(),
            Some(&args),
        ),
        ExitCode::FAILURE
    );
}

/// Refuses for a blocked journal, then for a grant this run does not hold:
/// after a call without consent, one that consented to a takeover and one that
/// consented to a resend.
#[test]
fn recovery_retry_output_probe() {
    let mut args = parse(&arguments(), &|_| None).unwrap();
    for (takeover, resend) in [
        (None, None),
        (Some(args.writer), None),
        (None, Some([5; 16])),
    ] {
        args.acknowledge_takeover = takeover;
        args.acknowledge_resend = resend;
        for error in [
            RecoverRunError::Command(RecoveryCommandError::JournalBlocked { reason: "release" }),
            RecoverRunError::Message("intent refused: IntentFreshInstanceRequired".to_owned()),
        ] {
            let text = error.to_string();
            let code = invoke_result(
                Err(error),
                None,
                LogPaths::Redacted,
                &mut Vec::new(),
                Some(&args),
            );
            assert_eq!(code, ExitCode::FAILURE, "{text}");
        }
    }
}

/// A lost-object refusal names the object and ends with this call's retry.
#[test]
fn lost_object_recovery_prints_its_retry() {
    let (success, stderr) = test_probe_stderr("recover::tests::lost_object_recovery_probe");
    assert!(success, "{stderr}");
    let id = granary_core::hash::GrainId::of(b"lost");
    let message = format!(
        "gran recover: object {id} is gone from the local store or damaged. This run published no \
         version, but may have stored some data. Restore the object before the next try"
    );
    assert_eq!(stderr.lines().next(), Some(message.as_str()));
    assert_eq!(
        stderr.lines().last(),
        Some(concat!(
            "gran recover 'store' 'v' --writer '01010101010101010101010101010101' ",
            "--endpoint 'https://authority' --pin 'sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=' ",
            "--key-seed 'seed' --credential-context 'operator'"
        ))
    );
}

/// Sends a typed lost-object reason through the standalone recovery renderer.
#[test]
fn lost_object_recovery_probe() {
    let args = parse(&arguments(), &|_| None).unwrap();
    let error = granary_client::RecoveryError::Preparation(
        granary_client::PublishError::LocalObjectChanged {
            id: granary_core::hash::GrainId::of(b"lost"),
        },
    );
    assert_eq!(
        invoke_result(
            Err(RecoverRunError::Command(error.into())),
            None,
            LogPaths::Redacted,
            &mut Vec::new(),
            Some(&args),
        ),
        ExitCode::FAILURE
    );
}

/// Exercises typed saved-evidence refusals with the actual recovery renderer.
#[test]
fn recovery_damaged_evidence_output_probe() {
    use granary_client::{OverlayError, SelectedProofError};

    let args = parse(&arguments(), &|_| None).unwrap();
    for error in [
        RecoveryCommandError::JournalBlocked {
            reason: "selected-root-damaged",
        },
        RecoveryCommandError::Coordination(CoordinationError::Overlay(
            OverlayError::ContentCorrupt,
        )),
        RecoveryCommandError::Coordination(CoordinationError::Overlay(
            OverlayError::SelectedProof(SelectedProofError::Damaged),
        )),
    ] {
        assert_eq!(
            invoke_result(
                Err(RecoverRunError::Command(error)),
                None,
                LogPaths::Redacted,
                &mut Vec::new(),
                Some(&args),
            ),
            ExitCode::FAILURE
        );
    }
}

/// Damaged evidence prints its guide reason and never appends a retry.
#[test]
fn recovery_damaged_evidence_does_not_offer_a_retry() {
    let (success, stderr) =
        test_probe_stderr("recover::tests::recovery_damaged_evidence_output_probe");
    assert!(success, "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "gran recover: Recovery could not verify the saved evidence, so keep the store and have the volume administrator inspect it (RecoveryJournalBlocked: selected-root-damaged).",
            "gran recover: Recovery could not verify the saved evidence, so keep the store and have the volume administrator inspect it (WritableRecoveryRequired).",
            "gran recover: Recovery could not verify the saved evidence, so keep the store and have the volume administrator inspect it (selected-root-damaged).",
        ]
    );
}

/// Captures the complete reference-refusal retry as written to stderr.
#[test]
fn recovery_reference_refusals_end_with_the_retry() {
    let (success, stderr) =
        test_probe_stderr("recover::tests::recovery_reference_refusal_output_probe");
    assert!(success, "{stderr}");
    let key = crate::tests::root_key_str();
    let command = format!(
        "gran recover 'publisher'\\''s store' 'v' --writer '01010101010101010101010101010101' \
         --endpoint 'https://authority' --pin 'sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=' \
         --key-seed 'seed' --credential-context 'operator' --client-cert 'client.crt' \
         --client-key 'client.key' --publisher-key '{key}'"
    );
    assert_eq!(
        stderr,
        format!(
            "gran recover: The server could not find a publication reference and the store keeps your saved files, so fix the missing reference before retrying (missing-reference for publication 02020202020202020202020202020202).\n{command}\n\
             gran recover: The server could not validate a publication reference and the store keeps your saved files, so fix the invalid reference before retrying (invalid-reference (earlier attempts unresolved)).\n{command}\n\
             gran recover: publish-work-limit against this head\n\
             gran recover: The server refused the publication because the work exceeded its limit and the store keeps your saved files, so inspect the publication work before retrying (publish-work-limit against this head (earlier attempts unresolved)).\n{command}\n\
             gran recover: The server could not validate a publication reference and the store keeps your saved files, so fix the invalid reference before retrying (invalid-reference).\n\
             If recovery asks for consent, give it again for the new call.\n\
             Supply --key-seed when running gran recover; its value cannot be included in a terminal command.\n\
             gran recover: The server could not find a publication reference and the store keeps your saved files, so run this exact resend after restoring the missing data (missing-reference for publication 04040404040404040404040404040404).\n\
             {command} --acknowledge-resend '04040404040404040404040404040404'\n\
             gran recover: The server could not find a publication reference and the store keeps your saved files, so run this exact resend after restoring the missing data (missing-reference for publication 04040404040404040404040404040404 (earlier attempts unresolved)).\n\
             {command} --acknowledge-resend '04040404040404040404040404040404'\n"
        )
    );
}

/// Emits typed publication refusals through the recovery terminal path.
#[test]
fn recovery_reference_refusal_output_probe() {
    use granary_client::SyncRefusalKind;

    let key = crate::tests::root_key_str();
    let mut words = arguments();
    words.extend(
        [
            "--client-cert",
            "client.crt",
            "--client-key",
            "client.key",
            "--publisher-key",
            &key,
        ]
        .map(OsString::from),
    );
    let mut args = parse(&words, &|_| None).unwrap();
    args.store_dir = PathBuf::from("publisher's store");
    let key_seed = args.key_seed.clone();
    for kind in [
        SyncRefusalKind::MissingReference {
            publication: [2; 16],
            uncertain: false,
        },
        SyncRefusalKind::InvalidReference { uncertain: true },
        SyncRefusalKind::PublishWorkLimit { uncertain: false },
        SyncRefusalKind::PublishWorkLimit { uncertain: true },
        SyncRefusalKind::InvalidReference { uncertain: false },
    ] {
        if matches!(kind, SyncRefusalKind::InvalidReference { uncertain: false }) {
            args.key_seed = PathBuf::from("private\nseed");
            args.acknowledge_resend = Some([3; 16]);
        }
        let error = RecoveryCommandError::Coordination(CoordinationError::SyncRefusal(kind));
        let mut stdout = Vec::new();
        assert_eq!(
            invoke_result(
                Err(RecoverRunError::Command(error)),
                None,
                LogPaths::Redacted,
                &mut stdout,
                Some(&args),
            ),
            ExitCode::FAILURE
        );
        assert!(stdout.is_empty());
    }
    args.key_seed = key_seed;
    args.acknowledge_resend = None;
    for uncertain in [false, true] {
        let mut stdout = Vec::new();
        assert_eq!(
            invoke_result(
                Err(RecoverRunError::Command(
                    RecoveryCommandError::MissingReferenceResend {
                        publication_id: [4; 16],
                        uncertain,
                    }
                )),
                None,
                LogPaths::Redacted,
                &mut stdout,
                Some(&args),
            ),
            ExitCode::FAILURE
        );
        assert!(stdout.is_empty());
    }
}

/// An unprintable input must still identify the exact resend option and publication.
#[test]
fn recovery_resend_unprintable_input_keeps_consent() {
    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.key_seed = PathBuf::from("private\nseed");
    let error = RecoveryCommandError::MissingReferenceResend {
        publication_id: [4; 16],
        uncertain: false,
    };
    let diagnostic = resend_diagnostic(&args, &error, [4; 16]);
    assert!(
        diagnostic.contains("--acknowledge-resend '04040404040404040404040404040404'"),
        "{diagnostic}"
    );
    assert!(diagnostic.contains("Supply --key-seed"), "{diagnostic}");
    assert!(!diagnostic.contains("private\nseed"));
}

/// Recovery retries keep this call's values and leave consent out.
#[test]
fn recovery_release_refusals_end_with_the_retry() {
    let (success, stderr) = test_probe_stderr("recover::tests::recovery_retry_output_probe");
    assert!(success, "{stderr}");
    let mut lines = stderr.lines();
    let args = parse(&arguments(), &|_| None).unwrap();
    for consent in [false, true, true] {
        for sentence in [
            "gran recover: Recovery could not confirm that the writer was released, so retry when the server is reachable (RecoveryJournalBlocked: release).",
            "gran recover: Recovery could not take control of the writer and the store keeps your saved files, so retry when the server is reachable (IntentFreshInstanceRequired).",
        ] {
            assert_eq!(lines.next(), Some(sentence), "{stderr}");
            if consent {
                assert_eq!(
                    lines.next(),
                    Some("If recovery asks for consent, give it again for the new call.")
                );
            }
            let retry = parse(
                &terminal::shell_command_args(lines.next().unwrap(), "recover"),
                &|_| None,
            )
            .unwrap();
            assert_eq!(
                (&retry.store_dir, &retry.volume, retry.writer),
                (&args.store_dir, &args.volume, args.writer)
            );
            assert_eq!(
                (&retry.endpoint, &retry.pins, &retry.key_seed),
                (&args.endpoint, &args.pins, &args.key_seed)
            );
            assert_eq!(
                (retry.acknowledge_takeover, retry.acknowledge_resend),
                (None, None)
            );
        }
    }
    assert_eq!(lines.next(), None, "{stderr}");
}

/// Given and suggested workspaces in MiB, and whether the store path is unsafe to print.
const WORKSPACE_RETRIES: [(&str, Option<u64>, bool); 4] = [
    ("1024", Some(2048), false),
    ("12288", Some(16384), false),
    ("16384", None, false),
    ("1024", Some(2048), true),
];

/// Emits typed workspace refusals and an unrelated error with the same suffix.
#[test]
fn recovery_workspace_output_probe() {
    for (mib, _, unsafe_path) in WORKSPACE_RETRIES {
        let mut argv = arguments();
        if unsafe_path {
            argv[0] = OsString::from("unsafe\nstore");
        }
        argv.extend(["--construction-workspace-mib", mib].map(OsString::from));
        let code = invoke_result(
            Err(RecoverRunError::Command(
                RecoveryCommandError::Coordination(CoordinationError::Refused(
                    "SyncWorkspaceExhausted",
                )),
            )),
            None,
            LogPaths::Redacted,
            &mut Vec::new(),
            Some(&parse(&argv, &|_| None).unwrap()),
        );
        assert_eq!(code, ExitCode::FAILURE, "{mib}");
    }
    let code = invoke_result(
        Err(RecoverRunError::Command(RecoveryCommandError::Publication(
            granary_client::RecoveryError::Invalid("unrelated error: SyncWorkspaceExhausted"),
        ))),
        None,
        LogPaths::Redacted,
        &mut Vec::new(),
        Some(&parse(&arguments(), &|_| None).unwrap()),
    );
    assert_eq!(code, ExitCode::FAILURE);
}

/// A recovery that needs more construction workspace says so and ends with
/// twice as much, up to the largest accepted value. It prints the retry
/// command when safe and omits retry advice at the largest value.
#[test]
fn recovery_workspace_refusal_retries_with_a_larger_workspace() {
    let (success, stderr) = test_probe_stderr("recover::tests::recovery_workspace_output_probe");
    assert!(success, "{stderr}");
    let mut lines = stderr.lines();
    for (mib, next, unsafe_path) in WORKSPACE_RETRIES {
        assert_eq!(
            lines.next(),
            Some("gran recover: intent refused: SyncWorkspaceExhausted")
        );
        let largest = if next.is_none() {
            " This is the largest value."
        } else {
            ""
        };
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "The work on this volume needs more than the {mib} MiB of \
                 --construction-workspace-mib. Unpublished work stays in the store.{largest}"
            )
        );
        if unsafe_path {
            assert_eq!(
                lines.next(),
                Some(
                    "Try 2048 MiB with --construction-workspace-mib. Supply the store path when running gran recover; its value cannot be included in a terminal command."
                )
            );
        } else if let Some(next) = next {
            let retry = terminal::shell_command_args(lines.next().unwrap(), "recover");
            assert_eq!(
                parse(&retry, &|_| None)
                    .unwrap()
                    .construction_workspace_bytes
                    / 1_048_576,
                next
            );
        }
    }
    assert_eq!(
        lines.next(),
        Some("gran recover: unrelated error: SyncWorkspaceExhausted")
    );
    assert_eq!(lines.next(), None, "{stderr}");
}

/// Work without a journal prints one completion line on stderr; a
/// genuine no-op prints none.
#[test]
fn recovery_released_prints_its_completion_line() {
    // A probe that writes nothing itself: its stdout is the test harness's
    // own, the same for every probe once the name and timing are removed.
    let control = "recover::tests::recovery_silent_probe";
    let control_stdout = test_probe(control).stdout;
    for (probe, expected) in [
        (
            "recover::tests::recovery_released_after_publication_probe",
            vec![
                "Released: A recovery publication landed at seq 2 and recovery released the writer row. Start the writable mount with this store.",
            ],
        ),
        (
            "recover::tests::recovery_released_only_probe",
            vec![
                "Released: Recovery released the writer row; no publication landed in this run. Start the writable mount with this store.",
            ],
        ),
        ("recover::tests::recovery_nothing_owed_probe", vec![]),
    ] {
        let output = test_probe(probe);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            (
                output.status.success(),
                stderr.lines().collect::<Vec<_>>(),
                harness_stdout(probe, &output.stdout)
            ),
            (true, expected, harness_stdout(control, &control_stdout)),
            "{probe}: {stderr}"
        );
    }
}

/// A probe child's stdout with its own test name and the timing removed.
fn harness_stdout(probe: &str, stdout: &[u8]) -> String {
    let stdout = String::from_utf8(stdout.to_vec())
        .unwrap()
        .replace(probe, "PROBE");
    match stdout.find("finished in ") {
        Some(at) => stdout[..at].to_owned(),
        None => stdout,
    }
}

#[test]
fn recovery_silent_probe() {}

#[test]
fn recovery_released_after_publication_probe() {
    assert_eq!(
        invoke_capturing_stdout(Ok(RecoveryOutcome::Released {
            landed_seq: Some(2)
        })),
        (ExitCode::SUCCESS, Vec::new())
    );
}

#[test]
fn recovery_released_only_probe() {
    assert_eq!(
        invoke_capturing_stdout(Ok(RecoveryOutcome::Released { landed_seq: None })),
        (ExitCode::SUCCESS, Vec::new())
    );
}

#[test]
fn recovery_nothing_owed_probe() {
    assert_eq!(
        invoke_capturing_stdout(Ok(RecoveryOutcome::NothingOwed)),
        (ExitCode::SUCCESS, Vec::new())
    );
}

/// A pending report keeps the completion line and prints a retry when it can help.
#[test]
fn recovery_pending_reports_preserve_completion_and_retry() {
    let (success, stderr) = test_probe_stderr("recover::tests::recovery_pending_reports_probe");
    assert!(success, "{stderr}");
    let args = parse(&arguments(), &|_| None).unwrap();
    let mut lines = stderr.lines();
    for (reason, sentence, can_retry) in [
        (
            "stderr write failed",
            "Recovery could not write a saved report and the store keeps your saved files, so retry with writable standard error.",
            true,
        ),
        (
            "report acknowledgement failed",
            "Recovery could not record that it delivered a saved report and the store keeps your saved files, so retry once the store can be written.",
            true,
        ),
        (
            "refused boundary still open",
            "Recovery cannot report a saved refusal while the publication still needs local cleanup and the store keeps your saved files, so ask the volume administrator to inspect them.",
            false,
        ),
        (
            "report evidence unavailable",
            "Recovery could not check the files needed for a saved report and the store keeps your saved files, so check that the original disk and its saved files are accessible before retrying.",
            true,
        ),
    ] {
        assert_eq!(
            lines.next(),
            Some("JournalFinished: Journal recovery completed and the writer row was released."),
            "{stderr}"
        );
        assert_eq!(
            lines.next(),
            Some(
                format!(
                    "gran recover: {} (WritableRefusalReportsPending: {reason}).",
                    sentence.trim_end_matches('.')
                )
                .as_str()
            ),
            "{stderr}"
        );
        if can_retry {
            let retry = parse(
                &terminal::shell_command_args(lines.next().unwrap(), "recover"),
                &|_| None,
            )
            .unwrap();
            assert_eq!(retry.store_dir, args.store_dir);
            assert_eq!(retry.writer, args.writer);
            assert_eq!(retry.acknowledge_takeover, None);
        }
    }
    assert_eq!(lines.next(), None, "{stderr}");
}

/// Emits report failures after completing the journal.
#[test]
fn recovery_pending_reports_probe() {
    let mut stdout = Vec::new();
    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.acknowledge_takeover = Some(args.writer);
    for reason in [
        "stderr write failed",
        "report acknowledgement failed",
        "refused boundary still open",
        "report evidence unavailable",
    ] {
        assert_eq!(
            invoke_result(
                Ok(RecoveryOutcome::JournalFinished { base_seq: 7 }),
                Some(reason),
                LogPaths::Redacted,
                &mut stdout,
                Some(&args),
            ),
            ExitCode::FAILURE
        );
    }
    assert!(stdout.is_empty());
}

/// Checks the next steps for an archive whose outcome is known or still uncertain.
#[test]
fn archived_landing_remedies_preserve_evidence_and_require_a_trusted_chain() {
    for (error, sentence) in [
        (
            "intent refused: RecoveryArchivedLanded",
            "An archived publication was found in the published history and the store keeps your saved files, so stop processes using the volume and follow the archived-store instructions in the disk-loss recovery guide (RecoveryArchivedLanded).",
        ),
        (
            "intent refused: RecoveryArchivedUnresolved",
            "The outcome of an archived publication is still unknown and the store keeps your saved files, so stop processes using the volume and follow the archived-store instructions in the disk-loss recovery guide (RecoveryArchivedUnresolved).",
        ),
        (
            "RecoveryRemoteIntegrity: archived non-landing contradicted",
            "The published history contradicts a saved publication outcome and the store keeps your saved files, so keep the volume read-only and ask the volume administrator to verify the history (RecoveryRemoteIntegrity: archived non-landing contradicted).",
        ),
    ] {
        assert_eq!(
            terminal::recovery_remedy(error, None)
                .map(|(sentence, _)| sentence)
                .as_deref(),
            Some(sentence),
            "{error}"
        );
    }
    assert_eq!(
        terminal::recovery_remedy("intent refused: Unknown", None).map(|(sentence, _)| sentence),
        None
    );
}

#[test]
fn archived_refusals_identify_the_publication_without_unresolved_attempts() {
    use granary_core::overlay_ownership::{RefusalReport, ReportRefusal};
    for (refusal, token) in [
        (ReportRefusal::InvalidReference, "invalid-reference"),
        (ReportRefusal::PublishWorkLimit, "publish-work-limit"),
    ] {
        let report = RefusalReport {
            publication_id: [0xab; 16],
            initial_root: [0x11; 32],
            refusal,
        };
        assert_eq!(
            archived_refusal_line(&report),
            format!(
                "gran recover: archived publication refusal {token} (publication abababababababababababababababab)\n"
            )
        );
    }
}

#[test]
fn archived_recovery_refusals_exit_one_with_their_remedy() {
    let mut cases = 0;
    for error in [
        "intent refused: RecoveryArchivedLanded",
        "RecoveryRemoteIntegrity: archived non-landing contradicted",
        "intent refused: RecoveryArchivedUnresolved",
    ] {
        assert_eq!(
            (
                invoke_for_test(Err(error.to_owned())),
                terminal::recovery_remedy(error, None)
                    .map(|(sentence, _)| sentence)
                    .is_some()
            ),
            (ExitCode::FAILURE, true),
            "{error}"
        );
        cases += 1;
    }
    assert_eq!(cases, 3);
}

#[test]
fn the_resend_remedy_distinguishes_an_attempt_from_a_probe_without_a_send() {
    let mut cases = 0;
    for name in [
        "RecoveryResendUnanswered",
        "RecoveryResendNoWrite",
        "RecoveryResendPending",
        "RecoveryResendInvalidAnswer",
    ] {
        let actual = terminal::recovery_remedy(&format!("intent refused: {name}"), None)
            .map(|(sentence, _)| sentence);
        assert_eq!(
            actual,
            Some(format!(
                "Recovery tried sending the saved publication again and its outcome is still unsettled and the store keeps your saved files, so check the publication's outcome before deciding whether to try again ({name})."
            )),
            "{name}"
        );
        cases += 1;
    }
    assert_eq!(
        terminal::recovery_remedy("intent refused: RecoveryUnresolved", None)
            .map(|(sentence, _)| sentence),
        Some(
            "The outcome of a saved publication is still unknown, so keep the store and follow the unresolved-publication instructions in the disk-loss recovery guide before approving another send (RecoveryUnresolved).".to_owned()
        ),
    );
    assert_eq!(
        terminal::recovery_remedy("intent refused: RecoveryResendCandidate", None)
            .map(|(sentence, _)| sentence),
        None
    );
    assert_eq!(cases, 4);
}

/// An unpublished commit prints its ID and ends with retry instructions.
#[test]
fn unpublished_commit_prints_the_id_and_retry_command() {
    let (success, stderr) = test_probe_stderr("recover::tests::unpublished_commit_probe");
    assert!(success, "{stderr}");
    let id = "000102030405060708090a0b0c0d0e0f";
    let refusal = format!(
        concat!(
            "gran recover: Recovery could not check the files needed for a saved report and the store keeps your saved files, so check that the original disk and its saved files are accessible before retrying (WritableRefusalReportsPending: report pending).\n",
            "gran recover: The changes from refused commit {} ",
            "are missing from the mount state, so restore the matching overlay and repeat your original command (RecoveryUnpublishedCommit).\n",
        ),
        id
    );
    let command = format!(
        concat!(
            "gran --log-paths 'redacted' recover 'publisher'\\''s store' 'v' --writer '01010101010101010101010101010101' ",
            "--endpoint 'https://authority' --pin 'sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=' ",
            "--key-seed 'seed' --credential-context 'operator' ",
            "--publisher-key '{}'",
        ),
        crate::tests::root_key_str()
    );
    let registered = "To recover only the registered version, use a new store directory and approve writer takeover. After restoring the overlay, repeat the original command.";
    let remaining = format!(
        "To publish only the changes still in the mount state, repeat the original command with --acknowledge-missing-commit {id}."
    );
    let supply = "Supply --key-seed when running gran recover; its value cannot be included in a terminal command.";
    assert_eq!(
        stderr,
        format!(
            concat!(
                "{refusal}{registered}\n{command}\n",
                "{refusal}{remaining}\n{command} --acknowledge-missing-commit '{id}'\n",
                "{refusal}{registered}\n{supply}\n",
                "{refusal}{remaining}\n{supply}\n",
                "{refusal}{other_writer}\n{supply}\n",
            ),
            refusal = refusal,
            registered = registered,
            remaining = remaining,
            other_writer = remaining.replace(
                "with ",
                "with --writer 02020202020202020202020202020202 and "
            ),
            command = command,
            supply = supply,
            id = id,
        )
    );
}

/// Child process of `unpublished_commit_prints_the_id_and_retry_command`.
#[test]
fn unpublished_commit_probe() {
    let mut argv = arguments();
    argv[0] = "publisher's store".into();
    argv.extend([
        OsString::from("--publisher-key"),
        OsString::from(crate::tests::root_key_str()),
        OsString::from("--acknowledge-takeover"),
        argv[3].clone(),
    ]);
    for (key_seed, writer_with_other_work) in [
        ("seed", None),
        ("seed", Some([1; 16])),
        ("seed\nfile", None),
        ("seed\nfile", Some([1; 16])),
        ("seed\nfile", Some([2; 16])),
    ] {
        argv[5] = key_seed.into();
        let mut parsed = parse(&argv, &|_| None).unwrap();
        (parsed.logging, _) =
            crate::logging::Flags::split(["--log-paths", "redacted"].map(OsString::from)).unwrap();
        let error = RecoveryCommandError::UnpublishedCommit {
            publication_id: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            writer_with_other_work,
            admission_refusal: None,
            takeover_consent: None,
        };
        let mut stdout = Vec::new();
        assert_eq!(
            invoke_result(
                Err(RecoverRunError::Command(error)),
                Some("report pending"),
                LogPaths::Redacted,
                &mut stdout,
                Some(&parsed),
            ),
            ExitCode::FAILURE
        );
        assert!(stdout.is_empty());
    }
}

/// A shell paste round-trips the recovery inputs, with consent left unset.
#[test]
fn recovery_command_round_trips_through_shell_and_parser() {
    let store = Path::new("--writer's store");
    let volume = VolumeName::new("software".into()).unwrap();
    let writer = [1; 16];
    let endpoint = "https://authority.example";
    let pins = [[0xab; 32], [0xcd; 32]];
    let seed = Path::new("/srv/publisher seed");
    let context = CredentialContext::new("operator").unwrap();
    let certificate = Path::new("/srv/client's cert");
    let key = Path::new("/srv/client key");
    let publisher = [0x12; 32];
    let workspace = 2_147_483_648;
    let overlay_cap = 268_435_456;
    let command = recover_command(
        &crate::logging::Flags::default(),
        Some(store),
        &volume,
        writer,
        endpoint,
        &pins,
        Some(seed),
        Some(&context),
        Some(certificate),
        Some(key),
        &[publisher],
        workspace,
        overlay_cap,
        false,
        false,
    )
    .unwrap();
    assert!(command.starts_with("gran recover "));
    let words = terminal::shell_command_args(&command, "recover");
    let args = parse(&words, &|_| None).unwrap();
    assert_eq!(args.store_dir, Path::new(".").join(store));
    assert_eq!(args.volume, volume);
    assert_eq!(args.writer, writer);
    assert_eq!(args.endpoint, endpoint);
    assert_eq!(args.pins, pins);
    assert_eq!(args.key_seed, seed);
    assert_eq!(args.configuration.context.as_ref(), Some(&context));
    assert_eq!(args.configuration.certificate.as_deref(), Some(certificate));
    assert_eq!(args.configuration.key.as_deref(), Some(key));
    assert!(args.configuration.publishers.is_explicit());
    assert!(args.configuration.publishers.build(publisher).is_ok());
    assert_eq!(args.configuration.publishers.configured_count(), 1);
    assert_eq!(args.construction_workspace_bytes, workspace);
    assert_eq!(args.overlay_cap_bytes, overlay_cap);
    assert_eq!(args.acknowledge_takeover, None);
    assert_eq!(args.acknowledge_resend, None);
}

/// Offline recovery explains both cut-operation refusals and keeps the store.
#[test]
fn cut_operation_refusals_explain_why_recovery_stopped() {
    use granary_client::{CoordinationError, OverlayError, OwedCommitBlock};

    let args = parse(&arguments(), &|_| None).unwrap();
    for (error, reason, detail) in [
        (
            OverlayError::Refused("cut operation beside unmatched mark"),
            "cut operation beside unmatched mark",
            "disagrees with the checkpoint reconstructed from the journal",
        ),
        (
            OverlayError::CutOperationAcrossOwedCommit(OwedCommitBlock::MissingStaging),
            "cut operation across owed commit",
            "its staging file is missing",
        ),
    ] {
        let error = RecoverRunError::Command(RecoveryCommandError::Coordination(
            CoordinationError::Overlay(error),
        ));
        let line = error.store_diagnostic(&args).unwrap();
        assert!(line.starts_with(&format!("gran recover: {reason}:")));
        assert!(line.contains(detail), "{line}");
        assert!(line.contains("Keep the store"), "{line}");
    }
}

/// A retry preserves explicit globals and prints only effective recovery values.
#[test]
fn full_paths_retry_uses_effective_values_and_resolved_pins() {
    for log_paths in [&["--log-paths", "redacted"][..], &["--log-paths=redacted"]] {
        let mut args = arguments();
        let pin = args.pop().unwrap();
        assert_eq!(args.pop().unwrap(), "--pin");
        assert_eq!(args[6], "--endpoint");
        args[7] = OsString::from("https://old-user:old-password@old.example");
        let publisher = format!("ed25519:{}", hex(&[9; 32]));
        let workspace_mib =
            (granary_client::SyncOptions::default().workspace_bytes / 1_048_576).to_string();
        let overlay_cap = crate::attach::DEFAULT_OVERLAY_CAP_BYTES.to_string();
        let mut command: Vec<_> = log_paths
            .iter()
            .copied()
            .chain(["--log-file=--log-paths", "--color", "never", "recover"])
            .map(OsString::from)
            .collect();
        command.extend(args.iter().cloned());
        command.extend(
            [
                "--acknowledge-takeover",
                "01".repeat(16).as_str(),
                "--acknowledge-resend",
                "02".repeat(16).as_str(),
                "--endpoint",
                "https://authority",
                "--key-seed",
                "--log-paths",
                "--publisher-key",
                &publisher,
                "--construction-workspace-mib",
                &workspace_mib,
                "--overlay-cap-bytes",
                &overlay_cap,
            ]
            .map(OsString::from),
        );
        let (flags, rest) = crate::logging::Flags::split(command).unwrap();
        let mut parsed = crate::recover::parse(&rest[1..], &|name| {
            assert_eq!(name, granary_net::config::ENV_TLS_PINS);
            Some(pin.to_str().unwrap().to_owned())
        })
        .unwrap();
        parsed.logging = flags;
        let retry = full_paths_retry_command(&parsed).unwrap();
        assert!(!retry.contains("old-user") && !retry.contains("old-password"));
        assert_eq!(
            retry.split_once(" recover ").unwrap().0,
            "gran --color 'never' --log-file='--log-paths' --log-paths 'full'"
        );
        let rest = terminal::shell_command_args(&retry, "recover");
        for flag in ["--endpoint", "--key-seed", "--pin"] {
            assert_eq!(rest.iter().filter(|word| *word == flag).count(), 1);
        }
        let parsed = crate::recover::parse(&rest, &|_| None).unwrap();
        assert_eq!(parsed.endpoint, "https://authority");
        assert_eq!(parsed.pins, [[0xab; 32]]);
        assert_eq!(parsed.key_seed, std::path::Path::new("--log-paths"));
        assert!(parsed.explicit_workspace_default && parsed.explicit_overlay_cap_default);
        assert_eq!(parsed.configuration.publishers.explicit_keys(), &[[9; 32]]);
        assert_eq!(
            (parsed.acknowledge_takeover, parsed.acknowledge_resend),
            (None, None)
        );
    }
}

/// The verified root in the synthetic cut inventories.
pub(super) fn cut_root() -> granary_core::hash::GrainId {
    granary_core::hash::GrainId::of(b"landed root")
}

/// A complete recovery invocation with default settings and no consent.
fn arguments() -> Vec<OsString> {
    [
        "store",
        "v",
        "--writer",
        "01010101010101010101010101010101",
        "--key-seed",
        "seed",
        "--endpoint",
        "https://authority",
        "--credential-context",
        "operator",
        "--pin",
        "sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=",
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

/// Recovery path refusals give a complete retry without carrying over consent.
#[test]
fn recovery_path_limit_ends_with_a_consent_free_retry() {
    use granary_client::{
        CoordinationError, JournalPathLimit, OverlayError, PublicationStoreError,
        PublicationStoreErrorKind, RecoveryError,
    };

    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.store_dir = PathBuf::from("/srv/writer's store");
    args.acknowledge_resend = Some([2; 16]);
    let limit = || OverlayError::PathLimit(JournalPathLimit::ParentNameBytes(4097));
    let journal = || PublicationStoreError {
        path: "journal".into(),
        kind: PublicationStoreErrorKind::PathLimit,
        reason: limit().to_string(),
    };
    for error in [
        RecoveryCommandError::Coordination(CoordinationError::Recovery(RecoveryError::Journal(
            journal(),
        ))),
        RecoveryCommandError::Publication(RecoveryError::Journal(journal())),
        RecoveryCommandError::Coordination(CoordinationError::Overlay(limit())),
    ] {
        let expected = format!(
            "gran recover: {error}. The store keeps any saved local changes, so use another store to publish a version that fits the journal limits, then run:\n"
        );
        let diagnostic = RecoverRunError::Command(error)
            .store_diagnostic(&args)
            .unwrap();
        assert!(diagnostic.starts_with(&expected));
        let words = crate::terminal::shell_command_args(&diagnostic, "recover");
        let retry = parse(&words, &|_| None).unwrap();
        assert_eq!(retry.store_dir, args.store_dir);
        assert_eq!(retry.volume, args.volume);
        assert_eq!(retry.writer, args.writer);
        assert_eq!(retry.acknowledge_takeover, None);
        assert_eq!(retry.acknowledge_resend, None);
    }
}

#[test]
fn recovery_flags_keep_consent_explicit_and_share_credential_validation() {
    let args = arguments();
    let parsed = parse(&args, &|_| None).unwrap();
    assert_eq!(
        (
            parsed.writer,
            parsed.acknowledge_takeover,
            parsed.pins.len()
        ),
        ([1; 16], None, 1)
    );
    let mut acknowledged = args.clone();
    acknowledged
        .extend(["--acknowledge-takeover", "02020202020202020202020202020202"].map(OsString::from));
    assert_eq!(
        parse(&acknowledged, &|_| None)
            .unwrap()
            .acknowledge_takeover,
        Some([2; 16])
    );
    for (flags, refusal) in [
        (
            vec!["--writer", "bad"],
            "--writer must contain exactly 32 lowercase hexadecimal digits",
        ),
        (
            vec!["--client-cert", "certificate"],
            "--client-cert and --client-key must be supplied together",
        ),
        (
            vec!["--pin", ""],
            "--pin: names no pins. Give at least one sha256/... pin. `gran recover` requires a pinned GranaryFS server",
        ),
        (vec!["--direct-s3"], "unknown recover option"),
        (
            vec!["--recover", "01010101010101010101010101010101"],
            "unknown recover option",
        ),
    ] {
        let mut malformed = args.clone();
        malformed.extend(flags.into_iter().map(OsString::from));
        let error = parse(&malformed, &|_| None).err().unwrap();
        assert!(
            error.starts_with(refusal),
            "expected {refusal:?}, got {error:?}"
        );
    }
}

#[test]
fn resend_consent_names_a_publication_and_rejects_malformed_ids() {
    let mut cases = 0;
    for (id, expected) in [
        ("02020202020202020202020202020202", Some([2; 16])),
        ("bad", None),
        ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", None),
    ] {
        let mut args = arguments();
        args.extend(["--acknowledge-resend", id].map(OsString::from));
        let result = parse(&args, &|_| None).map(|args| args.acknowledge_resend);
        assert_eq!(
            result,
            expected.map_or_else(
                || Err(
                    "--acknowledge-resend must contain exactly 32 lowercase hexadecimal digits"
                        .to_owned()
                ),
                |id| Ok(Some(id))
            )
        );
        cases += 1;
    }
    assert_eq!(
        (
            parse(&arguments(), &|_| None).unwrap().acknowledge_resend,
            cases
        ),
        (None, 3)
    );
}

#[test]
fn recovery_pin_environment_is_a_fallback_and_missing_fields_refuse() {
    let args = arguments();
    assert!(parse(&args, &|_| Some("bad ambient pin".into())).is_ok());
    let without_pin = &args[..args.len() - 2];
    let pin = "sha256/q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";
    assert_eq!(
        parse(without_pin, &|_| Some(pin.into()))
            .unwrap()
            .pins
            .len(),
        1
    );
    assert_eq!(
        parse(without_pin, &|_| None).err().unwrap(),
        "recovery requires --pin sha256/... (or GRANARY_TLS_PINS)"
    );
    for (flag, refusal) in [
        ("--writer", "--writer is required"),
        ("--key-seed", "--key-seed is required"),
        ("--endpoint", "--endpoint is required"),
        (
            "--credential-context",
            "--credential-context is required for recovery",
        ),
    ] {
        let mut malformed = args.clone();
        let index = malformed.iter().position(|value| value == flag).unwrap();
        malformed.drain(index..index + 2);
        assert_eq!(parse(&malformed, &|_| None).err().unwrap(), refusal);
    }
    assert_eq!(
        crate::command::help_for(&[OsString::from("recover")]).as_deref(),
        Some(HELP)
    );
}

#[test]
fn an_unacknowledged_run_on_a_missing_store_creates_nothing() {
    let scratch = crate::tests::ScratchDir::new();
    let euid = process_credentials().euid;
    let mut outcomes = Vec::new();
    for (label, acknowledge) in [
        ("none", None),
        ("other", Some([2; 16])),
        ("writer", Some([1; 16])),
    ] {
        let mut args = parse(&arguments(), &|_| None).unwrap();
        args.store_dir = scratch.0.join(label).join("store");
        args.acknowledge_takeover = acknowledge;
        let opened = local(&args, euid).unwrap().is_some();
        outcomes.push((
            label,
            opened,
            std::fs::symlink_metadata(scratch.0.join(label)).is_ok(),
        ));
    }
    assert_eq!(
        outcomes,
        [
            ("none", false, false),
            ("other", false, false),
            ("writer", true, true)
        ],
        "(acknowledgement, store opened, directory created)"
    );
}

/// A missing store is reported as such when its parent can only be searched.
#[test]
fn unacknowledged_recovery_finds_no_store_below_an_unreadable_parent() {
    let scratch = crate::tests::ScratchDir::new();
    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.store_dir = scratch.0.join("store");
    let set_mode = |mode| {
        std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set_mode(0o300);
    let result = local(&args, process_credentials().euid).map(|opened| opened.is_some());
    set_mode(0o700);
    assert!(matches!(result, Ok(false)), "{result:?}");
}

/// A markerless directory without overlay data leaves recovery without a local store.
#[test]
fn unacknowledged_recovery_leaves_markerless_directories_untouched() {
    let scratch = crate::tests::ScratchDir::new();
    let euid = process_credentials().euid;
    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.store_dir = scratch.0.join("store");
    drop(Store::open(&args.store_dir).unwrap());
    assert!(local(&args, euid).unwrap().is_some());

    let mut failures = Vec::new();
    for case in ["empty", "user-lock"] {
        args.store_dir = scratch.0.join(case);
        std::fs::create_dir(&args.store_dir).unwrap();
        let lock = args.store_dir.join("lock");
        if case == "user-lock" {
            std::fs::write(&lock, b"user file").unwrap();
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let result = local(&args, euid).map(|opened| opened.is_some());
        let mut entries = std::fs::read_dir(&args.store_dir).unwrap();
        let unchanged = if case == "user-lock" {
            entries
                .next()
                .is_some_and(|entry| entry.unwrap().file_name() == "lock")
                && entries.next().is_none()
                && std::fs::read(&lock).unwrap() == b"user file"
                && std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777 == 0o644
        } else {
            entries.next().is_none()
        };
        if !matches!(result, Ok(false)) || !unchanged {
            failures.push((case, result, unchanged));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn recovery_refuses_a_store_with_overlay_data_and_a_lost_or_damaged_marker() {
    let scratch = crate::tests::ScratchDir::new();
    let euid = process_credentials().euid;
    let mut args = parse(&arguments(), &|_| None).unwrap();
    for (problem, marker) in [
        ("missing", None),
        ("damaged", Some(&b""[..])),
        ("damaged", Some(&b"granary-store-version 1\n"[..])),
        ("damaged", Some(&[0xff][..])),
    ] {
        args.store_dir = scratch.0.join("store");
        drop(Store::open(&args.store_dir).unwrap());
        let marker_path = args.store_dir.join(granary_client::MARKER_NAME);
        std::fs::remove_file(&marker_path).unwrap();
        if let Some(bytes) = marker {
            std::fs::write(&marker_path, bytes).unwrap();
        }
        let work = args.store_dir.join("overlay/staged");
        std::fs::create_dir(work.parent().unwrap()).unwrap();
        std::fs::write(&work, b"unpublished bytes").unwrap();
        let lock = args.store_dir.join("lock");
        std::fs::write(&lock, b"old lock contents").unwrap();
        let staged = args.store_dir.join("txn/staged");
        std::fs::write(&staged, b"old transaction").unwrap();
        for consent in [None, Some(args.writer)] {
            args.acknowledge_takeover = consent;
            assert_eq!(
                local(&args, euid).unwrap_err().to_string(),
                format!(
                    "incompatible store: the granary-store marker is {problem} at {}, and the store still holds overlay data",
                    args.store_dir.display()
                )
            );
            assert_eq!(std::fs::read(&work).unwrap(), b"unpublished bytes");
            assert_eq!(std::fs::read(&lock).unwrap(), b"old lock contents");
            assert_eq!(std::fs::read(&staged).unwrap(), b"old transaction");
            if let Some(bytes) = marker {
                assert_eq!(std::fs::read(&marker_path).unwrap(), bytes);
            } else {
                assert_eq!(
                    marker_path.symlink_metadata().unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
            }
        }
        std::fs::remove_dir_all(&args.store_dir).unwrap();
    }
}

/// The CLI locks an established store without repairing it before recovery admission.
#[test]
fn unacknowledged_recovery_repairs_and_sweeps_the_store() {
    let scratch = crate::tests::ScratchDir::new();
    let euid = process_credentials().euid;
    let mut args = parse(&arguments(), &|_| None).unwrap();
    let mut failures = Vec::new();
    for case in ["clean", "public-lock", "missing-lock", "staged"] {
        args.store_dir = scratch.0.join(case);
        let store = Store::open(&args.store_dir).unwrap();
        if case == "clean" {
            assert_eq!(
                local(&args, euid).unwrap_err().to_string(),
                "store is in use by another gran process"
            );
        }
        drop(store);
        let lock = args.store_dir.join("lock");
        let staged = args.store_dir.join("txn/staged");
        match case {
            "public-lock" => {
                std::fs::write(&lock, b"old lock contents").unwrap();
                std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "missing-lock" => std::fs::remove_file(&lock).unwrap(),
            "staged" => std::fs::write(&staged, b"orphan staging").unwrap(),
            _ => {}
        }
        let opened = local(&args, euid);
        let mode = std::fs::metadata(&lock)
            .ok()
            .map(|m| m.permissions().mode() & 0o777);
        let kept = std::fs::read(&staged).is_ok_and(|bytes| bytes == b"orphan staging");
        let (expected_mode, expected_lock): (_, &[u8]) = if case == "public-lock" {
            (0o644, b"old lock contents")
        } else {
            (0o600, b"")
        };
        if !matches!(opened, Ok(Some(_)))
            || mode != Some(expected_mode)
            || !std::fs::read(&lock).is_ok_and(|bytes| bytes == expected_lock)
            || kept != (case == "staged")
        {
            failures.push((case, opened.map(|store| store.is_some()), mode, kept));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn the_overlay_io_shares_the_root_a_leading_parent_store_resolves() {
    use granary_client::OverlayIo;
    // The overlay io refuses a symlinked ancestor, as the temporary
    // directory has on macOS, so the store sits in the test binary's build
    // directory, reached from this crate's directory through leading `..`
    // components up to the filesystem root.
    let name = crate::tests::ScratchDir::new();
    let root = crate::tests::runtime_workspace_scratch();
    std::fs::create_dir_all(&root).unwrap();
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    let up: PathBuf = cwd.components().skip(1).map(|_| "..").collect();
    let scratch = crate::tests::ScratchDir(
        up.join(root.strip_prefix("/").unwrap())
            .join(name.0.file_name().unwrap()),
    );
    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.store_dir = scratch.0.join("store");
    args.acknowledge_takeover = Some(args.writer);
    let (store, mut io) = local(&args, process_credentials().euid).unwrap().unwrap();
    let root = store.publication_root().to_owned();
    let probe = io.length(&root.join("absent"));
    assert!(
        matches!(probe, Ok(None)),
        "the io must be rooted at the store's root {}: {probe:?}",
        root.display()
    );
}

#[test]
fn only_a_missing_local_state_is_reported_before_consent() {
    let mut args = parse(&arguments(), &|_| None).unwrap();
    args.store_dir = PathBuf::from("/srv/granary/store");
    let report = |no_local_state| {
        no_local_state_report(
            &args,
            &Err(RecoveryCommandError::Acknowledgement {
                epoch: 1,
                generation: 1,
                root: granary_core::hash::GrainId::of(b"root"),
                parent_seq: 1,
                no_local_state,
                missing_commit_consent: None,
            }),
        )
        .map(|report| String::from_utf8(report.render().as_bytes().to_vec()).unwrap())
    };
    assert_eq!(
        [report(true), report(false)],
        [
            Some(format!(
                "no local state for volume {} in /srv/granary/store; if you expected unpublished \
                 work here, stop and check that the disk with the store is mounted\n",
                args.volume.as_str()
            )),
            None
        ]
    );
    assert!(no_local_state_report(&args, &Ok(RecoveryOutcome::NothingOwed)).is_none());
}

/// Exercises a replaced store with a pending saved-report notice.
#[test]
fn recovery_replaced_store_pending_reports_probe() {
    let args = parse(&arguments(), &|_| None).unwrap();
    assert_eq!(
        invoke_result(
            Err(replaced_store_refusal()),
            Some("report store busy"),
            LogPaths::Redacted,
            &mut std::io::sink(),
            Some(&args),
        ),
        ExitCode::FAILURE
    );
}

/// A pending saved-report notice precedes the complete retry.
#[test]
fn recovery_replaced_store_retry_ends_stderr() {
    let (success, stderr) =
        test_probe_stderr("recover::tests::recovery_replaced_store_pending_reports_probe");
    assert!(success, "{stderr}");
    assert!(stderr.contains("Another process is using the store or delivering a saved report and the store keeps your saved files, so retry when that process finishes (WritableRefusalReportsPending: report store busy)."));
    let operands = terminal::shell_command_args(&stderr, "recover");
    let retry = parse(&operands, &|_| None).unwrap();
    assert_eq!(retry.store_dir, Path::new("store"));
}

/// A startup refusal that reaches recovery through its typed wrapper.
fn replaced_store_refusal() -> RecoverRunError {
    RecoverRunError::Command(
        granary_client::WritableStartError::RefusedBecause {
            name: "WritableStoreReplaced",
            class: granary_client::FailureClass::Refused,
            reason: "the store directory is no longer the one that this command opened".to_owned(),
        }
        .into(),
    )
}

/// Shell parsing preserves the recovery options while changing only the recorded scope.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one refusal fixture checks the retry, consent and unavailable record"
)]
fn recovery_retry_uses_the_recorded_context() {
    use granary_client::WritableStartError;
    use granary_net::config::render_tls_pin;

    let mut words = arguments();
    let publisher = crate::tests::root_key_str();
    words.extend(
        [
            "--client-cert",
            "/keys/client cert",
            "--client-key",
            "/keys/client key",
            "--publisher-key",
            &publisher,
            "--construction-workspace-mib",
            "1024",
            "--overlay-cap-bytes",
            "134217728",
        ]
        .map(OsString::from),
    );
    let mut args = parse(&words, &|_| None).unwrap();
    (args.logging, _) = crate::logging::Flags::split(
        ["--log-paths", "redacted", "--log-format=json"].map(OsString::from),
    )
    .unwrap();
    args.store_dir = PathBuf::from("/srv/writer's store");
    let requested = publication_scope(
        &args.endpoint,
        &args.pins,
        args.configuration.context.as_ref().unwrap(),
    )
    .unwrap();
    let recorded = Scope {
        authority_base: b"https://[::1]:8443".to_vec(),
        pins: vec![[0x31; 32], [0xcd; 32]],
        ..fixture_scope("fixture")
    };
    let scope_error = |recorded: Option<Scope>| {
        RecoverRunError::Command(
            WritableStartError::WritableStoreScopeDiffers {
                path: args.store_dir.clone(),
                volume: args.volume.clone(),
                requested: Box::new(requested.clone()),
                recorded: recorded.map(Box::new),
            }
            .into(),
        )
    };
    let refusal = format!(
        "gran recover: The store {} has a local state directory for volume v \
         under another endpoint or credential context (WritableStoreScopeDiffers).",
        args.store_dir.display(),
    );
    let error = scope_error(Some(recorded.clone()));
    let diagnostic = error.store_diagnostic(&args).unwrap();
    assert_eq!(diagnostic.lines().next(), Some(refusal.as_str()));
    assert!(diagnostic.contains(
        "\nThese values were recorded in this store by an earlier use.\n  Endpoint https://[::1]:8443\n"
    ));
    for pin in &recorded.pins {
        assert!(diagnostic.contains(&format!("\n  TLS pin {}\n", render_tls_pin(pin))));
    }
    assert_eq!(
        diagnostic.lines().rev().nth(1),
        Some("If you recognise these values, run:")
    );

    let replaced = replaced_store_refusal();
    let replaced_diagnostic = replaced.store_diagnostic(&args).unwrap();
    assert_eq!(
        replaced_diagnostic.lines().rev().nth(1),
        Some(
            "gran recover: GranaryFS stopped because the store directory changed while it was in use, so mount the disk with the original store before retrying (WritableStoreReplaced)."
        )
    );
    for (diagnostic, scope) in [(&diagnostic, &recorded), (&replaced_diagnostic, &requested)] {
        let (flags, words) = terminal::shell_command(diagnostic, "recover");
        let settings = crate::logging::resolve(
            &flags,
            &|name| (name == crate::logging::ENV_PATHS).then(|| OsString::from("full")),
            &|_| unreachable!("no logging config was supplied"),
        )
        .unwrap();
        assert_eq!(settings.paths, LogPaths::Redacted);
        assert_eq!(settings.format, granary_client::LogFormat::Json);
        let retry = parse(&words, &|_| None).unwrap();
        let actual = publication_scope(
            &retry.endpoint,
            &retry.pins,
            retry.configuration.context.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(&actual, scope);
        assert_eq!(retry.pins, scope.pins);
        assert_eq!(retry.store_dir, args.store_dir);
        assert_eq!(retry.volume, args.volume);
        assert_eq!(retry.writer, args.writer);
        assert_eq!(retry.key_seed, args.key_seed);
        assert_eq!(
            retry.configuration.certificate,
            args.configuration.certificate
        );
        assert_eq!(retry.configuration.key, args.configuration.key);
        assert_eq!(
            retry.configuration.publishers.explicit_keys(),
            args.configuration.publishers.explicit_keys()
        );
        assert_eq!(
            retry.construction_workspace_bytes,
            args.construction_workspace_bytes
        );
        assert_eq!(retry.overlay_cap_bytes, args.overlay_cap_bytes);
        assert!(retry.explicit_workspace_default && retry.explicit_overlay_cap_default);
        assert_eq!(retry.acknowledge_takeover, args.acknowledge_takeover);
        assert_eq!(retry.acknowledge_resend, args.acknowledge_resend);
    }

    for (flag, id) in [
        ("--acknowledge-takeover", args.writer),
        ("--acknowledge-resend", [0x45; 16]),
    ] {
        let mut consent_words = words.clone();
        consent_words.extend([OsString::from(flag), OsString::from(hex(&id))]);
        let mut consent_args = parse(&consent_words, &|_| None).unwrap();
        (consent_args.logging, _) = crate::logging::Flags::split(
            ["--log-paths", "redacted", "--log-format=json"].map(OsString::from),
        )
        .unwrap();
        consent_args.store_dir.clone_from(&args.store_dir);
        for (refusal, original) in [(&error, &diagnostic), (&replaced, &replaced_diagnostic)] {
            let consent = refusal.store_diagnostic(&consent_args).unwrap();
            assert_eq!(
                consent
                    .lines()
                    .filter(|line| *line
                        == "If recovery asks for consent, give it again for the new call.")
                    .count(),
                1,
                "{flag}: {consent}"
            );
            assert_eq!(
                terminal::shell_command_args(&consent, "recover"),
                terminal::shell_command_args(original, "recover"),
                "{flag}"
            );
        }
    }

    words[0] = OsString::from("/srv/st\nore\r");
    let unsafe_args = parse(&words, &|_| None).unwrap();
    assert_eq!(unsafe_args.store_dir, Path::new("/srv/st\nore\r"));
    for refusal in [&error, &replaced] {
        let diagnostic = refusal.store_diagnostic(&unsafe_args).unwrap();
        assert!(!diagnostic.contains("\ngran recover "));
        assert!(!diagnostic.contains('\r'));
        assert!(diagnostic.ends_with(
            "Supply the store path when running gran recover; its value cannot be included in a terminal command."
        ));
    }
    let mut fractional_workspace = parse(&arguments(), &|_| None).unwrap();
    fractional_workspace.construction_workspace_bytes = 2_147_483_649;
    for refusal in [&error, &replaced] {
        let diagnostic = refusal.store_diagnostic(&fractional_workspace).unwrap();
        assert!(!diagnostic.contains("\ngran recover "));
        assert!(diagnostic.ends_with(
            "Supply --construction-workspace-mib when running gran recover; its value cannot be included in a terminal command."
        ));
    }
    let diagnostic = error.store_diagnostic(&unsafe_args).unwrap();
    assert!(diagnostic.contains("\n  Endpoint https://[::1]:8443\n"));
    for pin in &recorded.pins {
        assert!(diagnostic.contains(&format!("\n  TLS pin {}\n", render_tls_pin(pin))));
    }
    assert!(diagnostic.contains("\n  Credential context fixture\n"));
    assert!(!diagnostic.contains("Recorded values are unavailable."));

    let unsafe_record = RecoverRunError::Command(
        WritableStartError::WritableStoreScopeDiffers {
            path: args.store_dir.clone(),
            volume: args.volume.clone(),
            requested: Box::new(requested.clone()),
            recorded: Some(Box::new(Scope {
                authority_base: b"https://user:secret@fixture.invalid".to_vec(),
                ..recorded.clone()
            })),
        }
        .into(),
    );
    let unsafe_diagnostic = unsafe_record.store_diagnostic(&args).unwrap();
    assert!(!unsafe_diagnostic.contains("secret"));
    assert!(!unsafe_diagnostic.contains("fixture.invalid"));
    assert!(!unsafe_diagnostic.contains("\ngran recover "));
    assert!(
        unsafe_diagnostic.ends_with("Check --endpoint and --credential-context before retrying.")
    );

    let diagnostic = scope_error(None).store_diagnostic(&args).unwrap();
    assert!(diagnostic.contains("\nRecorded values are unavailable.\n"));
    assert!(diagnostic.ends_with("Check --endpoint and --credential-context before retrying."));
    assert!(!diagnostic.contains("https://[::1]"));
    assert!(!diagnostic.contains("\ngran recover "));
}

#[test]
fn recovery_writer_refusal_retries_only_a_writer_for_the_requested_volume() {
    let mut args = parse(&arguments(), &|_| None).unwrap();
    (args.logging, _) = crate::logging::Flags::split(
        ["--log-paths", "redacted", "--log-format=json"].map(OsString::from),
    )
    .unwrap();
    args.acknowledge_takeover = Some(args.writer);
    args.acknowledge_resend = Some([3; 16]);
    for volume in [
        args.volume.clone(),
        VolumeName::new("other".into()).unwrap(),
    ] {
        let error = RecoverRunError::Command(RecoveryCommandError::WriterMismatch {
            path: args.store_dir.clone(),
            volume: volume.clone(),
            writer: [2; 16],
        });
        let diagnostic = error.store_diagnostic(&args).unwrap();
        assert!(diagnostic.contains(&format!(
            "holds a writer record for volume {} and writer {}",
            volume.as_str(),
            hex(&[2; 16])
        )));
        if volume == args.volume {
            let (flags, words) = terminal::shell_command(&diagnostic, "recover");
            let settings = crate::logging::resolve(
                &flags,
                &|name| (name == crate::logging::ENV_PATHS).then(|| OsString::from("full")),
                &|_| unreachable!("no logging config was supplied"),
            )
            .unwrap();
            assert_eq!(settings.paths, LogPaths::Redacted);
            assert_eq!(settings.format, granary_client::LogFormat::Json);
            let retry = parse(&words, &|_| None).unwrap();
            assert_eq!(retry.writer, [2; 16]);
            assert_eq!(retry.volume, args.volume);
            assert_eq!(retry.store_dir, args.store_dir);
            assert_eq!(retry.acknowledge_takeover, None);
            assert_eq!(retry.acknowledge_resend, None);
        } else {
            assert_eq!(diagnostic.lines().count(), 1);
        }
    }
}
/// Recovery accepts consent bound to one publication ID independently of takeover.
#[test]
fn recover_parses_consent_to_omit_a_missing_commit() {
    let mut words = arguments();
    words.extend(
        [
            "--acknowledge-missing-commit",
            "01010101010101010101010101010101",
        ]
        .map(OsString::from),
    );
    let args = parse(&words, &|_| None).unwrap();
    assert_eq!(args.acknowledge_missing_commit, Some([1; 16]));
    let error = RecoverRunError::Command(RecoveryCommandError::UnpublishedCommit {
        publication_id: [2; 16],
        writer_with_other_work: Some([3; 16]),
        admission_refusal: None,
        takeover_consent: None,
    });
    let diagnostic = error.store_diagnostic(&args).unwrap();
    let mut words = terminal::shell_command_args(&diagnostic, "recover");
    let retry = parse(&words, &|_| None).unwrap();
    assert_eq!(retry.acknowledge_missing_commit, Some([2; 16]));
    assert_eq!(retry.writer, [3; 16]);
    assert!(retry.acknowledge_takeover.is_none());
    assert_eq!(retry.store_dir, args.store_dir);
    *words.last_mut().unwrap() = OsString::from("BAD");
    assert_eq!(
        parse(&words, &|_| None).err().as_deref(),
        Some(
            "--acknowledge-missing-commit: publication ID must contain exactly 32 lowercase hexadecimal digits"
        )
    );
}

/// Both consent refusals produce a command that carries the other admitted consent.
#[test]
fn recover_retry_combines_takeover_and_missing_commit_consent() {
    let mut args = parse(&arguments(), &|_| None).unwrap();
    let writer = args.writer;
    let publication = [2; 16];
    for takeover in [None, Some(writer), Some([3; 16])] {
        args.acknowledge_takeover = takeover;
        let missing = RecoverRunError::Command(RecoveryCommandError::UnpublishedCommit {
            publication_id: publication,
            writer_with_other_work: Some(writer),
            admission_refusal: None,
            takeover_consent: takeover.filter(|id| *id == writer),
        });
        let diagnostic = missing.store_diagnostic(&args).unwrap();
        let words = terminal::shell_command_args(&diagnostic, "recover");
        let retry = parse(&words, &|_| None).unwrap();
        assert_eq!(
            retry.acknowledge_takeover,
            takeover.filter(|id| *id == writer)
        );
        assert_eq!(retry.acknowledge_missing_commit, Some(publication));
    }
    for admitted in [None, Some(publication)] {
        args.acknowledge_missing_commit = Some(publication);
        let takeover = RecoverRunError::Command(RecoveryCommandError::Acknowledgement {
            epoch: 1,
            generation: 1,
            parent_seq: 1,
            root: cut_root(),
            no_local_state: false,
            missing_commit_consent: admitted,
        });
        let diagnostic = takeover.store_diagnostic(&args);
        let Some(id) = admitted else {
            assert!(diagnostic.is_none());
            continue;
        };
        let diagnostic = diagnostic.unwrap();
        let words = terminal::shell_command_args(&diagnostic, "recover");
        let retry = parse(&words, &|_| None).unwrap();
        assert_eq!(retry.acknowledge_takeover, Some(writer));
        assert_eq!(retry.acknowledge_missing_commit, Some(id));
    }
}
