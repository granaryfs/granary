// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// A complete reconcile invocation: every required option once.
fn complete_flags() -> Vec<OsString> {
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let scope = "11".repeat(32);
    let writer = "22".repeat(16);
    let incarnation = "33".repeat(32);
    let public = format!("ed25519:{}", "44".repeat(32));
    [
        "--store-dir",
        "/store",
        "--scope",
        &scope,
        "--volume",
        "vol",
        "--writer",
        &writer,
        "--journal-incarnation",
        &incarnation,
        "--endpoint",
        "https://authority.example",
        "--pin",
        &pin,
        "--credential-context",
        "writer",
        "--publisher-key",
        &public,
    ]
    .map(OsString::from)
    .to_vec()
}

#[test]
fn exact_selection_and_authority_options() {
    let pin = granary_net::config::render_tls_pin(&[1; 32]);
    let scope = "11".repeat(32);
    let writer = "22".repeat(16);
    let incarnation = "33".repeat(32);
    let public = format!("ed25519:{}", "44".repeat(32));
    let flags = [
        "--store-dir",
        "/store",
        "--scope",
        &scope,
        "--volume",
        "vol",
        "--writer",
        &writer,
        "--journal-incarnation",
        &incarnation,
        "--endpoint",
        "https://authority.example",
        "--pin",
        &pin,
        "--credential-context",
        "writer",
        "--publisher-key",
        &public,
    ]
    .map(OsString::from);
    assert!(parse(&flags, &|_| None).is_ok());
    for index in (0..flags.len()).step_by(2) {
        let mut missing = flags.to_vec();
        missing.drain(index..index + 2);
        assert!(parse(&missing, &|_| None).is_err(), "{index}");
    }
    for extra in [
        vec!["--plan"],
        vec!["--acknowledge-may-land"],
        vec!["--force"],
        vec!["--writer", &writer],
        vec!["--endpoint", "https://other.example"],
        vec!["--credential-context", "other"],
        vec!["--client-cert", "/cert"],
        vec!["--pin", "garbage"],
        vec!["--publisher-key", "garbage"],
    ] {
        let mut bad = flags.to_vec();
        bad.extend(extra.into_iter().map(OsString::from));
        assert!(parse(&bad, &|_| None).is_err(), "{bad:?}");
    }
}

#[test]
fn reconcile_row_refusals_preserve_tsv_and_report_events() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "overlay_discard::reconcile::tests::reconcile_row_output_probe",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stderr, concat!(
        "gran overlay reconcile: OverlayArchiveUnresolved\n",
        "{\"level\":\"WARN\",\"target\":\"granary_client::event\",\"event\":\"overlay.reconcile_refused\",\"reason\":\"OverlayArchiveUnresolved\"}\n",
        "gran overlay reconcile: OverlayArchiveRemoteIntegrity\n",
        "{\"level\":\"WARN\",\"target\":\"granary_client::event\",\"event\":\"overlay.reconcile_refused\",\"reason\":\"OverlayArchiveRemoteIntegrity\"}\n",
    ).as_bytes());
}

#[test]
fn reconcile_row_output_probe() {
    for (status, reason, exit) in [
        ("not-landed", None, ExitCode::SUCCESS),
        (
            "unresolved",
            Some(OverlayRefusal::Unresolved),
            ExitCode::FAILURE,
        ),
        (
            "integrity",
            Some(OverlayRefusal::RemoteIntegrity),
            ExitCode::FAILURE,
        ),
    ] {
        let scope = "11".repeat(32);
        let writer = "22".repeat(16);
        let incarnation = "33".repeat(32);
        let publication = "44".repeat(16);
        let row = format!(
            "overlay-reconcile-v1\t{scope}\tvol\t{writer}\t{incarnation}\t{publication}\t{status}\t-\t-\t-\n"
        );
        let mut output = Vec::new();
        assert_eq!(
            write_rows([(&row, reason)], &mut output, &std::io::stderr),
            Ok(exit)
        );
        assert_eq!(output, row.as_bytes());
    }
}

#[test]
fn reconcile_output_failures_refuse_for_durability() {
    let row = format!(
        "overlay-reconcile-v1\t{}\tvol\t{}\t{}\t{}\tnot-landed\t-\t-\t-\n",
        "11".repeat(32),
        "22".repeat(16),
        "33".repeat(32),
        "44".repeat(16),
    );
    let mut write_error = crate::tests::InventoryWriter {
        fail_after: Some(0),
        ..crate::tests::InventoryWriter::default()
    };
    let mut flush_error = crate::tests::InventoryWriter {
        maximum: row.len(),
        fail_flush: true,
        ..crate::tests::InventoryWriter::default()
    };
    for (out, bytes, flushes) in [
        (&mut write_error, &b""[..], 0),
        (&mut flush_error, row.as_bytes(), 1),
    ] {
        assert_eq!(
            write_rows([(&row, None)], out, &std::io::stderr),
            Err((
                OverlayRefusal::Durability,
                "OverlayDiscardDurability: output failed; retry with the same tuple".into()
            ))
        );
        assert_eq!((out.bytes.as_slice(), out.flushes), (bytes, flushes));
    }
}

/// An option reconcile does not know is reported as unknown, never as one
/// that needs a value, wherever it appears.
#[test]
fn an_unknown_option_is_unknown_before_any_value() {
    for flags in [
        &["--typo"][..],
        &["--typo", "value"],
        &["--store-dir", "/s", "--typo"],
    ] {
        let flags = flags.iter().map(OsString::from).collect::<Vec<_>>();
        let problem = parse(&flags, &|_| None).map(drop).unwrap_err().to_string();
        assert_eq!(problem, "unknown option --typo", "{flags:?}");
    }
}

/// A client certificate without its key, or the reverse, names both
/// options rather than a generic inconsistency, and echoes no value.
#[test]
fn an_incomplete_client_credential_pair_names_both_options() {
    let base = complete_flags();
    for half in [
        ["--client-cert", "/secret-cert"],
        ["--client-key", "/secret-key"],
    ] {
        let flags = base
            .iter()
            .cloned()
            .chain(half.iter().map(OsString::from))
            .collect::<Vec<_>>();
        let problem = parse(&flags, &|_| None).map(drop).unwrap_err().to_string();
        assert_eq!(
            problem, "--client-cert and --client-key must be given together",
            "{half:?}"
        );
        assert!(!problem.contains("secret"), "{problem}");
    }
}

/// A reconcile without `--publisher-key` names the missing option (Sol
/// round 8), not an unreadable key.
#[test]
fn a_missing_publisher_key_is_named_as_missing() {
    let mut flags = complete_flags();
    let at = flags
        .iter()
        .position(|flag| flag == "--publisher-key")
        .expect("the complete invocation names --publisher-key");
    flags.drain(at..at + 2);
    let problem = parse(&flags, &|_| None).map(drop).unwrap_err().to_string();
    assert_eq!(problem, "missing --publisher-key");
}
