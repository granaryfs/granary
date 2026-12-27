// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::cell::RefCell;
use std::os::unix::ffi::OsStringExt as _;

use super::*;
use crate::tests::{FailsAfter, ScratchDir, install_mount_card, tainted_only};
use granary_core::secure_random::EntropyUnavailable;
use granary_net::{config::render_tls_pin, connection_card::fixtures::fixture};

/// Capture the check's exit status and diagnostic lines.
fn run_check(
    args: &[OsString],
    cards: &VolumeCards,
    credentials: &ProcessCredentials,
) -> (ExitCode, Vec<String>) {
    let messages = RefCell::new(Vec::new());
    let exit = check_cards(args, cards, credentials, &|message| {
        messages.borrow_mut().push(message.to_string());
    });
    (exit, messages.into_inner())
}

/// The command distinguishes a missing or empty store from clean and conflicting cards.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the fixture creates directories and non-card entries in its own scratch tree"
)]
fn check_all_cards_reports_empty_clean_and_shared_key_outcomes() {
    use std::fs;

    let scratch = ScratchDir::new();
    let credentials = process_credentials();
    let cards = VolumeCards::new(scratch.0.clone(), credentials.euid);
    let check = || {
        let (exit, messages) = run_check(&[], &cards, &credentials);
        (exit, messages.join("\n"))
    };
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        messages.contains("nothing to check") && messages.contains("not found"),
        "{messages}"
    );

    let volumes = scratch.0.join("granary/volumes");
    fs::create_dir_all(&volumes).unwrap();
    fs::write(volumes.join("notes\n\x1b"), "").unwrap();
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        messages.contains(&format!(
            "nothing to check in {},",
            escaped_card_path(&volumes)
        )),
        "{messages}"
    );
    assert!(
        messages.contains(r"notes\x0a\x1b: ignored entry"),
        "{messages}"
    );
    assert!(!messages.contains('\x1b'), "{messages}");

    let (_, encoded) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::SUCCESS);
    assert!(messages.contains("checked 1 card"), "{messages}");
    assert!(messages.contains("warning:"), "{messages}");

    install_mount_card(&scratch.0, "example.org/tools", |_| {});
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::FAILURE);
    for expected in [
        "example.com/tools.card",
        "example.org/tools.card",
        "publisher key fingerprint 21fe 31df a154 a261 626b f854 046f d227 1b7b ed4b 6abe 45aa 5887 7ef4 7f97 21b9",
        "Replace the named cards",
    ] {
        assert!(messages.contains(expected), "{messages}");
    }
    assert!(!messages.contains(&encoded), "{messages}");

    fs::write(volumes.join("example.com/wrong\n\x1b.card"), "").unwrap();
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(messages.contains(r"wrong\x0a\x1b.card:"), "{messages}");
    assert!(!messages.contains('\x1b'), "{messages}");
}

/// The all-card check refuses an uppercase suffix even beside a valid lowercase card.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the fixture renames and links a card in its own scratch tree"
)]
fn check_all_cards_refuses_an_uppercase_suffix() {
    use std::fs;

    let scratch = ScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let lower = scratch.0.join("granary/volumes/example.com/tools.card");
    let upper = lower.with_extension("CARD");
    let staged = lower.with_extension("new");
    // The intermediate name also works on a case-insensitive filesystem.
    fs::rename(&lower, &staged).unwrap();
    fs::rename(&staged, &upper).unwrap();

    let credentials = process_credentials();
    let check = |card_count| {
        let (exit, messages) = run_check(&[], &cards, &credentials);
        let messages = messages.join("\n");
        assert_eq!(exit, ExitCode::FAILURE, "{messages}");
        assert!(
            messages.contains("tools.CARD: the file name must end in .card"),
            "{messages}"
        );
        assert!(
            messages.ends_with("rename the file and run gran check cards"),
            "{messages}"
        );
        assert_eq!(cards.check().unwrap().card_count, card_count);
    };
    check(0);
    match fs::hard_link(&upper, &lower) {
        Ok(()) => check(1),
        // A case-insensitive filesystem cannot hold both names.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => panic!("link the lowercase card: {error}"),
    }
}

/// Set-ID admission refuses both forms even with an otherwise usable card.
#[test]
fn check_cards_refuses_set_id() {
    let scratch = ScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    for (args, retry) in [
        (&[][..], "gran check cards"),
        (
            &["example.com/tools".into()][..],
            "gran check cards example.com/tools",
        ),
    ] {
        let (status, messages) = run_check(args, &cards, &tainted_only());
        assert_eq!(status, ExitCode::FAILURE);
        assert_eq!(
            messages,
            [format!(
                "gran check cards: set-ID execution is unsupported; refusing: platform set-ID taint probe returned set_id_tainted=true. Use an ordinary installation to run {retry}"
            )]
        );
    }
}

/// The rows of `tests/card_new.rs` cannot hold such values.
#[test]
fn card_new_refuses_values_that_are_not_utf8() {
    for (option, reason) in [
        ("--endpoint", "--endpoint: card endpoint must be ASCII"),
        ("--pin", "--pin: value is not valid UTF-8"),
        (
            "--root-key",
            "--root-key: expected ed25519: and 64 lowercase hexadecimal digits",
        ),
        (
            "--instance-id",
            "--instance-id: expected 32 lowercase hexadecimal digits",
        ),
        ("--name", "--name: invalid suggested profile name"),
        (
            "--from",
            "--from: expected a profile name, configured volume or card path",
        ),
    ] {
        let value = OsString::from_vec(b"value-\xff".to_vec());
        let error = parse(&["example.com/tools".into(), option.into(), value]).unwrap_err();
        assert_eq!(error, reason);
    }
}

/// A failed draw or an all-zero ID leaves neither a card nor success instructions.
#[test]
fn card_new_fails_without_reporting_settings_when_entropy_fails() {
    struct ZeroDraw;

    impl SecureRandom for ZeroDraw {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
            dest.fill(0);
            Ok(())
        }
    }

    let decoded = decode(&fixture("demo-v1")).unwrap();
    let card = decoded.card();
    let operands = [
        "example.com/tools".into(),
        format!("--endpoint={}", card.endpoint).into(),
        format!("--pin={}", render_tls_pin(card.pins.first().unwrap())).into(),
        format!(
            "--root-key=ed25519:{}",
            granary_core::overlay_discard::hex(&card.publisher_key)
        )
        .into(),
    ];
    let cases: [(&mut dyn SecureRandom, &str); 2] = [
        (
            &mut FailsAfter(8),
            "gran card new: no cryptographic randomness was available",
        ),
        (
            &mut ZeroDraw,
            "gran card new: generated an all-zero instance ID",
        ),
    ];
    for (entropy, reason) in cases {
        let mut output = Vec::new();
        let mut report = Vec::new();
        let status = print_new(
            parse(&operands).unwrap(),
            &VolumeCards::system(),
            &process_credentials(),
            &profile::profile_root,
            entropy,
            &mut output,
            &mut |line| report.push(line.to_owned()),
        );
        assert_eq!(status, ExitCode::FAILURE);
        assert!(output.is_empty());
        assert_eq!(report.as_slice(), [reason]);
    }
}

/// The printed reuse command selects a configured card without another entropy draw.
#[test]
fn card_new_reuses_the_installed_card_by_name() {
    let scratch = ScratchDir::new();
    let (cards, encoded) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let mut out = Vec::new();
    let mut report = Vec::new();
    let args = parse(&[
        "example.com/tools".into(),
        "--from".into(),
        "example.com/tools".into(),
    ])
    .unwrap();
    let status = print_new(
        args,
        &cards,
        &process_credentials(),
        &profile::profile_root,
        &mut FailsAfter(0),
        &mut out,
        &mut |line| report.push(line.to_owned()),
    );
    assert_eq!(status, ExitCode::SUCCESS, "{report:?}");
    let source = decode(encoded.as_bytes()).unwrap();
    let written = decode(&out).unwrap();
    let mut expected = source.card().clone();
    expected.suggested_profile = ProfileName::parse(b"tools").unwrap();
    assert_eq!(written.card(), &expected);
    assert!(report.iter().any(|line| line.contains("'gran card new example.com/tools --from example.com/tools'")));
}

/// Configured sources fail with their own redacted diagnostic and no card.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "fixtures install a malformed card and a symlink in their private scratch tree"
)]
fn card_new_refuses_an_unusable_configured_source() {
    let scratch = ScratchDir::new();
    let target = "example.com/tools";
    let (cards, _) = install_mount_card(&scratch.0, "example.com/wrong-org", |card| {
        card.organization = Some(granary_net::connection_card::fixtures::organization(
            "example.org",
        ));
    });
    install_mount_card(&scratch.0, "example.com/no-org", |card| {
        card.organization = None;
    });
    install_mount_card(&scratch.0, "example.com/wrong-volume", |card| {
        card.volume = ConfiguredVolume::parse(b"example.com/tools")
            .unwrap()
            .volume()
            .clone();
    });
    install_mount_card(&scratch.0, "example.com/shared", |_| {});
    install_mount_card(&scratch.0, "example.org/shared", |_| {});
    install_mount_card(&scratch.0, "example.com/malformed", |_| {});
    std::fs::write(
        scratch.0.join("granary/volumes/example.com/malformed.card"),
        b"invalid",
    )
    .unwrap();
    let unsafe_card = scratch.0.join("granary/volumes/example.com/unsafe.card");
    std::os::unix::fs::symlink("shared.card", &unsafe_card).unwrap();
    let credentials = process_credentials();
    for (source, reason) in [
        ("example.com/missing", "configured volume card not found"),
        (
            "example.com/shared",
            "another organization uses the same publisher key",
        ),
        (
            "example.com/wrong-org",
            "configured volume card names another organization",
        ),
        (
            "example.com/no-org",
            "configured volume card names no organization",
        ),
        (
            "example.com/wrong-volume",
            "cannot load the configured volume card safely",
        ),
        (
            "example.com/malformed",
            "cannot load the configured volume card safely",
        ),
        (
            "example.com/unsafe",
            "cannot load the configured volume card safely",
        ),
    ] {
        let args = parse(&[target.into(), "--from".into(), source.into()]).unwrap();
        let mut out = Vec::new();
        let mut reports = Vec::new();
        let status = print_new(
            args,
            &cards,
            &credentials,
            &|| Err("no profile store".to_owned()),
            &mut FailsAfter(0),
            &mut out,
            &mut |line| reports.push(line.to_owned()),
        );
        assert_eq!(status, ExitCode::FAILURE, "{source}");
        assert!(out.is_empty(), "{source}");
        assert_eq!(reports, [format!("gran card new: --from: {reason}")]);
    }
}

/// Set-ID admission refuses a configured card that is otherwise usable.
#[test]
fn card_new_refuses_set_id_before_reading_the_source() {
    let scratch = ScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let args = parse(&[
        "example.com/tools".into(),
        "--from".into(),
        "example.com/tools".into(),
    ])
    .unwrap();
    let mut out = Vec::new();
    let mut report = Vec::new();
    let credentials = tainted_only();
    let status = print_new(
        args,
        &cards,
        &credentials,
        &|| panic!("must not open a profile store"),
        &mut FailsAfter(0),
        &mut out,
        &mut |line| report.push(line.to_owned()),
    );
    assert_eq!(status, ExitCode::FAILURE);
    assert!(out.is_empty());
    assert_eq!(
        report,
        [format!(
            "gran card new: --from: {}",
            set_id_refusal(&credentials).unwrap()
        )]
    );
}

/// A set-ID process reads no local store to suggest sources for a missing value.
#[test]
fn card_new_reads_no_store_for_suggestions_under_set_id() {
    let scratch = ScratchDir::new();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/alpha", |_| {});
    let help = source_help(
        &ConfiguredVolume::parse(b"example.com/tools").unwrap(),
        &cards,
        &tainted_only(),
        &|| panic!("must not open a profile store"),
    );
    assert_eq!(help, None);
}

/// Both local stores say that a listing stopped at its entry limit.
#[test]
fn source_listings_report_their_entry_limit() {
    let scratch = ScratchDir::new();
    let (cards, encoded) = install_mount_card(&scratch.0, "example.com/alpha", |_| {});
    let source = decode(encoded.as_bytes()).unwrap();
    let organization = source.card().organization.as_ref().unwrap();
    let store = ProfileStore::new(
        ProfileLocation::Override(scratch.0.join("profiles")),
        process_credentials().euid,
    );
    for profile in [b"local-a", b"local-b"] {
        store
            .save(&ProfileName::parse(profile).unwrap(), &source, None)
            .unwrap();
    }
    assert_eq!(cards.list(organization, 1).unwrap(), (Vec::new(), true));
    let (limited, capped) = store.list(organization, 1).unwrap();
    assert!(capped);
    assert!(limited.len() <= 1);
}

/// Missing values and missing sources point to a usable local choice.
#[test]
fn card_new_lists_local_sources_for_missing_input() {
    let scratch = ScratchDir::new();
    let credentials = process_credentials();
    let (cards, encoded) = install_mount_card(&scratch.0, "example.com/alpha", |_| {});
    install_mount_card(&scratch.0, "example.com/beta", |_| {});
    install_mount_card(&scratch.0, "example.com/gamma", |_| {});
    let location = ProfileLocation::Override(scratch.0.join("profiles"));
    let profile_location = || Ok(location.clone());
    let store = ProfileStore::new(location.clone(), credentials.euid);
    let source = decode(encoded.as_bytes()).unwrap();
    for profile in [b"local-a", b"local-b", b"local-c"] {
        store
            .save(&ProfileName::parse(profile).unwrap(), &source, None)
            .unwrap();
    }
    // An unusable card and a profile for another organization are not choices.
    install_mount_card(&scratch.0, "example.com/broken", |card| {
        card.organization = None;
    });
    let (_, other) = install_mount_card(&scratch.0, "example.org/other", |card| {
        *card = granary_net::connection_card::fixtures::other_key(card.clone());
    });
    store
        .save(
            &ProfileName::parse(b"other-org").unwrap(),
            &decode(other.as_bytes()).unwrap(),
            None,
        )
        .unwrap();

    let source_pin = render_tls_pin(source.card().pins.first().unwrap());
    let missing_file = scratch.0.join("missing.card");
    let create = |options: &[&str]| {
        let operands: Vec<_> = ["example.com/tools"]
            .iter()
            .chain(options)
            .map(OsString::from)
            .collect();
        let mut out = Vec::new();
        let mut report = Vec::new();
        let status = print_new(
            parse(&operands).unwrap(),
            &cards,
            &credentials,
            &profile_location,
            &mut FailsAfter(0),
            &mut out,
            &mut |line| report.push(line.to_owned()),
        );
        (status, out, report)
    };
    for (options, reason, status) in [
        (&[][..], "--endpoint is required", ExitCode::from(2)),
        (
            &["--endpoint", &source.card().endpoint],
            "--pin sha256/... is required",
            ExitCode::from(2),
        ),
        (
            &["--endpoint", &source.card().endpoint, "--pin", &source_pin],
            "--root-key is required",
            ExitCode::from(2),
        ),
        (
            &["--from", "missing"],
            "--from: saved profile not found",
            ExitCode::FAILURE,
        ),
        (
            &["--from", "example.com/missing"],
            "--from: configured volume card not found",
            ExitCode::FAILURE,
        ),
        (
            &["--from", missing_file.to_str().unwrap()],
            "--from: cannot open card source as a regular file",
            ExitCode::FAILURE,
        ),
    ] {
        let (actual, out, report) = create(options);
        assert_eq!(actual, status);
        assert!(out.is_empty());
        assert_eq!(
            report,
            [format!(
                "gran card new: {reason}. Available --from sources: example.com/alpha, example.com/beta, local-a, local-b and 2 more. To reuse one, run: gran card new 'example.com/tools' --from 'example.com/alpha'"
            )]
        );
    }
    let (status, out, report) = create(&["--from", "example.com/alpha"]);
    assert_eq!(status, ExitCode::SUCCESS, "{report:?}");
    assert_eq!(
        decode(&out).unwrap().card().instance_id,
        source.card().instance_id
    );
}

/// A refused directory leaves the original reason and choices from the other store.
#[test]
fn card_new_keeps_the_refusal_when_a_source_directory_cannot_be_listed() {
    let scratch = ScratchDir::new();
    let credentials = process_credentials();
    let (cards, _) = install_mount_card(&scratch.0, "example.com/alpha", |_| {});
    let not_a_directory = scratch.0.join("granary/volumes/example.com/alpha.card");
    let profile_location = || Ok(ProfileLocation::Override(not_a_directory.clone()));
    let mut out = Vec::new();
    let mut report = Vec::new();
    let status = print_new(
        parse(&[
            "example.com/tools".into(),
            "--from".into(),
            "example.com/missing".into(),
        ])
        .unwrap(),
        &cards,
        &credentials,
        &profile_location,
        &mut FailsAfter(0),
        &mut out,
        &mut |line| report.push(line.to_owned()),
    );
    assert_eq!(status, ExitCode::FAILURE);
    assert!(out.is_empty());
    assert_eq!(
        report,
        [
            "gran card new: --from: configured volume card not found. Available --from sources: example.com/alpha. To reuse one, run: gran card new 'example.com/tools' --from 'example.com/alpha'"
        ]
    );
}
