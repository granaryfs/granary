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

/// The system check distinguishes empty, clean and conflicting configuration trees.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the checks follow one scratch store from empty through clean and conflicting configurations"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the fixture creates directories and non-card entries in its own scratch tree"
)]
fn check_all_cards_reports_empty_clean_and_shared_key_outcomes() {
    use granary_core::encoding::hex;
    use granary_net::connection_card::{decode, fixtures::other_key};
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
    let writers = scratch.0.join("granary/writers");
    fs::create_dir_all(&writers).unwrap();
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(
        messages.contains(&format!(
            "nothing to check in {},",
            escaped_card_path(&volumes)
        )),
        "{messages}"
    );
    fs::remove_dir(&writers).unwrap();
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
    assert!(!messages.contains("writer settings"), "{messages}");

    fs::create_dir(&writers).unwrap();
    let org = writers.join("example.com");
    fs::write(&org, "").unwrap();
    for args in [&[][..], &["example.com/tools".into()][..]] {
        let (exit, messages) = run_check(args, &cards, &credentials);
        assert_eq!(exit, ExitCode::FAILURE, "{messages:?}");
        assert!(
            messages
                .iter()
                .any(|line| line.contains("writers/example.com: not a directory"))
        );
    }
    fs::remove_file(&org).unwrap();
    fs::create_dir(&org).unwrap();
    let settings =
        "credential-context='build'\nkey-seed='/seed'\nclient-cert='/cert'\nclient-key='/key'\n";
    fs::write(org.join("tools.toml"), settings).unwrap();
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::SUCCESS, "{messages}");
    assert!(messages.contains("checked 1 card(s)"), "{messages}");
    assert!(
        messages.contains("checked 1 writer settings file(s)"),
        "{messages}"
    );

    let card = decode(encoded.as_bytes()).unwrap();
    let key = hex(&card.card().publisher_key);
    let unshared = hex(&other_key(card.card().clone()).publisher_key);
    let overseas = writers.join("example.org");
    fs::create_dir(&overseas).unwrap();
    fs::write(
        overseas.join("tools.toml"),
        format!("{settings}key-seed = '/duplicate'\n"),
    )
    .unwrap();
    let (exit, messages) = check();
    assert_eq!(exit, ExitCode::FAILURE, "{messages}");
    assert!(
        messages.contains("example.org/tools.toml:5:1: invalid TOML syntax"),
        "{messages}"
    );

    for keys in [
        format!("'ed25519:{key}'"),
        format!("'ed25519:{unshared}', 'ed25519:{key}'"),
    ] {
        fs::write(
            overseas.join("tools.toml"),
            format!("{settings}publisher-keys=[{keys}]\n"),
        )
        .unwrap();
        let (exit, messages) = check();
        assert_eq!(exit, ExitCode::FAILURE, "{keys}: {messages}");
        for expected in [
            "example.com/tools.card",
            "example.org/tools.toml",
            "shared by multiple organizations",
        ] {
            assert!(messages.contains(expected), "{messages}");
        }
    }
    fs::remove_dir_all(&overseas).unwrap();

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

/// Root and set-ID calls must ignore the user configuration environment.
#[test]
fn named_user_selection_ignores_environment_for_root_and_set_id() {
    let root = ProcessCredentials {
        ruid: 0,
        euid: 0,
        rgid: 0,
        egid: 0,
        set_id_tainted: false,
    };
    let user = ProcessCredentials {
        ruid: 1000,
        euid: 1000,
        rgid: 1000,
        egid: 1000,
        set_id_tainted: false,
    };
    for credentials in [
        root,
        ProcessCredentials {
            ruid: user.ruid,
            ..root
        },
        ProcessCredentials {
            ruid: root.ruid,
            ..user
        },
        ProcessCredentials {
            rgid: root.rgid,
            ..user
        },
        ProcessCredentials {
            set_id_tainted: true,
            ..user
        },
    ] {
        let _ = cards_for_user(VolumeCards::system(), &credentials, |name| {
            panic!("looked up {name} for {credentials:?}");
        });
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
    reason = "fixtures install and rename cards and create a symlink in their private scratch tree"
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
    install_mount_card(&scratch.0, "example.org/tools", |_| {});
    install_mount_card(&scratch.0, "example.net/other", |_| {});
    let volumes = scratch.0.join("granary/volumes");
    let listed = volumes.join("example.org/Tools.card");
    let staged = volumes.join("example.org/staged");
    std::fs::rename(volumes.join("example.org/tools.card"), &staged).unwrap();
    std::fs::rename(&staged, &listed).unwrap();
    let shared_refusal = format!(
        "{}: another organization uses the same publisher key: {}, {}. Run gran check cards example.com/shared",
        escaped_card_path(&volumes.join("example.com/shared.card")),
        escaped_card_path(&volumes.join("example.net/other.card")),
        escaped_card_path(&listed),
    );
    install_mount_card(&scratch.0, "example.com/malformed", |_| {});
    std::fs::write(
        scratch.0.join("granary/volumes/example.com/malformed.card"),
        b"invalid",
    )
    .unwrap();
    install_mount_card(&scratch.0, "example.com/bad-settings", |_| {});
    let writer = scratch
        .0
        .join("granary/writers/example.com/bad-settings.toml");
    std::fs::create_dir_all(writer.parent().unwrap()).unwrap();
    std::fs::write(
        &writer,
        "credential-context='build'\nkey-seed='/seed'\nclient-cert='/cert'\nclient-key='/key'\nunknown='hidden'\n",
    )
    .unwrap();
    let writer_refusal = format!(
        "{}:5:1: unknown: unknown setting, so correct the named writer settings and run gran check cards example.com/bad-settings",
        escaped_card_path(&writer)
    );
    let unsafe_card = scratch.0.join("granary/volumes/example.com/unsafe.card");
    std::os::unix::fs::symlink("shared.card", &unsafe_card).unwrap();
    let credentials = process_credentials();
    for (source, reason) in [
        ("example.com/missing", "configured volume card not found"),
        ("example.com/shared", shared_refusal.as_str()),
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
        ("example.com/bad-settings", writer_refusal.as_str()),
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

/// Root offers the name of a profile saved in its own store.
#[test]
fn card_new_root_resolves_saved_profile_suggestions() {
    let credentials = process_credentials();
    if credentials.euid != 0 {
        return;
    }
    let scratch = ScratchDir::new();
    let (cards, encoded) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    let location = ProfileLocation::Override(scratch.0.join("profiles"));
    let store = ProfileStore::new(location.clone(), credentials.euid);
    store
        .save(
            &ProfileName::parse(b"root-saved").unwrap(),
            &decode(encoded.as_bytes()).unwrap(),
            None,
        )
        .unwrap();
    let args = parse(&[
        "example.com/other".into(),
        "--from".into(),
        "example.com/absent".into(),
    ])
    .unwrap();
    let mut output = Vec::new();
    let mut messages = Vec::new();
    let exit = print_new(
        args,
        &cards,
        &credentials,
        &|| Ok(location.clone()),
        &mut FailsAfter(0),
        &mut output,
        &mut |line| messages.push(line.to_owned()),
    );
    assert_eq!(exit, ExitCode::FAILURE);
    assert!(output.is_empty());
    let message = messages.join("\n");
    assert!(
        message.contains("example.com/tools, root-saved"),
        "{message}"
    );
    assert!(message.contains("gran card new 'example.com/other' --from 'example.com/tools'"));
}

/// Runs a named `--from` refusal with no saved profiles.
#[track_caller]
pub(crate) fn new_from_configured_refusal(cards: &VolumeCards, source: &str) -> String {
    let args = parse(&["example.com/other".into(), "--from".into(), source.into()]).unwrap();
    let mut out = Vec::new();
    let mut reports = Vec::new();
    let status = print_new(
        args,
        cards,
        &process_credentials(),
        &|| Err("no profile store".to_owned()),
        &mut FailsAfter(0),
        &mut out,
        &mut |line| reports.push(line.to_owned()),
    );
    assert_eq!(status, ExitCode::FAILURE);
    assert!(out.is_empty());
    reports.join("\n")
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

/// The system scan compares writers even when the volumes tree is absent.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the fixture installs files in a private scratch tree"
)]
fn check_all_cards_compares_writer_settings_without_volumes() {
    use std::fs;

    let scratch = ScratchDir::new();
    let credentials = process_credentials();
    let cards = VolumeCards::new(scratch.0.clone(), credentials.euid);
    let settings = "credential-context='build'\nkey-seed='/seed'\nclient-cert='/cert'\nclient-key='/key'\n\
        publisher-keys=['ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',\n\
        'ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a']\n";
    for org in ["example.com", "example.org"] {
        let directory = scratch.0.join("granary/writers").join(org);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("tools.toml"), settings).unwrap();
        if org == "example.com" {
            let (exit, messages) = run_check(&[], &cards, &credentials);
            assert_eq!(exit, ExitCode::SUCCESS, "{messages:?}");
            assert_eq!(
                messages,
                ["gran check cards: checked 1 writer settings file(s)"]
            );
        }
    }
    let (exit, messages) = run_check(&[], &cards, &credentials);
    assert_eq!(exit, ExitCode::FAILURE);
    let messages = messages.join("\n");
    for expected in [
        "example.com/tools.toml",
        "example.org/tools.toml",
        "shared by multiple organizations",
    ] {
        assert!(messages.contains(expected), "{messages}");
    }
    for org in ["example.com", "example.org"] {
        assert_eq!(messages.matches(&format!("{org}/tools.toml")).count(), 1);
    }
    assert!(fs::symlink_metadata(scratch.0.join("granary/volumes")).is_err());

    // A refused volumes root must leave the writer conflict visible.
    let volumes = scratch.0.join("granary/volumes");
    fs::write(&volumes, "").unwrap();
    let (exit, messages) = run_check(&[], &cards, &credentials);
    assert_eq!(exit, ExitCode::FAILURE);
    let messages = messages.join("\n");
    assert!(
        messages.contains("granary/volumes: not a directory"),
        "{messages}"
    );
    assert!(
        messages.contains("shared by multiple organizations"),
        "{messages}"
    );

    // A refused writers root must leave the malformed card visible.
    fs::remove_file(&volumes).unwrap();
    let (_, _) = install_mount_card(&scratch.0, "example.com/tools", |_| {});
    fs::write(volumes.join("example.com/tools.card"), "invalid").unwrap();
    let writers = scratch.0.join("granary/writers");
    let moved = scratch.0.join("moved");
    fs::rename(&writers, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &writers).unwrap();
    let (exit, messages) = run_check(&[], &cards, &credentials);
    assert_eq!(exit, ExitCode::FAILURE);
    let messages = messages.join("\n");
    assert!(messages.contains("granary/writers: "), "{messages}");
    assert!(messages.contains("symbolic link"), "{messages}");
    assert!(messages.contains("example.com/tools.card:"), "{messages}");

    // A failed scan with both roots refused reports both.
    fs::remove_dir_all(&volumes).unwrap();
    fs::write(&volumes, "").unwrap();
    let (exit, messages) = run_check(&[], &cards, &credentials);
    assert_eq!(exit, ExitCode::FAILURE);
    let messages = messages.join("\n");
    assert!(
        messages.contains("granary/volumes: not a directory"),
        "{messages}"
    );
    assert!(messages.contains("granary/writers: "), "{messages}");
}
