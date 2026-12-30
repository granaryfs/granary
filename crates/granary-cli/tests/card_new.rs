// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! `gran card new` through the binary: the card, its report and its refusals.

#![expect(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "integration fixtures fail on unexpected output and use files in their own scratch directories"
)]

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
#[cfg(not(feature = "conformance-breakage"))]
use std::path::Path;
use std::process::Output;
use std::{ffi::OsStr, fs};

use granary_client::{ConfiguredVolume, VolumeCardError, VolumeCards};
use granary_core::overlay_discard::hex;
use granary_net::{
    config::{parse_signing_key, render_tls_pin},
    connection_card::{ConnectionCard, decode, fixtures::other_key},
};

#[expect(
    dead_code,
    reason = "card creation uses only part of the shared test support"
)]
mod support;
use support::{Home, assert_refusal, card_fixture, gran_to_closed_stdout, run, stdout};

const NEW: &[&str] = &["card", "new"];
const NAME: &str = "example.com/tools";
const ENDPOINT: &str = "https://granary.example.com:8443/base";
const KEY: &str = "ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ID: &str = "00112233445566778899aabbccddeeff";

fn pin(byte: u8) -> String {
    render_tls_pin(&[byte; 32])
}

/// Run `gran card new` with `operands`.
fn card_new(operands: &[&str]) -> Output {
    run(&[NEW, operands].concat())
}

/// The card on stdout, which must be the only line there, and stderr.
#[track_caller]
fn written(output: &Output) -> (ConnectionCard, String) {
    assert!(output.status.success(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let line = stdout.strip_suffix('\n').unwrap();
    let decoded = decode(line.as_bytes()).unwrap();
    assert_eq!(decoded.canonical_text(), line);
    (
        decoded.card().clone(),
        String::from_utf8(output.stderr.clone()).unwrap(),
    )
}

#[test]
fn card_new_writes_the_given_settings() {
    // Two occurrences and one list, in descending order.
    let pins = format!("{},{}", pin(0x33), pin(0x22));
    let (card, report) = written(&card_new(&[
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pins,
        NAME,
        &format!("--pin={}", pin(0x11)),
        &format!("--root-key={KEY}"),
        "--instance-id",
        ID,
        "--name",
        "work",
    ]));
    assert_eq!(card.suggested_profile.as_str(), "work");
    assert_eq!(hex(&card.instance_id), ID);
    assert_eq!(card.endpoint, ENDPOINT);
    assert_eq!(card.pins, [[0x11; 32], [0x22; 32], [0x33; 32]]);
    assert_eq!(card.volume.as_str(), "tools");
    assert_eq!(card.publisher_key, parse_signing_key(KEY).unwrap());
    assert_eq!(
        card.organization.map(|name| name.to_string()).as_deref(),
        Some("example.com")
    );
    assert!(!report.contains("one TLS pin"), "{report}");
}

#[test]
fn card_new_needs_only_name_endpoint_pin_and_key() {
    let pin = pin(0x11);
    let operands = [
        NAME,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin,
        "--root-key",
        KEY,
    ];
    let (first, report) = written(&card_new(&operands));
    let (second, _) = written(&card_new(&operands));
    assert_eq!(first.suggested_profile.as_str(), "tools");
    assert_ne!(first.instance_id, second.instance_id);
    for line in [
        "This card has one TLS pin. To include a spare server key, give both the current pin and the spare with --pin. Readers must start a new cache when the pins change.".to_owned(),
        "After installing the card, reuse its settings with 'gran card new example.com/tools --from example.com/tools'. Change the first name for another volume in this deployment.".to_owned(),
        "The card is not signed. Hand it out over a channel your readers trust.".to_owned(),
    ] {
        assert!(report.lines().any(|actual| actual == line), "{report}");
    }

    // An explicit instance ID still makes the output reproducible.
    let id = hex(&first.instance_id);
    let (again, _) = written(&card_new(
        &[&operands[..], &["--instance-id", &id]].concat(),
    ));
    assert_eq!(again, first);
}

/// A card file and an imported profile can supply settings for another volume.
#[test]
fn card_new_reuses_a_card_file_and_an_imported_profile() {
    let original = card_new(&[
        NAME,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin(0x11),
        "--root-key",
        KEY,
    ]);
    let (source_card, _) = written(&original);
    let home = Home::new();
    home.file("tools.card", &original.stdout);
    let imported = home
        .command()
        .args(["profile", "import", "--name", "saved", "tools.card"])
        .output()
        .unwrap();
    assert!(imported.status.success(), "{imported:?}");
    for source in ["tools.card", "saved"] {
        let output = home
            .command()
            .args(NEW)
            .args(["example.com/other", "--from", source])
            .output()
            .unwrap();
        let (card, _) = written(&output);
        assert_eq!(card.instance_id, source_card.instance_id);
        assert_eq!(card.endpoint, source_card.endpoint);
        assert_eq!(card.pins, source_card.pins);
        assert_eq!(card.publisher_key, source_card.publisher_key);
        assert_eq!(card.organization, source_card.organization);
        assert_eq!(card.volume.as_str(), "other");
        assert_eq!(card.suggested_profile.as_str(), "other");
    }
}

/// Creates `path` and its missing parents with no group or other permission bits.
#[cfg(not(feature = "conformance-breakage"))]
#[track_caller]
fn create_private_dir(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

/// Named commands use the calling user's configuration and agree on local refusals.
#[test]
#[cfg(not(feature = "conformance-breakage"))]
fn named_user_commands_share_the_card_store() {
    // The commands also read the real /etc/granary, so no installed card may share this name.
    let name = "cards.example/tools";
    let home = Home::new();
    let owner = fs::metadata(&home.0).unwrap().uid();
    if owner == 0 {
        return;
    }
    let raw = card_new(&[
        name,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin(0x11),
        "--root-key",
        KEY,
    ]);
    let (original, _) = written(&raw);
    let system_check = || home.command().args(["check", "cards"]).output().unwrap();
    let before = system_check();
    let card_dir = home.0.join(".config/granary/volumes/cards.example");
    create_private_dir(&card_dir);
    let path = card_dir.join("tools.card");
    fs::write(&path, &raw.stdout).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let command = || {
        let mut command = home.command();
        command
            .env("XDG_CONFIG_HOME", "ignored-relative-config")
            .env_remove("XDG_CACHE_HOME");
        command
    };
    let checked = command().args(["check", "cards", name]).output().unwrap();
    assert!(checked.status.success(), "{checked:?}");
    assert!(String::from_utf8_lossy(&checked.stderr).contains(path.to_str().unwrap()));
    let checked = home
        .command()
        .env_remove("HOME")
        .env("XDG_CONFIG_HOME", home.0.join(".config"))
        .args(["check", "cards", name])
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    assert!(String::from_utf8_lossy(&checked.stderr).contains(path.to_str().unwrap()));
    let after = system_check();
    assert_eq!(after.status, before.status);
    assert_eq!(after.stdout, before.stdout);
    assert_eq!(after.stderr, before.stderr);
    let args = ["newest", name, "--saved-minimum"];
    let newest = command().args(args).output().unwrap();
    // An unreadable card of another organization in the real /etc/granary only adds a warning.
    assert!(newest.status.success(), "{newest:?}");
    assert_eq!(newest.stdout, b"cards.example/tools: no saved minimum\n");
    let output = command()
        .args(NEW)
        .args(["cards.example/other", "--from", name])
        .output()
        .unwrap();
    assert_eq!(written(&output).0.publisher_key, original.publisher_key);
    let missing = command()
        .args(NEW)
        .args(["cards.example/other", "--from", "cards.example/absent"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));
    let help = String::from_utf8_lossy(&missing.stderr);
    assert!(
        help.contains(card_dir.join("absent.card").to_str().unwrap()),
        "{help}"
    );
    assert!(
        help.contains("gran card new 'cards.example/other' --from 'cards.example/tools'"),
        "{help}"
    );

    let writers = home.0.join(".config/granary/writers/cards.example");
    create_private_dir(&writers);
    let writer = writers.join("tools.toml");
    fs::write(&writer, b"unknown = 'private-value'\n").unwrap();
    fs::set_permissions(&writer, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(system_check().stderr, before.stderr);
    for args in [
        &["check", "cards", name][..],
        &["mount", name, "unused-mountpoint"],
        &["newest", name, "--saved-minimum"],
        &["card", "new", "cards.example/other", "--from", name],
    ] {
        let output = command().args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(
            stderr.contains(writer.to_str().unwrap()),
            "{args:?}: {stderr}"
        );
        assert!(
            stderr.contains("unknown: unknown setting"),
            "{args:?}: {stderr}"
        );
        assert!(
            stderr.contains("gran check cards cards.example/tools"),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("private-value"), "{stderr}");
    }
}

/// Without a configuration environment, folders in the current directory are not used.
#[test]
fn named_user_commands_with_no_configuration_environment() {
    let empty = Home::new();
    let args = ["check", "cards", "example.com/granary-absent-local-card"];
    let missing_folder = empty.command().args(args).output().unwrap();
    let home = Home::new();
    for base in ["", ".config"] {
        let base = home.0.join(base);
        let directory = base.join("granary/volumes/example.com");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .unwrap();
        fs::write(directory.join("granary-absent-local-card.card"), "").unwrap();
    }
    let missing_environment = home
        .command()
        .env_remove("HOME")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(missing_environment.status, missing_folder.status);
    assert_eq!(missing_environment.stdout, missing_folder.stdout);
    assert_eq!(missing_environment.stderr, missing_folder.stderr);
}

/// An organization-less source can supply settings for a named organization.
#[test]
fn card_new_accepts_a_source_without_an_organization() {
    let home = Home::new();
    let raw = card_fixture("demo-v1");
    let source = decode(&raw).unwrap();
    assert!(source.card().organization.is_none());
    home.file("tools.card", &raw);
    let output = home
        .command()
        .args(NEW)
        .args([NAME, "--from", "tools.card"])
        .output()
        .unwrap();
    let (card, _) = written(&output);
    let name = ConfiguredVolume::parse(NAME.as_bytes()).unwrap();
    let mut expected = source.card().clone();
    expected.organization = Some(name.organization().clone());
    expected.volume = name.volume().clone();
    expected.suggested_profile =
        granary_net::connection_card::ProfileName::parse(b"tools").unwrap();
    assert_eq!(card, expected);
}

/// Overrides replace the selected settings and keep transport trust together.
#[test]
fn card_new_checks_explicit_settings_against_the_source() {
    let original = card_new(&[
        NAME,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin(0x11),
        "--root-key",
        KEY,
    ]);
    let (source_card, _) = written(&original);
    let home = Home::new();
    home.file("tools.card", &original.stdout);
    let use_source = |operands: &[&str]| {
        home.command()
            .args(NEW)
            .args(["--from", "./tools.card"])
            .args(operands)
            .output()
            .unwrap()
    };
    let endpoint = "https://other.example.com";
    let (repinned, _) = written(&use_source(&[NAME, "--pin", &pin(0x22)]));
    assert_eq!(repinned.endpoint, source_card.endpoint);
    assert_eq!(repinned.pins, [[0x22; 32]]);
    assert_eq!(repinned.publisher_key, source_card.publisher_key);
    assert_eq!(repinned.instance_id, source_card.instance_id);

    let (moved, _) = written(&use_source(&[
        NAME,
        "--endpoint",
        endpoint,
        "--pin",
        &pin(0x22),
    ]));
    assert_eq!(moved.endpoint, endpoint);
    assert_ne!(moved.instance_id, source_card.instance_id);

    let key = other_key(source_card.clone()).publisher_key;
    let key_option = format!("ed25519:{}", hex(&key));
    let (rekeyed, _) = written(&use_source(&[NAME, "--root-key", &key_option]));
    assert_eq!(rekeyed.publisher_key, key);
    assert_eq!(rekeyed.instance_id, source_card.instance_id);

    let output = use_source(&[
        NAME,
        "--endpoint",
        endpoint,
        "--pin",
        &pin(0x22),
        "--root-key",
        &key_option,
        "--instance-id",
        ID,
        "--name",
        "updated",
    ]);
    let (card, _) = written(&output);
    assert_eq!(card.endpoint, endpoint);
    assert_eq!(card.pins, [[0x22; 32]]);
    assert_eq!(card.publisher_key, key);
    assert_eq!(hex(&card.instance_id), ID);
    assert_eq!(card.suggested_profile.as_str(), "updated");

    for (operands, reason) in [
        (
            &[NAME, "--endpoint", endpoint][..],
            "--endpoint: changing the source endpoint requires explicit --pin values",
        ),
        (
            &["example.org/tools"][..],
            "--from: source card names a different organization",
        ),
    ] {
        assert_refusal(
            &use_source(operands),
            2,
            &format!("gran card new: {reason}; run 'gran card new --help' for usage."),
        );
    }
}

/// Source failures report only a redacted reason and never report settings.
#[test]
fn card_new_refuses_a_missing_or_invalid_source() {
    let home = Home::new();
    home.file("private-value.card", b"private-value\n");
    for (source, reason) in [
        ("missing", "saved profile not found"),
        (
            "./missing.card",
            "cannot open card source as a regular file",
        ),
        (
            "./private-value.card",
            "card is missing the bech32m separator",
        ),
    ] {
        let output = home
            .command()
            .args(NEW)
            .args([NAME, "--from", source])
            .output()
            .unwrap();
        assert_refusal(&output, 1, &format!("gran card new: --from: {reason}"));
    }
}

/// A person compares this report with the one of `gran profile import`.
#[test]
fn card_new_and_profile_import_report_the_same_settings() {
    let output = card_new(&[
        NAME,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &format!("{},{}", pin(0x22), pin(0x11)),
        "--root-key",
        KEY,
        "--instance-id",
        ID,
    ]);
    let (_, report) = written(&output);
    let settings: Vec<_> = report.lines().take(6).collect();
    assert_eq!(
        settings,
        [
            "Instance ID: 0011 2233 4455 6677 8899 aabb ccdd eeff",
            "Endpoint: https://granary.example.com:8443/base",
            "Organization: example.com",
            "Volume: tools",
            "TLS pin fingerprints: 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111 1111, 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222 2222",
            "Publisher key fingerprint: 21fe 31df a154 a261 626b f854 046f d227 1b7b ed4b 6abe 45aa 5887 7ef4 7f97 21b9",
        ]
    );

    let home = Home::new();
    home.file("card.txt", &output.stdout);
    let imported = home
        .command()
        .args(["profile", "import", "card.txt"])
        .output()
        .unwrap();
    assert!(imported.status.success(), "{imported:?}");
    let imported = String::from_utf8(imported.stderr).unwrap();
    assert!(
        imported.contains(&format!("Profile: tools\n{}\n", settings.join("\n"))),
        "{imported}"
    );
}

/// The card is accepted at the path that the report names and refused in the
/// directory of another organization.
#[test]
fn a_new_card_fits_only_the_directory_of_its_organization() {
    let output = card_new(&[
        NAME,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin(0x11),
        "--root-key",
        KEY,
    ]);
    let (card, report) = written(&output);
    let path = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("To mount by name, install the card on each machine as /etc/")?
                .strip_suffix(
                    ", owned by root with mode 0644, and run 'gran mount example.com/tools' there as root.",
                )
        })
        .unwrap_or_else(|| panic!("no installation path: {report}"));

    let home = Home::new();
    let cards = VolumeCards::new(home.0.clone(), fs::metadata(&home.0).unwrap().uid());
    let other = "granary/volumes/example.org/tools.card";
    for (installed, name) in [(path, NAME), (other, "example.org/tools")] {
        let target = home.0.join(installed);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(target.parent().unwrap())
            .unwrap();
        fs::write(&target, &output.stdout).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let loaded = cards.load(&ConfiguredVolume::parse(name.as_bytes()).unwrap());
        if name == NAME {
            assert_eq!(loaded.unwrap().card.card(), &card);
        } else {
            assert!(
                matches!(loaded, Err(VolumeCardError::WrongOrganization { .. })),
                "{loaded:?}"
            );
        }
    }
}

/// Without the card on stdout, the command fails and names no next step.
#[test]
fn card_new_fails_when_the_card_cannot_be_written() {
    let home = Home::new();
    let operands = [
        NAME,
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin(0x11),
        "--root-key",
        KEY,
    ];
    let args = NEW
        .iter()
        .chain(&operands)
        .map(|arg| OsStr::new(*arg))
        .collect::<Vec<_>>();
    assert_refusal(
        &gran_to_closed_stdout(&home.0, &args),
        1,
        "gran card new: cannot write the card",
    );
}

#[track_caller]
fn assert_usage(operands: &[&str], reason: &str) {
    assert_refusal(
        &card_new(operands),
        2,
        &format!("gran card new: {reason}; run 'gran card new --help' for usage."),
    );
}

/// A first-card refusal names the missing value in an empty local setup.
#[test]
fn card_new_names_the_missing_value() {
    let home = Home::new();
    let pin = pin(0x11);
    let complete = [
        "granary-test.invalid/tools",
        "--endpoint",
        ENDPOINT,
        "--pin",
        &pin,
        "--root-key",
        KEY,
    ];
    for (given, reason) in [
        (
            0,
            "expected <organization>/<volume>, such as example.com/tools",
        ),
        (1, "--endpoint is required"),
        (2, "--endpoint needs a value"),
        (3, "--pin sha256/... is required"),
        (5, "--root-key is required"),
    ] {
        let output = home
            .command()
            .args(NEW)
            .args(&complete[..given])
            .output()
            .unwrap();
        assert_refusal(
            &output,
            2,
            &format!("gran card new: {reason}; run 'gran card new --help' for usage."),
        );
    }
}

/// The exact messages also show that no refusal repeats the given value.
#[test]
fn card_new_refuses_bad_values_by_option() {
    let nine = (1..=9).map(pin).collect::<Vec<_>>().join(",");
    let one = pin(0x11);
    let zero = pin(0);
    let long = format!("https://h/{}", "p".repeat(503));
    let private = "private-value";
    let bad_key = "--root-key: expected ed25519: and 64 lowercase hexadecimal digits";
    let bad_id = "--instance-id: expected 32 lowercase hexadecimal digits";
    let upper_key = KEY.to_ascii_uppercase().replace("ED25519", "ed25519");
    let zero_key = format!("ed25519:{}", "0".repeat(64));
    let same_twice = [one.as_str(), &one].join(",");
    for (changed, reason) in [
        (
            &["tools"][..],
            "expected <organization>/<volume>, such as example.com/tools",
        ),
        (
            &["example/tools"],
            "organization name needs at least two labels, such as example.com",
        ),
        (
            &[NAME, "example.com/other"],
            "expected only one <organization>/<volume>",
        ),
        (
            &[NAME, "--endpoint", "http://private-value"],
            "--endpoint: must be an absolute https:// URL",
        ),
        (
            &[NAME, "--endpoint=https://private-value@h"],
            "--endpoint: endpoint userinfo is not permitted",
        ),
        (
            &[NAME, "--endpoint", &long],
            "--endpoint: invalid card endpoint length",
        ),
        (
            &[NAME, "--pin", private],
            "--pin: a TLS pin is `sha256/` followed by 44 base64 characters",
        ),
        (
            &[NAME, "--pin="],
            "--pin: names no pins. Give at least one sha256/... pin. GRANARY_TLS_PINS is not read",
        ),
        (&[NAME, "--root-key", private], bad_key),
        (&[NAME, "--root-key", &KEY[..70]], bad_key),
        (&[NAME, "--root-key", &upper_key], bad_key),
        (
            &[NAME, "--root-key", &zero_key],
            "--root-key: card publisher key is all zero",
        ),
        (
            &[NAME, "--root-key", KEY, "--root-key", KEY],
            "--root-key given more than once",
        ),
        (&[NAME, "--instance-id", private], bad_id),
        (&[NAME, "--instance-id", &ID[1..]], bad_id),
        (&[NAME, "--instance-id", &ID.to_ascii_uppercase()], bad_id),
        (
            &[NAME, "--instance-id", &"0".repeat(32)],
            "--instance-id: card instance ID is all zero",
        ),
        (
            &[NAME, "--name", "Private"],
            "--name: invalid suggested profile name",
        ),
        (&[NAME, "--name", "--pin"], "--name needs a value"),
        (&[NAME, "--from"], "--from needs a value"),
        (
            &[NAME, "--from", "one", "--from", "two"],
            "--from given more than once",
        ),
        (
            &[NAME, "--from", "./publisher.seed"],
            "--from: expected a path ending in .card",
        ),
        (&[NAME, "--unknown=private-value"], "unknown option"),
        (&[NAME, "-x"], "unknown option"),
    ] {
        assert_usage(changed, reason);
    }
    for (pins, reason) in [
        (&nine, "--pin: pin set has 9 entries, more than 8"),
        (&same_twice, "--pin: the same pin is given more than once"),
        (&zero, "--pin: pin set contains the all-zero digest"),
    ] {
        assert_usage(
            &[
                NAME,
                "--endpoint",
                ENDPOINT,
                "--pin",
                pins,
                "--root-key",
                KEY,
            ],
            reason,
        );
    }
}

#[test]
fn card_new_says_when_the_values_together_are_too_long() {
    let label = "a".repeat(60);
    let name = format!("{label}.{label}.{label}.com/tools");
    let endpoint = format!("https://h/{}", "p".repeat(500));
    let eight = (1..=8).map(pin).collect::<Vec<_>>().join(",");
    let operands = |endpoint, pins| {
        [
            name.as_str(),
            "--endpoint",
            endpoint,
            "--pin",
            pins,
            "--root-key",
            KEY,
        ]
    };
    assert_usage(
        &operands(&endpoint, &eight),
        "card has no room for the organization; use a shorter --endpoint or fewer --pin values",
    );
    written(&card_new(&operands(ENDPOINT, &eight)));
    written(&card_new(&operands(&endpoint, &pin(1))));
}

#[test]
fn card_refuses_other_subcommands_and_logging_options() {
    for (args, line) in [
        (
            &["card"][..],
            "gran card: expected a subcommand; run 'gran card --help' for usage.",
        ),
        (
            &["card", "private\n\x1b"],
            "gran card: unknown subcommand; run 'gran card --help' for usage.",
        ),
        (
            &["--log-format", "json", "card", "new"],
            "gran card: logging options are not accepted; run 'gran card --help' for usage.",
        ),
    ] {
        assert_refusal(&run(args), 2, line);
    }
}

/// Complete options after valid values and offer nothing after an invalid value.
#[test]
fn card_new_help_and_completion() {
    let complete = |prefix, previous: &[&str]| {
        stdout(run(
            &[&["completion", "--candidates", prefix], previous].concat()
        ))
    };
    assert!(stdout(run(&["--help"])).contains("Write connection cards"));
    let help = stdout(run(&["help", "card", "new"]));
    assert_eq!(help, stdout(run(&["card", "new", "--help"])));
    assert!(help.starts_with("gran card new <organization>/<volume> "));
    assert_eq!(complete("car", &[]), "card\n");
    assert_eq!(complete("n", &["card"]), "new\n");
    let options = [
        "--from",
        "--endpoint",
        "--pin",
        "--root-key",
        "--instance-id",
        "--name",
    ];
    for previous in [&[][..], &[NAME], &["--name=work"], &["--pin", "sha256/x"]] {
        let offered = complete("--", &[NEW, previous].concat());
        for option in options {
            assert!(offered.lines().any(|line| line == option), "{offered:?}");
            assert!(help.contains(option), "{help}");
        }
    }
    assert_eq!(complete("--", &[NEW, &["--pin", "--name"]].concat()), "");
}
