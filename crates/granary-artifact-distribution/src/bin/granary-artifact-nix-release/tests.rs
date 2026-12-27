// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_bench::nix_closure::path_info::{Entry, NarHash, ObjectInfo};
use granary_bench::nix_closure::plan::plan;
use granary_bench::nix_closure::preflight::Program;
use granary_core::hash::GrainId;
use nix::sys::signal::{Signal, raise};

#[path = "../../nix_release/tests/publication_report.rs"]
mod publication_report;
#[path = "../../scratch.rs"]
mod scratch;
#[path = "../../nix_release/tests/signing_seed.rs"]
mod signing_seed;

pub(super) use scratch::Scratch;
use signing_seed::PUBLISHER;

pub(super) const ROOT: &str = "/nix/store/00000000000000000000000000000000-root";
mod run;
pub(super) use run::{
    PUBLISH_EXIT_BY_SIGNAL, PUBLISH_EXIT_NONZERO, ReleaseFixture, assert_stopped_publish,
    interrupted_publish, interrupted_publish_leak_suffix, unsuccessful_publish_error,
};

const NIX_PUBLIC_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";
const WITHHOLD_RECEIPT: &str = "publication must withhold its receipt";
const ENDPOINT: &str = "https://localhost:8443";
const PINS: [&str; 2] = ["sha256/abc", "sha256/def"];

pub(super) fn flags() -> Vec<OsString> {
    [
        "--nix-bin",
        "/tools/nix",
        "--gran",
        "/tools/gran",
        "--volume",
        "release",
        "--key-seed",
        "/keys/signing-seed",
        "--publisher-key",
        PUBLISHER,
        "--endpoint",
        ENDPOINT,
        "--pin",
        PINS[0],
        "--pin",
        PINS[1],
        "--root",
        ROOT,
        "--trusted-public-key",
        NIX_PUBLIC_KEY,
        "--output-dir",
        "/release/output",
    ]
    .map(OsString::from)
    .to_vec()
}

#[test]
fn cli_requires_explicit_values_and_accepts_repeated_flags() {
    let parsed = Args::parse(flags()).unwrap();
    assert_eq!(
        parsed.roots,
        [StoreBasename::from_store_path(ROOT).unwrap()]
    );
    assert_eq!(parsed.volume.as_str(), "release");
    let extra_key = "other-1:ERERERERERERERERERERERERERERERERERERERERERE=";
    let mut repeated = flags();
    repeated.extend(["--trusted-public-key".into(), extra_key.into()]);
    assert_eq!(
        Args::parse(repeated).unwrap().trusted_public_keys,
        [NIX_PUBLIC_KEY.parse().unwrap(), extra_key.parse().unwrap()]
    );
    for (extra, reason) in [
        (vec!["--volume", "second"], "duplicate --volume"),
        (vec!["--root"], "--root needs a value"),
        (
            vec!["--publish-mode", "auto"],
            "--publish-mode needs authority or legacy-server",
        ),
        (vec!["--writer-dir", "/writer"], "unknown release option"),
        (
            vec!["--trusted-public-key", "cache.nixos.org-1"],
            "32 Ed25519 key bytes",
        ),
        (
            vec!["--trusted-public-key", NIX_PUBLIC_KEY.trim_end_matches('=')],
            "32 Ed25519 key bytes",
        ),
    ] {
        let args = flags()
            .into_iter()
            .chain(extra.into_iter().map(OsString::from))
            .collect();
        assert!(Args::parse(args).unwrap_err().contains(reason));
    }
    assert_eq!(parsed.replace, Replace::Expected(None));
    let root = GrainId::of(b"root");
    let id = root.to_string();
    for (extra, expected) in [
        (vec!["--replace"], Ok(Replace::Newest)),
        (vec!["--expect-root", "none"], Ok(Replace::Expected(None))),
        (
            vec!["--expect-root", &id],
            Ok(Replace::Expected(Some(root))),
        ),
        (
            vec!["--expect-root", "blake3:00"],
            Err("expected none or blake3:"),
        ),
        (
            vec!["--expect-root", &id, "--replace"],
            Err("--expect-root conflicts with --replace"),
        ),
    ] {
        let args = flags()
            .into_iter()
            .chain(extra.into_iter().map(OsString::from))
            .collect();
        match (Args::parse(args), expected) {
            (Ok(args), Ok(expected)) => assert_eq!(args.replace, expected),
            (Err(error), Err(expected)) => assert!(error.contains(expected), "{error}"),
            (parsed, expected) => panic!("{parsed:?} instead of {expected:?}"),
        }
    }
    let mut missing_pin = flags();
    missing_pin.drain(12..16);
    assert!(Args::parse(missing_pin).unwrap_err().contains("TLS pin"));
}

const NEXT_PUBLISHER: &str =
    "ed25519:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const WRITER: [&str; 8] = [
    "--publish-mode",
    "authority",
    "--client-cert",
    "/keys/client.crt",
    "--client-key",
    "/keys/client.key",
    "--credential-context",
    "team",
];

/// The common arguments followed by `extra`.
fn flags_with(extra: &[&str]) -> Vec<OsString> {
    let mut args = flags();
    args.extend(extra.iter().map(OsString::from));
    args
}

#[test]
fn cli_selects_the_route_and_keeps_todays_default() {
    let writer = || {
        PublishMode::Authority(AuthorityWriter {
            client_cert: "/keys/client.crt".into(),
            client_key: "/keys/client.key".into(),
            credential_context: "team".into(),
        })
    };
    let two_keys = [&WRITER[..], &["--publisher-key", NEXT_PUBLISHER]].concat();
    for (extra, mode, keys) in [
        (&[][..], PublishMode::LegacyServer, &[PUBLISHER][..]),
        (
            &["--publish-mode", "legacy-server"],
            PublishMode::LegacyServer,
            &[PUBLISHER],
        ),
        (&WRITER, writer(), &[PUBLISHER]),
        (&two_keys, writer(), &[PUBLISHER, NEXT_PUBLISHER]),
    ] {
        let args = Args::parse(flags_with(extra)).unwrap();
        assert_eq!(
            (args.mode, &*args.publisher_keys),
            (
                mode,
                &keys.iter().map(|&key| key.to_owned()).collect::<Vec<_>>()[..]
            )
        );
    }
}

#[test]
fn cli_refuses_an_incomplete_writer_and_options_of_the_other_route() {
    for missing in [2, 4, 6] {
        let mut writer = WRITER.to_vec();
        let name = writer[missing];
        writer.drain(missing..missing + 2);
        assert_eq!(
            Args::parse(flags_with(&writer)).unwrap_err(),
            format!("{name} is required with --publish-mode authority. Nothing was published")
        );
        assert_eq!(
            Args::parse(flags_with(&WRITER[missing..missing + 2])).unwrap_err(),
            format!("{name} needs --publish-mode authority")
        );
    }
    for (extra, reason) in [
        (
            [&WRITER[..], &["--replace"]].concat(),
            "--replace is not available with --publish-mode authority. Give --expect-root",
        ),
        (
            vec!["--publisher-key", NEXT_PUBLISHER],
            "more than one --publisher-key needs --publish-mode authority",
        ),
        (
            vec!["--publisher-key", "ed25519:00"],
            "expected ed25519: followed by 64 lowercase hex digits",
        ),
    ] {
        let error = Args::parse(flags_with(&extra)).unwrap_err();
        assert!(error.starts_with(reason), "{error}");
    }
    let mut keyless = flags_with(&WRITER);
    keyless.drain(8..10);
    assert_eq!(
        Args::parse(keyless).unwrap_err(),
        "--publisher-key is required"
    );
}

#[test]
fn cli_requires_the_client_credential_files_before_creating_output() {
    let dir = Scratch::new();
    let scratch = dir.0.canonicalize().unwrap();
    let output = scratch.join("output");
    let mut raw = flags_with(&WRITER);
    *raw.get_mut(7).unwrap() = signing_seed::matching_seed(&scratch).into();
    let mut args = Args::parse(raw).unwrap();
    args.output_dir.clone_from(&output);
    let PublishMode::Authority(writer) = &mut args.mode else {
        panic!("{:?}", args.mode)
    };
    writer.client_cert = scratch.join("missing.crt");

    let error = run(args, &Interrupts::default(), native_hosts).unwrap_err();

    assert!(
        error.starts_with(&format!(
            "--client-cert: {}/missing.crt: ",
            scratch.display()
        )),
        "{error}"
    );
    assert_absent(&output);
}

#[test]
fn cli_requires_an_existing_regular_seed_before_preflight() {
    let dir = Scratch::new();
    let scratch = dir.0.canonicalize().unwrap();
    let missing = scratch.join("missing");
    let regular = scratch.join("fixture");
    let symlink = scratch.join("symlink");
    let output = scratch.join("output");
    fs::File::create(&regular).unwrap();
    std::os::unix::fs::symlink(&regular, &symlink).unwrap();

    let failures = [&missing, &scratch, &symlink].map(|seed| {
        let mut raw = flags();
        *raw.get_mut(1).unwrap() = missing.as_os_str().into();
        *raw.get_mut(3).unwrap() = missing.as_os_str().into();
        *raw.get_mut(7).unwrap() = seed.as_os_str().into();
        *raw.last_mut().unwrap() = output.as_os_str().into();
        let error = Args::parse(raw)
            .and_then(|args| run(args, &Interrupts::default(), native_hosts))
            .unwrap_err();
        (error, output.exists())
    });
    for (error, output_exists) in failures {
        assert!(
            error.contains("--key-seed must name an existing regular file"),
            "{error}"
        );
        assert!(!output_exists);
    }
}

#[test]
fn cli_refuses_an_unpinned_nix_client_before_creating_output() {
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = Scratch::new();
    let scratch = dir.0.canonicalize().unwrap();
    let seed = scratch.join("seed");
    let output = scratch.join("output");
    fs::File::create(&seed).unwrap();
    for client in ["nix", "nix-store"] {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(scratch.join(client))
            .unwrap()
            .write_all(b"#!/bin/sh\nexit 1\n")
            .unwrap();
    }

    let mut raw = flags();
    *raw.get_mut(1).unwrap() = scratch.as_os_str().into();
    *raw.get_mut(7).unwrap() = seed.as_os_str().into();
    *raw.last_mut().unwrap() = output.as_os_str().into();
    let error = Args::parse(raw)
        .and_then(|args| run(args, &Interrupts::default(), native_hosts))
        .unwrap_err();
    assert_eq!(
        error,
        format!(
            "nix client: resolve nix: {} must be in a valid /nix/store object",
            scratch.join("nix").display()
        )
    );
    assert_absent(&output);
}

pub(super) fn landing() -> Published {
    let name = StoreBasename::from_store_path(ROOT).unwrap();
    let plan = plan(
        std::slice::from_ref(&name),
        vec![Entry::Valid(ObjectInfo {
            name: name.clone(),
            nar_hash: NarHash::parse("sha256-ERERERERERERERERERERERERERERERERERERERERERE=")
                .unwrap(),
            nar_size: 42,
            content_address: None,
            references: Vec::new(),
        })],
    )
    .unwrap();
    let receipt = PublicationReceipt {
        descriptor: plan.descriptor_id(),
        volume: "release".into(),
        seq: 3,
        root: GrainId::of(b"signed root"),
    };
    Published {
        plan,
        staged: Vec::new(),
        receipt,
    }
}

#[test]
fn report_has_receipt_fields_and_cleanup_details() {
    let Published { plan, receipt, .. } = landing();
    let leaks = vec![LeakedRoot {
        link: PathBuf::from("/scratch/link"),
        why: "permission denied".into(),
    }];
    let publication = Publication {
        manifest_root: GrainId::of(b"manifest root"),
        id: Some([0xab; 16]),
    };
    let json = report_json(&plan, &receipt, publication, PUBLISHER, &leaks);
    assert_eq!(
        json.get("manifest_root"),
        Some(&Json::s(publication.manifest_root.to_string()))
    );
    assert_eq!(json.get("publication_id"), Some(&Json::s("ab".repeat(16))));
    assert_eq!(json.get("object_count"), Some(&Json::UInt(1)));
    assert_eq!(json.get("total_nar_bytes"), Some(&Json::UInt(42)));
    assert_eq!(
        json.get("leaked_roots")
            .and_then(Json::items)
            .unwrap()
            .len(),
        1
    );
    let fields = json.get("receipt_fields").unwrap();
    assert_eq!(fields.get("volume"), Some(&Json::s("release")));
    assert_eq!(fields.get("sequence"), Some(&Json::UInt(3)));
    assert_eq!(fields.get("publisher"), Some(&Json::s(PUBLISHER)));
    assert_eq!(fields.get("root"), Some(&Json::s(receipt.root.to_string())));
    assert_eq!(
        fields.get("evidence"),
        Some(&Json::s(plan.descriptor_id().to_string()))
    );
}

#[test]
fn cli_refuses_different_public_keys_with_the_same_signer_name() {
    let mut conflicting = flags();
    conflicting.extend([
        "--trusted-public-key".into(),
        "cache.nixos.org-1:ERERERERERERERERERERERERERERERERERERERERERE=".into(),
    ]);
    let error = Args::parse(conflicting).unwrap_err();
    assert!(error.contains("cache.nixos.org-1"), "{error}");
}

#[test]
fn output_ancestors_others_can_rename_are_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = Scratch::new();
    let base = dir.0.canonicalize().unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    let open = base.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let error = create_protected_output(&open.join("out")).unwrap_err();
    assert!(
        error.contains("not writable by others unless sticky"),
        "{error}"
    );
    assert!(
        !open.join("out").exists(),
        "nothing is created under a refused parent"
    );

    // A sticky world-writable directory, like /tmp, is accepted.
    fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).unwrap();
    let sticky = create_protected_output(&open.join("out")).unwrap();
    assert_eq!(sticky, open.join("out"));

    // A symlink in the argument resolves to the canonical directory.
    let private = base.join("private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&private, base.join("link")).unwrap();
    let resolved = create_protected_output(&base.join("link").join("out")).unwrap();
    assert_eq!(resolved, private.join("out"));
}

thread_local! {
    static FAIL_SYNC_AT: std::cell::Cell<Option<PathBuf>> = const { std::cell::Cell::new(None) };
    static STOP_AT_VALIDATION: std::cell::Cell<Option<PathBuf>> = const { std::cell::Cell::new(None) };
    static STOP_AT_RENAME: std::cell::Cell<Option<StopAtRename>> = const { std::cell::Cell::new(None) };
    pub(super) static STOP_AFTER_RECEIPT_CLAIM: std::cell::Cell<Option<Signal>> = const { std::cell::Cell::new(None) };
}

/// Fails the next sync at the selected receipt or directory path.
pub(super) fn before_receipt_sync(path: &Path) -> io::Result<()> {
    let selected = FAIL_SYNC_AT.take();
    if selected.as_deref() == Some(path) {
        return Err(io::Error::other("injected sync failure"));
    }
    FAIL_SYNC_AT.set(selected);
    Ok(())
}

#[test]
fn sync_failure_for_output_parent_is_reported_after_creation() {
    let dir = Scratch::new();
    let parent = dir.0.canonicalize().unwrap();
    let out = parent.join("out");
    FAIL_SYNC_AT.set(Some(parent));
    let result = create_protected_output(&out);
    assert!(
        matches!(result, Err(ref error) if error.contains("injected sync failure")),
        "{result:?}"
    );
    assert!(out.is_dir());
}

#[test]
fn sync_failure_for_receipt_bytes_prevents_the_completion_claim() {
    let dir = Scratch::new();
    let temp = dir.0.join(TEMP_RECEIPT_FILE);
    let landed = landing();
    let interrupts = Interrupts::default();
    FAIL_SYNC_AT.set(Some(temp.clone()));
    let result = write_test_receipt(&dir.0, &landed, &[], &interrupts, || Ok(None));
    assert!(
        matches!(result, Err(ref error) if error.contains("report write failed: injected sync failure")),
        "{result:?}"
    );
    assert_receipt(&temp, &landed, &[]);
    assert_absent(&dir.0.join("report.json"));
    assert!(
        interrupts.claim_completion(),
        "completion was already claimed"
    );
}

#[test]
fn sync_failure_for_receipt_directory_is_reported_after_rename() {
    let dir = Scratch::new();
    let landed = landing();
    FAIL_SYNC_AT.set(Some(dir.0.clone()));
    let result = write_test_receipt(&dir.0, &landed, &[], &Interrupts::default(), || Ok(None));
    assert!(
        matches!(result, Err(ref error) if error.contains("report write failed: injected sync failure")),
        "{result:?}"
    );
    assert_absent(&dir.0.join(TEMP_RECEIPT_FILE));
    assert_receipt(&dir.0.join("report.json"), &landed, &[]);
}

enum StopAtRename {
    Prepared,
    BlockCleanup,
}

pub(super) fn nix_stop_checked(interrupts: &Interrupts) {
    STOP_AT_VALIDATION.with(|slot| {
        let descriptor = slot.take();
        if descriptor.as_deref().is_some_and(Path::is_file) {
            // The publisher sampled its last Nix stop check. Let it finish
            // validation before the gran host gets the next stop check.
            interrupts.record_stop(nix::libc::SIGTERM);
        } else {
            slot.set(descriptor);
        }
    });
}

pub(super) fn receipt_prepared(temp: &Path, interrupts: &Interrupts) {
    if let Some(stop) = STOP_AT_RENAME.take() {
        interrupts.record_stop(nix::libc::SIGTERM);
        if let StopAtRename::BlockCleanup = stop {
            fs::remove_file(temp).unwrap();
            fs::create_dir(temp).unwrap();
        }
    }
}

pub(super) fn receipt_claimed(temp: &Path) {
    if let Some(signal) = STOP_AFTER_RECEIPT_CLAIM.take() {
        assert!(temp.is_file());
        assert_absent(&temp.with_file_name("report.json"));
        raise(signal).unwrap();
    }
}

#[test]
fn stop_before_verification_withholds_receipt_without_starting_mount() {
    let interrupts = Interrupts::default();
    interrupts.record_stop(nix::libc::SIGINT);
    let error = interrupted_receipt_error(&interrupts, &[], WITHHOLD_RECEIPT);
    assert_eq!(error, format!("{}: stop requested", expected_landing()));
}

#[test]
fn stop_during_verification_finishes_it_and_withholds_receipt() {
    for (leaked, suffix) in leak_cases() {
        let dir = Scratch::new();
        let temp = dir.0.join("report.json.tmp");
        fs::create_dir(&temp).unwrap();
        let interrupts = Interrupts::default();
        let error = write_test_receipt(&dir.0, &landing(), &leaked, &interrupts, || {
            interrupts.record_stop(nix::libc::SIGTERM);
            Ok(None)
        })
        .expect_err(WITHHOLD_RECEIPT);
        assert_eq!(
            error,
            format!("{}: stop requested{suffix}", expected_landing())
        );
        assert_absent(&dir.0.join("report.json"));
        assert!(temp.is_dir());
    }
}

#[test]
fn stop_after_receipt_write_wins_against_the_rename() {
    for (leaked, suffix) in leak_cases() {
        let interrupts = Interrupts::default();
        STOP_AT_RENAME.set(Some(StopAtRename::Prepared));
        let error = refused_receipt(&interrupts, &leaked, WITHHOLD_RECEIPT, || Ok(None));
        assert!(
            STOP_AT_RENAME.take().is_none(),
            "receipt stop hook did not fire"
        );
        assert_eq!(interrupts.signal(), nix::libc::SIGTERM);
        assert_eq!(
            error,
            format!("{}: stop requested{suffix}", expected_landing())
        );
    }
}

#[test]
fn stopped_receipt_reports_temp_cleanup_failure() {
    let dir = Scratch::new();
    let temp = dir.0.join("report.json.tmp");
    let interrupts = Interrupts::default();
    STOP_AT_RENAME.set(Some(StopAtRename::BlockCleanup));

    let error = write_test_receipt(&dir.0, &landing(), &[], &interrupts, || Ok(None))
        .expect_err(WITHHOLD_RECEIPT);

    assert_eq!(interrupts.signal(), nix::libc::SIGTERM);
    assert_absent(&dir.0.join("report.json"));
    assert!(temp.is_dir());
    let cause = fs::remove_file(&temp).unwrap_err();
    assert_eq!(
        error,
        format!(
            "{}: stop requested. Removing report.json.tmp failed: {cause}",
            expected_landing()
        )
    );
}

#[test]
fn verification_failure_withholds_receipt() {
    for (leaked, suffix) in leak_cases() {
        let error = refused_receipt(&Interrupts::default(), &leaked, WITHHOLD_RECEIPT, || {
            Err("mounted tree mismatch".into())
        });
        assert_eq!(
            error,
            format!(
                "{} but mounted verification failed: mounted tree mismatch{suffix}",
                expected_landing()
            )
        );
    }
}

#[test]
fn verification_cleanup_failure_withholds_receipt() {
    for (leaked, suffix) in leak_cases() {
        let error = refused_receipt(&Interrupts::default(), &leaked, WITHHOLD_RECEIPT, || {
            Ok(Some("could not remove verification directory".into()))
        });
        assert_eq!(
            error,
            format!(
                "{} and was verified on a pinned mount, but cleanup failed: could not remove verification directory{suffix}",
                expected_landing()
            )
        );
    }
}

#[test]
fn receipt_temp_write_failure_reports_the_landing_and_leaks() {
    for (leaked, suffix) in leak_cases() {
        let dir = Scratch::new();
        let out = dir.0.join("missing-output");
        let error = write_test_receipt(&out, &landing(), &leaked, &Interrupts::default(), || {
            Ok(None)
        })
        .unwrap_err();
        let cause = io::Error::from_raw_os_error(nix::libc::ENOENT);
        assert_eq!(
            error,
            format!(
                "{} but report write failed: {cause}{suffix}",
                expected_landing()
            )
        );
        assert_no_receipt(&out);
    }
}

#[test]
fn receipt_rename_failure_leaves_only_the_prepared_receipt_file() {
    for (leaked, suffix) in leak_cases() {
        let dir = Scratch::new();
        let blocked = dir.0.join("report.json");
        fs::create_dir(&blocked).unwrap();
        let landed = landing();
        let error = write_test_receipt(&dir.0, &landed, &leaked, &Interrupts::default(), || {
            Ok(None)
        })
        .unwrap_err();
        let cause = io::Error::from_raw_os_error(nix::libc::EISDIR);
        assert_eq!(
            error,
            format!(
                "{} but report write failed: {cause}{suffix}",
                expected_landing()
            )
        );
        assert!(blocked.is_dir());
        assert_receipt(&dir.0.join("report.json.tmp"), &landed, &leaked);
    }
}

#[test]
fn receipt_records_the_landing_and_leaks_after_successful_verification() {
    for (leaked, suffix) in leak_cases() {
        let dir = Scratch::new();
        let landed = landing();
        let result = write_test_receipt(&dir.0, &landed, &leaked, &Interrupts::default(), || {
            Ok(None)
        });
        if leaked.is_empty() {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(
                result,
                Err(format!(
                    "{} and was verified on a pinned mount, but cleanup failed{suffix}",
                    expected_landing()
                ))
            );
        }
        assert_receipt(&dir.0.join("report.json"), &landed, &leaked);
        assert_absent(&dir.0.join("report.json.tmp"));
    }
}

fn leak_cases() -> [(Vec<LeakedRoot>, &'static str); 2] {
    [
        (Vec::new(), ""),
        (
            vec![
                LeakedRoot {
                    link: "/scratch/roots/a.gc".into(),
                    why: "permission denied".into(),
                },
                LeakedRoot {
                    link: "/scratch/roots/b.gc".into(),
                    why: "read-only file system".into(),
                },
            ],
            concat!(
                ". 2 leaked GC root link(s) or directories: [",
                "LeakedRoot { link: \"/scratch/roots/a.gc\", why: \"permission denied\" }, ",
                "LeakedRoot { link: \"/scratch/roots/b.gc\", why: \"read-only file system\" }]"
            ),
        ),
    ]
}

pub(super) fn expected_landing() -> String {
    format!("landed release seq=3 root={}", GrainId::of(b"signed root"))
}

#[track_caller]
pub(super) fn assert_receipt(path: &Path, landed: &Published, leaked: &[LeakedRoot]) {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["object_count"], 1);
    assert_eq!(report["total_nar_bytes"], 42);
    assert_eq!(report["seq"], landed.receipt.seq);
    assert_receipt_fields(&report, &landed.receipt, PUBLISHER, &scripted_manifest());
    let entries = report["leaked_roots"].as_array().unwrap();
    assert_eq!(entries.len(), leaked.len());
    for (entry, leak) in entries.iter().zip(leaked) {
        assert_eq!(
            entry,
            &serde_json::json!({ "link": leak.link, "why": leak.why })
        );
    }
}

#[track_caller]
fn assert_receipt_fields(
    report: &serde_json::Value,
    expected: &PublicationReceipt,
    publisher: &str,
    manifest_root: &str,
) {
    assert_eq!(report["manifest_root"], manifest_root);
    assert_eq!(
        report["receipt_fields"],
        serde_json::json!({
            "volume": expected.volume,
            "sequence": expected.seq,
            "root": expected.root.to_string(),
            "evidence": expected.descriptor.to_string(),
            "publisher": publisher,
        })
    );
}

/// The manifest root in every scripted report.
fn scripted_manifest() -> String {
    GrainId::of(b"manifest root").to_string()
}

#[track_caller]
pub(super) fn assert_absent(path: &Path) {
    assert_eq!(
        fs::symlink_metadata(path).unwrap_err().kind(),
        io::ErrorKind::NotFound,
        "{}",
        path.display()
    );
}

#[track_caller]
pub(super) fn assert_no_receipt(out: &Path) {
    assert_absent(&out.join("report.json"));
    assert_absent(&out.join("report.json.tmp"));
}

#[track_caller]
pub(super) fn interrupted_receipt_error(
    interrupts: &Interrupts,
    leaked_roots: &[LeakedRoot],
    message: &str,
) -> String {
    refused_receipt(interrupts, leaked_roots, message, || {
        panic!("mount started after stop")
    })
}

#[track_caller]
fn refused_receipt(
    interrupts: &Interrupts,
    leaked_roots: &[LeakedRoot],
    message: &str,
    verify: impl FnOnce() -> Result<Option<String>, String>,
) -> String {
    let dir = Scratch::new();
    let error = write_test_receipt(&dir.0, &landing(), leaked_roots, interrupts, verify)
        .expect_err(message);
    assert_no_receipt(&dir.0);
    error
}

pub(super) fn write_test_receipt(
    out: &Path,
    landed: &Published,
    leaked_roots: &[LeakedRoot],
    interrupts: &Interrupts,
    verify: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<(), String> {
    verify_and_write_receipt(
        out,
        landed,
        Publication {
            manifest_root: GrainId::of(b"manifest root"),
            id: None,
        },
        PUBLISHER,
        leaked_roots,
        interrupts,
        verify,
    )
}

#[test]
fn interrupted_landing_names_every_leftover_root() {
    let dir = Scratch::new();
    let leaks_to_report: Vec<_> = (0..granary_bench::nix_closure::MAX_DIAGNOSTICS + 2)
        .map(|index| {
            let link = dir.0.join(format!("link-{index}.gc"));
            fs::create_dir(&link).unwrap();
            let error = preflight::remove_root_link(&link).unwrap_err();
            LeakedRoot {
                link,
                why: error.to_string(),
            }
        })
        .collect();
    let interrupts = Interrupts::default();
    interrupts.record_stop(nix::libc::SIGTERM);
    let diagnostic = interrupted_receipt_error(&interrupts, &leaks_to_report, WITHHOLD_RECEIPT);
    assert_eq!(
        diagnostic,
        format!(
            "{}: stop requested. {} leaked GC root link(s) or directories: {leaks_to_report:?}",
            expected_landing(),
            leaks_to_report.len()
        )
    );
}

#[derive(Default)]
struct Restage {
    stop_requested: bool,
}

impl NixHost for Restage {
    fn check_stop(&self) -> io::Result<()> {
        if self.stop_requested {
            return Err(io::Error::other("wrapped host requested a stop"));
        }
        Ok(())
    }

    fn run(&mut self, _: Program, _: &[OsString]) -> io::Result<CommandOutput> {
        panic!("only restaging is scripted");
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        let bytes = object.store_path();
        fs::write(dest, &bytes)?;
        Ok(u64::try_from(bytes.len()).unwrap())
    }

    fn remove_root(&mut self, _: &Path) -> io::Result<()> {
        panic!("only restaging is scripted");
    }
}

#[test]
fn stoppable_nix_checks_for_stop_and_delegates_restage() {
    let interrupts = Interrupts::default();
    let mut nix = stoppable_nix(Restage::default(), &interrupts);
    let dir = Scratch::new();
    let dest = dir.0.join("restored");
    let object = StoreBasename::from_store_path(ROOT).unwrap();
    nix.check_stop().unwrap();
    assert_eq!(nix.restage(&object, &dest).unwrap(), ROOT.len() as u64);
    assert_eq!(fs::read(&dest).unwrap(), ROOT.as_bytes());

    interrupts.record_stop(nix::libc::SIGTERM);
    assert_eq!(
        nix.check_stop().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
}

#[test]
fn stoppable_nix_propagates_wrapped_stop_refusal() {
    let interrupts = Interrupts::default();
    let nix = stoppable_nix(
        Restage {
            stop_requested: true,
        },
        &interrupts,
    );

    let error = nix.check_stop().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "wrapped host requested a stop");

    interrupts.record_stop(nix::libc::SIGTERM);
    assert_eq!(
        nix.check_stop().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
}

#[test]
fn stop_before_gran_publish_prevents_child_from_starting() {
    let interrupts = Interrupts::default();
    interrupts.record_stop(nix::libc::SIGTERM);
    let dir = Scratch::new();
    let marker = dir.0.join("started");
    let mut gran = Stoppable {
        host: GranProcess::new("/bin/sh".into()),
        interrupts: &interrupts,
    };
    let result = gran.read_stdout(&mark_child_start(&marker), read_all);
    assert!(!marker.exists(), "gran publish started after stop");
    let error =
        result.expect_err("a stop before admission must prevent gran publish from starting");
    assert!(
        matches!(&error, StreamError::NotStarted(e) if e.kind() == io::ErrorKind::Interrupted),
        "{error:?}"
    );
}

#[test]
fn stop_after_gran_pre_start_check_lets_child_finish() {
    let interrupts = Interrupts::default();
    let dir = Scratch::new();
    let marker = dir.0.join("started");
    let mut gran = Stoppable {
        host: StopBeforeSpawn(&interrupts),
        interrupts: &interrupts,
    };
    let output = gran
        .read_stdout(&mark_child_start(&marker), read_all)
        .unwrap();
    assert!(marker.is_file(), "gran publish must have started");
    assert_eq!(output.status, Some(0), "gran publish must have exited");
    assert_eq!(interrupts.signal(), nix::libc::SIGTERM);
}

fn mark_child_start(marker: &Path) -> [OsString; 4] {
    ["-c".into(), ": > \"$1\"".into(), "sh".into(), marker.into()]
}

struct StopBeforeSpawn<'a>(&'a Interrupts);

impl GranHost for StopBeforeSpawn<'_> {
    fn run(&mut self, _: &[OsString]) -> io::Result<CommandOutput> {
        panic!("publication reads stdout")
    }

    fn read_stdout<T>(
        &mut self,
        args: &[OsString],
        read: impl FnOnce(&mut dyn io::Read) -> io::Result<T>,
    ) -> Result<StreamOutput<T>, StreamError> {
        self.0.record_stop(nix::libc::SIGTERM);
        GranProcess::new("/bin/sh".into()).read_stdout(args, read)
    }

    fn executable(&self) -> &Path {
        Path::new("/bin/sh")
    }
}

pub(super) fn read_all(stdout: &mut dyn io::Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stdout.read_to_end(&mut bytes)?;
    Ok(bytes)
}
