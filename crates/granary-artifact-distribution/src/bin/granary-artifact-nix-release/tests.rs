// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_bench::nix_closure::path_info::{Entry, NarHash, ObjectInfo};
use granary_bench::nix_closure::plan::plan;

const ROOT: &str = "/nix/store/00000000000000000000000000000000-root";
const PUBLISHER: &str = "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NIX_PUBLIC_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

fn flags() -> Vec<OsString> {
    [
        "--nix-bin",
        "/tools/nix",
        "--gran",
        "/tools/gran",
        "--writer-dir",
        "/release/writer",
        "--volume",
        "release",
        "--key-seed",
        "/keys/signing-seed",
        "--publisher-key",
        PUBLISHER,
        "--endpoint",
        "https://localhost:8443",
        "--pin",
        "sha256/abc",
        "--pin",
        "sha256/def",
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
        (vec!["--publish-mode", "auto"], "unknown release option"),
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
    let mut missing_pin = flags();
    missing_pin.drain(14..18);
    assert!(Args::parse(missing_pin).unwrap_err().contains("TLS pin"));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "process-scoped CLI test directory"
)]
fn cli_requires_an_existing_regular_seed_before_preflight() {
    let scratch = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "granary-artifact-nix-release-cli-{}",
        std::process::id()
    ));
    fs::create_dir(&scratch).unwrap();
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
        *raw.get_mut(9).unwrap() = seed.as_os_str().into();
        *raw.last_mut().unwrap() = output.as_os_str().into();
        let error = Args::parse(raw).and_then(run).unwrap_err();
        (error, output.exists())
    });
    fs::remove_dir_all(scratch).unwrap();
    for (error, output_exists) in failures {
        assert!(
            error.contains("--key-seed must name an existing regular file"),
            "{error}"
        );
        assert!(!output_exists);
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "process-scoped CLI test directory"
)]
fn cli_refuses_an_unpinned_nix_client_before_creating_output() {
    let scratch = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "granary-artifact-nix-release-unpinned-{}",
        std::process::id()
    ));
    fs::create_dir(&scratch).unwrap();
    let seed = scratch.join("seed");
    let output = scratch.join("output");
    fs::File::create(&seed).unwrap();

    let mut raw = flags();
    *raw.get_mut(1).unwrap() = scratch.as_os_str().into();
    *raw.get_mut(9).unwrap() = seed.as_os_str().into();
    *raw.last_mut().unwrap() = output.as_os_str().into();
    let error = Args::parse(raw).and_then(run).unwrap_err();
    let output_exists = output.exists();
    fs::remove_dir_all(scratch).unwrap();
    assert!(error.starts_with("nix client: "), "{error}");
    assert!(!output_exists);
}

#[test]
fn report_has_receipt_fields_and_cleanup_details() {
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
    let leaks = vec![LeakedRoot {
        link: PathBuf::from("/scratch/link"),
        why: "permission denied".into(),
    }];
    let manifest_root = GrainId::of(b"manifest root");
    let json = report_json(&plan, &receipt, manifest_root, PUBLISHER, &leaks);
    assert_eq!(
        json.get("manifest_root"),
        Some(&Json::s(manifest_root.to_string()))
    );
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
#[expect(
    clippy::disallowed_methods,
    reason = "process-scoped CLI test directory"
)]
fn output_ancestors_others_can_rename_are_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "granary-artifact-nix-release-ancestors-{}",
        std::process::id()
    ));
    fs::create_dir(&base).unwrap();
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
    fs::remove_dir_all(&base).unwrap();
}
