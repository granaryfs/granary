// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! To publish and verify a real release, use a Linux host with FUSE, a server,
//! a publisher seed file accepted by gran and its Ed25519 public key.
//! Each object in the realized closure must carry a signature that verifies
//! with the trusted Nix public key.
//!
//! ```sh
//! GRANARY_NIX_ROOT=/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3 \
//! GRANARY_NIX_BIN=/nix/var/nix/profiles/default/bin \
//! GRANARY_NIX_RELEASE_OUT=/tmp/granary-artifact-nix-release-out \
//! GRANARY_NIX_TRUSTED_PUBLIC_KEY=cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY= \
//! GRANARY_GRAN=/tools/gran \
//! GRANARY_VOLUME=nix-releases GRANARY_KEY_SEED=/keys/publisher \
//! GRANARY_PUBLISHER_KEY=ed25519:PUBLIC_KEY_HEX \
//! GRANARY_ENDPOINT=https://localhost:8443 GRANARY_PIN=sha256/SPKI_PIN \
//!   cargo test --offline --locked -p granary-artifact-distribution --features nix-release --test nix_closure_native \
//!     native_release_publishes_and_reads_back -- --ignored --nocapture
//! ```
//!
//! This uses a server without an authority that allows unauthenticated writes.
//! To publish through a publication authority, add the enrolled writer:
//!
//! ```sh
//! GRANARY_CLIENT_CERT=/keys/client.crt GRANARY_CLIENT_KEY=/keys/client.key \
//! GRANARY_CREDENTIAL_CONTEXT=team \
//! ```
//!
//! The output directory must be fresh and the volume empty. The test leaves the checked
//! binary cache, the state of the run and report.json there. At the end it
//! repeats the command, which must publish nothing. The report includes the fields for
//! the pilot receipt. One pinned mount observes the signed root and manifest
//! root from the landed report, then compares the exact served tree with the
//! checked paths and bytes.

use std::fs;
use std::path::Path;
use std::process::Command;

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for this ignored test"))
}

#[test]
#[ignore = "needs qualified Nix, a signed realized closure, an empty volume and a Linux GranaryFS venue with FUSE"]
fn native_release_publishes_and_reads_back() {
    use granary_artifact_distribution::nix_release::release::DESCRIPTOR_FILE;
    use granary_bench::json::Json;
    use granary_core::hash::GrainId;

    let out = var("GRANARY_NIX_RELEASE_OUT");
    let volume = var("GRANARY_VOLUME");
    let key = var("GRANARY_PUBLISHER_KEY");
    let mut route = vec!["--publish-mode".to_owned(), "legacy-server".to_owned()];
    if let Ok(certificate) = std::env::var("GRANARY_CLIENT_CERT") {
        // The authority is the default.
        route = vec!["--client-cert".into(), certificate];
        for (option, name) in [
            ("--client-key", "GRANARY_CLIENT_KEY"),
            ("--credential-context", "GRANARY_CREDENTIAL_CONTEXT"),
        ] {
            route.extend([option.into(), var(name)]);
        }
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_granary-artifact-nix-release"));
    command
        .args([
            "--nix-bin",
            &var("GRANARY_NIX_BIN"),
            "--gran",
            &var("GRANARY_GRAN"),
            "--volume",
            &volume,
            "--key-seed",
            &var("GRANARY_KEY_SEED"),
            "--publisher-key",
            &key,
            "--endpoint",
            &var("GRANARY_ENDPOINT"),
            "--pin",
            &var("GRANARY_PIN"),
            "--root",
            &var("GRANARY_NIX_ROOT"),
            "--trusted-public-key",
            &var("GRANARY_NIX_TRUSTED_PUBLIC_KEY"),
            "--output-dir",
            &out,
        ])
        .args(&route);
    let result = command.output().expect("run granary-artifact-nix-release");
    assert!(
        result.status.success(),
        "release failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );

    let out = Path::new(&out);
    let bytes = fs::read(out.join("release").join(DESCRIPTOR_FILE)).expect("release descriptor");
    let evidence = GrainId::of(&bytes).to_string();
    let report = fs::read_to_string(out.join("report.json")).expect("read report");
    let report = Json::parse(&report).expect("parse report");
    assert_eq!(report.get("leaked_roots"), Some(&Json::Arr(Vec::new())));
    // The GC roots, the staged copy and the store are gone.
    let mut names: Vec<_> = fs::read_dir(out)
        .expect("output directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "lock",
            "path-info.json",
            "publish.stdout",
            "release",
            "report.json",
            "run.json"
        ]
    );
    assert_eq!(report.get("descriptor_id"), Some(&Json::s(&evidence)));
    let fields = report.get("receipt_fields").expect("receipt fields");
    assert_eq!(fields.get("evidence"), Some(&Json::s(evidence)));
    assert_eq!(fields.get("volume"), Some(&Json::s(volume)));
    assert_eq!(fields.get("publisher"), Some(&Json::s(key)));
    assert!(matches!(fields.get("sequence"), Some(Json::UInt(seq)) if *seq > 0));
    assert_eq!(fields.get("sequence"), report.get("seq"));
    assert_eq!(fields.get("root"), report.get("root"));
    assert!(matches!(fields.get("root"), Some(Json::Str(root)) if root.parse::<GrainId>().is_ok()));

    let repeat = command.output().expect("repeat the finished run");
    let stdout = String::from_utf8_lossy(&repeat.stdout);
    assert!(repeat.status.success(), "{repeat:?}");
    assert!(
        stdout.starts_with("This run was finished earlier: landed "),
        "{stdout}"
    );
    assert!(
        stdout.trim_end().ends_with("Nothing new was published"),
        "{stdout}"
    );
}
