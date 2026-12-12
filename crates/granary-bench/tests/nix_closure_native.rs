// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The closure preflight against a real Nix store.
//!
//! This ignored test needs an already-realized root and Nix 2.34.6.
//! Both `nix` and `nix-store` in `GRANARY_NIX_BIN` must resolve to
//! executables in `/nix/store`. For a default profile with that client, run
//!
//! ```sh
//! GRANARY_NIX_ROOT=/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3 \
//! GRANARY_NIX_BIN=/nix/var/nix/profiles/default/bin \
//! GRANARY_NIX_OUT=/tmp/nix-closure-out \
//!   cargo test --locked -p granary-bench --test nix_closure_native -- --ignored --nocapture
//! ```
//!
//! It runs every step up to the publisher and stops there with a publisher
//! that refuses, so a pass proves the native commands, the restaged NAR
//! hashes and the staging check. It also checks that the publisher receives
//! the dry-run descriptor byte for byte and the GC root is gone afterwards.
//! It does not publish. `GRANARY_NIX_OUT` names a directory that must not
//! exist yet; the descriptor and the staged tree are left there.

use std::fs;
use std::path::{Path, PathBuf};

use granary_bench::nix_closure::plan::ClosurePlan;
use granary_bench::nix_closure::preflight::{
    self, ClosurePublisher, NixHost, PreflightError, ProcessHost, Program, PublicationReceipt,
};
use granary_bench::nix_closure::staging;
use granary_bench::nix_closure::store_path::StoreBasename;

#[derive(Default)]
struct Refuse {
    descriptors: Vec<Vec<u8>>,
}

impl ClosurePublisher for Refuse {
    fn publish(
        &mut self,
        stage_root: &Path,
        plan: &ClosurePlan,
    ) -> Result<PublicationReceipt, String> {
        self.descriptors.push(plan.descriptor_bytes());
        // Everything the publisher would read is in place when it is called.
        assert!(staging::check(stage_root, plan).is_ok());
        Err("native test publishes nothing".to_owned())
    }
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for this ignored test"))
}

#[test]
#[ignore = "needs store-backed Nix 2.34.6 and a realized GRANARY_NIX_ROOT"]
fn native_preflight_restages_and_checks_a_real_closure() {
    let root = StoreBasename::from_store_path(&var("GRANARY_NIX_ROOT")).expect("store path");
    let bin = PathBuf::from(var("GRANARY_NIX_BIN"));
    let mut host =
        ProcessHost::new(bin.join("nix"), bin.join("nix-store")).expect("store-backed Nix clients");
    let out = PathBuf::from(var("GRANARY_NIX_OUT"));
    fs::create_dir(&out).expect("GRANARY_NIX_OUT must not exist yet");
    let roots_dir = out.join("roots");
    let stage = out.join("stage");
    fs::create_dir(&roots_dir).expect("mkdir");
    fs::create_dir(&stage).expect("mkdir");

    let dry = preflight::dry_run(&mut host, &roots_dir, std::slice::from_ref(&root));
    assert!(dry.leaked_roots.is_empty(), "{:?}", dry.leaked_roots);
    let plan = dry.outcome.expect("dry run");
    let descriptor = out.join("descriptor.json");
    fs::write(&descriptor, plan.descriptor_bytes()).expect("write");

    let mut publisher = Refuse::default();
    let report = preflight::stage_and_publish(
        &mut host,
        &roots_dir,
        &stage,
        std::slice::from_ref(&root),
        &mut publisher,
    );
    assert_eq!(
        report.outcome.expect_err("the publisher refuses"),
        PreflightError::Publish("native test publishes nothing".to_owned())
    );
    assert_eq!(
        publisher.descriptors,
        [fs::read(descriptor).expect("read dry-run descriptor")],
        "the publisher must receive the dry-run descriptor exactly once"
    );
    assert!(report.leaked_roots.is_empty(), "{:?}", report.leaked_roots);

    let roots = host
        .run(Program::NixStore, &preflight::argv::query_roots(&root))
        .expect("query roots");
    assert!(
        roots.status == Some(0),
        "query roots failed: {}",
        String::from_utf8_lossy(&roots.stderr)
    );
    let listed = String::from_utf8_lossy(&roots.stdout);
    let parent = roots_dir.canonicalize().expect("canonical roots parent");
    assert!(
        !listed
            .lines()
            .filter_map(|line| line.split_once(" -> "))
            .any(|(link, _)| Path::new(link).starts_with(&parent)),
        "the preflight's roots must be gone: {listed}"
    );
    assert_eq!(
        fs::read_dir(&roots_dir).expect("roots directory").count(),
        0
    );

    let staged = staging::check(&stage, &plan).expect("staged tree");
    for s in &staged {
        println!("{} {:?}", s.name, s.kind);
    }
    println!(
        "descriptor {} objects {} nar bytes {}",
        plan.descriptor_id(),
        plan.objects().len(),
        plan.total_nar_bytes()
    );
}
