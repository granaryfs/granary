// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::hash::ContentAddress;
use super::narinfo::TrustedPublicKey;
use super::path_info::{Entry, NarHash, ObjectInfo};
use super::plan::{ClosurePlan, plan};
use super::store_path::StoreBasename;

pub(super) const NAME: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";
pub(super) const NARINFO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g.narinfo";
pub(super) const NAR_HASH: &str = "1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s";
pub(super) const NAR_PATH: &str = "nar/1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s.nar";
pub(super) const KEY: &str = "test-cache-1";
pub(super) const CACHE_INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 0\nPriority: 30\n";

fn test_key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap()
}

pub(super) fn trusted_public_key() -> TrustedPublicKey {
    format!("{KEY}:{}", STANDARD.encode(test_key().public_key()))
        .parse()
        .unwrap()
}

pub(super) fn narinfo_text(name: &str, hash: &str, size: u64, references: &str) -> String {
    format!(
        "StorePath: /nix/store/{name}\nURL: nar/{hash}.nar\nCompression: none\n\
         FileHash: sha256:{hash}\nFileSize: {size}\nNarHash: sha256:{hash}\n\
         NarSize: {size}\nReferences: {references}\n"
    )
}

pub(super) fn signed_narinfo(name: &str, hash: &str, size: u64, references: &[&str]) -> String {
    let fingerprint = format!(
        "1;/nix/store/{name};sha256:{hash};{size};{}",
        references
            .iter()
            .map(|name| format!("/nix/store/{name}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let signature = STANDARD.encode(test_key().sign(fingerprint.as_bytes()));
    format!(
        "{}Sig: {KEY}:{signature}\n",
        narinfo_text(name, hash, size, &references.join(" "))
    )
}

pub(super) fn narinfo() -> String {
    signed_narinfo(NAME, NAR_HASH, 3, &[NAME])
        + "Deriver: cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv\n"
}

pub(super) fn closure() -> ClosurePlan {
    closure_with_ca(None)
}

pub(super) fn closure_with_ca(ca: Option<&str>) -> ClosurePlan {
    let name = StoreBasename::parse(NAME).unwrap();
    let entry = Entry::Valid(ObjectInfo {
        name: name.clone(),
        nar_hash: NarHash::parse("sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=").unwrap(),
        nar_size: 3,
        content_address: ca.map(|text| ContentAddress::parse(text).expect("valid fixture CA")),
        references: vec![name.clone()],
    });
    plan(&[name], vec![entry]).unwrap()
}

pub(super) fn populate_cache(release: &Path) {
    fs::create_dir(release.join("nar")).unwrap();
    fs::write(release.join("nix-cache-info"), CACHE_INFO).unwrap();
    fs::write(release.join(NARINFO), narinfo()).unwrap();
    fs::write(release.join(NAR_PATH), b"abc").unwrap();
}

pub(super) struct Scratch(pub PathBuf);

impl Scratch {
    #[expect(
        clippy::disallowed_methods,
        reason = "process-scoped test scratch directories"
    )]
    pub(super) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        loop {
            let ordinal = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!(
                "granary-nix-release-{}-{ordinal}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("create fixture: {e}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
