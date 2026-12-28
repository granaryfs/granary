// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use granary_bench::nix_closure::preflight::Program;

use super::{TrustedPublicKey, file_cache_url};

pub(crate) const NAME: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";
pub(crate) const NARINFO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g.narinfo";
pub(crate) const NAR_BYTES: &[u8] = b"abc";
pub(crate) const NAR_SRI: &str = "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
pub(crate) const NAR_HASH: &str = "1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s";
pub(crate) const NAR_PATH: &str = "nar/1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s.nar";
pub(crate) const KEY: &str = "test-cache-1";
pub(crate) const CACHE_INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 0\nPriority: 30\n";

fn test_key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap()
}

pub(crate) fn trusted_public_key() -> TrustedPublicKey {
    format!("{KEY}:{}", STANDARD.encode(test_key().public_key()))
        .parse()
        .unwrap()
}

pub(crate) fn narinfo_text(name: &str, hash: &str, size: u64, references: &str) -> String {
    format!(
        "StorePath: /nix/store/{name}\nURL: nar/{hash}.nar\nCompression: none\n\
         FileHash: sha256:{hash}\nFileSize: {size}\nNarHash: sha256:{hash}\n\
         NarSize: {size}\nReferences: {references}\n"
    )
}

pub(crate) fn signed_narinfo(name: &str, hash: &str, size: u64, references: &[&str]) -> String {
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

pub(crate) fn narinfo() -> String {
    let size = u64::try_from(NAR_BYTES.len()).unwrap();
    signed_narinfo(NAME, NAR_HASH, size, &[NAME])
        + "Deriver: cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv\n"
}

#[track_caller]
pub(crate) fn populate_cache(release: &Path) {
    fs::create_dir(release.join("nar")).unwrap();
    fs::write(release.join("nix-cache-info"), CACHE_INFO).unwrap();
    fs::write(release.join(NARINFO), narinfo()).unwrap();
    fs::write(release.join(NAR_PATH), NAR_BYTES).unwrap();
}

#[track_caller]
pub(crate) fn fake_nix_copy(release: &Path, program: Program, args: &[OsString]) {
    assert_eq!(program, Program::Nix);
    assert_eq!(
        args,
        [
            OsString::from("copy"),
            "--to".into(),
            file_cache_url(release).into(),
            format!("/nix/store/{NAME}").into(),
        ]
    );
    populate_cache(release);
    fs::create_dir(release.join("realisations")).unwrap();
}
