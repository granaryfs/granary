// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use super::cache_url::file_cache_url;
use super::hash::ContentAddress;
use super::narinfo::TrustedPublicKey;
use super::path_info::{Entry, NarHash, ObjectInfo};
use super::plan::{ClosurePlan, plan};
use super::release::DESCRIPTOR_FILE;
use super::store_path::StoreBasename;

mod cache_fixture;
mod descriptor;
mod publication_report;
mod scripted_nix;
mod signing_seed;

// Register this once here because a binary test also includes its subject.
#[path = "cache_url/tests.rs"]
mod cache_url_tests;

pub(super) use crate::scratch::Scratch;
pub(super) use cache_fixture::NAR_BYTES;
use cache_fixture::NAR_SRI;
pub(super) use cache_fixture::{
    KEY, NAME, NAR_HASH, NAR_PATH, NARINFO, fake_nix_copy, narinfo, narinfo_text, populate_cache,
    signed_narinfo, trusted_public_key,
};
pub(super) use descriptor::write_descriptor;
pub(super) use publication_report::{
    PUBLICATION_ID, authority_report, publication_report, unlanded_report,
};
pub(super) use scripted_nix::{NixCase, ScriptedNix, path_info_answer};
pub(super) use signing_seed::{PUBLISHER, matching_seed};

/// Writes the fixed test cache and the descriptor file of `plan`. The cache does
/// not have to satisfy the plan.
#[track_caller]
pub(super) fn write_release(release: &Path, plan: &ClosurePlan) {
    populate_cache(release);
    write_descriptor(release, plan);
}

#[track_caller]
pub(super) fn run_bounded<T: Send + 'static>(
    timeout: Duration,
    message: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (send, receive) = mpsc::channel();
    // A blocked open must not prevent the test from reporting a timeout.
    std::thread::spawn(move || send.send(work()).ok());
    receive.recv_timeout(timeout).expect(message)
}

pub(super) fn closure() -> ClosurePlan {
    closure_with_ca(None)
}

pub(super) fn closure_with_ca(ca: Option<&str>) -> ClosurePlan {
    let name = StoreBasename::parse(NAME).unwrap();
    let entry = Entry::Valid(ObjectInfo {
        name: name.clone(),
        nar_hash: NarHash::parse(NAR_SRI).unwrap(),
        nar_size: u64::try_from(NAR_BYTES.len()).unwrap(),
        content_address: ca.map(|text| ContentAddress::parse(text).expect("valid fixture CA")),
        references: vec![name.clone()],
    });
    plan(&[name], vec![entry]).unwrap()
}
