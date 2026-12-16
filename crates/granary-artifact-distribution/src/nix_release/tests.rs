// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::sync::mpsc;
use std::time::Duration;

use super::cache_url::file_cache_url;
use super::hash::ContentAddress;
use super::narinfo::TrustedPublicKey;
use super::path_info::{Entry, NarHash, ObjectInfo};
use super::plan::{ClosurePlan, plan};
use super::store_path::StoreBasename;

mod cache_fixture;
mod publication_report;
mod scratch;
mod signing_seed;

// Register these once here because the binary tests also include their subjects.
#[path = "cache_url/tests.rs"]
mod cache_url_tests;
#[path = "tests/scratch/tests.rs"]
mod scratch_tests;

pub(super) use cache_fixture::{
    KEY, NAME, NAR_HASH, NAR_PATH, NARINFO, fake_nix_copy, narinfo, narinfo_text, populate_cache,
    signed_narinfo, trusted_public_key,
};
use cache_fixture::{NAR_BYTES, NAR_SRI};
pub(super) use publication_report::publication_report;
pub(super) use scratch::Scratch;
pub(super) use signing_seed::{PUBLISHER, matching_seed};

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
