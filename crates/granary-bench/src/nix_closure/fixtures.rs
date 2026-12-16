// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::path_info::{Entry, NarHash, ObjectInfo};
use super::store_path::StoreBasename;

pub(super) const CA: &str = "fixed:r:sha256:0000000000000000000000000000000000000000000000000000";
pub(super) const LIBIDN2: &str = "b595iz5p53fs9lgf9204vrcmis10b2pp-libidn2-2.3.8";
pub(super) const LIBUNISTRING: &str = "f2i0dpmh1pbk1mbjn4kbp1ddixm946ma-libunistring-1.4.2";

pub(super) fn n(s: &str) -> StoreBasename {
    StoreBasename::parse(s).expect(s)
}

/// Use different `hash_byte` values to model conflicting NAR hashes.
pub(super) fn info(
    name: &StoreBasename,
    hash_byte: char,
    size: u64,
    refs: &[&StoreBasename],
) -> Entry {
    let mut references: Vec<StoreBasename> = refs.iter().map(|r| (*r).clone()).collect();
    references.sort();
    Entry::Valid(ObjectInfo {
        name: name.clone(),
        nar_hash: NarHash::parse(&format!("sha256-{}A=", hash_byte.to_string().repeat(42)))
            .expect("hash"),
        nar_size: size,
        content_address: None,
        references,
    })
}
