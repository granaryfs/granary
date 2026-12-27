// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::path_info::{Entry, NarHash, ObjectInfo};
use super::store_path::StoreBasename;

pub(super) const CA: &str = "fixed:r:sha256:0000000000000000000000000000000000000000000000000000";
pub(super) const GLIBC: &str = "754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57";
pub(super) const HELLO: &str = "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3";
pub(super) const HELLO_DRV: &str = "cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv";
/// Observed: the closure of [`HELLO_V2`] with `--json-format 1`.
pub(super) const HELLO_V1: &str =
    include_str!("../../tests/fixtures/nix/hello-2.12.3.path-info-v1.json");
/// Observed: `nix path-info --json --json-format 2 --recursive` of hello,
/// nix 2.34.6 (provenance in tests/fixtures/nix/README.md).
pub(super) const HELLO_V2: &str =
    include_str!("../../tests/fixtures/nix/hello-2.12.3.path-info-v2.json");
pub(super) const LIBGCC: &str = "5yk9i4x442q0gi3xhjwlkmzq30m8dxmr-xgcc-16.2.0-libgcc";
pub(super) const LIBIDN2: &str = "b595iz5p53fs9lgf9204vrcmis10b2pp-libidn2-2.3.8";
pub(super) const LIBUNISTRING: &str = "f2i0dpmh1pbk1mbjn4kbp1ddixm946ma-libunistring-1.4.2";

#[track_caller]
pub(super) fn n(s: &str) -> StoreBasename {
    StoreBasename::parse(s).expect(s)
}

/// A synthetic basename: `i` in the hash part, `name` after it.
#[track_caller]
pub(super) fn syn(i: usize, name: &str) -> StoreBasename {
    n(&format!("{i:032}-{name}"))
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
