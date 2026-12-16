// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const PUBLISHER: &str =
    "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub(crate) fn matching_seed(base: &Path) -> PathBuf {
    let seed = base.join("seed");
    fs::File::create_new(&seed).unwrap();
    fs::write(base.join("seed.pub"), [0xaa_u8; 32]).unwrap();
    seed
}
