// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;

use granary_bench::nix_closure::plan::ClosurePlan;

use super::DESCRIPTOR_FILE;

/// Writes the descriptor file of `plan`.
#[track_caller]
pub(crate) fn write_descriptor(release: &Path, plan: &ClosurePlan) {
    fs::write(release.join(DESCRIPTOR_FILE), plan.descriptor_bytes()).unwrap();
}
