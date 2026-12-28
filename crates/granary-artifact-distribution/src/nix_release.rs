// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Nix binary cache publication and pinned mount verification.
//!
//! The [preflight] holds the GC roots while [`gran_publish`] publishes the release.
//!
//! - [`narinfo`]: parsing the cache's per-object metadata.
//! - [`release`]: checking the generated cache and descriptor against the plan.
//! - [`gran_publish`]: publishing the cache and verifying the served tree in one pinned mount.
//! - [`cli`], [`regular_file`] and [`stoppable_nix`]: argument, input and stop
//!   handling shared by the publisher and checker executables.

use granary_bench::nix_closure::{
    MAX_DIAGNOSTICS, fmt_problems, hash, path_info, plan, preflight, store_path,
};

mod cache_url;
pub mod cli;
pub mod gran_publish;
pub mod narinfo;
pub mod regular_file;
pub mod release;
pub mod stoppable_nix;

#[cfg(test)]
mod tests;
