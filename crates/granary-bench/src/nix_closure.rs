// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A dry-run closure planner and staging preflight for Nix store objects
//! that are already realized on the host.
//!
//! It turns a set of already-built Nix outputs into a checked, staged tree.
//! The Nix release publisher and the native acceptance tests use it. It never
//! publishes: the caller supplies a [`preflight::ClosurePublisher`]. The
//! preflight calls it after the checks of the staged copy passed, and then checks
//! its receipt.
//!
//! The planner is pinned to ONE client and ONE output schema, named by
//! [`QUALIFIED_NIX_VERSION`] and [`path_info::PATH_INFO_FORMAT`].
//! Any other client version, schema version or unknown field is refused
//! rather than interpreted: a schema drift must surface as a refusal, not as
//! a silently different closure.
//!
//! The submodules split along one-way seams:
//! - [`store_path`]: what a store object basename may be.
//! - [`hash`]: nix32 hashes and Nix content addresses.
//! - [`path_info`]: parsing one `nix path-info` answer into entries.
//! - [`plan`]: turning entries into a complete, deduplicated closure.
//! - [`staging`]: proving a staged copy is representable in a `GranaryFS` tree.
//! - [`preflight`]: the command boundary, GC-root lifetime and call order.

use core::fmt;

pub mod hash;
pub mod path_info;
pub mod plan;
pub mod preflight;
pub mod staging;
pub mod store_path;

/// The exact `nix --version` line of the one client the planner is
/// qualified against. The project names no qualified Nix version, so this is
/// the version its fixtures were recorded with; a different client is
/// refused, not assumed compatible.
pub const QUALIFIED_NIX_VERSION: &str = "nix (Nix) 2.34.6";

/// Upper bound on the problems one refusal reports. The total count is
/// always reported, so a long list is visibly truncated, never silently.
pub const MAX_DIAGNOSTICS: usize = 16;

/// Write the total count, the listed problems and how many are not listed.
///
/// # Errors
/// The formatter refused the text.
pub fn fmt_problems(
    f: &mut fmt::Formatter<'_>,
    total: usize,
    problems: &[impl fmt::Display],
) -> fmt::Result {
    write!(f, "{total} problem(s)")?;
    for problem in problems {
        write!(f, "; {problem}")?;
    }
    let omitted = total.saturating_sub(problems.len());
    if omitted > 0 {
        write!(f, "; {omitted} more not shown")?;
    }
    Ok(())
}

#[cfg(test)]
mod fixtures;
