// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Cross-crate entry to the numbered checks with a reproducible run name.

use std::collections::BTreeSet;

pub use super::numbered_client::NumberedClient;
use super::{
    ConditionError, NumberedProbeReport, NumberedTarget, PaginatedListStore, Path, ProbeLimits,
    check_numbered_targets_with_listing,
};

/// Runs the numbered scratch checks with caller-supplied handles and run name.
///
/// With no listing handles this runs the numbered storage check. Supply the
/// second handle's listing interface for each target to also check listings.
///
/// # Errors
///
/// Returns the production probe's preflight, request or observation failure.
///
/// # Panics
///
/// Requires a Tokio runtime with time enabled.
///
/// # Cancellation safety
///
/// Keep `pending` after dropping the future. A create can take effect after
/// the caller stops waiting.
pub async fn check_numbered<C: NumberedClient>(
    first: NumberedTarget<'_, C>,
    second: Option<NumberedTarget<'_, C>>,
    limits: ProbeLimits,
    pending: &mut BTreeSet<Path>,
    run: &str,
    listings: [Option<&dyn PaginatedListStore>; 2],
) -> Result<NumberedProbeReport, ConditionError> {
    check_numbered_targets_with_listing(first, second, limits, pending, run, listings).await
}
