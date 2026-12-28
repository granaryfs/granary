// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Percentiles for the measurement harnesses.

/// Nearest-rank percentile of timing samples in nanoseconds.
///
/// # Errors
///
/// Returns an error for an empty population or a percentage outside 1..=100.
pub fn quantile(values: &[u128], percent: usize) -> Result<u128, &'static str> {
    if values.is_empty() {
        return Err("no successful samples");
    }
    if !(1..=100).contains(&percent) {
        return Err("invalid percentile");
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted
        .get(nearest_rank(sorted.len(), percent)?.saturating_sub(1))
        .copied()
        .ok_or("invalid percentile")
}

fn nearest_rank(len: usize, percent: usize) -> Result<usize, &'static str> {
    let rank = (len as u128 * percent as u128).div_ceil(100);
    usize::try_from(rank).map_err(|_| "invalid percentile")
}

/// Shows the result of a timing test. The subscriber lives only for this line,
/// so it costs nothing while the test measures.
#[cfg(test)]
pub(crate) fn report_timing(result: &str) {
    let subscriber = tracing_subscriber::fmt().with_test_writer().finish();
    tracing::subscriber::with_default(subscriber, || tracing::info!("{result}"));
}

#[cfg(test)]
mod tests;
