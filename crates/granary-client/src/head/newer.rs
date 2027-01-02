// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Is there a version newer than the one that a mount serves?
//!
//! A look asks for the next version by its number, which is one small read
//! whatever the length of the history. A missing next version does not prove
//! that nothing newer exists: the numbers can have gaps, for example once old
//! versions are deleted. So [`NewestVersion`] keeps the time at which the
//! newest number was last confirmed, and asks for a list when that is long ago.
//!
//! It finds numbers and checks nothing: no signature, no saved minimum and no
//! history. It also decides no trigger. Each call is one look.

use granary_core::rootstore::{RootStore, RootStoreError};
use granary_core::sheaf::Timestamp;

use super::{DiscoveryError, HeadContext, age_ms, forward_probe_or_fallback};

const HOUR_MS: u64 = 60 * 60 * 1000;

/// A list is asked for 20 to 28 hours after the newest number was confirmed.
/// A list costs one page for each 1,000 stored versions, and the wide range
/// spreads the lists of many mounts.
const LIST_WAIT_BASE_MS: u64 = 20 * HOUR_MS;
const LIST_WAIT_SPAN_MS: u64 = 8 * HOUR_MS;

/// After a list that failed, or that disagreed with the numbers the look
/// found, the next one follows after 60 to 84 minutes.
const LIST_AGAIN_BASE_MS: u64 = HOUR_MS;
const LIST_AGAIN_SPAN_MS: u64 = 24 * 60 * 1000;

/// What a look found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    /// The newest version that the look found. Nothing about it is checked.
    Newer(u64),
    /// Nothing newer than the served version.
    Nothing,
    /// A list names an older version as the newest one, or none at all. The
    /// store was set back to an earlier state.
    Older(Option<u64>),
}

/// When the newest version number of one volume was last confirmed.
#[derive(Debug)]
pub(crate) struct NewestVersion {
    confirmed_at: Timestamp,
    /// When the wait for the next list began.
    listed_at: Timestamp,
    list_wait_ms: u64,
}

impl NewestVersion {
    /// Starts from a list or an accepted version that confirms the newest
    /// number now, as the start of a mount without `--seq` does.
    pub(crate) fn confirmed_now(ctx: &HeadContext) -> Self {
        let now = ctx.now();
        Self {
            confirmed_at: now,
            listed_at: now,
            list_wait_ms: ctx.draw_ms(LIST_WAIT_BASE_MS, LIST_WAIT_SPAN_MS),
        }
    }

    /// When a list or an accepted version last confirmed the newest number.
    pub(crate) fn confirmed_at(&self) -> Timestamp {
        self.confirmed_at
    }

    /// Looks once for a version of `volume` newer than `served`.
    ///
    /// Asks for the versions after `served` until one is missing, and then
    /// for a list if one is due. A look that finds nothing costs one request
    /// for a root, and one list in 20 to 28 hours.
    ///
    /// # Cancellation safety
    ///
    /// A dropped look leaves the times as they were, so the next one asks
    /// again.
    ///
    /// # Errors
    ///
    /// The store's error for a root, or for a list when the look found
    /// nothing newer without it. A failed look keeps the served version
    /// usable. The next one is a normal look, and not a faster retry.
    pub(crate) async fn find_newer<R: RootStore>(
        &mut self,
        ctx: &HeadContext,
        remote: &R,
        volume: &str,
        served: u64,
    ) -> Result<Found, RootStoreError> {
        let (reached, listed) = match forward_probe_or_fallback(remote, volume, served).await {
            Ok(probed) => (probed.seq.max(served), probed.listed.map(Some)),
            Err(DiscoveryError::NoHead) => (served, Some(None)),
            Err(DiscoveryError::Remote(error)) => return Err(error),
        };
        let listed = match listed {
            Some(newest) => newest,
            None if !self.list_is_due(ctx) => return Ok(found(served, reached, Some(reached))),
            None => match remote.max_seq(volume).await {
                Ok(newest) => newest,
                Err(error) => {
                    self.wait_for_list(ctx, LIST_AGAIN_BASE_MS, LIST_AGAIN_SPAN_MS);
                    if reached == served {
                        return Err(error);
                    }
                    return Ok(Found::Newer(reached));
                }
            },
        };
        if listed >= Some(reached) {
            self.confirmed_at = ctx.now();
        }
        if listed == Some(reached) {
            self.wait_for_list(ctx, LIST_WAIT_BASE_MS, LIST_WAIT_SPAN_MS);
        } else {
            self.wait_for_list(ctx, LIST_AGAIN_BASE_MS, LIST_AGAIN_SPAN_MS);
        }
        Ok(found(served, reached, listed))
    }

    /// Whether the wait for the next list is over. A clock that was set back
    /// ends it, because nobody knows how much of it is left.
    fn list_is_due(&self, ctx: &HeadContext) -> bool {
        age_ms(self.listed_at.secs, ctx.now()).is_none_or(|age| age >= self.list_wait_ms)
    }

    /// Starts the wait for the next list.
    fn wait_for_list(&mut self, ctx: &HeadContext, base_ms: u64, span_ms: u64) {
        self.listed_at = ctx.now();
        self.list_wait_ms = ctx.draw_ms(base_ms, span_ms);
    }
}

/// Compares the served version with the highest one that the look reached by
/// its number and the newest one that the store lists.
fn found(served: u64, reached: u64, listed: Option<u64>) -> Found {
    match listed.max(Some(reached)) {
        Some(newest) if newest > served => Found::Newer(newest),
        _ if listed < Some(served) => Found::Older(listed),
        _ => Found::Nothing,
    }
}

#[cfg(test)]
mod tests;
