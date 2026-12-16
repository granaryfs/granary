// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fixed-order polling of two borrowed futures.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Which of a [`race`]'s two futures finished first.
#[derive(Debug)]
pub(crate) enum Raced<A, B> {
    /// The first.
    First(A),
    /// The second.
    Second(B),
}

/// Polls `first`, then `second`, on each poll, and finishes with the
/// first one to finish. Neither is dropped: both are borrowed, so the one
/// that did not finish stays where its owner pinned it, to be polled
/// again or driven to its end. The fixed order makes a run a function of
/// the schedule alone.
pub(crate) struct Race<'a, A: Future, B: Future> {
    first: Pin<&'a mut A>,
    second: Pin<&'a mut B>,
}

impl<A: Future, B: Future> std::fmt::Debug for Race<'_, A, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Race").finish_non_exhaustive()
    }
}

/// Race `first` against `second` (see [`Race`]). Neither may have
/// finished already.
pub(crate) const fn race<'a, A: Future, B: Future>(
    first: Pin<&'a mut A>,
    second: Pin<&'a mut B>,
) -> Race<'a, A, B> {
    Race { first, second }
}

impl<A: Future, B: Future> Future for Race<'_, A, B> {
    type Output = Raced<A::Output, B::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(out) = this.first.as_mut().poll(cx) {
            return Poll::Ready(Raced::First(out));
        }
        if let Poll::Ready(out) = this.second.as_mut().poll(cx) {
            return Poll::Ready(Raced::Second(out));
        }
        Poll::Pending
    }
}
