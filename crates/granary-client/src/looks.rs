// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! When does a running mount look for a newer version?
//!
//! A look can start when somebody enters a folder, and when a timer ends. A
//! mount uses one of them or both. There is one look at a time, whatever
//! started it, and its end starts both waits again. So a mount that is entered
//! often never uses its timer.
//!
//! Nothing here knows how a look ends. So a failure cannot bring the next one
//! forward, and an outage costs each mount the looks that it makes anyway.
//!
//! The waits count the time in which the computer runs. One that wakes up from
//! a sleep goes on with the rest of them.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::RecoveryDelay as _;
use crate::sync::{RuntimeSeams, SyncRuntime};

/// An entry starts no look sooner than this after the last one ended.
const ENTRY_INTERVAL: Duration = Duration::from_mins(1);

/// An entry waits for a look until the look is this old.
const ENTRY_BUDGET: Duration = Duration::from_secs(2);

/// The timer starts a look 15 to 20 minutes after the last one ended.
const TIMER_INTERVAL: Duration = Duration::from_mins(15);
const TIMER_JITTER: Duration = Duration::from_mins(5);

/// Decides when one mount looks for a newer version.
///
/// It calls `look` for each look, which ends when its future does. Until then
/// the look keeps this value and everything that `look` holds alive. So `look`
/// needs a time limit of its own, and must not hold the mount itself.
pub(crate) struct Looks<E, L> {
    runtime: Arc<E>,
    look: L,
    state: watch::Sender<State>,
}

#[derive(Debug, Clone, Copy)]
struct State {
    /// When the look that runs now started.
    running_since: Option<Instant>,
    /// How many looks have ended.
    ended: u64,
    /// From when on an entry may start a look.
    entry_due: Instant,
    /// When the timer starts a look.
    timer_due: Instant,
}

/// What starts a look.
#[derive(Debug, Clone, Copy)]
enum Trigger {
    Entry,
    Timer,
}

impl State {
    /// Starts both waits for the next look at `now`.
    fn schedule_next(&mut self, now: Instant, timer: Duration) {
        self.entry_due = now + ENTRY_INTERVAL;
        self.timer_due = now + timer;
    }
}

/// The look that runs. Its end counts also when it panics or is dropped.
struct Running<E: SyncRuntime, L>(Arc<Looks<E, L>>);

impl<E: SyncRuntime, L> Drop for Running<E, L> {
    fn drop(&mut self) {
        let Looks { runtime, state, .. } = &*self.0;
        let timer = TIMER_INTERVAL + RuntimeSeams(&**runtime).jitter(TIMER_JITTER);
        state.send_modify(|state| {
            state.running_since = None;
            state.ended += 1;
            state.schedule_next(runtime.now(), timer);
        });
    }
}

impl<E, L, F> Looks<E, L>
where
    E: SyncRuntime + 'static,
    L: Fn() -> F + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    /// Creates the schedule of a mount that starts now with the newest version.
    ///
    /// The timer starts its first look at a random moment of the first 20
    /// minutes. So mounts that started together do not look together.
    pub(crate) fn new(runtime: Arc<E>, look: L) -> Self {
        let now = runtime.now();
        let first = RuntimeSeams(&*runtime).jitter(TIMER_INTERVAL + TIMER_JITTER);
        let mut state = State {
            running_since: None,
            ended: 0,
            entry_due: now,
            timer_due: now,
        };
        state.schedule_next(now, first);
        Self {
            runtime,
            look,
            state: watch::Sender::new(state),
        }
    }

    /// Looks for an entry if the last look ended a minute ago, and waits for
    /// the look that runs until it is two seconds old. It goes on after that,
    /// and the entry takes the version at hand.
    ///
    /// So no entry waits longer than two seconds, and a look that hangs makes
    /// entries wait only in its first two seconds.
    ///
    /// # Cancellation safety
    ///
    /// Dropping the entry only ends its waiting. A look that it started goes
    /// on.
    pub(crate) async fn enter(self: &Arc<Self>) {
        if let Some((since, ended)) = self.start(Trigger::Entry) {
            // A look that is not done in time is the normal case here.
            let _late = self
                .runtime
                .timeout_at(since + ENTRY_BUDGET, self.wait_for_end(ended))
                .await;
        }
    }

    /// Starts a look each time the timer ends. It never returns.
    ///
    /// # Cancellation safety
    ///
    /// Dropping it stops only the timer. A look that runs goes on, and entries
    /// still start looks.
    pub(crate) async fn run_timer(self: Arc<Self>) {
        loop {
            let due = self.state.borrow().timer_due;
            match due.checked_duration_since(self.runtime.now()) {
                // Another look can end meanwhile and move the timer.
                Some(left) if !left.is_zero() => self.runtime.sleep(left).await,
                _ => {
                    if let Some((_since, ended)) = self.start(Trigger::Timer) {
                        self.wait_for_end(ended).await;
                    }
                }
            }
        }
    }

    /// Starts a look if none runs and `trigger` may start one. Answers since
    /// when the look runs and how many ended before it, or `None` when the
    /// last look is not long enough ago.
    fn start(self: &Arc<Self>, trigger: Trigger) -> Option<(Instant, u64)> {
        let now = self.runtime.now();
        let mut look = None;
        let started = self.state.send_if_modified(|state| {
            let due = match trigger {
                Trigger::Entry => state.entry_due,
                Trigger::Timer => state.timer_due,
            };
            let starts = state.running_since.is_none() && now >= due;
            if starts {
                state.running_since = Some(now);
            }
            look = state.running_since.map(|since| (since, state.ended));
            starts
        });
        if started {
            let running = Running(Arc::clone(self));
            // Dropping the answer does not stop the look. The call is inside,
            // so a panic in it ends the look and not the entry or the timer.
            drop(self.runtime.spawn(async move {
                let look = (running.0.look)();
                look.await;
                drop(running);
            }));
        }
        look
    }

    /// Waits until more than `ended` looks have ended.
    async fn wait_for_end(&self, ended: u64) {
        let mut state = self.state.subscribe();
        // The sender lives in `self`, so the channel is never closed.
        let _closed = state.wait_for(|state| state.ended > ended).await;
    }
}

#[cfg(test)]
mod tests;
