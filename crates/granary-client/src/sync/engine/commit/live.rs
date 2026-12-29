// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The bound writable mount's commit driver and retry schedules.

use super::{CommitDrive, RuntimeSeams, commit_send_budget, driver::Waited, projected::Resumed};
use crate::sync::engine::{
    Clock, CoordinationError, MonotonicClock, OverlayIo, RuntimeRng, SyncContent, SyncEngine,
    SyncOptions, SyncRemote, SyncRuntime, failure_class,
};
use crate::writable_store::sync_engine::LiveAdmission;
use crate::{
    AuthorityTransport, BackoffCause, BackoffOutcome, CommitFailure, CommitStopCause,
    CommitStopReason, OverlayError, PublicationOutcome, RecoveryIntent, WritableStore,
};
use granary_core::{rng::Rng, secure_random::SecureRandom};
use std::{future::Future as _, sync::Arc, time::Duration};

const OUTAGE_BASES_MS: [u64; 12] = [
    1_000, 1_600, 2_560, 4_096, 6_554, 10_486, 16_777, 26_844, 42_950, 68_719, 109_951, 120_000,
];
const OUTAGE_CAP_MS: u64 = 120_000;

/// Why the live driver ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveEnd {
    /// Shutdown closed user mutations.
    Latched,
    /// The writable store is fenced or poisoned.
    Fenced,
    /// The mount's served view is closed.
    Closed,
}

impl From<LiveEnd> for Option<CommitStopCause> {
    fn from(end: LiveEnd) -> Self {
        match end {
            LiveEnd::Latched => None,
            LiveEnd::Fenced => Some(CommitStopCause::Fenced),
            LiveEnd::Closed => Some(CommitStopCause::Closed),
        }
    }
}

enum Woken {
    Latched,
    Fenced(CoordinationError, u64),
    Answered,
    LaneEnded { landed: bool, answered: bool },
    Elapsed { answered: bool },
}

enum Verdict {
    Stop(LiveEnd),
    Retry {
        pause: Pause,
        entered: Option<BackoffCause>,
    },
}

#[derive(Debug, Clone, Copy)]
struct Pause {
    base: Duration,
    drawn: Duration,
    interrupt_after: Option<Duration>,
}

#[derive(Default)]
struct Schedule {
    outage_step: usize,
    refused_streak: u32,
    outage_attempts: Option<u64>,
    stall_attempts: Option<u64>,
}

impl Schedule {
    /// Schedules an outage retry and reports whether it starts an outage episode.
    fn outage(&mut self, rng: &mut impl Rng) -> (Pause, bool) {
        let entered = self.outage_attempts.is_none();
        *self.outage_attempts.get_or_insert(0) += 1;
        let base_ms = OUTAGE_BASES_MS
            .get(self.outage_step)
            .copied()
            .unwrap_or(OUTAGE_CAP_MS);
        self.outage_step = self.outage_step.saturating_add(1);
        (
            Pause {
                base: Duration::from_millis(base_ms),
                drawn: Duration::from_millis(base_ms * (800 + rng.below(401)) / 1_000),
                interrupt_after: Some(Duration::from_secs(1)),
            },
            entered,
        )
    }

    /// Schedules a refusal retry and reports whether it enters the slow schedule.
    fn stall(&mut self, rng: &mut impl Rng) -> (Pause, bool) {
        self.refused_streak += 1;
        let entered = self.refused_streak == crate::STARTUP_ATTEMPTS;
        if entered {
            self.stall_attempts = Some(u64::from(self.refused_streak));
        } else if let Some(attempts) = &mut self.stall_attempts {
            *attempts += 1;
        }
        let base = if self.refused_streak >= crate::STARTUP_ATTEMPTS {
            crate::writable_store::CAPACITY_RETRY_DELAY
        } else {
            Duration::from_millis(super::startup_retry_ceiling(self.refused_streak - 1))
        };
        let drawn = if self.refused_streak >= crate::STARTUP_ATTEMPTS {
            let base_ms = base.as_secs() * 1_000;
            Duration::from_millis(base_ms * (800 + rng.below(401)) / 1_000)
        } else {
            Duration::from_millis(
                rng.below(super::startup_retry_ceiling(self.refused_streak - 1) + 1),
            )
        };
        (
            Pause {
                base,
                drawn,
                interrupt_after: None,
            },
            entered,
        )
    }

    fn answered(&mut self) {
        self.outage_step = 0;
    }

    fn landed(&mut self) {
        if let Some(attempts) = self.outage_attempts.take() {
            crate::observe::commit_backoff(
                BackoffCause::Outage,
                BackoffOutcome::Recovered { attempts },
            );
        }
        if let Some(attempts) = self.stall_attempts.take() {
            crate::observe::commit_backoff(
                BackoffCause::Stall,
                BackoffOutcome::Recovered { attempts },
            );
        }
        self.outage_step = 0;
        self.refused_streak = 0;
    }
}

impl<P, R, S, C, M, E> SyncEngine<P, R, S, C, M, E>
where
    P: OverlayIo + Send + 'static,
    R: SyncRemote + AuthorityTransport + 'static,
    S: SyncContent + 'static,
    C: Clock + 'static,
    M: MonotonicClock + 'static,
    E: SyncRuntime + 'static,
{
    /// Drive commits for a bound writable mount until shutdown, a fence, or a
    /// closed view ends the loop.
    #[expect(
        clippy::too_many_lines,
        reason = "takeover, construction and retry scheduling remain in one live-driver loop"
    )]
    pub async fn drive_live(
        self: Arc<Self>,
        options: SyncOptions,
        mut secure: impl SecureRandom + Send + 'static,
    ) -> LiveEnd {
        // A submission hold is too late: constructing that lane can block
        // the mounted fsyncs whose acknowledgements precede a disk-loss cut.
        #[cfg(feature = "overlay-fault-tests")]
        if self.faults.armed_at("sync.commit_wait", "background")
            && self
                .fault("sync.commit_wait", "background", 0, None, "none")
                .await
                .is_err()
        {
            self.status_store()
                .record_commit_stop(CommitStopReason::ViewClosed);
            return LiveEnd::Closed;
        }
        let mut schedule = Schedule::default();
        let mut landings = self.commit_landing_count();
        let end = 'live: loop {
            #[cfg(test)]
            if let Some(hook) = self
                .before_live_drive
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                hook();
            }
            let current = self.commit_landing_count();
            if current != landings {
                schedule.landed();
                landings = current;
            }
            let drive_options = background_options(options);
            let step = match self.deadline(drive_options) {
                Ok(deadline) => {
                    match self
                        .take_over_latched(drive_options, deadline, &mut secure)
                        .await
                    {
                        Ok(Resumed::Open) => None,
                        Ok(Resumed::Ended { landed }) => {
                            if landed {
                                schedule.landed();
                            }
                            None
                        }
                        Ok(Resumed::Latched) => break LiveEnd::Latched,
                        Err(error) => Some(error),
                    }
                }
                Err(error) => Some((error, self.commit_landing_count())),
            };
            let step = if let Some(error) = step {
                Some(error)
            } else {
                match self.live_wait(options).await {
                    Ok(Waited::Latched) => break LiveEnd::Latched,
                    Ok(Waited::LaneRetained) => continue,
                    Ok(Waited::Construct) => {
                        let current = self.commit_landing_count();
                        if current != landings {
                            schedule.landed();
                            landings = current;
                        }
                        // A retry may act only on answers newer than this construction.
                        self.take_answered();
                        #[cfg(any(test, feature = "overlay-fault-tests"))]
                        self.live_constructions
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        match self.construct_latched(options, &mut secure).await {
                            Ok(lane) => 'drive: {
                                #[cfg(test)]
                                if let Some(hook) = self
                                    .before_live_commit_drive
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .take()
                                {
                                    hook();
                                }
                                let drive_landings = match self.read_live_admission(true) {
                                    Ok(LiveAdmission::Latched) => break 'live LiveEnd::Latched,
                                    Ok(LiveAdmission::Held { serial, landings })
                                        if serial == lane.serial =>
                                    {
                                        landings
                                    }
                                    Ok(_) => continue 'live,
                                    Err(failure) => break 'drive Some(failure),
                                };
                                let mut delay = RuntimeSeams(self.runtime.as_ref());
                                let result = match self.deadline(drive_options) {
                                    Ok(deadline) => {
                                        Box::pin(self.drive_commit_for(
                                            &lane.with_deadline(deadline),
                                            &mut secure,
                                            &mut delay,
                                            CommitDrive::Background(RecoveryIntent::Continue),
                                            SyncOptions {
                                                deadline: Some(deadline),
                                                ..drive_options
                                            },
                                        ))
                                        .await
                                    }
                                    Err(error) => Err(error),
                                };
                                match result {
                                    Ok(result)
                                        if matches!(
                                            result.outcome,
                                            PublicationOutcome::Landed(_)
                                        ) =>
                                    {
                                        schedule.landed();
                                        continue 'live;
                                    }
                                    Ok(result) => {
                                        let error = result.admission_error();
                                        if error.is_none()
                                            && result.outcome != PublicationOutcome::Pending
                                        {
                                            let _ = self.live_verdict(
                                                &result.unresolved_error(),
                                                None,
                                                drive_landings,
                                            );
                                        }
                                        error.map(|error| (error, drive_landings))
                                    }
                                    Err(CoordinationError::Refused("SyncCommitInFlight")) => {
                                        continue 'live;
                                    }
                                    Err(error) => Some((error, drive_landings)),
                                }
                            }
                            Err((CoordinationError::Overlay(OverlayError::MutationsClosed), _)) => {
                                break LiveEnd::Latched;
                            }
                            Err((CoordinationError::Refused("SyncCommitInFlight"), _)) => continue,
                            Err(failure) => Some(failure),
                        }
                    }
                    Err(error) => Some(error),
                }
            };
            let Some((error, failed_at)) = step else {
                continue;
            };
            #[cfg(test)]
            if let Some(hook) = self
                .before_live_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                hook();
            }
            if failed_at != landings {
                schedule.landed();
                landings = failed_at;
            }
            let pause = match self.live_verdict(&error, Some(&mut schedule), failed_at) {
                Some(Verdict::Stop(end)) => break end,
                Some(Verdict::Retry { pause, .. }) => pause,
                None => continue,
            };
            match self.retry_wait(pause, landings).await {
                Woken::Latched => break LiveEnd::Latched,
                Woken::Fenced(error, observed_at) => {
                    if let Some(Verdict::Stop(end)) = self.live_verdict(&error, None, observed_at) {
                        break end;
                    }
                }
                Woken::Answered => schedule.answered(),
                Woken::LaneEnded { landed, answered } => {
                    if landed {
                        schedule.landed();
                    } else if answered {
                        schedule.answered();
                    }
                }
                Woken::Elapsed { answered } => {
                    if answered {
                        schedule.answered();
                    }
                }
            }
        };
        if let Ok(mut state) = self.state.lock()
            && (end == LiveEnd::Fenced || (!state.constructing_commit && state.commit.is_none()))
        {
            state.uploads = None;
        }
        end
    }

    /// Pairs a local step's refusal with the landing count observed at its start.
    pub(super) fn live_step<T>(
        &self,
        step: impl FnOnce(&mut WritableStore<P>) -> Result<T, CoordinationError>,
    ) -> Result<T, (CoordinationError, u64)> {
        let mut landings = None;
        self.local(|local| {
            landings = Some(local.commit_landing_count());
            step(local)
        })
        .map_err(|error| {
            (
                error,
                landings.unwrap_or_else(|| self.commit_landing_count()),
            )
        })
    }

    /// Retains a failure and any new stall while the caller holds the mediator.
    fn record_commit_failure(&self, error: &CoordinationError, stalled: bool) {
        let Some(facts) = self.metrics.mount_facts() else {
            return;
        };
        let failure = CommitFailure {
            code: crate::sync_mount_error(error),
            at: self.wall.now().secs,
        };
        facts.update_commit_status(|status| {
            status.last_failure = Some(failure);
            if stalled {
                status.stalled_since = Some(failure.at);
            }
        });
    }

    /// Report a live-loop end unless shutdown already owns the store.
    pub(crate) fn report_live_end(&self, end: LiveEnd) {
        let Some(cause) = Option::from(end) else {
            return;
        };
        // A loop that ended after shutdown closed the store is part of that
        // shutdown, whatever stopped it.
        if self.status_store().mutations_closed() {
            return;
        }
        crate::observe::commit_stopped(cause);
        crate::LocalReport::commit_stopped(&self.volume, cause).emit();
    }

    /// Exercises the verdict after a landing has superseded the refusal.
    #[cfg(test)]
    pub(crate) fn stale_live_refusal_for_test(
        &self,
        error: &CoordinationError,
        refused_streak: u32,
    ) {
        let mut schedule = Schedule {
            refused_streak,
            ..Schedule::default()
        };
        let _ = self.live_verdict(
            error,
            Some(&mut schedule),
            self.commit_landing_count().wrapping_sub(1),
        );
    }

    /// Returns the initial retry interval for a current refusal.
    #[cfg(test)]
    pub(crate) fn live_refusal_pause_for_test(
        &self,
        error: &CoordinationError,
    ) -> Option<Duration> {
        match self.live_verdict(
            error,
            Some(&mut Schedule::default()),
            self.commit_landing_count(),
        ) {
            Some(Verdict::Retry { pause, .. }) => Some(pause.base),
            _ => None,
        }
    }

    /// Applies a live failure and emits any resulting retry events after releasing the mediator.
    fn live_verdict(
        &self,
        error: &CoordinationError,
        schedule: Option<&mut Schedule>,
        landings: u64,
    ) -> Option<Verdict> {
        let verdict = self.apply_live_verdict(error, schedule, landings)?;
        if let Verdict::Retry { pause, entered } = &verdict {
            if let Some(cause) = entered {
                crate::observe::commit_backoff(*cause, BackoffOutcome::Entered);
                if matches!(cause, BackoffCause::Stall) {
                    crate::LocalReport::commit_stalled(&self.volume).emit();
                }
            }
            #[cfg(any(test, feature = "overlay-fault-tests"))]
            self.live_pauses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((pause.base, pause.drawn));
            #[cfg(not(any(test, feature = "overlay-fault-tests")))]
            let _ = pause.base;
        }
        Some(verdict)
    }

    /// Applies a current failure and decides any retry effects under one mediator acquisition.
    fn apply_live_verdict(
        &self,
        error: &CoordinationError,
        schedule: Option<&mut Schedule>,
        landings: u64,
    ) -> Option<Verdict> {
        let mut local = self.status_store();
        if local.mutations_closed()
            || matches!(
                error,
                CoordinationError::Overlay(OverlayError::MutationsClosed)
            )
        {
            return Some(Verdict::Stop(LiveEnd::Latched));
        }
        if local.mount_view_closed() {
            return Some(Verdict::Stop(LiveEnd::Closed));
        }
        if local.commit_landing_count() != landings {
            return None;
        }
        if matches!(
            error,
            CoordinationError::Fenced { .. }
                | CoordinationError::CommitFenced { .. }
                | CoordinationError::Refused("IntentPersistencePoisoned" | "SyncMediatorPoisoned")
                | CoordinationError::Overlay(OverlayError::Poisoned)
        ) {
            let ownership = match error {
                CoordinationError::Fenced {
                    recorded_generation,
                } => {
                    recorded_generation.is_some()
                        || local.snapshot().phase == granary_core::overlay_ownership::Phase::Fenced
                }
                _ => false,
            };
            self.record_commit_failure(error, false);
            local.record_commit_stop(if ownership {
                CommitStopReason::OwnershipRefused
            } else {
                CommitStopReason::StoreFailed
            });
            return Some(Verdict::Stop(LiveEnd::Fenced));
        }
        if matches!(
            error,
            CoordinationError::Refused("ViewPending" | "ViewAdapterLost")
        ) {
            if matches!(error, CoordinationError::Refused("ViewAdapterLost")) {
                self.record_commit_failure(error, false);
            }
            local.record_commit_stop(CommitStopReason::ViewClosed);
            return Some(Verdict::Stop(LiveEnd::Closed));
        }
        let Some(schedule) = schedule else {
            self.record_commit_failure(error, false);
            return None;
        };
        let mut rng = RuntimeRng(self.runtime.as_ref());
        let (mut pause, entered) = if failure_class(error) == crate::FailureClass::Unavailable {
            let (pause, entered) = schedule.outage(&mut rng);
            (pause, entered.then_some(BackoffCause::Outage))
        } else {
            let (pause, entered) = schedule.stall(&mut rng);
            (pause, entered.then_some(BackoffCause::Stall))
        };
        if !self.store.is_poisoned() && local.note_live_capacity_refusal(error) {
            // Only a recorded capacity refusal leaves the wait to the coalescer.
            pause.drawn = Duration::ZERO;
        }
        self.record_commit_failure(error, matches!(entered, Some(BackoffCause::Stall)));
        Some(Verdict::Retry { pause, entered })
    }

    /// Waits for a retry or for a landing newer than the refused step.
    async fn retry_wait(&self, pause: Pause, landings_at_failure: u64) -> Woken {
        let started = self.runtime.now();
        let Some(deadline) = started.checked_add(pause.drawn) else {
            return Woken::Elapsed { answered: false };
        };
        let interrupt_at = pause
            .interrupt_after
            .and_then(|minimum| started.checked_add(minimum));
        let mut held_serial = None;
        let mut answered = false;
        loop {
            let wake = self.floor_changed.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            answered |= self.take_answered();
            let admission = match self.live_step(|local| local.live_admission()) {
                Ok(admission) => admission,
                Err((error, landings)) => return Woken::Fenced(error, landings),
            };
            let (landings, serial) = match admission {
                LiveAdmission::Latched => return Woken::Latched,
                LiveAdmission::Held { serial, landings } => (landings, Some(serial)),
                LiveAdmission::Open { landings } => (landings, None),
            };
            if landings != landings_at_failure {
                return Woken::LaneEnded {
                    landed: true,
                    answered,
                };
            }
            match serial {
                Some(serial) => {
                    if held_serial.is_some_and(|held| held != serial) {
                        return Woken::LaneEnded {
                            landed: false,
                            answered,
                        };
                    }
                    held_serial = Some(serial);
                }
                None if held_serial.is_some() => {
                    return Woken::LaneEnded {
                        landed: false,
                        answered,
                    };
                }
                None => {}
            }
            #[cfg(test)]
            if let Some(hook) = self
                .after_live_retry_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                hook();
            }
            let now = self.runtime.now();
            if answered && interrupt_at.is_some_and(|minimum| now >= minimum) {
                return Woken::Answered;
            }
            let wait_until = if answered {
                interrupt_at.unwrap_or(deadline)
            } else {
                deadline
            };
            let mut timer = std::pin::pin!(
                self.runtime
                    .timeout_at(wait_until, std::future::pending::<()>())
            );
            let elapsed = std::future::poll_fn(|cx| {
                if wake.as_mut().poll(cx).is_ready() {
                    std::task::Poll::Ready(false)
                } else if self.runtime.now() >= wait_until || timer.as_mut().poll(cx).is_ready() {
                    std::task::Poll::Ready(true)
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            if elapsed {
                return if answered && interrupt_at.is_some() {
                    Woken::Answered
                } else {
                    Woken::Elapsed { answered }
                };
            }
        }
    }
}

fn background_options(mut options: SyncOptions) -> SyncOptions {
    if options.resolution_bound == crate::DEFAULT_RESOLUTION_BOUND {
        options.resolution_bound = commit_send_budget();
    }
    options
}

#[cfg(test)]
mod tests;
