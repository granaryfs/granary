// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Authenticated checkpoints, bounded link search and issuance of adoption evidence.

use super::{Following, Policy, PolicyState, ReleaseCheck, ShieldedStore};
use crate::backend::GranaryStore;
use crate::bounds::ROOT_MAX_BYTES;
use crate::crypto::{check_head, check_signatures};
use crate::shield::eligibility::{SignedRoot, VerificationError, verify_content};
use crate::shield::{Budget, Charge};
use granary_core::binstore::BinStore;
use granary_core::hash::GrainId;
use granary_core::root::{check_parent, decode_expected};
use granary_core::rootstore::RootStore;
use object_store::ObjectStore;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout_at};

/// Separate shares for discovery and content, with one memory ceiling.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseCheckLimits {
    /// Time for the link search, including authentication of a fresh anchor.
    pub link_timeout: Duration,
    /// Time for one candidate's content walk.
    pub content_timeout: Duration,
    /// Number of roots to probe after the anchor or saved position.
    pub link_work: u64,
    /// Metadata, file-reference and cursor work units for content.
    pub content_work: u64,
    /// Byte ceiling for allocations and reservations made by a check.
    pub memory_bytes: u64,
    /// Additional reads allowed for a rejected frame during serving.
    pub refill_attempts: u8,
}

/// Why the forward search stopped. A previously authenticated root can
/// still be checked after any of these outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseSearchEnd {
    /// The next root is absent.
    Absent,
    /// The store failed to return a readable root.
    Unreadable,
    /// The link phase ran out of time, work, or memory.
    Limit,
    /// The next root does not link to the preceding bytes.
    BadLink,
    /// The first successor is signed and names another parent.
    Fork,
    /// No higher sequence is in the search range.
    UpperBound,
}

/// An authenticated search position tied to the shield and original base.
/// Clones share the same stored bytes.
#[derive(Debug, Clone)]
pub struct ReleaseCheckpoint {
    root: Arc<SignedRoot>,
    store: Arc<()>,
    base: (u64, GrainId),
}

impl ReleaseCheckpoint {
    /// Returns the sequence authenticated at this position.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.root.seq
    }
}

// One Arc allocation contains the root and its two reference counts.
const CHECKPOINT_BYTES: u64 = (size_of::<SignedRoot>() + 2 * size_of::<usize>()) as u64;

/// The end of discovery, its highest signed checkpoint and the frozen
/// candidate's content result. A failed content check keeps its checkpoint.
#[derive(Debug)]
pub struct ReleaseSearch {
    /// Reason the forward search stopped.
    pub end: ReleaseSearchEnd,
    /// Highest authenticated root, including the anchor when there was no progress.
    pub checkpoint: Option<ReleaseCheckpoint>,
    /// Candidate result, present for an advance or initial activation.
    pub check: Option<Result<ReleaseCheck, ReleaseCheckError>>,
}

/// Why a following check could not produce adoption evidence.
#[derive(Debug)]
pub enum ReleaseCheckError {
    /// The shield's policy does not allow following.
    FixedPolicy,
    /// Another check owns the shield's slot.
    Busy,
    /// The checkpoint belongs to another shield or an obsolete base.
    WrongCheckpoint,
    /// The worker was interrupted or could not finish.
    WorkerStopped,
    /// A required object could not be read and authenticated.
    Read(VerificationError),
    /// The check reached a resource limit.
    Limit,
    /// The authenticated release failed structural or content validation.
    Invalid(VerificationError),
}

impl fmt::Display for ReleaseCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FixedPolicy => f.write_str("shield does not follow releases"),
            Self::Busy => f.write_str("a release check is already running"),
            Self::WrongCheckpoint => {
                f.write_str("checkpoint was made for a different shield or base")
            }
            Self::WorkerStopped => f.write_str("release check worker stopped"),
            Self::Read(e) => write!(f, "release read: {e}"),
            Self::Limit => f.write_str("release check limit reached"),
            Self::Invalid(e) => write!(f, "release is invalid: {e}"),
        }
    }
}

impl std::error::Error for ReleaseCheckError {}

impl From<VerificationError> for ReleaseCheckError {
    fn from(error: VerificationError) -> Self {
        match error {
            VerificationError::Interrupted => Self::WorkerStopped,
            VerificationError::MemoryExhausted | VerificationError::WorkExhausted => Self::Limit,
            VerificationError::UnauthenticatedRead
            | VerificationError::ArtifactRead { .. }
            | VerificationError::MetadataHashMismatch { .. } => Self::Read(error),
            _ => Self::Invalid(error),
        }
    }
}

/// Cancels a queued worker and signals a running worker.
struct StopWorker {
    stopped: Arc<AtomicBool>,
    abort: AbortHandle,
}

impl Drop for StopWorker {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        self.abort.abort();
    }
}

/// Per-phase deadline and a stop bit shared with the caller's future.
pub(in crate::shield) struct CheckControl<'a> {
    stopped: &'a AtomicBool,
    deadline: Instant,
}

/// Reads the monotonic clock for release checks and adoption, including paused test time.
#[expect(
    clippy::disallowed_methods,
    reason = "monotonic clock for release check deadlines"
)]
pub(super) fn now() -> Instant {
    Instant::now()
}

impl<'a> CheckControl<'a> {
    /// Sets the deadline for one phase of the check.
    pub(in crate::shield) fn new(stopped: &'a AtomicBool, timeout: Duration) -> Option<Self> {
        Some(Self {
            stopped,
            deadline: now().checked_add(timeout)?,
        })
    }

    /// Checks for cancellation and time exhaustion at a work boundary.
    pub(in crate::shield) fn check(&self) -> Result<(), VerificationError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(VerificationError::Interrupted);
        }
        if now() >= self.deadline {
            return Err(VerificationError::WorkExhausted);
        }
        Ok(())
    }

    /// Bounds an origin read by the phase deadline. Dropping it drops the read.
    pub(in crate::shield) async fn read<T>(
        &self,
        read: impl Future<Output = T>,
    ) -> Result<T, VerificationError> {
        self.check()?;
        timeout_at(self.deadline, read)
            .await
            .map_err(|_| VerificationError::UnauthenticatedRead)
    }
}

impl<S: ObjectStore> ShieldedStore<GranaryStore<S>> {
    /// Checks the highest signed release linked to the shield's active root.
    ///
    /// A fresh search uses the active release's saved root. With no active
    /// release, it reads the configured root and can check it for first
    /// adoption. A checkpoint at or above the exclusive sequence ceiling is
    /// ignored so the search can find an earlier candidate.
    ///
    /// Call on a Tokio runtime with time enabled. One worker owns the check
    /// slot while reading and walking. The budget covers owned buffers and
    /// conservative estimates of cursor, map and decoder storage. The active
    /// proof table retains one authenticated root alongside its proof data.
    /// The check charges for any root it holds. The budget excludes transport
    /// and origin implementation buffers (including the adapter's temporary
    /// error string), allocator overhead, runtime and native stack storage,
    /// the rest of the active proof table, and the read ceiling.
    ///
    /// # Errors
    /// Refuses non-following shields, concurrent checks and checkpoints from
    /// another shield or active base. The result carries candidate failures.
    ///
    /// # Panics
    /// Panics when called outside a Tokio runtime.
    ///
    /// # Cancellation safety
    /// Dropping the future cancels pending I/O and stops CPU work at an object
    /// or final conversion checkpoint. The worker owns the slot until it exits
    /// or the blocking pool discards it.
    pub async fn check_release(
        self: &Arc<Self>,
        checkpoint: Option<ReleaseCheckpoint>,
        below: Option<u64>,
        limits: ReleaseCheckLimits,
    ) -> Result<ReleaseSearch, ReleaseCheckError> {
        self.check_release_with(checkpoint, below, limits).await
    }
}

impl<B: BinStore + RootStore + 'static> ShieldedStore<B> {
    /// Runs the check on a blocking worker so decoding cannot occupy a request worker.
    ///
    /// # Cancellation safety
    /// The stop guard cancels queued work and interrupts running work.
    pub(in crate::shield) async fn check_release_with(
        self: &Arc<Self>,
        checkpoint: Option<ReleaseCheckpoint>,
        below: Option<u64>,
        limits: ReleaseCheckLimits,
    ) -> Result<ReleaseSearch, ReleaseCheckError> {
        let PolicyState::Following(state) = &self.policy else {
            return Err(ReleaseCheckError::FixedPolicy);
        };
        let slot = Arc::clone(&state.check_slot)
            .try_acquire_owned()
            .map_err(|_| ReleaseCheckError::Busy)?;
        let shield = Arc::clone(self);
        let stopped = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stopped);
        let (cancel, mut cancelled) = oneshot::channel::<()>();
        let runtime = Handle::current();
        #[expect(
            clippy::disallowed_methods,
            reason = "the backend check owns a bounded blocking worker outside simulation"
        )]
        let worker = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            if worker_stop.load(Ordering::Acquire) {
                return Err(ReleaseCheckError::WorkerStopped);
            }
            let PolicyState::Following(state) = &shield.policy else {
                return Err(ReleaseCheckError::FixedPolicy);
            };
            runtime.block_on(async {
                let mut search =
                    pin!(shield.search_release(state, checkpoint, below, limits, &worker_stop));
                poll_fn(|cx| {
                    if Pin::new(&mut cancelled).poll(cx).is_ready() {
                        Poll::Ready(Err(ReleaseCheckError::WorkerStopped))
                    } else {
                        search.as_mut().poll(cx)
                    }
                })
                .await
            })
        });
        let _stop = StopWorker {
            stopped,
            abort: worker.abort_handle(),
        };
        let result = worker.await;
        drop(cancel);
        result.map_err(|_| ReleaseCheckError::WorkerStopped)?
    }

    /// Freezes a candidate at the link stop and checks content under its own share.
    ///
    /// # Cancellation safety
    /// Dropping the future releases all reservations and discards the partial walk.
    async fn search_release(
        &self,
        state: &Following,
        checkpoint: Option<ReleaseCheckpoint>,
        below: Option<u64>,
        limits: ReleaseCheckLimits,
        stopped: &AtomicBool,
    ) -> Result<ReleaseSearch, ReleaseCheckError> {
        let (base, pending, active_root) = self.policy.with_policy(|policy| match policy {
            Policy::Verified(Some(active)) => (
                (active.release.1, active.release.2),
                false,
                active.signed_root.clone(),
            ),
            _ => (state.configured, true, None),
        });
        if checkpoint.as_ref().is_some_and(|saved| {
            !Arc::ptr_eq(&saved.store, &state.identity)
                || (saved.base != base && (saved.root.seq, saved.root.hash) != base)
        }) {
            return Err(ReleaseCheckError::WrongCheckpoint);
        }
        if below.is_some_and(|upper| upper <= base.0) {
            return Ok(ReleaseSearch {
                end: ReleaseSearchEnd::UpperBound,
                checkpoint: None,
                check: None,
            });
        }
        let budget = Arc::new(Budget::new(limits.memory_bytes, 0));
        let search = LinkSearch {
            store: &self.inner,
            state,
            base,
            control: CheckControl::new(stopped, limits.link_timeout)
                .ok_or(ReleaseCheckError::Limit)?,
            budget: &budget,
        };
        let (end, checkpoint) = search
            .find(
                checkpoint
                    .filter(|saved| below.is_none_or(|n| saved.sequence() < n))
                    .or_else(|| active_root.map(|root| search.bind_checkpoint(root))),
                below,
                limits.link_work,
            )
            .await;
        let check = if let Some((saved, _root_charge)) = checkpoint.as_ref()
            && (saved.sequence() > base.0 || pending && below.is_none_or(|n| base.0 < n))
        {
            let control = CheckControl::new(stopped, limits.content_timeout)
                .ok_or(ReleaseCheckError::Limit)?;
            Some(
                verify_content(
                    &self.inner,
                    &state.volume,
                    &saved.root,
                    limits,
                    &budget,
                    &control,
                )
                .await
                .map(|verification| ReleaseCheck {
                    store: Arc::clone(&state.identity),
                    base,
                    verification,
                    deadline: Some(control.deadline),
                })
                .map_err(ReleaseCheckError::from),
            )
        } else {
            None
        };
        Ok(ReleaseSearch {
            end,
            checkpoint: checkpoint.map(|(saved, _)| saved),
            check,
        })
    }
}

struct LinkSearch<'a, B> {
    store: &'a B,
    state: &'a Following,
    base: (u64, GrainId),
    control: CheckControl<'a>,
    budget: &'a Arc<Budget>,
}

impl<B: RootStore> LinkSearch<'_, B> {
    /// Reads a single capped root and retains a charge for its capacity.
    ///
    /// # Cancellation safety
    /// Dropping the future drops the in-flight read and its reservation.
    async fn read(&self, seq: u64) -> Result<Option<(Vec<u8>, Charge)>, ReleaseSearchEnd> {
        // Up to 2 * cap new bytes can coexist with up to cap old bytes
        // during growth. The checkpoint also needs one Arc allocation.
        let mut charge = self
            .budget
            .try_reserve(3 * ROOT_MAX_BYTES + CHECKPOINT_BYTES)
            .ok_or(ReleaseSearchEnd::Limit)?;
        let result = self
            .control
            .read(self.store.get_root(&self.state.volume, seq))
            .await;
        self.control.check().map_err(|_| ReleaseSearchEnd::Limit)?;
        let bytes = match result {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => return Ok(None),
            Ok(Err(_)) => return Err(ReleaseSearchEnd::Unreadable),
            Err(_) => return Err(ReleaseSearchEnd::Limit),
        };
        charge.shrink_to(bytes.capacity() as u64 + CHECKPOINT_BYTES);
        Ok(Some((bytes, charge)))
    }

    /// Binds an authenticated root to this shield and search base.
    fn bind_checkpoint(&self, root: Arc<SignedRoot>) -> ReleaseCheckpoint {
        ReleaseCheckpoint {
            root,
            store: Arc::clone(&self.state.identity),
            base: self.base,
        }
    }

    /// Authenticates the configured root retrieved before the first adoption.
    fn authenticate(&self, seq: u64, bytes: Vec<u8>) -> Option<ReleaseCheckpoint> {
        let doc = check_head(&bytes, &self.state.volume, seq, &self.state.keys).ok()?;
        Some(self.bind_checkpoint(Arc::new(SignedRoot::new(&doc, bytes))))
    }

    /// Walks one sequence at a time, returning the best signed root at every stop.
    ///
    /// # Cancellation safety
    /// Dropping the search discards its unsigned tip and any new checkpoint.
    async fn find(
        &self,
        checkpoint: Option<ReleaseCheckpoint>,
        below: Option<u64>,
        work: u64,
    ) -> (ReleaseSearchEnd, Option<(ReleaseCheckpoint, Charge)>) {
        // Bound decoder scratch against the root transfer cap.
        let Some(_decode) = self.budget.try_reserve(4 * ROOT_MAX_BYTES) else {
            return (ReleaseSearchEnd::Limit, None);
        };
        let (anchor, charge) = if let Some(saved) = checkpoint {
            let Some(charge) = self
                .budget
                .try_reserve(saved.root.bytes.capacity() as u64 + CHECKPOINT_BYTES)
            else {
                return (ReleaseSearchEnd::Limit, None);
            };
            (saved, charge)
        } else {
            let (bytes, charge) = match self.read(self.base.0).await {
                Ok(Some(read)) => read,
                Ok(None) => return (ReleaseSearchEnd::Absent, None),
                Err(end) => return (end, None),
            };
            let anchor = self.authenticate(self.base.0, bytes);
            #[cfg(test)]
            tests::after_authentication(&self.control, self.base.0);
            if self.control.check().is_err() {
                return (ReleaseSearchEnd::Limit, None);
            }
            let Some(anchor) = anchor else {
                return (ReleaseSearchEnd::Unreadable, None);
            };
            if anchor.root.hash != self.base.1 {
                return (ReleaseSearchEnd::Unreadable, None);
            }
            (anchor, charge)
        };
        let mut best = (anchor, charge);
        let mut unsigned = None;
        let mut remaining = work;
        let end = loop {
            // The anchor or a prior iteration has already checked this
            // ancestor's volume and seq against its exact stored bytes.
            let (prev, parent) = unsigned.unwrap_or((best.0.sequence(), best.0.root.hash));
            let Some(seq) = prev.checked_add(1) else {
                break ReleaseSearchEnd::UpperBound;
            };
            if below.is_some_and(|n| seq >= n) {
                break ReleaseSearchEnd::UpperBound;
            }
            let Some(next) = remaining.checked_sub(1) else {
                break ReleaseSearchEnd::Limit;
            };
            remaining = next;
            let (bytes, charge) = match self.read(seq).await {
                Ok(Some(read)) => read,
                Ok(None) => break ReleaseSearchEnd::Absent,
                Err(end) => break end,
            };
            let Ok(doc) = decode_expected(&bytes, &self.state.volume, seq) else {
                break ReleaseSearchEnd::Unreadable;
            };
            let link = check_parent(doc.parent, parent);
            let fork = prev == self.base.0 && link.is_err();
            if link.is_err() && !fork {
                break ReleaseSearchEnd::BadLink;
            }
            let signed = if check_signatures(&doc, &bytes, &self.state.keys).is_ok() {
                Ok(self.bind_checkpoint(Arc::new(SignedRoot::new(&doc, bytes))))
            } else {
                Err((doc.seq, GrainId::of(&bytes)))
            };
            #[cfg(test)]
            tests::after_authentication(&self.control, seq);
            if self.control.check().is_err() {
                break ReleaseSearchEnd::Limit;
            }
            if fork {
                break if signed.is_ok() {
                    ReleaseSearchEnd::Fork
                } else {
                    ReleaseSearchEnd::BadLink
                };
            }
            match signed {
                Ok(signed) => {
                    best = (signed, charge);
                    unsigned = None;
                }
                Err(tip) => unsigned = Some(tip),
            }
        };
        (end, Some(best))
    }
}

#[cfg(test)]
mod tests;
