// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What a serving process knows about its mount and can say at any time.
//!
//! `gran status` also asks a mount that is busy or stuck. Readers use atomics
//! and a lock held only to copy or update publication facts in memory.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use granary_core::clock::Clock;
pub use granary_core::mount_control::CommitStopReason;
use granary_core::mount_control::{ReadFailure, ReadFailureCode};

/// Stands for no time. [`Clock`] never gives a time that far back.
const NEVER: i64 = i64::MIN;
/// The bits of a stored read failure that hold its time.
const TIME_BITS: u32 = 56;

/// The facts of one mount. A clone shares them.
#[derive(Clone)]
pub struct MountFacts(Arc<Facts>);

/// The most recent failed step of the live commit loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitFailure {
    /// The error class also used by mount sync.
    pub code: granary_fuse::MountSyncError,
    /// Seconds since 1970.
    pub at: i64,
}

/// What the mount knows about the progress of its live commit loop.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CommitStatus {
    /// Seconds since 1970 when the live loop started its slow refusal schedule.
    pub stalled_since: Option<i64>,
    /// The terminal reason, if the live commit loop stopped unexpectedly.
    pub stopped: Option<CommitStopReason>,
    /// The last failed commit step since a landing.
    pub last_failure: Option<CommitFailure>,
    /// Whether a retained publication could have landed without confirmation.
    pub publication_unsettled: bool,
}

/// Work in the overlay relative to the mount's served version.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnpublishedWork {
    /// Named files with pending content or length edits.
    pub file_count: u64,
    /// The sum of the logical sizes of those files.
    pub bytes: u64,
    /// Whether the journal retains edits.
    pub changes: bool,
}

/// The publication facts relative to one served version.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MountPublicationStatus {
    /// The version this mount serves.
    pub version: Option<u64>,
    /// Work against that version, when a writable overlay is attached.
    pub unpublished: Option<UnpublishedWork>,
    /// Progress of the live commit loop.
    pub commits: CommitStatus,
}

struct Facts {
    /// It is only read, so a panic elsewhere cannot leave it half changed.
    clock: AssertUnwindSafe<Arc<dyn Clock>>,
    publication: Mutex<MountPublicationStatus>,
    unreachable_since: AtomicI64,
    /// Zero stands for no failure. Otherwise the code is in the first byte and
    /// the time in the others, so both always belong together.
    read_failure: AtomicU64,
    /// Kept by the cache, if this process writes it.
    cache_used_bytes: Option<Arc<AtomicU64>>,
}

impl std::fmt::Debug for MountFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountFacts")
            .field("served_version", &self.served_version())
            .field("unreachable_since", &self.unreachable_since())
            .field("read_failure", &self.read_failure())
            .finish_non_exhaustive()
    }
}

impl MountFacts {
    /// The served version and its publication facts in one snapshot.
    #[must_use]
    pub fn publication_status(&self) -> MountPublicationStatus {
        *self
            .0
            .publication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The facts of a mount that serves version `seq` first.
    pub(crate) fn new(
        clock: Arc<dyn Clock>,
        cache_used_bytes: Option<Arc<AtomicU64>>,
        seq: u64,
    ) -> Self {
        Self(Arc::new(Facts {
            clock: AssertUnwindSafe(clock),
            publication: Mutex::new(MountPublicationStatus {
                version: Some(seq).filter(|&seq| seq != 0),
                ..MountPublicationStatus::default()
            }),
            unreachable_since: AtomicI64::new(NEVER),
            read_failure: AtomicU64::new(0),
            cache_used_bytes,
        }))
    }

    /// Apply an in-memory change to the commit status. The update must do no I/O.
    pub(crate) fn update_commit_status(&self, update: impl FnOnce(&mut CommitStatus)) {
        update(
            &mut self
                .0
                .publication
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .commits,
        );
    }

    /// Publishes a writable view and its known work.
    /// A landing clears its stall, last failure and unsettled flag.
    pub(crate) fn serves_with_unpublished_work(
        &self,
        seq: u64,
        work: Option<UnpublishedWork>,
        landed: bool,
    ) {
        let mut status = self
            .0
            .publication
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        status.version = Some(seq);
        status.unpublished = work;
        if landed {
            status.commits.stalled_since = None;
            status.commits.last_failure = None;
            status.commits.publication_unsettled = false;
        }
    }

    /// The version that the mount serves now.
    #[must_use]
    pub fn served_version(&self) -> Option<u64> {
        self.publication_status().version
    }

    /// When a writable mount lost the server, in seconds since 1970. `None`
    /// while it can reach it.
    #[must_use]
    pub fn unreachable_since(&self) -> Option<i64> {
        Some(self.0.unreachable_since.load(Ordering::Relaxed)).filter(|&since| since != NEVER)
    }

    /// The last failed read, until a read from the server succeeds. A transient
    /// failure does not take the place of a lasting one.
    #[must_use]
    pub fn read_failure(&self) -> Option<ReadFailure> {
        let stored = self.0.read_failure.load(Ordering::Relaxed);
        let code = stored_code(stored)?;
        let at = stored & ((1 << TIME_BITS) - 1);
        Some(ReadFailure {
            code,
            at: at.cast_signed(),
        })
    }

    /// The size of the cached objects in bytes.
    #[must_use]
    pub fn cache_used_bytes(&self) -> Option<u64> {
        self.0
            .cache_used_bytes
            .as_ref()
            .map(|used| used.load(Ordering::Relaxed))
    }

    /// Changes the served version in a mount-facts test.
    #[cfg(test)]
    pub(crate) fn serves(&self, seq: u64) {
        self.0
            .publication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .version = Some(seq).filter(|&seq| seq != 0);
    }

    pub(crate) fn lost_server(&self, since: i64) {
        self.0.unreachable_since.store(since, Ordering::Relaxed);
    }

    pub(crate) fn reached_server(&self) {
        self.0.unreachable_since.store(NEVER, Ordering::Relaxed);
    }

    /// A read from the server succeeded, so an earlier failure is over. Without
    /// one, this only reads a number.
    pub(crate) fn read_succeeded(&self) {
        if self.0.read_failure.load(Ordering::Relaxed) != 0 {
            self.0.read_failure.store(0, Ordering::Relaxed);
        }
    }

    /// A read from the server failed now. The new reason and its time take the
    /// place of the last ones. Only a transient failure after a lasting one
    /// changes nothing, not even the time.
    pub(crate) fn read_failed(&self, code: ReadFailureCode) {
        // 56 bits hold every year that a clock can show.
        let at = self.0.clock.now().secs.clamp(0, (1 << TIME_BITS) - 1);
        let failure = (u64::from(code.number()) << TIME_BITS) | at.cast_unsigned();
        // Reads can fail at the same time.
        let _ = self
            .0
            .read_failure
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |stored| {
                let lasts = stored_code(stored).is_some_and(|code| !code.is_transient());
                (!(lasts && code.is_transient())).then_some(failure)
            });
    }
}

/// The code in a stored read failure. `None` if there is none.
fn stored_code(stored: u64) -> Option<ReadFailureCode> {
    ReadFailureCode::from_number(u8::try_from(stored >> TIME_BITS).ok()?)
}

#[cfg(test)]
mod tests;
