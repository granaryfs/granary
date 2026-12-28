// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What a serving process knows about its mount and can say at any time.
//!
//! `gran status` also asks a mount that is busy or stuck. So every value here is
//! one atomic number that the place which changes it stores, and reading one
//! waits for no lock of the mount. Values that were stored one after the other
//! can be read as if they were not.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use granary_core::clock::Clock;
use granary_core::mount_control::{ReadFailure, ReadFailureCode};

/// Stands for no time. [`Clock`] never gives a time that far back.
const NEVER: i64 = i64::MIN;
/// The bits of a stored read failure that hold its time.
const TIME_BITS: u32 = 56;

/// The facts of one mount. A clone shares them.
#[derive(Clone)]
pub struct MountFacts(Arc<Facts>);

struct Facts {
    /// It is only read, so a panic elsewhere cannot leave it half changed.
    clock: AssertUnwindSafe<Arc<dyn Clock>>,
    /// Zero is a reserved number and stands for no version.
    served: AtomicU64,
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
    /// The facts of a mount that serves version `seq` first.
    pub(crate) fn new(
        clock: Arc<dyn Clock>,
        cache_used_bytes: Option<Arc<AtomicU64>>,
        seq: u64,
    ) -> Self {
        Self(Arc::new(Facts {
            clock: AssertUnwindSafe(clock),
            served: AtomicU64::new(seq),
            unreachable_since: AtomicI64::new(NEVER),
            read_failure: AtomicU64::new(0),
            cache_used_bytes,
        }))
    }

    /// The version that the mount serves now.
    #[must_use]
    pub fn served_version(&self) -> Option<u64> {
        Some(self.0.served.load(Ordering::Relaxed)).filter(|&seq| seq != 0)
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

    pub(crate) fn serves(&self, seq: u64) {
        self.0.served.store(seq, Ordering::Relaxed);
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
