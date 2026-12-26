// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reports a panic in a callback, on whichever worker ran it.
//!
//! `fuser::Session::run` joins its workers in order, so it notices a panic
//! only once every earlier worker has exited. On a mount with more than one
//! worker that is after someone else ends the session.

use std::sync::atomic::{AtomicBool, Ordering};

/// Whether a callback panicked, and whom to tell the first time one does.
#[derive(Default)]
pub(super) struct WorkerPanic {
    seen: AtomicBool,
    notify: Option<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for WorkerPanic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerPanic")
            .field("seen", &self.seen)
            .field("notify", &self.notify.is_some())
            .finish()
    }
}

impl WorkerPanic {
    /// Sets the notification called by the first unwinding callback.
    pub(super) fn set_notify(&mut self, notify: Box<dyn Fn() + Send + Sync>) {
        self.notify = Some(notify);
    }

    pub(super) fn seen(&self) -> bool {
        self.seen.load(Ordering::Acquire)
    }

    /// Watches the calling thread until the returned guard drops.
    pub(super) fn watch(&self) -> PanicWatch<'_> {
        PanicWatch(self)
    }
}

/// Records a panic when it is dropped by one.
#[derive(Debug)]
pub(super) struct PanicWatch<'a>(&'a WorkerPanic);

impl Drop for PanicWatch<'_> {
    fn drop(&mut self) {
        if std::thread::panicking()
            && !self.0.seen.swap(true, Ordering::AcqRel)
            && let Some(notify) = &self.0.notify
        {
            notify();
        }
    }
}

/// One callback's observation scope and panic watch.
#[derive(Debug)]
pub(super) struct CallbackGuard<'a> {
    pub(super) _scope: Option<Box<dyn crate::CallbackScope>>,
    pub(super) _watch: PanicWatch<'a>,
}
