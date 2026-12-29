// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reports panics in callbacks and read pool workers.
//!
//! `fuser::Session::run` joins its workers in order, so it notices a panic
//! only once every earlier worker has exited. On a mount with more than one
//! worker that is after someone else ends the session.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

/// Whether a watched worker panicked, and whom to tell the first time one does.
#[derive(Default)]
pub(super) struct WorkerPanic {
    seen: AtomicBool,
    notify: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl std::fmt::Debug for WorkerPanic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerPanic")
            .field("seen", &self.seen)
            .finish_non_exhaustive()
    }
}

impl WorkerPanic {
    /// Sets the notification called when the first panic is recorded.
    pub(super) fn set_notify(&self, notify: Box<dyn Fn() + Send + Sync>) {
        *self.notify.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::from(notify));
    }

    pub(super) fn seen(&self) -> bool {
        self.seen.load(Ordering::Acquire)
    }

    /// Marks the first reported panic and calls its notification with the lock released.
    pub(super) fn record_panic(&self) {
        if !self.seen.swap(true, Ordering::AcqRel) {
            let notify = self
                .notify
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(notify) = notify {
                notify();
            }
        }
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
    /// Records a panic if the watched thread is unwinding.
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.record_panic();
        }
    }
}

/// One callback's observation scope and panic watch.
#[derive(Debug)]
pub(super) struct CallbackGuard<'a> {
    pub(super) _scope: Option<Box<dyn crate::CallbackScope>>,
    pub(super) _watch: PanicWatch<'a>,
}
