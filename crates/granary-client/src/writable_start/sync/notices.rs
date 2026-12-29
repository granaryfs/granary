// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Ordered kernel invalidations for a closed writable view.

use crate::{FailureClass, OperationContext, OperationKind, observe};
use granary_fuse::ViewNotifier;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    panic::{AssertUnwindSafe, UnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

/// Dropping the mount's queue discards waiting notices. The one notice
/// already taken by the worker can finish, including its kernel write.
pub(in crate::writable_start) struct NoticeQueue {
    pub(super) shared: Arc<Notices>,
}

#[derive(Default)]
pub(super) struct Notices {
    state: Mutex<State>,
    ready: Condvar,
}

#[derive(Default)]
struct State {
    ended: bool,
    notifier: Option<Arc<dyn ViewNotifier>>,
    order: VecDeque<u64>,
    pending: BTreeMap<u64, Arc<CloseContext>>,
}

struct CloseContext {
    operation: OperationContext,
    reported: AtomicBool,
}

impl NoticeQueue {
    /// Starts the single worker before the adapter binds its notifier.
    pub(super) fn start() -> std::io::Result<Self> {
        #[cfg(test)]
        if crate::writable_start::FAIL_NOTICE_THREAD_START.with(|fail| fail.replace(false)) {
            return Err(std::io::Error::other("notice thread start failed"));
        }
        let notices = Arc::new(Notices::default());
        let worker = notices.clone();
        // A kernel write can wait for a READ reply. No shutdown path joins it.
        drop(
            std::thread::Builder::new()
                .name("granary-notices".into())
                .spawn(move || {
                    while let Some((ino, close, notifier)) = worker.wait_next() {
                        let sent = catch_notice_unwind(AssertUnwindSafe(move || {
                            notifier.inval_inode(ino).is_ok()
                        }));
                        // The captured subscriber can also unwind. Keep it
                        // outside the kernel write and contain it separately.
                        catch_notice_unwind(AssertUnwindSafe(move || {
                            if sent != Some(true) && !close.reported.swap(true, Ordering::Relaxed) {
                                close.operation.clone().run(|| {
                                    observe::op_failed(OperationKind::View, FailureClass::Io);
                                });
                            }
                        }));
                    }
                })?,
        );
        Ok(Self { shared: notices })
    }
}

/// Contains one callback's unwind so the worker can handle later notices.
fn catch_notice_unwind<T>(work: impl FnOnce() -> T + UnwindSafe) -> Option<T> {
    match catch_unwind(work) {
        Ok(value) => Some(value),
        Err(payload) => {
            // A custom payload's destructor can also panic.
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                std::mem::forget(payload);
            }
            None
        }
    }
}

impl Notices {
    /// Transfers the adapter's notifier to the queue before the observer runs.
    pub(super) fn set_notifier(&self, notifier: Option<Arc<dyn ViewNotifier>>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.ended {
            state.notifier = notifier;
        }
    }

    /// Appends new inodes in close order under admission.
    pub(super) fn enqueue(&self, inodes: Vec<u64>) {
        if inodes.is_empty() {
            return;
        }
        let close = Arc::new(CloseContext {
            operation: OperationContext::current(),
            reported: AtomicBool::new(false),
        });
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.notifier.is_some() {
            for ino in inodes {
                if let Entry::Vacant(entry) = state.pending.entry(ino) {
                    entry.insert(close.clone());
                    state.order.push_back(ino);
                }
            }
            self.ready.notify_one();
        }
    }

    /// Takes the next waiting inode and notifier for the worker's one held write.
    /// Teardown leaves this write with the worker once it takes the inode.
    fn wait_next(&self) -> Option<(u64, Arc<CloseContext>, Arc<dyn ViewNotifier>)> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self
            .ready
            .wait_while(state, |state| !state.ended && state.order.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        let ino = state.order.pop_front()?;
        let close = state.pending.remove(&ino)?;
        if state.order.is_empty() {
            state.order = VecDeque::new();
        }
        Some((ino, close, state.notifier.as_ref()?.clone()))
    }
}

impl Drop for NoticeQueue {
    /// Ends delivery and drops waiting work and the notifier outside the mutex.
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let waiting = std::mem::take(&mut *state);
        state.ended = true;
        drop(state);
        self.shared.ready.notify_one();
        drop(waiting);
    }
}
