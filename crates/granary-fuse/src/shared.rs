// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A backend lock independent of the adapter gate.
//!
//! Calls that need both locks take the adapter gate first. A
//! [`MountBackend::content`] handle takes only the backend lock. Backend
//! code and observation closures must not reenter the adapter while holding
//! the backend lock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use granary_vfs::{GrainFetch, GrainSlice, GrainUnavailable};

use crate::{
    CallbackObserver, MountBackend, MountError, MountShrinkRequest, MountSyncError, MountSyncJob,
    MountSyncRequest, OverlayCapacity, OverlayChildren, OverlayDirectory, OverlayMetadata,
    OverlayMutation, OverlayNode, SlotBusy, ViewBoundary, WriteError,
};

/// A backend the adapter's read path can fetch through without its lock.
pub struct SharedBackend<B>(Arc<Shared<B>>);

struct Shared<B> {
    backend: Mutex<B>,
    // Read and written under the backend lock. Only the lock orders access
    // to the backend and its terminal operation.
    closed: AtomicBool,
}

impl<B> std::fmt::Debug for SharedBackend<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedBackend")
    }
}

impl<B> SharedBackend<B> {
    /// Wraps a backend in a lock shared with its content handles.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self(Arc::new(Shared {
            backend: Mutex::new(backend),
            closed: AtomicBool::new(false),
        }))
    }

    /// Run `action` on the backend, or `None` when a panic poisoned it.
    fn with<T>(&self, action: impl FnOnce(&B) -> T) -> Option<T> {
        self.0.backend.lock().ok().map(|backend| action(&backend))
    }

    /// Run `action` on the backend only if no read holds it, the way
    /// [`crate::ViewHandle::try_observe`] treats the adapter's own lock.
    ///
    /// # Errors
    ///
    /// [`SlotBusy::Taken`] while a read holds the backend, and
    /// [`SlotBusy::Poisoned`] once a panic poisoned it.
    pub fn try_observe<T>(&self, action: impl FnOnce(&B) -> T) -> Result<T, SlotBusy> {
        match self.0.backend.try_lock() {
            Ok(backend) => Ok(action(&backend)),
            Err(error) => Err(SlotBusy::from_try_lock(&error)),
        }
    }

    /// Lock the backend for an adapter call. Poison becomes
    /// [`MountError::Io`], the errno a read through the content handle also
    /// gives, because a backend left halfway by a panic must not serve and no
    /// variant names a crashed one.
    fn lock(&self) -> Result<MutexGuard<'_, B>, MountError> {
        self.0.backend.lock().map_err(|_| MountError::Io)
    }
}

/// The content handle a [`SharedBackend`] gives the adapter's read path.
struct SharedFetch<B>(Arc<Shared<B>>);

const POISONED: &str = "mount backend poisoned by an earlier panic";

impl<B> SharedFetch<B> {
    /// Locks the backend for a fetch if it has not been closed or poisoned.
    fn lock(&self) -> Result<MutexGuard<'_, B>, GrainUnavailable> {
        let backend = self
            .0
            .backend
            .lock()
            .map_err(|_| GrainUnavailable::new(POISONED))?;
        if self.0.closed.load(Ordering::Relaxed) {
            return Err(GrainUnavailable::new("mount backend has already shut down"));
        }
        Ok(backend)
    }
}

#[deny(clippy::missing_trait_methods)]
impl<B: GrainFetch> GrainFetch for SharedFetch<B> {
    fn grain(
        &mut self,
        id: &granary_core::hash::GrainId,
        unpacked_len: u32,
    ) -> Result<Vec<u8>, GrainUnavailable> {
        self.lock()?.grain(id, unpacked_len)
    }

    fn grain_pair(
        &mut self,
        first: GrainSlice,
        second: GrainSlice,
    ) -> Option<Result<[Vec<u8>; 2], GrainUnavailable>> {
        match self.lock() {
            Ok(mut backend) => backend.grain_pair(first, second),
            Err(error) => Some(Err(error)),
        }
    }
}

#[deny(clippy::missing_trait_methods)]
impl<B: GrainFetch> GrainFetch for SharedBackend<B> {
    fn grain(
        &mut self,
        id: &granary_core::hash::GrainId,
        unpacked_len: u32,
    ) -> Result<Vec<u8>, GrainUnavailable> {
        SharedFetch(Arc::clone(&self.0)).grain(id, unpacked_len)
    }

    fn grain_pair(
        &mut self,
        first: GrainSlice,
        second: GrainSlice,
    ) -> Option<Result<[Vec<u8>; 2], GrainUnavailable>> {
        SharedFetch(Arc::clone(&self.0)).grain_pair(first, second)
    }
}

#[deny(clippy::missing_trait_methods)]
impl<B: MountBackend> MountBackend for SharedBackend<B> {
    type DirectoryCursor = B::DirectoryCursor;

    fn content(&mut self) -> Option<Box<dyn GrainFetch>> {
        Some(Box::new(SharedFetch(Arc::clone(&self.0))))
    }

    fn overlay_path(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<OverlayMetadata, WriteError> {
        self.lock().map_err(WriteError::Backend)?.overlay_path(path)
    }

    fn overlay_lookup(
        &mut self,
        parent: &[granary_core::manifest::Name],
        name: &granary_core::manifest::Name,
    ) -> Result<OverlayMetadata, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_lookup(parent, name)
    }

    fn overlay_directory(
        &mut self,
        path: &[granary_core::manifest::Name],
        after: Option<&granary_core::manifest::Name>,
    ) -> Result<OverlayDirectory<Self::DirectoryCursor>, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_directory(path, after)
    }

    fn overlay_children(
        &mut self,
        cursor: &Self::DirectoryCursor,
    ) -> Result<OverlayChildren<Self::DirectoryCursor>, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_children(cursor)
    }

    fn prepare_sync(
        &mut self,
        request: MountSyncRequest,
    ) -> Result<Box<dyn MountSyncJob>, MountSyncError> {
        self.lock()
            .map_err(MountSyncError::Backend)?
            .prepare_sync(request)
    }

    fn prepare_shrink_retry(
        &mut self,
        request: MountShrinkRequest,
    ) -> Result<Box<dyn MountSyncJob>, MountSyncError> {
        self.lock()
            .map_err(MountSyncError::Backend)?
            .prepare_shrink_retry(request)
    }

    fn callback_observer(&self) -> Option<Arc<dyn CallbackObserver>> {
        self.with(MountBackend::callback_observer).flatten()
    }

    fn view_boundary(&self) -> Option<Arc<dyn ViewBoundary>> {
        self.with(MountBackend::view_boundary).flatten()
    }

    fn snapshot_fixture(&self) -> bool {
        self.with(MountBackend::snapshot_fixture).unwrap_or(false)
    }

    fn mutation_readiness(&mut self) -> Result<(), MountError> {
        self.lock()?.mutation_readiness()
    }

    fn overlay_nodes(&mut self) -> Result<Vec<OverlayNode>, WriteError> {
        self.lock().map_err(WriteError::Backend)?.overlay_nodes()
    }

    fn overlay_capacity(&mut self) -> Result<OverlayCapacity, WriteError> {
        self.lock().map_err(WriteError::Backend)?.overlay_capacity()
    }

    fn overlay_readlink(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Vec<u8>, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_readlink(path)
    }

    fn overlay_open(
        &mut self,
        path: &[granary_core::manifest::Name],
    ) -> Result<Option<u64>, WriteError> {
        self.lock().map_err(WriteError::Backend)?.overlay_open(path)
    }

    fn overlay_object(&mut self, object: u64) -> Result<OverlayNode, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_object(object)
    }

    fn overlay_close(&mut self, object: u64) -> Result<(), WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_close(object)
    }

    fn prepare_object(&mut self, object: u64) -> Result<(), WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .prepare_object(object)
    }

    fn prepare_detach(&mut self, path: &[granary_core::manifest::Name]) -> Result<(), WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .prepare_detach(path)
    }

    fn read_object(
        &mut self,
        object: u64,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .read_object(object, offset, length)
    }

    fn prepare_overlay(&mut self, path: &[granary_core::manifest::Name]) -> Result<(), WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .prepare_overlay(path)
    }

    fn overlay_setattr(
        &mut self,
        path: &[granary_core::manifest::Name],
        size: Option<u64>,
        exec: Option<bool>,
    ) -> Result<OverlayMetadata, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_setattr(path, size, exec)
    }

    fn overlay_mutate(&mut self, operation: OverlayMutation<'_>) -> Result<(), WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_mutate(operation)
    }

    /// The adapter abandons a backend whose callback panicked, but it cannot
    /// see this lock's poison. A poisoned backend is therefore abandoned here
    /// too, which leaves the cache's crash guard in place.
    fn shutdown(&mut self) -> Result<(), String> {
        match self.0.backend.lock() {
            Ok(mut backend) => {
                self.0.closed.store(true, Ordering::Relaxed);
                backend.shutdown()
            }
            Err(poisoned) => {
                let mut backend = poisoned.into_inner();
                self.0.closed.store(true, Ordering::Relaxed);
                backend.abandon();
                Err(POISONED.to_owned())
            }
        }
    }

    fn begin_teardown(&mut self) {
        if let Ok(mut backend) = self.lock() {
            backend.begin_teardown();
        }
    }

    fn read_pool_drain_timed_out(&mut self) {
        self.abandon_with(B::read_pool_drain_timed_out);
    }

    fn abandon(&mut self) {
        self.abandon_with(B::abandon);
    }
}

impl<B: crate::MountBackend> SharedBackend<B> {
    /// Refuses later fetches and abandons the backend even after poison.
    fn abandon_with(&self, abandon: impl FnOnce(&mut B)) {
        let mut backend = self
            .0
            .backend
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.0.closed.store(true, Ordering::Relaxed);
        abandon(&mut backend);
    }
}
