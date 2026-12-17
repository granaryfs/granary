// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! One backend behind its own lock, so a read-only mount's grain fetch
//! need not hold the adapter's lock (#217).
//!
//! The adapter calls every [`MountBackend`] method under its own lock, and
//! this wrapper takes its lock inside that, always in that order. Its
//! [`MountBackend::content`] handle takes only this wrapper's lock, so a
//! read that waits on the network leaves the adapter free: lookups,
//! attributes, listings and opens answer meanwhile. Reads still take this
//! lock one at a time.

use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use granary_vfs::{GrainFetch, GrainSlice, GrainUnavailable};

use crate::{
    CallbackObserver, MountBackend, MountError, MountShrinkRequest, MountSyncError, MountSyncJob,
    MountSyncRequest, OverlayCapacity, OverlayChildren, OverlayDirectory, OverlayMetadata,
    OverlayMutation, OverlayNode, SlotBusy, ViewBoundary, WriteError,
};

/// A backend the adapter's read path can fetch through without its lock.
pub struct SharedBackend<B>(Arc<Mutex<B>>);

impl<B> std::fmt::Debug for SharedBackend<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedBackend")
    }
}

impl<B> SharedBackend<B> {
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self(Arc::new(Mutex::new(backend)))
    }

    /// Run `action` on the backend, or `None` when a panic poisoned it.
    pub(crate) fn with<T>(&self, action: impl FnOnce(&B) -> T) -> Option<T> {
        self.0.lock().ok().map(|backend| action(&backend))
    }

    /// Run `action` on the backend only if no read holds it, the way
    /// [`crate::ViewHandle::try_observe`] treats the adapter's own lock.
    ///
    /// # Errors
    ///
    /// [`SlotBusy::Taken`] while a read holds the backend, and
    /// [`SlotBusy::Poisoned`] once a panic poisoned it.
    pub fn try_with<T>(&self, action: impl FnOnce(&B) -> T) -> Result<T, SlotBusy> {
        match self.0.try_lock() {
            Ok(backend) => Ok(action(&backend)),
            Err(TryLockError::WouldBlock) => Err(SlotBusy::Taken),
            Err(TryLockError::Poisoned(_)) => Err(SlotBusy::Poisoned),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, B>, MountError> {
        self.0.lock().map_err(|_| MountError::Io)
    }
}

/// The content handle a [`SharedBackend`] gives the adapter's read path.
struct SharedFetch<B>(Arc<Mutex<B>>);

const POISONED: &str = "mount backend poisoned by an earlier panic";

impl<B: GrainFetch> GrainFetch for SharedFetch<B> {
    fn grain(
        &mut self,
        id: &granary_core::hash::GrainId,
        unpacked_len: u32,
    ) -> Result<Vec<u8>, GrainUnavailable> {
        let mut backend = self.0.lock().map_err(|_| GrainUnavailable::new(POISONED))?;
        backend.grain(id, unpacked_len)
    }

    fn grain_pair(
        &mut self,
        first: GrainSlice,
        second: GrainSlice,
    ) -> Option<Result<[Vec<u8>; 2], GrainUnavailable>> {
        match self.0.lock() {
            Ok(mut backend) => backend.grain_pair(first, second),
            Err(_) => Some(Err(GrainUnavailable::new(POISONED))),
        }
    }
}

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
    ) -> Result<OverlayDirectory<Self::DirectoryCursor>, WriteError> {
        self.lock()
            .map_err(WriteError::Backend)?
            .overlay_directory(path)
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

    /// A content fetch that panicked poisoned this lock without touching the
    /// adapter's, so the adapter's own poison check cannot see it: shut down
    /// as a crash here, leaving the cache's crash guard in place.
    fn shutdown(&mut self) -> Result<(), String> {
        match self.0.lock() {
            Ok(mut backend) => backend.shutdown(),
            Err(poisoned) => {
                poisoned.into_inner().abandon();
                Err(POISONED.to_owned())
            }
        }
    }

    fn abandon(&mut self) {
        match self.0.lock() {
            Ok(mut backend) => backend.abandon(),
            Err(poisoned) => poisoned.into_inner().abandon(),
        }
    }
}
