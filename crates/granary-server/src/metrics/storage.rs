// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Observation of logical storage calls and their cancellation.

use std::future::Future;
use std::sync::Arc;

use granary_core::binstore::BinStore;
use granary_core::hash::{DIGEST_LEN, GrainId};
use granary_core::rootstore::{HintRead, HintToken, RootStore, RootStoreError};

use super::{ServerMetrics, StorageOperation, StorageResult};

/// Delegates logical origin calls and optionally records their results.
#[derive(Debug)]
pub struct ObservedStore<S> {
    inner: S,
    metrics: Option<Arc<ServerMetrics>>,
}

impl<S> ObservedStore<S> {
    /// Wraps the origin below any read sharing.
    pub const fn new(inner: S, metrics: Option<Arc<ServerMetrics>>) -> Self {
        Self { inner, metrics }
    }
}

impl<S: object_store::ObjectStore> ObservedStore<granary_store::backend::GranaryStore<S>> {
    /// Observes a native range until validation or a caller's reservation refusal.
    ///
    /// A denied reservation stops the origin read and counts as `cancelled`.
    pub(crate) async fn get_bin_range_pieces<C: Send>(
        &self,
        digest: &[u8; DIGEST_LEN],
        offset: u64,
        len: u32,
        reserve: impl FnMut(usize) -> Option<C> + Send,
    ) -> Result<Option<Vec<(Box<[u8]>, C)>>, RootStoreError> {
        observe_storage_call(
            self.metrics.as_deref(),
            || StorageOperation::GetBinRange,
            self.inner
                .get_bin_range_pieces(digest, offset, len, reserve),
            |result| match result {
                Ok(None) => StorageResult::Cancelled,
                _ => storage_result(result),
            },
        )
        .await
    }
}

// Pass each method's arguments through in order and observe its unchanged result.
macro_rules! observe_methods {
    ($($(#[$doc:meta])* $vis:vis $method:ident($($arg:ident: $ty:ty),*) -> $ok:ty, $operation:ident, $classify:expr;)*) => {$(
        $(#[$doc])*
        $vis async fn $method(&self, $($arg: $ty),*) -> Result<$ok, RootStoreError> {
            observe_storage_call(
                self.metrics.as_deref(),
                || StorageOperation::$operation,
                self.inner.$method($($arg),*),
                $classify,
            )
            .await
        }
    )*};
}

impl<S: object_store::ObjectStore> ObservedStore<granary_store::backend::GranaryStore<S>> {
    observe_methods! {
        /// Observes a create-only bin PUT with a transport-owned payload.
        pub(crate) put_bin_payload(digest: &[u8; DIGEST_LEN], payload: object_store::PutPayload) -> bool, PutBin, storage_result;
        /// Observes a create-only metadata PUT with a transport-owned payload.
        pub(crate) put_meta_payload(volume: &str, id: &GrainId, payload: object_store::PutPayload) -> bool, PutMeta, storage_result;
        /// Observes a create-only root PUT with a transport-owned payload.
        pub(crate) put_root_payload(volume: &str, seq: u64, payload: object_store::PutPayload) -> (), PutRoot, storage_result;
    }
}

impl<S: BinStore> BinStore for ObservedStore<S> {
    observe_methods! {
        put_bin(digest: &[u8; DIGEST_LEN], bytes: Vec<u8>) -> bool, PutBin, storage_result;
        put_meta(volume: &str, id: &GrainId, bytes: Vec<u8>) -> bool, PutMeta, storage_result;
        get_meta(volume: &str, id: &GrainId) -> Vec<u8>, GetMeta, storage_result;
        get_bin_range(digest: &[u8; DIGEST_LEN], offset: u64, len: u32) -> Vec<u8>, GetBinRange, storage_result;
    }
}

impl<S: RootStore> RootStore for ObservedStore<S> {
    observe_methods! {
        put_root(volume: &str, seq: u64, bytes: Vec<u8>) -> (), PutRoot, storage_result;
        get_root(volume: &str, seq: u64) -> Option<Vec<u8>>, GetRoot, optional_result;
        read_hint(volume: &str, cached: Option<&HintToken>) -> HintRead, ReadHint, |result| {
            if matches!(result, Ok(HintRead::Missing)) {
                StorageResult::Missing
            } else {
                storage_result(result)
            }
        };
        write_hint(volume: &str, seq: u64) -> (), WriteHint, storage_result;
        max_seq(volume: &str) -> Option<u64>, MaxSeq, optional_result;
        max_seq_above(volume: &str, floor: u64) -> Option<u64>, MaxSeq, optional_result;
    }
}

/// Classifies successful absence in root lookups and listings.
fn optional_result<T>(result: &Result<Option<T>, RootStoreError>) -> StorageResult {
    if matches!(result, Ok(None)) {
        StorageResult::Missing
    } else {
        storage_result(result)
    }
}

/// Classifies a store result before any wire or validator error translation.
pub(crate) fn storage_result<T>(result: &Result<T, RootStoreError>) -> StorageResult {
    match result {
        Ok(_) => StorageResult::Ok,
        Err(RootStoreError::NotFound) => StorageResult::Missing,
        Err(RootStoreError::AlreadyExists | RootStoreError::Precondition) => {
            StorageResult::Conflict
        }
        Err(_) => StorageResult::Error,
    }
}

/// Counts completion or the drop of a started logical call.
///
/// # Cancellation safety
/// The call retains its own cancellation contract. Dropping the wrapper
/// records loss of the local result, even if the origin still applies a write.
pub(crate) async fn observe_storage_call<T>(
    metrics: Option<&ServerMetrics>,
    operation: impl FnOnce() -> StorageOperation,
    call: impl Future<Output = T>,
    classify: impl FnOnce(&T) -> StorageResult,
) -> T {
    let Some(metrics) = metrics else {
        return call.await;
    };
    let mut observation = StorageObservation {
        metrics,
        operation: operation(),
        result: StorageResult::Cancelled,
    };
    let result = call.await;
    observation.result = classify(&result);
    result
}

struct StorageObservation<'a> {
    metrics: &'a ServerMetrics,
    operation: StorageOperation,
    result: StorageResult,
}

impl Drop for StorageObservation<'_> {
    fn drop(&mut self) {
        self.metrics
            .record_storage_call(self.operation, self.result);
    }
}
