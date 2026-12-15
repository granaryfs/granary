// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use object_store::path::Path;
use object_store::{ObjectMeta, ObjectStore};
use std::future::poll_fn;

/// A deterministic byte pattern that distinguishes offsets within each 250-byte cycle.
pub(crate) fn sample_bytes(len: u32) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 250).unwrap_or_else(|e| panic!("{e}")))
        .collect()
}

pub(crate) async fn list_prefix(store: &impl ObjectStore, prefix: &Path) -> Vec<ObjectMeta> {
    let mut listing = store.list(Some(prefix));
    let mut objects = Vec::new();
    while let Some(entry) = poll_fn(|cx| listing.as_mut().poll_next(cx)).await {
        objects.push(entry.unwrap_or_else(|e| panic!("could not list {prefix}: {e}")));
    }
    objects
}
