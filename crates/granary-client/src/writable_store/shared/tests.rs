// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::SharedWritableStore;
use crate::overlay_store::tests::writable_store_fixture;
use std::sync::Arc;

#[test]
fn arc_accessors_share_the_same_store() {
    let (_scratch, store) = writable_store_fixture();
    let shared = SharedWritableStore::new(store);
    assert!(Arc::ptr_eq(&shared.clone_arc(), &shared.as_arc()));
}
