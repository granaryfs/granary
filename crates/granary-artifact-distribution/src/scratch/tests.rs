// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::scratch::Scratch;

#[test]
fn scratch_retries_an_existing_directory() {
    let parent = Scratch::new();
    let next = AtomicU64::new(0);
    let existing = Scratch::in_parent(&parent.0, &next);
    fs::write(existing.0.join("marker"), b"keep").unwrap();
    next.store(0, Ordering::Relaxed);

    let scratch = Scratch::in_parent(&parent.0, &next);
    assert_ne!(scratch.0, existing.0);
    drop(scratch);
    assert_eq!(fs::read(existing.0.join("marker")).unwrap(), b"keep");
}
