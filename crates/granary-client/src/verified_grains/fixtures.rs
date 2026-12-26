// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! In-memory manifest fixtures for tests that count grain reads.

use super::{BTreeMap, GrainId, GrainSource, GrainSourceError, VerifiedGrains};
use granary_core::manifest::{self, DirEntry, EntryKind, Name};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Counts `get` attempts against an in-memory source.
#[derive(Debug)]
pub(crate) struct CountingSource<'a> {
    inner: VerifiedGrains<'a>,
    gets: AtomicUsize,
}

impl<'a> CountingSource<'a> {
    /// Wraps a verified source with a fresh read counter.
    pub(crate) fn new(inner: VerifiedGrains<'a>) -> Self {
        Self {
            inner,
            gets: AtomicUsize::new(0),
        }
    }

    /// Returns the number of `get` calls made so far.
    pub(crate) fn gets(&self) -> usize {
        self.gets.load(Ordering::Relaxed)
    }
}

impl GrainSource for CountingSource<'_> {
    fn has(&self, id: &GrainId) -> bool {
        self.inner.has(id)
    }

    /// Counts the read even if the grain is missing.
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.inner.get(id)
    }
}

/// Builds a manifest with `levels` directories above `bottom`, each naming the
/// same child under every name in `each`.
pub(crate) fn build_nested_dir_tree(
    levels: usize,
    each: &[&str],
    bottom: &[DirEntry],
) -> (GrainId, BTreeMap<GrainId, Vec<u8>>) {
    let bottom = manifest::build_dir(bottom).unwrap();
    let mut root = bottom.root;
    let mut objects: BTreeMap<_, _> = bottom.nodes.into_iter().collect();
    for _ in 0..levels {
        let entries: Vec<_> = each
            .iter()
            .map(|entry| DirEntry {
                name: Name::new(entry.as_bytes().to_vec()).unwrap(),
                kind: EntryKind::Dir { child: root },
            })
            .collect();
        let built = manifest::build_dir(&entries).unwrap();
        objects.extend(built.nodes);
        root = built.root;
    }
    (root, objects)
}
