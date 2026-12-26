// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A grain source backed by already verified in-memory objects.

use std::collections::BTreeMap;

use granary_core::{
    grainsource::{GrainSource, GrainSourceError},
    hash::GrainId,
};

#[cfg(test)]
pub(crate) mod fixtures;

#[derive(Debug)]
pub(crate) struct VerifiedGrains<'a> {
    objects: &'a BTreeMap<GrainId, Vec<u8>>,
}

impl<'a> VerifiedGrains<'a> {
    /// Borrow bytes the caller has authenticated by ID or keyed by hashing.
    pub(crate) const fn new(objects: &'a BTreeMap<GrainId, Vec<u8>>) -> Self {
        Self { objects }
    }
}

impl GrainSource for VerifiedGrains<'_> {
    fn has(&self, id: &GrainId) -> bool {
        self.objects.contains_key(id)
    }
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        self.objects
            .get(id)
            .cloned()
            .ok_or(GrainSourceError::Missing(*id))
    }
}
