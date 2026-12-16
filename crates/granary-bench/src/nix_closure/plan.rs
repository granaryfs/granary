// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Turn path-info entries into one complete closure plan, or refuse.
//!
//! A plan is complete when every requested root and every reference names
//! a valid record, every record is reachable from a root, and no object
//! has two different records. Records that repeat with identical content
//! are merged; any difference, including a valid record beside a `null`,
//! is a conflict. The result does not depend on input order: objects are
//! held in memcmp order of their basenames, and refusals list their
//! problems in a fixed order.
//!
//! The plan doubles as the closure descriptor. [`ClosurePlan::descriptor`]
//! renders what Nix asserted about the closure; it says nothing about any
//! `GranaryFS` publication. Binding it to a signed volume, sequence and root is
//! the job of [`super::preflight::PublicationReceipt`], which exists only
//! after a publication landed.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use granary_core::hash::GrainId;

use super::hash::ContentAddress;
use super::path_info::{Entry, ObjectInfo, PATH_INFO_FORMAT};
use super::store_path::{STORE_DIR, StoreBasename};
use super::{MAX_DIAGNOSTICS, QUALIFIED_NIX_VERSION};
use crate::json::Json;

/// Descriptor format tag. A prototype name: a shipped format would be
/// versioned with the rest of the publication formats.
pub const DESCRIPTOR_FORMAT: &str = "granary-nix-closure-descriptor/0";

/// A complete, deduplicated closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePlan {
    roots: Vec<StoreBasename>,
    objects: Vec<ObjectInfo>,
}

/// One reason a closure was refused.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Problem {
    /// No roots were requested.
    NoRoots,
    /// The same object has two different records.
    Conflict(StoreBasename),
    /// The client reported the object as not valid in the store.
    InvalidPath(StoreBasename),
    /// A requested root has no record.
    MissingRoot(StoreBasename),
    /// A reference names an object with no record.
    MissingReference {
        /// The referring object.
        from: StoreBasename,
        /// The missing object.
        to: StoreBasename,
    },
    /// A record no root reaches: the answer is not the roots' closure.
    Unreachable(StoreBasename),
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRoots => write!(f, "no roots requested"),
            Self::Conflict(n) => write!(f, "{n}: conflicting records"),
            Self::InvalidPath(n) => write!(f, "{n}: not valid in the store"),
            Self::MissingRoot(n) => write!(f, "{n}: requested root has no record"),
            Self::MissingReference { from, to } => {
                write!(f, "{from}: references {to}, which has no record")
            }
            Self::Unreachable(n) => write!(f, "{n}: not reachable from any root"),
        }
    }
}

/// A refused closure: the first [`MAX_DIAGNOSTICS`] problems in order, and
/// how many there were in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError {
    /// The reported problems.
    pub problems: Vec<Problem>,
    /// All problems found, including the ones not reported.
    pub total: usize,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("closure refused: ")?;
        super::fmt_problems(f, self.total, &self.problems)
    }
}

impl core::error::Error for PlanError {}

fn record_order(entry: &Entry) -> Option<(&str, u64, &[StoreBasename], Option<&ContentAddress>)> {
    match entry {
        Entry::Invalid(_) => None,
        Entry::Valid(info) => Some((
            info.nar_hash.as_str(),
            info.nar_size,
            &info.references,
            info.content_address.as_ref(),
        )),
    }
}

/// Build a plan for `roots` from the entries of one or more answers.
///
/// Roots keep their requested order; a root requested twice is recorded
/// once, at its first position.
///
/// # Errors
/// [`PlanError`] listing every [`Problem`] found, bounded as described
/// there. No partial plan is returned.
pub fn plan(roots: &[StoreBasename], entries: Vec<Entry>) -> Result<ClosurePlan, PlanError> {
    let mut problems = BTreeSet::new();
    let mut ordered_roots: Vec<StoreBasename> = Vec::with_capacity(roots.len());
    for r in roots {
        if !ordered_roots.contains(r) {
            ordered_roots.push(r.clone());
        }
    }
    if ordered_roots.is_empty() {
        problems.insert(Problem::NoRoots);
    }

    let mut records: BTreeMap<StoreBasename, Entry> = BTreeMap::new();
    for entry in entries {
        match records.get_mut(entry.name()) {
            None => {
                records.insert(entry.name().clone(), entry);
            }
            Some(seen) if *seen == entry => {}
            Some(seen) => {
                problems.insert(Problem::Conflict(entry.name().clone()));
                // The conflict already refuses the plan. Pick a stable record
                // for the remaining diagnostics, preferring available metadata.
                if record_order(&entry) > record_order(seen) {
                    *seen = entry;
                }
            }
        }
    }

    let mut valid: BTreeMap<&StoreBasename, &ObjectInfo> = BTreeMap::new();
    for (name, entry) in &records {
        match entry {
            Entry::Valid(info) => {
                valid.insert(name, info);
            }
            Entry::Invalid(_) => {
                problems.insert(Problem::InvalidPath(name.clone()));
            }
        }
    }
    for r in &ordered_roots {
        if !records.contains_key(r) {
            problems.insert(Problem::MissingRoot(r.clone()));
        }
    }
    for info in valid.values() {
        for to in &info.references {
            if !records.contains_key(to) {
                problems.insert(Problem::MissingReference {
                    from: info.name.clone(),
                    to: to.clone(),
                });
            }
        }
    }

    let mut reached: BTreeSet<&StoreBasename> = BTreeSet::new();
    let mut frontier: Vec<&StoreBasename> = ordered_roots.iter().collect();
    while let Some(next) = frontier.pop() {
        if !reached.insert(next) {
            continue;
        }
        if let Some(info) = valid.get(next) {
            frontier.extend(info.references.iter());
        }
    }
    for name in records.keys() {
        if !reached.contains(name) {
            problems.insert(Problem::Unreachable(name.clone()));
        }
    }

    if !problems.is_empty() {
        return Err(PlanError {
            total: problems.len(),
            problems: problems.into_iter().take(MAX_DIAGNOSTICS).collect(),
        });
    }
    let objects = valid.into_values().cloned().collect();
    Ok(ClosurePlan {
        roots: ordered_roots,
        objects,
    })
}

impl ClosurePlan {
    /// Requested roots, in request order.
    #[must_use]
    pub fn roots(&self) -> &[StoreBasename] {
        &self.roots
    }

    /// Every object of the closure, in memcmp order of the basename.
    #[must_use]
    pub fn objects(&self) -> &[ObjectInfo] {
        &self.objects
    }

    /// Sum of the objects' NAR sizes, saturating.
    #[must_use]
    pub fn total_nar_bytes(&self) -> u64 {
        self.objects
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.nar_size))
    }

    /// The closure descriptor as JSON: client, schema, store directory,
    /// ordered roots, and per object its staging name, NAR hash and size,
    /// references and content address when present.
    #[must_use]
    pub fn descriptor(&self) -> Json {
        let names =
            |v: &[StoreBasename]| Json::Arr(v.iter().map(|n| Json::s(n.as_str())).collect());
        let objects = self
            .objects
            .iter()
            .map(|o| {
                let mut fields = vec![
                    ("name".into(), Json::s(o.name.as_str())),
                    ("narHash".into(), Json::s(o.nar_hash.as_str())),
                    ("narSize".into(), Json::UInt(o.nar_size)),
                    ("references".into(), names(&o.references)),
                ];
                if let Some(ca) = &o.content_address {
                    fields.push(("ca".into(), Json::s(ca.as_str())));
                }
                Json::Obj(fields)
            })
            .collect();
        Json::Obj(vec![
            ("format".into(), Json::s(DESCRIPTOR_FORMAT)),
            ("nixClient".into(), Json::s(QUALIFIED_NIX_VERSION)),
            ("pathInfoFormat".into(), Json::UInt(PATH_INFO_FORMAT)),
            ("storeDir".into(), Json::s(STORE_DIR)),
            ("roots".into(), names(&self.roots)),
            ("objects".into(), Json::Arr(objects)),
        ])
    }

    /// The descriptor's exact bytes.
    #[must_use]
    pub fn descriptor_bytes(&self) -> Vec<u8> {
        self.descriptor().to_pretty().into_bytes()
    }

    /// The grain identity of [`ClosurePlan::descriptor_bytes`].
    #[must_use]
    pub fn descriptor_id(&self) -> GrainId {
        GrainId::of(&self.descriptor_bytes())
    }
}

#[cfg(test)]
mod tests;
