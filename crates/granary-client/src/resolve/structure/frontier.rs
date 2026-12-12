// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Walk the children of verified resident manifest nodes in admission
//! order. On a well-formed tree every child is eventually needed. Only
//! the validation cursor can promote a speculative node into the tree.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use granary_core::hash::GrainId;
use granary_core::manifest;

/// Maximum additional child IDs offered per round, beyond cursor hints.
const FRONTIER_MAX: usize = 256;

/// The frontier: children of resident nodes that are not resident yet,
/// named a bounded number per round and resumed across rounds.
///
/// Three bounds, each enforced here rather than assumed:
///
/// - **Emission**: one call names at most `FRONTIER_MAX` ids. The check is made
///   per id, not per parent, because one legal node's fan-out is far
///   above `FRONTIER_MAX` (a `GrainListIndex` names up to 131,072 children).
/// - **Work**: one call spends at most `FRONTIER_MAX` re-offer checks plus
///   [`manifest::HINT_WORK_MAX`] units, one per child id considered and
///   one per resident node decoded, the same unit the walk's own hint
///   pass charges. Nothing here iterates the resident maps: a node is
///   queued when it becomes resident ([`Frontier::note_resident`]) and
///   decoded when it reaches the head of the queue; a pooled node evicted
///   and later fetched by demand is queued, and decoded, once more.
/// - **Memory**: `queue` holds one id per admission; `pending` holds the
///   not-yet-named children of ONE node (at most that node's fan-out);
///   `offered` holds at most `FRONTIER_MAX` ids.
///
/// **Resumable.** A wide node's children stay in `pending` until named.
/// An id this pass names may still be deferred by the pool for capacity,
/// which is never an attempt and is not remembered in `hint_tried`; so
/// the ids named last round are checked first and named again while they
/// are neither resident nor tried.
#[derive(Debug, Default)]
pub(super) struct Frontier {
    #[cfg(test)]
    steps: u64,
    /// Resident ids not yet decoded, in admission order.
    queue: VecDeque<GrainId>,
    /// Children of the node being projected that are not named yet.
    pending: VecDeque<GrainId>,
    /// What the previous call named (at most `FRONTIER_MAX`).
    offered: Vec<GrainId>,
}

impl Frontier {
    /// Record a demand fetch or pool admission exactly once. Promotion
    /// moves a node between resident maps without adding it again.
    pub(super) fn note_resident(&mut self, id: GrainId) {
        self.queue.push_back(id);
    }

    /// Name up to [`FRONTIER_MAX`] children of resident nodes that are
    /// neither resident nor tried, re-offering last round's deferrals
    /// first; see the type's doc for the emission, work and memory bounds.
    pub(super) fn hints(
        &mut self,
        nodes: &BTreeMap<GrainId, Vec<u8>>,
        pool: &BTreeMap<GrainId, Vec<u8>>,
        hint_tried: &BTreeSet<GrainId>,
    ) -> Vec<GrainId> {
        let mut out: Vec<GrainId> = Vec::new();
        let unsettled = |id: &GrainId| {
            !nodes.contains_key(id) && !pool.contains_key(id) && !hint_tried.contains(id)
        };
        let mut seen: BTreeSet<GrainId> = BTreeSet::new();
        // 1. Named last round and still neither resident nor tried:
        //    deferred for capacity. Name them again, first.
        for id in std::mem::take(&mut self.offered) {
            #[cfg(test)]
            {
                self.steps += 1;
            }
            if out.len() < FRONTIER_MAX && unsettled(&id) && seen.insert(id) {
                out.push(id);
            }
        }
        // 2. The pending tail of the node in progress, then the next
        //    resident node, until the emission or the work bound.
        let mut work = manifest::HINT_WORK_MAX;
        while out.len() < FRONTIER_MAX && work > 0 {
            work -= 1;
            #[cfg(test)]
            {
                self.steps += 1;
            }
            if let Some(child) = self.pending.pop_front() {
                if unsettled(&child) && seen.insert(child) {
                    out.push(child);
                }
                continue;
            }
            let Some(parent) = self.queue.pop_front() else {
                break;
            };
            // A pooled parent evicted since it was queued names nothing
            // here; if the walk fetches it later it is queued again.
            if let Some(bytes) = nodes.get(&parent).or_else(|| pool.get(&parent)) {
                self.pending = manifest::structure_children(&parent, bytes).into();
            }
        }
        self.offered.clone_from(&out);
        out
    }
}

#[cfg(test)]
mod tests;
