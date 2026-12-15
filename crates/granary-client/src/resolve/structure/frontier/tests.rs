// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Per-round emission, work and progress bounds on wide indexes.

use std::collections::{BTreeMap, BTreeSet};

use granary_core::hash::GrainId;
use granary_core::manifest::{self, GrainListIndexChild};

use super::Frontier;

// `Frontier::hints` enforces `FRONTIER_MAX`. Pin 256 independently so a
// change to the implementation's limit cannot also change the expectation.
const ROUND_ID_LIMIT: usize = 256;

/// A legal grain-list index naming `n` distinct children, with its id.
fn wide_index(tag: &str, n: usize) -> (GrainId, Vec<u8>, Vec<GrainId>) {
    let ids: Vec<GrainId> = (0..n)
        .map(|i| GrainId::of(format!("{tag}-leaf-{i}").as_bytes()))
        .collect();
    let children: Vec<GrainListIndexChild> = ids
        .iter()
        .enumerate()
        .map(|(i, child)| GrainListIndexChild {
            child: *child,
            cum_unpacked_len: (i as u64 + 1) * 10,
            cum_ref_count: i as u64 + 1,
        })
        .collect();
    let bytes = manifest::encode_grain_list_index(&children).expect("legal index");
    (GrainId::of(&bytes), bytes, ids)
}

#[track_caller]
fn admit_leaf(frontier: &mut Frontier, pool: &mut BTreeMap<GrainId, Vec<u8>>, id: GrainId) {
    // Pooled opaque bytes: these leaves name nothing.
    assert!(
        pool.insert(id, b"leaf".to_vec()).is_none(),
        "{id} named twice"
    );
    frontier.note_resident(id);
}

/// The declared bound: one call names at most 256 ids, whatever one
/// resident node's fan-out is. A legal grain-list index names up to
/// 131,072 children; 1,000 is enough to show an outer-only check.
#[test]
fn frontier_emission_never_exceeds_max_on_a_wide_legal_index() {
    let (id, bytes, _) = wide_index("emit", 1000);
    let mut nodes = BTreeMap::new();
    nodes.insert(id, bytes);
    let pool = BTreeMap::new();
    let tried = BTreeSet::new();
    let mut frontier = Frontier::default();
    frontier.note_resident(id);
    let out = frontier.hints(&nodes, &pool, &tried);
    assert!(
        out.len() <= ROUND_ID_LIMIT,
        "one call named {} ids against a declared bound of {ROUND_ID_LIMIT}",
        out.len()
    );
    assert!(!out.is_empty(), "the frontier must still name something");
}

/// Admit at most `capacity` hints per round and return the pool and nonempty
/// round count.
#[track_caller]
fn admit_wide_index(
    id: GrainId,
    bytes: Vec<u8>,
    capacity: usize,
) -> (BTreeMap<GrainId, Vec<u8>>, usize) {
    let nodes = BTreeMap::from([(id, bytes)]);
    let mut pool = BTreeMap::new();
    let tried = BTreeSet::new();
    let mut frontier = Frontier::default();
    frontier.note_resident(id);
    let mut calls = 0;
    loop {
        let out = frontier.hints(&nodes, &pool, &tried);
        if out.is_empty() {
            break;
        }
        calls += 1;
        assert!(calls <= 1000, "the frontier does not terminate");
        for child in out.into_iter().take(capacity) {
            admit_leaf(&mut frontier, &mut pool, child);
        }
    }
    (pool, calls)
}

/// Resumable: the children one call could not name are named by later
/// calls, in ceil(n / 256) calls when every named id is admitted.
#[test]
fn frontier_resumes_a_wide_node_until_every_child_was_named() {
    let (id, bytes, children) = wide_index("resume", 1000);
    let (pool, calls) = admit_wide_index(id, bytes, usize::MAX);
    let named: BTreeSet<GrainId> = pool.keys().copied().collect();
    assert_eq!(named, children.iter().copied().collect::<BTreeSet<_>>());
    assert_eq!(calls, children.len().div_ceil(ROUND_ID_LIMIT));
}

/// A hint the pool deferred for CAPACITY was never attempted and is not
/// remembered in `hint_tried`. The frontier must name it again; marking
/// the parent as done before admission is known loses the tail for the
/// rest of the resolve.
#[test]
fn a_capacity_deferred_tail_is_named_again() {
    let (id, bytes, children) = wide_index("defer", 200);
    // The pool has room for 50 per pass; `prefetch_structure_nodes` breaks at capacity.
    let (pool, _) = admit_wide_index(id, bytes, 50);
    let missing = children.iter().filter(|c| !pool.contains_key(c)).count();
    assert_eq!(
        missing, 0,
        "{missing} of 200 children were never named again"
    );
}

/// Work: the base hint pass is bounded per round (`HINT_WORK_MAX`), and
/// the walk's asks are linear in the nodes. A frontier that rescans every
/// resident node each round is rounds x resident. Here: 2,000 rounds, one
/// new resident childless node per round.
#[test]
fn frontier_work_is_linear_in_admissions_not_rounds_times_resident() {
    let mut nodes: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
    let pool = BTreeMap::new();
    let tried = BTreeSet::new();
    let mut frontier = Frontier::default();
    let rounds: u64 = 2000;
    for i in 0..rounds {
        let bytes = format!("opaque-{i}").into_bytes();
        let id = GrainId::of(&bytes);
        nodes.insert(id, bytes);
        frontier.note_resident(id);
        assert!(frontier.hints(&nodes, &pool, &tried).is_empty());
    }
    let steps = frontier.steps;
    assert!(
        steps <= 4 * rounds,
        "{steps} frontier steps for {rounds} rounds and {rounds} resident nodes"
    );
}

/// A repeated child is named once per call, and a child that is already
/// resident or already tried is never named.
#[test]
fn frontier_skips_resident_and_tried_children() {
    let (id, bytes, children) = wide_index("skip", 10);
    let mut nodes = BTreeMap::new();
    nodes.insert(id, bytes);
    let mut pool: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
    let mut tried = BTreeSet::new();
    nodes.insert(children[0], b"resident".to_vec());
    pool.insert(children[1], b"pooled".to_vec());
    tried.insert(children[2]);
    let mut frontier = Frontier::default();
    frontier.note_resident(id);
    let out = frontier.hints(&nodes, &pool, &tried);
    assert_eq!(out, children[3..].to_vec());
}
