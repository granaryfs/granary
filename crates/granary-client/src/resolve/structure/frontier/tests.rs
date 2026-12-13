// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Per-round emission, work and progress bounds on wide indexes.

use std::collections::{BTreeMap, BTreeSet};

use granary_core::hash::GrainId;
use granary_core::manifest::{self, GrainListIndexChild};

use super::Frontier;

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

const MAX: usize = 256;

/// The declared bound: one call names at most `max` ids, whatever one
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
        out.len() <= MAX,
        "one call named {} ids against a declared bound of {MAX}",
        out.len()
    );
    assert!(!out.is_empty(), "the frontier must still name something");
}

/// Resumable: the children one call could not name are named by later
/// calls, in ceil(n / max) calls when every named id is admitted.
#[test]
fn frontier_resumes_a_wide_node_until_every_child_was_named() {
    let (id, bytes, children) = wide_index("resume", 1000);
    let mut nodes = BTreeMap::new();
    nodes.insert(id, bytes);
    let mut pool: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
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
        for c in out {
            // Admitted: pooled (opaque bytes; these leaves name nothing).
            assert!(
                pool.insert(c, b"leaf".to_vec()).is_none(),
                "{c} named twice"
            );
            frontier.note_resident(c);
        }
    }
    let named: BTreeSet<GrainId> = pool.keys().copied().collect();
    assert_eq!(named, children.iter().copied().collect::<BTreeSet<_>>());
    assert!(calls <= 1000_usize.div_ceil(MAX), "took {calls} calls");
}

/// A hint the pool deferred for CAPACITY was never attempted and is not
/// remembered in `hint_tried`. The frontier must name it again; marking
/// the parent as done before admission is known loses the tail for the
/// rest of the resolve.
#[test]
fn a_capacity_deferred_tail_is_named_again() {
    let (id, bytes, children) = wide_index("defer", 200);
    let mut nodes = BTreeMap::new();
    nodes.insert(id, bytes);
    let mut pool: BTreeMap<GrainId, Vec<u8>> = BTreeMap::new();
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
        // The pool has room for 50 per pass; the rest is deferred,
        // exactly as `prefetch_structure_nodes` breaks at capacity.
        for c in out.into_iter().take(50) {
            pool.insert(c, b"leaf".to_vec());
            frontier.note_resident(c);
        }
    }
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
