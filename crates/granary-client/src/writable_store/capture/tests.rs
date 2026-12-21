// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the captured grain-list walks in
//! `crate::writable_store::capture`: the visiting walk
//! [`file_object_ids`], the collecting walk [`refs`] and the validation
//! step [`captured_refs`] runs before it.

use super::{CoordinationError, captured_refs, file_object_ids, refs};
use crate::overlay_store::OverlayError;
use granary_core::encoding::{MAGIC, ObjectType};
use granary_core::grainsource::{GrainSource, GrainSourceError};
use granary_core::hash::GrainId;
use granary_core::manifest::{
    self, DEPTH_MAX, FILE_INLINE_MAX_REFS, FileGrains, GrainListIndexChild, GrainRef,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// One observable call of a walk: a `get` on the source, or a visit the
/// walk reported to its callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Get(GrainId),
    Visit(GrainId),
}

/// A [`GrainSource`] over a map that records every `get` in one log the
/// test's visitor also writes to, so a test can read the order of fetches
/// and visits. `has` is not recorded: neither walk calls it.
#[derive(Default)]
struct Recording {
    nodes: BTreeMap<GrainId, Vec<u8>>,
    log: Mutex<Vec<Call>>,
}

impl GrainSource for Recording {
    fn get(&self, id: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        self.log.lock().unwrap().push(Call::Get(*id));
        self.nodes
            .get(id)
            .cloned()
            .ok_or(GrainSourceError::Missing(*id))
    }

    fn has(&self, id: &GrainId) -> bool {
        self.nodes.contains_key(id)
    }
}

impl Recording {
    /// Stores `bytes` under their own id and returns it.
    fn insert(&mut self, bytes: Vec<u8>) -> GrainId {
        let id = GrainId::of(&bytes);
        self.nodes.insert(id, bytes);
        id
    }

    fn calls(&self) -> Vec<Call> {
        self.log.lock().unwrap().clone()
    }

    fn clear(&self) {
        self.log.lock().unwrap().clear();
    }

    /// Runs [`file_object_ids`] with a visitor that logs every id and
    /// refuses the one id in `refuse`, if any.
    fn visit_all(
        &self,
        grains: &FileGrains,
        refuse: Option<GrainId>,
    ) -> Result<(), CoordinationError> {
        file_object_ids(self, grains, &mut |id| {
            self.log.lock().unwrap().push(Call::Visit(*id));
            if refuse == Some(*id) {
                return Err(CoordinationError::Refused("TestVisitorRefusal"));
            }
            Ok(())
        })
    }
}

/// `count` distinct one-byte-long grain refs, numbered from `first`. The
/// walks never fetch a listed grain, so these are not stored.
fn grain_refs(first: u32, count: u32) -> Vec<GrainRef> {
    (first..first + count)
        .map(|n| GrainRef {
            id: GrainId::of(&n.to_be_bytes()),
            unpacked_len: 1,
        })
        .collect()
}

fn leaf(source: &mut Recording, refs: &[GrainRef]) -> GrainId {
    source.insert(manifest::encode_grain_list_leaf(refs).unwrap())
}

/// A grain-list index over `children`, each a child id and the number of
/// one-byte refs beneath it, with cumulative fields to match.
fn index(source: &mut Recording, children: &[(GrainId, u64)]) -> GrainId {
    let mut total = 0;
    let children: Vec<_> = children
        .iter()
        .map(|&(child, count)| {
            total += count;
            GrainListIndexChild {
                child,
                cum_unpacked_len: total,
                cum_ref_count: total,
            }
        })
        .collect();
    source.insert(manifest::encode_grain_list_index(&children).unwrap())
}

fn spill(root: GrainId, grain_count: usize) -> FileGrains {
    FileGrains::Spill {
        grain_count: u32::try_from(grain_count).unwrap(),
        root,
    }
}

#[track_caller]
fn assert_lost(result: Result<impl std::fmt::Debug, CoordinationError>) {
    match result {
        Err(CoordinationError::Overlay(OverlayError::CaptureCoverageLost)) => {}
        other => panic!("expected CaptureCoverageLost, got {other:?}"),
    }
}

#[track_caller]
fn assert_visitor_refusal(result: Result<(), CoordinationError>) {
    match result {
        Err(CoordinationError::Refused("TestVisitorRefusal")) => {}
        other => panic!("expected the visitor's own refusal, got {other:?}"),
    }
}

fn visits(ids: impl IntoIterator<Item = GrainId>) -> impl Iterator<Item = Call> {
    ids.into_iter().map(Call::Visit)
}

/// A two-leaf spill: an index over a leaf of three refs and a leaf of two.
/// Returns the root, both leaves and the refs in file order.
fn two_leaf_spill(source: &mut Recording) -> (GrainId, [GrainId; 2], Vec<GrainRef>) {
    let first = grain_refs(0, 3);
    let second = grain_refs(3, 2);
    let a = leaf(source, &first);
    let b = leaf(source, &second);
    let root = index(source, &[(a, 3), (b, 2)]);
    (root, [a, b], [first, second].concat())
}

/// A chain of grain-list indexes `levels` deep above a one-ref leaf. Each
/// index lists the next level first and a one-ref side leaf second, so a
/// walk that refuses on the way down never reaches a side leaf. Returns
/// the nodes along the chain, root first, ending with the bottom leaf.
fn index_chain(source: &mut Recording, levels: u32) -> Vec<GrainId> {
    let mut chain = vec![leaf(source, &grain_refs(0, 1))];
    for level in 1..=levels {
        let side = leaf(source, &grain_refs(level, 1));
        let below = *chain.last().unwrap();
        let below_count = u64::from(level);
        chain.push(index(source, &[(below, below_count), (side, 1)]));
    }
    chain.reverse();
    chain
}

#[test]
fn inline_refs_are_visited_and_returned_in_order_without_a_fetch() {
    let source = Recording::default();
    let inline = grain_refs(0, 3);
    let grains = FileGrains::Inline(inline.clone());

    source.visit_all(&grains, None).unwrap();
    assert_eq!(
        source.calls(),
        visits(inline.iter().map(|r| r.id)).collect::<Vec<_>>()
    );

    source.clear();
    assert_eq!(refs(&source, &grains).unwrap(), inline);
    assert_eq!(source.calls(), []);
}

#[test]
fn a_visitor_refusal_on_an_inline_ref_stops_the_walk() {
    let source = Recording::default();
    let inline = grain_refs(0, 3);

    assert_visitor_refusal(
        source.visit_all(&FileGrains::Inline(inline.clone()), Some(inline[1].id)),
    );
    assert_eq!(
        source.calls(),
        visits([inline[0].id, inline[1].id]).collect::<Vec<_>>()
    );
}

#[test]
fn a_spilled_leaf_is_visited_before_its_fetch_and_lists_its_refs_in_order() {
    let mut source = Recording::default();
    let listed = grain_refs(0, FILE_INLINE_MAX_REFS + 2);
    let root = leaf(&mut source, &listed);
    let grains = spill(root, listed.len());

    source.visit_all(&grains, None).unwrap();
    let mut expected = vec![Call::Visit(root), Call::Get(root)];
    expected.extend(visits(listed.iter().map(|r| r.id)));
    assert_eq!(source.calls(), expected);

    source.clear();
    assert_eq!(refs(&source, &grains).unwrap(), listed);
    assert_eq!(source.calls(), [Call::Get(root)]);
}

#[test]
fn a_spilled_index_is_walked_depth_first_in_child_order() {
    let mut source = Recording::default();
    let (root, [a, b], listed) = two_leaf_spill(&mut source);
    let grains = spill(root, listed.len());

    source.visit_all(&grains, None).unwrap();
    let mut expected = vec![Call::Visit(root), Call::Get(root)];
    expected.extend([Call::Visit(a), Call::Get(a)]);
    expected.extend(visits(listed[..3].iter().map(|r| r.id)));
    expected.extend([Call::Visit(b), Call::Get(b)]);
    expected.extend(visits(listed[3..].iter().map(|r| r.id)));
    assert_eq!(source.calls(), expected);

    source.clear();
    assert_eq!(refs(&source, &grains).unwrap(), listed);
    assert_eq!(
        source.calls(),
        [Call::Get(root), Call::Get(a), Call::Get(b)]
    );
}

#[test]
fn a_visitor_refusing_a_node_stops_before_that_node_is_fetched() {
    let mut source = Recording::default();
    let (root, [a, b], listed) = two_leaf_spill(&mut source);
    let grains = spill(root, listed.len());

    assert_visitor_refusal(source.visit_all(&grains, Some(root)));
    assert_eq!(source.calls(), [Call::Visit(root)]);

    source.clear();
    assert_visitor_refusal(source.visit_all(&grains, Some(b)));
    let mut expected = vec![Call::Visit(root), Call::Get(root)];
    expected.extend([Call::Visit(a), Call::Get(a)]);
    expected.extend(visits(listed[..3].iter().map(|r| r.id)));
    expected.push(Call::Visit(b));
    assert_eq!(source.calls(), expected);
}

#[test]
fn a_visitor_refusing_a_listed_grain_stops_the_walk_at_that_grain() {
    let mut source = Recording::default();
    let (root, [a, _], listed) = two_leaf_spill(&mut source);

    assert_visitor_refusal(source.visit_all(&spill(root, listed.len()), Some(listed[1].id)));
    assert_eq!(
        source.calls(),
        [
            Call::Visit(root),
            Call::Get(root),
            Call::Visit(a),
            Call::Get(a),
            Call::Visit(listed[0].id),
            Call::Visit(listed[1].id),
        ]
    );
}

#[test]
fn a_missing_node_is_lost_and_ends_the_walk_at_the_first_failure() {
    let mut source = Recording::default();
    let missing = GrainId::of(b"never stored");
    let present = leaf(&mut source, &grain_refs(3, 2));
    let root = index(&mut source, &[(missing, 3), (present, 2)]);
    let grains = spill(root, 5);

    assert_lost(source.visit_all(&grains, None));
    assert_eq!(
        source.calls(),
        [
            Call::Visit(root),
            Call::Get(root),
            Call::Visit(missing),
            Call::Get(missing),
        ]
    );

    source.clear();
    assert_lost(refs(&source, &grains));
    assert_eq!(source.calls(), [Call::Get(root), Call::Get(missing)]);
}

#[test]
fn a_node_that_is_not_a_well_formed_grain_list_is_lost() {
    let mut source = Recording::default();
    let valid = manifest::encode_grain_list_leaf(&grain_refs(0, 2)).unwrap();
    let truncated = valid[..valid.len() - 1].to_vec();
    // A well-formed two-ref grain-list payload under a directory-leaf tag,
    // so only the kind dispatch can refuse it.
    let mut wrong_kind = valid.clone();
    wrong_kind[MAGIC.len()] = ObjectType::DirLeaf.tag();
    let mut roots = vec![
        source.insert(b"not an object envelope".to_vec()),
        source.insert(truncated),
        source.insert(wrong_kind),
    ];
    // Bytes stored under an id they do not hash to.
    let misfiled = GrainId::of(b"another object");
    source.nodes.insert(misfiled, valid);
    roots.push(misfiled);

    for root in roots {
        source.clear();
        assert_lost(source.visit_all(&spill(root, 2), None));
        assert_eq!(source.calls(), [Call::Visit(root), Call::Get(root)]);

        source.clear();
        assert_lost(refs(&source, &spill(root, 2)));
        assert_eq!(source.calls(), [Call::Get(root)]);
    }
}

#[test]
fn a_node_beyond_the_depth_bound_is_refused_before_it_is_visited_or_fetched() {
    let levels = DEPTH_MAX;
    let mut source = Recording::default();
    let chain = index_chain(&mut source, levels);
    let (above, bottom) = chain.split_at(chain.len() - 1);
    assert_eq!(above.len(), DEPTH_MAX as usize);
    let grains = spill(chain[0], 1 + levels as usize);

    assert_lost(source.visit_all(&grains, None));
    let expected: Vec<_> = above
        .iter()
        .flat_map(|id| [Call::Visit(*id), Call::Get(*id)])
        .collect();
    assert_eq!(source.calls(), expected);
    assert!(!source.calls().contains(&Call::Visit(bottom[0])));

    source.clear();
    assert_lost(refs(&source, &grains));
    assert_eq!(
        source.calls(),
        above.iter().map(|id| Call::Get(*id)).collect::<Vec<_>>()
    );
}

#[test]
fn a_node_at_the_depth_bound_is_walked() {
    let levels = DEPTH_MAX - 1;
    let mut source = Recording::default();
    let chain = index_chain(&mut source, levels);
    assert_eq!(chain.len(), DEPTH_MAX as usize);
    let grains = spill(chain[0], 1 + levels as usize);

    source.visit_all(&grains, None).unwrap();
    // Every node down the chain is visited, then fetched, ending with the
    // leaf at depth `DEPTH_MAX` and the one grain it lists.
    let mut expected: Vec<_> = chain
        .iter()
        .flat_map(|id| [Call::Visit(*id), Call::Get(*id)])
        .collect();
    expected.push(Call::Visit(grain_refs(0, 1)[0].id));
    assert!(
        source.calls().starts_with(&expected),
        "calls {:?} do not start with {expected:?}",
        source.calls()
    );

    source.clear();
    let collected = refs(&source, &grains).unwrap();
    assert_eq!(collected.len(), 1 + levels as usize);
    assert_eq!(collected[0], grain_refs(0, 1)[0]);
}

#[test]
fn the_collector_refuses_a_spill_whose_count_disagrees_after_the_whole_walk() {
    let mut source = Recording::default();
    let (root, [a, b], listed) = two_leaf_spill(&mut source);

    for grain_count in [listed.len() - 1, listed.len() + 1] {
        source.clear();
        assert_lost(refs(&source, &spill(root, grain_count)));
        assert_eq!(
            source.calls(),
            [Call::Get(root), Call::Get(a), Call::Get(b)]
        );
    }
}

#[test]
fn captured_refs_validates_the_spill_before_collecting_it() {
    let mut source = Recording::default();
    let listed = grain_refs(0, FILE_INLINE_MAX_REFS + 2);
    let built = manifest::build_grain_list(&listed).unwrap();
    for (_, bytes) in built.nodes {
        source.insert(bytes);
    }
    let grains = spill(built.root, listed.len());
    let size = listed.len() as u64;
    assert_eq!(captured_refs(&source, size, &grains).unwrap(), listed);

    // The collector never reads the file size, so it accepts a canonical
    // spill whose stated size exceeds its grains. Only the tree validation
    // in `captured_refs` refuses it, after reading the spill root alone.
    source.clear();
    assert_eq!(refs(&source, &grains).unwrap(), listed);
    source.clear();
    assert_lost(captured_refs(&source, size + 1, &grains));
    assert_eq!(source.calls(), [Call::Get(built.root)]);
}

#[test]
fn captured_refs_returns_inline_refs_and_refuses_a_size_the_encoder_rejects() {
    let source = Recording::default();
    let inline = grain_refs(0, 2);
    let grains = FileGrains::Inline(inline.clone());
    assert_eq!(captured_refs(&source, 2, &grains).unwrap(), inline);
    assert_lost(captured_refs(&source, 3, &grains));
    assert_eq!(source.calls(), []);
}
