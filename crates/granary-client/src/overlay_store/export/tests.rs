// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    super::{OverlayEntry, OverlayKind, residual::location, state::Namespace, tests::header},
    *,
};
use crate::overlay_test_support::file_create_record;
use granary_core::{
    hash::GrainId,
    rng::{Rng as _, SeededRng},
};

/// Builds a fixture name from its numeric index.
fn name(index: u64) -> Name {
    Name::new(format!("n{index}").into_bytes()).unwrap()
}

/// Four folders with three published files each, and a file beside them.
fn published() -> Vec<OverlayEntry> {
    let content = GrainId::of(b"published");
    let entry = |path: Vec<Name>, kind| OverlayEntry {
        inode: 0,
        path,
        kind,
        stage_id: None,
        size: 0,
        exec: false,
    };
    let file = || OverlayKind::File {
        content: Some(content),
    };
    let mut entries = vec![entry(vec![name(9)], file())];
    for folder in 0..4 {
        entries.push(entry(vec![name(folder)], OverlayKind::Directory));
        entries.extend((0..3).map(|leaf| entry(vec![name(folder), name(leaf)], file())));
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

/// Build one random record; the full replay decides whether it is possible.
fn record(rng: &mut SeededRng, full: &Namespace, next_id: u64) -> Record {
    let mut pick = |n: u64| rng.below(n);
    let paths: Vec<_> = full.entries.keys().cloned().collect();
    if paths.is_empty() {
        return file_create_record(b"new", next_id);
    }
    let from = paths[usize::try_from(pick(paths.len() as u64)).unwrap()].clone();
    let entry = &full.entries[&from];
    let mut to = if pick(2) == 0 {
        vec![name(pick(4))]
    } else {
        Vec::new()
    };
    to.push(name(pick(10)));
    let at = location(&from).unwrap();
    match pick(7) {
        0 => Record::Create {
            at: location(&to).unwrap(),
            kind: CreateKind::File {
                exec: false,
                stage_id: next_id,
            },
        },
        1 => Record::StageBind {
            at,
            cause: BindCause::CopyUp,
            stage_id: next_id,
            staged_size: 0,
            base_content: GrainId::of(b"published"),
        },
        2 => Record::Delete {
            at,
            kind: match entry.kind {
                OverlayKind::Directory => DeleteKind::Dir,
                _ => DeleteKind::File {
                    stage_id: entry.stage_id,
                },
            },
        },
        3 => Record::Replace {
            from: at,
            to: location(&to).unwrap(),
        },
        4 => Record::SetattrExec {
            at,
            exec: pick(2) == 0,
        },
        _ => Record::Move {
            from: at,
            to: location(&to).unwrap(),
        },
    }
}

/// Compare both passes with the mount's map-based namespace fold.
#[test]
fn stage_paths_equal_the_full_replay_in_random_histories() {
    let (mut binds, mut renamed_binds, mut kinds) = (0, 0, BTreeSet::new());
    for seed in 0..60 {
        let mut rng = SeededRng::new(seed);
        let mut full = Namespace::base(&published()).unwrap();
        let origins: BTreeMap<_, _> = full
            .entries
            .values()
            .map(|entry| (entry.inode, entry.path.clone()))
            .collect();
        let mut expected_bases = BTreeMap::new();
        let mut known_modes = BTreeMap::new();
        let mut stage_modes = BTreeMap::new();
        let mut fold = Fold::default();
        let mut next_id = 1;
        for seq in 1..=60 {
            let record = record(&mut rng, &full, next_id);
            let mut after = full.clone();
            if after.fold(&record).is_err() {
                continue;
            }
            kinds.insert(record.kind());
            match &record {
                Record::StageBind { at, .. } => {
                    let path = state::path(at);
                    let inode = full.entries[&path].inode;
                    let origin = origins[&inode].clone();
                    stage_modes.insert(next_id, known_modes.get(&inode).copied());
                    binds += 1;
                    renamed_binds += usize::from(origin != path);
                    expected_bases.insert(next_id, Some(origin));
                    next_id += 1;
                }
                Record::Create {
                    at,
                    kind: CreateKind::File { exec, .. },
                } => {
                    expected_bases.insert(next_id, None);
                    known_modes.insert(after.entries[&state::path(at)].inode, *exec);
                    stage_modes.insert(next_id, Some(*exec));
                    next_id += 1;
                }
                Record::SetattrExec { at, exec } => {
                    let entry = &after.entries[&state::path(at)];
                    known_modes.insert(entry.inode, *exec);
                    if let Some(id) = entry.stage_id {
                        stage_modes.insert(id, Some(*exec));
                    }
                }
                _ => {}
            }
            full = after;
            fold.fold(seq, &record).unwrap();
            assert_eq!(
                fold.stages
                    .iter()
                    .map(|(id, s)| (*id, s.path_node.and_then(|node| fold.names.path(node))))
                    .collect::<BTreeMap<_, _>>(),
                full.stages
                    .iter()
                    .map(|(id, s)| (*id, s.path.as_deref().map(path_field)))
                    .collect(),
                "seed {seed}, record {seq}: {record:?}"
            );
            for (id, stage) in &fold.stages {
                assert_eq!(
                    stage.exec, stage_modes[id],
                    "seed {seed}, record {seq}, stage {id}"
                );
            }
        }
        let parents = fold.resolve_base_paths().unwrap();
        let bases: BTreeMap<_, _> = fold
            .stages
            .iter()
            .map(|(id, stage)| {
                (
                    *id,
                    stage.base_node.and_then(|node| listed_path(&parents, node)),
                )
            })
            .collect();
        let expected = expected_bases
            .into_iter()
            .map(|(id, path)| (id, path.as_deref().map(path_field)))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(bases, expected, "seed {seed}");
    }
    assert_eq!(kinds.len(), 6, "every kind of record occurs");
    assert!(binds > 50 && renamed_binds > 10, "{binds} {renamed_binds}");
}

/// Both folds track current names, and only full replay resolves published paths.
#[test]
fn history_folds_skip_base_paths() {
    for names_only in [false, true] {
        let mut fold = Fold {
            names_only,
            ..Fold::default()
        };
        let moved = Record::Move {
            from: location(&[name(0)]).unwrap(),
            to: location(&[name(1)]).unwrap(),
        };
        let bound = Record::StageBind {
            at: location(&[name(1), name(2)]).unwrap(),
            cause: BindCause::CopyUp,
            stage_id: 1,
            staged_size: 0,
            base_content: GrainId::of(b"published"),
        };
        fold.fold(1, &moved).unwrap();
        fold.fold(2, &bound).unwrap();
        assert_eq!(fold.base_paths.len(), if names_only { 0 } else { 2 });
        let parents = fold.resolve_base_paths().unwrap();
        let stage = &fold.stages[&1];
        assert_eq!(
            fold.names.path(stage.path_node.unwrap()),
            Some(path_field(&[name(1), name(2)]))
        );
        let base = (!names_only).then(|| path_field(&[name(0), name(2)]));
        assert_eq!(
            stage.base_node.and_then(|node| listed_path(&parents, node)),
            base,
            "names_only {names_only}"
        );
    }
}

/// Inverse moves relink the query root and keep both stages where names converge.
#[test]
fn a_chain_of_directory_moves_reuses_the_pending_subtree() {
    let mut queries = PathQueries::new();
    let final_name = name(5000);
    for id in 1..=5000 {
        queries.bind(id, &[final_name.clone(), name(id)]).unwrap();
    }
    queries.bind(0, &[name(0), name(1)]).unwrap();
    let index = queries.nodes[0].children.get(&final_name).unwrap();
    let nodes = queries.nodes.len();
    for n in (0..5000).rev() {
        queries.undo_move(&[name(n)], &[name(n + 1)]).unwrap();
    }
    assert_eq!(queries.nodes.len(), nodes);
    assert_eq!(
        queries.nodes[0]
            .children
            .iter()
            .map(|(name, child)| (name.clone(), child))
            .collect::<BTreeMap<_, _>>(),
        BTreeMap::from([(name(0), index)])
    );
    let children = &queries.nodes[index].children;
    assert_eq!(children.len(), 5000);
    for id in 1..=5000 {
        let stages = queries.nodes[children.get(&name(id)).unwrap()]
            .value
            .as_ref()
            .unwrap();
        if id == 1 {
            assert_eq!(stages.len(), 2);
            assert_eq!(
                stages.iter().copied().collect::<BTreeSet<_>>(),
                BTreeSet::from([0, 1])
            );
        } else {
            assert_eq!(stages.as_slice(), [id]);
        }
    }
}

/// The shared pending path grows without expanding into a separate path per stage.
#[test]
fn nested_inverse_moves_omit_only_over_limit_published_paths() {
    let mut fold = Fold::default();
    let a = name(0);
    let b = name(1);
    let x = name(2);
    let content = GrainId::of(b"published");
    let ax = [a.clone(), x.clone()];
    let bx = [b.clone(), x];
    for _ in 0..10_000 {
        fold.move_row(ax.to_vec(), vec![b.clone()], false).unwrap();
        fold.delete(std::slice::from_ref(&a), &DeleteKind::Dir)
            .unwrap();
        fold.move_row(bx.to_vec(), vec![a.clone()], false).unwrap();
        fold.delete(std::slice::from_ref(&b), &DeleteKind::Dir)
            .unwrap();
    }
    for id in 1..=1500 {
        let path = vec![a.clone(), name(id + 3)];
        fold.bind(
            id,
            Stage::new(0, Some(path), 1, Some(content)),
            "edited",
            None,
        )
        .unwrap();
    }
    // A separate path can have the maximum parent depth and a leaf.
    let mut bounded = vec![name(3); PATH_DEPTH_MAX];
    bounded.push(name(4));
    fold.bind(
        0,
        Stage::new(0, Some(bounded.clone()), 1, Some(content)),
        "edited",
        None,
    )
    .unwrap();
    let parents = fold.resolve_base_paths().unwrap();
    let base_node = fold.stages[&0].base_node.unwrap();
    assert_eq!(listed_path(&parents, base_node), Some(path_field(&bounded)));
    assert_eq!(fold.stages.len(), 1501);
    for id in 1..=1500 {
        let stage = &fold.stages[&id];
        assert_eq!(
            fold.names.path(stage.path_node.unwrap()),
            Some(path_field(&[a.clone(), name(id + 3)]))
        );
        assert_eq!(stage.stage.base, Some(content));
        assert_eq!(listed_path(&parents, stage.base_node.unwrap()), None);
    }
}

/// A large journal shares a long published parent across all its stages.
#[test]
fn published_stage_paths_keep_one_link_per_component() {
    const STAGES: u64 = 240_000;
    let deep = vec![Name::new(vec![b'x'; 32]).unwrap(); PATH_DEPTH_MAX];
    let short = name(0);
    let content = GrainId::of(b"published");
    let mut records = vec![Record::Move {
        from: location(&deep).unwrap(),
        to: location(std::slice::from_ref(&short)).unwrap(),
    }];
    records.extend((1..=STAGES).map(|stage_id| Record::StageBind {
        at: location(&[short.clone(), name(stage_id)]).unwrap(),
        cause: BindCause::CopyUp,
        stage_id,
        staged_size: 1,
        base_content: content,
    }));
    let bytes = codec::encode_journal(&header(), &records).unwrap();
    drop(records);
    let (mut fold, _) = replay(&bytes, false, |_| {}).unwrap();
    let parents = fold.resolve_base_paths().unwrap();
    assert_eq!(fold.stages.len(), usize::try_from(STAGES).unwrap());
    assert_eq!(parents.len(), fold.stages.len() + PATH_DEPTH_MAX + 1);
    let first = fold.stages[&1].base_node.unwrap();
    let shared = parents[first].as_ref().unwrap().0;
    assert_eq!(listed_path(&parents, shared), Some(path_field(&deep)));
    for id in 1..=STAGES {
        let node = fold.stages[&id].base_node.unwrap();
        assert_eq!(parents[node], Some((shared, name(id))), "stage {id}");
    }
}

/// Sparse writes leave disjoint zeros and unchecked fragments. Receipts and
/// rollbacks must reuse the unchecked history even when it is large.
#[test]
fn a_large_payload_journal_folds_only_the_touched_ranges() {
    use super::super::work::RANGE_VISITS;
    const WRITES: u64 = 80_000;
    const SYNCS: u64 = 2_000;
    const ROLLBACKS: u64 = 10_000;
    let mut records = vec![file_create_record(b"file", 1)];
    let write = |offset, length| Record::WriteExtent {
        stage_id: 1,
        offset,
        length,
        check: [0; codec::CHECK_LEN],
    };
    for at in (0..WRITES).map(|i| i * 4) {
        records.extend([write(at, 3), write(at + 1, 1)]);
    }
    let size = WRITES * 4 - 1;
    let content = GrainId::of(b"synced");
    for generation in 1..=SYNCS {
        records.push(Record::FileSynced {
            stage_id: 1,
            synced_size: size,
            content,
            generation,
            prepared_root: content,
        });
    }
    for _ in 0..ROLLBACKS {
        records.extend([
            Record::Truncate {
                stage_id: 1,
                new_size: 1,
            },
            Record::StageRollback {
                stage_id: 1,
                old_size: 1,
                anchor: Some(codec::RecreateAnchor { content, size }),
                discarded_bytes: 0,
            },
        ]);
    }
    let bytes = codec::encode_journal(&header(), &records).unwrap();
    let before = RANGE_VISITS.get();
    let (mut fold, _) = replay(&bytes, false, |_| {}).unwrap();
    let stage = fold.stages.get_mut(&1).unwrap();
    assert_eq!(
        stage.last_payload,
        Some(u64::try_from(records.len()).unwrap())
    );
    stage.finish();
    let visits = RANGE_VISITS.get() - before;
    assert!(
        (records.len()..=records.len() * 8).contains(&visits),
        "visited {visits} ranges"
    );
    assert!(stage.unverified);
    assert_eq!(stage.size(), size);
    assert!(matches!(
        stage.stage.spans().unwrap().as_slice(),
        [(0, end, Span::Checkpoint(id))] if *end == size && *id == content
    ));
    assert!(stage.stage.extents.is_empty());
    assert!(stage.stage.zeros.is_empty());
}

#[test]
fn a_move_checks_parent_bytes_without_counting_the_leaf() {
    let mut fold = Fold::default();
    let mut path = vec![name(0)];
    path.extend(vec![Name::new(vec![b'x'; 255]).unwrap(); 16]);
    path.push(Name::new(vec![b'y'; 14]).unwrap());
    path.push(name(1));
    fold.fold(
        1,
        &Record::Create {
            at: location(&path).unwrap(),
            kind: CreateKind::File {
                exec: false,
                stage_id: 1,
            },
        },
    )
    .unwrap();
    let node = fold.stages[&1].path_node.unwrap();
    assert_eq!(fold.names.path(node), Some(path_field(&path)));
    fold.rename(&[name(0)], &[name(10)], false).unwrap();
    assert_eq!(fold.names.path(node), None);
    fold.rename(&[name(10)], &[name(2)], false).unwrap();
    path[0] = name(2);
    assert_eq!(fold.names.path(node), Some(path_field(&path)));
}

/// Renaming a wide subtree retains its nodes and stage IDs.
#[test]
fn forward_moves_reuse_a_wide_subtree() {
    let mut fold = Fold::default();
    let (a, b) = (name(0), name(1));
    for id in 1..=100_000 {
        let path = vec![a.clone(), name(id)];
        fold.bind(id, Stage::new(0, Some(path), 0, None), "new", Some(false))
            .unwrap();
    }
    let root = fold.names.lookup(std::slice::from_ref(&a)).unwrap();
    let nodes = fold.names.nodes.len();
    for (from, to) in [(&a, &b), (&b, &a)].into_iter().cycle().take(2_001) {
        fold.rename(std::slice::from_ref(from), std::slice::from_ref(to), false)
            .unwrap();
        assert_eq!(fold.names.lookup(std::slice::from_ref(to)), Some(root));
        assert!(matches!(
            fold.names
                .get_or_insert_name(std::slice::from_ref(from))
                .unwrap()
                .1,
            Named::Absent
        ));
    }
    assert_eq!(fold.names.nodes.len(), nodes + 1);
    assert_eq!(fold.stages.len(), 100_000);
    let children = &fold.names.nodes[root].children;
    assert_eq!(children.len(), 100_000);
    for id in 1..=100_000 {
        let leaf = name(id);
        let node = children.get(&leaf).unwrap();
        assert!(matches!(fold.names.nodes[node].value, Some(Named::Stage(stage)) if stage == id));
        assert_eq!(fold.stages[&id].path_node, Some(node));
        assert_eq!(fold.names.parents[node], Some((root, leaf)));
    }
}

/// Relinking leaves under disjoint parents reuses abandoned path slots.
#[test]
fn deep_leaf_moves_reclaim_the_unused_parent_nodes() {
    let mut fold = Fold::default();
    let container = name(0);
    fold.create(vec![container.clone()], &CreateKind::Dir)
        .unwrap();
    let path = |step| {
        let mut path = vec![container.clone(), name(step)];
        path.resize(PATH_DEPTH_MAX + 1, name(1));
        path
    };
    let mut from = path(1);
    for depth in 2..from.len() {
        fold.create(from[..depth].to_vec(), &CreateKind::Dir)
            .unwrap();
    }
    let stage = Stage::new(0, Some(from.clone()), 0, None);
    fold.bind(1, stage, "new", Some(false)).unwrap();
    let mut queries = PathQueries::new();
    queries.bind(1, &from).unwrap();
    let forward_limit = fold.names.nodes.len() + PATH_DEPTH_MAX;
    let backward_limit = queries.nodes.len();
    for step in 2..=102 {
        let to = path(step);
        for depth in 2..to.len() {
            fold.create(to[..depth].to_vec(), &CreateKind::Dir).unwrap();
        }
        fold.rename(&from, &to, false).unwrap();
        // A forward directory exists until it is deleted. The reverse
        // index holds queries only, so moving its leaf empties the chain.
        for depth in (2..from.len()).rev() {
            fold.delete(&from[..depth], &DeleteKind::Dir).unwrap();
        }
        queries.undo_move(&to, &from).unwrap();
        assert_eq!(fold.names.lookup(&from[..2]), None);
        assert_eq!(queries.lookup(&from[..2]), None);
        assert_eq!(fold.stage_at(&to), Some(1));
        assert!(fold.names.nodes.len() <= forward_limit);
        assert_eq!(fold.names.parents.len(), fold.names.nodes.len());
        assert_eq!(queries.nodes.len(), backward_limit);
        from = to;
    }
    let forward = fold.stages[&1].path_node.unwrap();
    assert_eq!(fold.names.path(forward), Some(path_field(&from)));
    let parents = queries.assign(&mut fold.stages).unwrap();
    let backward = fold.stages[&1].base_node.unwrap();
    assert_eq!(listed_path(&parents, backward), Some(path_field(&from)));
}
