// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{Arc, BTreeSet, CommitWalk, GrainId, follows, verify_commit_entries};
use crate::verified_grains::VerifiedGrains;
use crate::verified_grains::fixtures::{CountingSource, build_nested_dir_tree};
use crate::{OverlayEntry, OverlayKind, SyncRuntime as _};
use granary_core::manifest::{self, DirEntry, EntryKind, FileGrains, GrainRef, Name};
use std::collections::BTreeMap;

#[test]
fn initial_candidate_landing_refuses_a_missing_lane_path() {
    let entry = |path: &str, inode| OverlayEntry {
        path: vec![Name::new(path.as_bytes().to_vec()).unwrap()],
        inode,
        kind: OverlayKind::Directory,
        stage_id: None,
        size: 0,
        exec: false,
    };
    let lane = super::RetainedCommit {
        serial: 1,
        instance: [0; 16],
        publication: [0; 16],
        boundary: 1,
        projected: false,
        entries: vec![entry("one", 1), entry("two", 2)],
        charge: 0,
        deadline: crate::TokioSyncRuntime.now(),
        mapped: None,
        observation: Arc::default(),
        operation_id: None,
        recovered: false,
    };
    let mut proof = crate::LandedProof {
        boundary_seq: 1,
        landed_root: GrainId::of(b"landed"),
        landed_seq: 2,
        captured_entries: lane.entries.clone(),
        entries: lane.entries.clone(),
    };
    lane.check_landed_namespace(&proof, false).unwrap();
    proof.entries.pop();
    assert_eq!(
        lane.check_landed_namespace(&proof, false)
            .unwrap_err()
            .to_string(),
        "intent refused: SyncCommitLandingIdentity"
    );
}

#[test]
fn landed_namespace_checks_shared_identities_and_unstaged_unique_paths() {
    use super::RetainedCommit;
    let entry = |name: &str, inode, kind| OverlayEntry {
        path: vec![Name::new(name.as_bytes().to_vec()).unwrap()],
        inode,
        kind,
        stage_id: None,
        size: 0,
        exec: false,
    };
    let file = OverlayKind::File {
        content: Some(GrainId::of(b"payload")),
    };
    let lane = RetainedCommit {
        serial: 1,
        instance: [0; 16],
        publication: [0; 16],
        boundary: 1,
        projected: false,
        entries: vec![
            entry("shared", 8, file.clone()),
            entry("changed", 9, OverlayKind::Directory),
            entry("deleted", 10, file.clone()),
        ],
        charge: 0,
        deadline: crate::TokioSyncRuntime.now(),
        mapped: None,
        observation: Arc::default(),
        operation_id: None,
        recovered: false,
    };
    let proof = crate::LandedProof {
        boundary_seq: 1,
        landed_root: GrainId::of(b"landed"),
        landed_seq: 3,
        captured_entries: lane.entries.clone(),
        entries: vec![
            entry("shared", 8, file.clone()),
            entry("changed", 0, file.clone()),
            entry("remote", 0, file),
        ],
    };
    lane.check_landed_namespace(&proof, true).unwrap();
    for case in [
        "changed shared inode",
        "staged",
        "unresolved file",
        "duplicate path",
    ] {
        let mut malformed = proof.clone();
        match case {
            "changed shared inode" => malformed.entries[0].inode = 80,
            "staged" => malformed.entries[0].stage_id = Some(1),
            "unresolved file" => malformed.entries[0].kind = OverlayKind::File { content: None },
            _ => malformed.entries.push(malformed.entries[0].clone()),
        }
        assert!(
            matches!(
                lane.check_landed_namespace(&malformed, true),
                Err(crate::CoordinationError::Refused(
                    "SyncCommitLandingIdentity"
                ))
            ),
            "{case}"
        );
    }
}

#[test]
fn a_parent_at_the_seq_ceiling_has_no_successor() {
    assert!(follows(4, 5));
    assert!(!follows(4, 6));
    assert!(!follows(u64::MAX, 0));
    assert!(!follows(u64::MAX, u64::MAX));
}

fn name(s: &str) -> Name {
    Name::new(s.as_bytes().to_vec()).unwrap()
}

/// `f` (one inline grain), and `d/s` (a spilled grain list of 130 grains).
fn landed() -> (GrainId, BTreeMap<GrainId, Vec<u8>>, Vec<OverlayEntry>) {
    let mut objects = BTreeMap::new();
    let mut grain = |bytes: Vec<u8>| {
        let id = GrainId::of(&bytes);
        objects.insert(id, bytes.clone());
        GrainRef {
            id,
            unpacked_len: u32::try_from(bytes.len()).unwrap(),
        }
    };
    let inline = FileGrains::Inline(vec![grain(b"inline".to_vec())]);
    let refs: Vec<GrainRef> = (0..130_u8).map(|i| grain(vec![i])).collect();
    let list = manifest::build_grain_list(&refs).unwrap();
    objects.extend(list.nodes);
    let spill = FileGrains::Spill {
        grain_count: 130,
        root: list.root,
    };
    let file = |name: Name, size: u64, grains: &FileGrains| DirEntry {
        name,
        kind: EntryKind::File {
            exec: false,
            size,
            grains: grains.clone(),
        },
    };
    let inner = manifest::build_dir(&[file(name("s"), 130, &spill)]).unwrap();
    objects.extend(inner.nodes);
    let top = manifest::build_dir(&[
        DirEntry {
            name: name("d"),
            kind: EntryKind::Dir { child: inner.root },
        },
        file(name("f"), 6, &inline),
    ])
    .unwrap();
    objects.extend(top.nodes);
    let entry = |path: Vec<Name>, kind: OverlayKind, size: u64| OverlayEntry {
        path,
        inode: 0,
        kind,
        stage_id: None,
        size,
        exec: false,
    };
    let content = |size: u64, grains: &FileGrains| OverlayKind::File {
        content: Some(GrainId::of(
            &manifest::node::file_payload(size, grains).unwrap(),
        )),
    };
    let expected = vec![
        entry(vec![name("d")], OverlayKind::Directory, 0),
        entry(vec![name("d"), name("s")], content(130, &spill), 130),
        entry(vec![name("f")], content(6, &inline), 6),
    ];
    (top.root, objects, expected)
}

#[test]
fn a_landed_walk_refuses_any_object_its_binmap_does_not_resolve() {
    let (root, objects, expected) = landed();
    let source = VerifiedGrains::new(&objects);
    let every: BTreeSet<GrainId> = objects.keys().copied().collect();
    let walk = verify_commit_entries(root, &expected, &source, Some(&every))
        .unwrap_or_else(|e| panic!("a fully mapped closure was refused: {e}"));
    let _: CommitWalk = walk;
    assert!(verify_commit_entries(root, &expected, &source, None).is_ok());
    // Dropping any one object from the binmap must be caught: directory
    // nodes, the spill root and a grain-list node, and inline and listed grains.
    for gone in &every {
        let mut mapped = every.clone();
        mapped.remove(gone);
        let error = verify_commit_entries(root, &expected, &source, Some(&mapped))
            .err()
            .unwrap_or_else(|| panic!("an unmapped object {gone} was accepted"));
        assert!(
            matches!(
                error,
                super::CoordinationError::Refused("SyncCommitContainment")
            ),
            "wrong refusal for {gone}: {error}"
        );
    }
}

/// The expected namespace of `levels` directories, each named `each` in the last.
fn chain(each: &str, levels: usize) -> Vec<OverlayEntry> {
    (1..=levels)
        .map(|depth| OverlayEntry {
            path: vec![name(each); depth],
            inode: 0,
            kind: OverlayKind::Directory,
            stage_id: None,
            size: 0,
            exec: false,
        })
        .collect()
}

/// The walk is bounded by the expected namespace, not by a nesting limit: it
/// accepts an expected chain far past the height limit and reads each directory
/// of it twice.
#[test]
fn a_commit_walk_accepts_an_expected_chain_past_the_node_height_limit() {
    let past = manifest::DEPTH_MAX as usize + 1;
    let depths = [past - 1, past, 40, 1000];
    let outcomes = depths.map(|levels| {
        let (root, objects) = build_nested_dir_tree(levels, &["d"], &[]);
        let source = CountingSource::new(VerifiedGrains::new(&objects));
        let walked = verify_commit_entries(root, &chain("d", levels), &source, None)
            .map(|_| ())
            .map_err(|error| error.to_string());
        (levels, walked, source.gets())
    });
    assert_eq!(
        outcomes,
        depths.map(|levels| (levels, Ok(()), 2 * (levels + 1)))
    );
}

/// A tree whose shared directories give 2^64 paths is refused at the first
/// path outside the expected namespace. The walk takes the last name of a
/// directory first, so it follows `e` through all 64 levels, far past the node
/// height limit, before it meets that path.
#[test]
fn a_commit_walk_stops_at_the_first_path_outside_the_namespace() {
    let levels = 64;
    let (root, objects) = build_nested_dir_tree(levels, &["d", "e"], &[]);
    let source = CountingSource::new(VerifiedGrains::new(&objects));
    let mut expected = chain("e", levels);
    // Beside each directory of the chain, its twin; nothing below the twins.
    expected.extend(chain("e", levels).into_iter().map(|mut entry| {
        *entry.path.last_mut().unwrap() = name("d");
        entry
    }));
    let error = verify_commit_entries(root, &expected, &source, None)
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "intent refused: SyncCommitNamespace");
    // The manifest check and the walk each read the root and the 64 levels
    // once. The walk then reads the two deepest twins, and the second of them
    // holds the first path outside the namespace.
    assert_eq!(source.gets(), 2 * (levels + 1) + 2);
}

/// The match covers every depth: beyond the node height limit, an entry the
/// mount does not hold and an entry the candidate lacks are both refused.
#[test]
fn a_commit_walk_refuses_a_deep_difference_from_the_namespace() {
    let levels = 20;
    let x = DirEntry {
        name: name("x"),
        kind: EntryKind::File {
            exec: false,
            size: 0,
            grains: FileGrains::Inline(vec![]),
        },
    };
    let mut with_x = chain("d", levels);
    let mut path = with_x.last().unwrap().path.clone();
    path.push(name("x"));
    with_x.push(OverlayEntry {
        path,
        inode: 0,
        kind: OverlayKind::File { content: None },
        stage_id: None,
        size: 0,
        exec: false,
    });
    for (candidate, expected, accepted) in [
        (&[][..], chain("d", levels), true),
        (std::slice::from_ref(&x), with_x.clone(), true),
        (std::slice::from_ref(&x), chain("d", levels), false),
        (&[], with_x, false),
    ] {
        let (root, objects) = build_nested_dir_tree(levels, &["d"], candidate);
        let walked = verify_commit_entries(root, &expected, &VerifiedGrains::new(&objects), None)
            .map(|_| ())
            .map_err(|error| error.to_string());
        let refusal = Err("intent refused: SyncCommitNamespace".to_owned());
        assert_eq!(walked, if accepted { Ok(()) } else { refusal });
    }
}
