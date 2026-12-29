// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    DirWalk, Position, Shape, Step, TREE_CURSOR_BYTES_PER_STEP,
    TREE_CURSOR_RETAINED_BYTES_PER_STEP, TreeCursor, TreeSource, ValidateError, with_resident,
};
use crate::hash::GrainId;
use crate::manifest::{
    DirEntry, EntryKind, FileGrains, GrainRef, Name, build_dir, build_grain_list,
};
use std::collections::BTreeMap;

struct Meter<'a> {
    nodes: &'a BTreeMap<GrainId, Vec<u8>>,
    allowed: u64,
    steps: u64,
}

impl TreeSource for Meter<'_> {
    async fn node(&mut self, id: GrainId) -> Result<Vec<u8>, ValidateError> {
        self.nodes
            .get(&id)
            .cloned()
            .ok_or(ValidateError::MissingObject { id })
    }

    async fn file_ref(&mut self, _: GrainRef) -> Result<(), ValidateError> {
        Ok(())
    }

    async fn charge(&mut self, steps: u64) -> Result<(), ValidateError> {
        let next = self.steps + steps;
        if next > self.allowed {
            return Err(ValidateError::SourceInterrupted);
        }
        self.steps = next;
        LIVE_ROWS.with_borrow_mut(|rows| {
            if let Some(rows) = rows {
                rows.steps = next;
            }
        });
        Ok(())
    }
}

/// Builds the same wide, deep, shared manifest with a leaf or indexed spill.
fn cursor_fixture(grain_count: u32) -> (GrainId, BTreeMap<GrainId, Vec<u8>>) {
    let grain = GrainRef {
        id: GrainId::of(b"payload"),
        unpacked_len: 7,
    };
    let spill = build_grain_list(&vec![grain; grain_count as usize]).unwrap();
    let file = DirEntry {
        name: Name::new(b"payload".to_vec()).unwrap(),
        kind: EntryKind::File {
            exec: false,
            size: u64::from(grain_count) * 7,
            grains: FileGrains::Spill {
                root: spill.root,
                grain_count,
            },
        },
    };
    let leaf = build_dir(&[file]).unwrap();
    let mut child = leaf.root;
    let mut nodes: BTreeMap<_, _> = spill.nodes.into_iter().chain(leaf.nodes).collect();
    for depth in 0..20 {
        let width = if depth == 19 { 260 } else { 1 };
        let entries: Vec<_> = (0..width)
            .map(|n| DirEntry {
                name: Name::new(format!("child-{n:03}").into_bytes()).unwrap(),
                kind: EntryKind::Dir { child },
            })
            .collect();
        let level = build_dir(&entries).unwrap();
        child = level.root;
        nodes.extend(level.nodes);
    }
    (child, nodes)
}

/// Checks retained row counts and vector capacities at every charged prefix.
/// The test counts occupied B-tree rows. The byte bound conservatively
/// allows for B-tree capacity, which the maps and sets do not expose.
#[test]
fn cursor_residency_is_bounded_at_each_charged_prefix() {
    let (child, nodes) = cursor_fixture(129);
    for allowed in 0..2000 {
        let mut cursor = TreeCursor::new(child);
        let mut meter = Meter {
            nodes: &nodes,
            allowed,
            steps: 0,
        };
        let result = with_resident(cursor.resume_with(&mut meter));
        let pending_ids = cursor
            .stack
            .iter()
            .map(|frame| frame.todo.capacity())
            .sum::<usize>()
            + match &cursor.position {
                Position::Draining(frame) => frame.todo.capacity(),
                _ => 0,
            };
        let steps = usize::try_from(meter.steps).unwrap();
        assert!(cursor.memo.len() <= steps);
        assert!(cursor.spill_seen.len() <= steps);
        assert!(cursor.leaf_facts.len() <= steps);
        assert!(pending_ids <= 4 * steps);
        assert!(cursor.stack.capacity() <= 4 * steps);
        let retained = pending_ids * size_of::<GrainId>()
            + cursor.stack.capacity() * size_of::<super::DirFrame>()
            + cursor.memo.len() * size_of::<(GrainId, super::TreeStats)>()
            + cursor.spill_seen.len() * size_of::<(GrainId, u64, u32)>()
            + cursor.leaf_facts.len() * size_of::<(GrainId, super::LeafFacts)>();
        assert!(retained as u64 <= meter.steps * TREE_CURSOR_RETAINED_BYTES_PER_STEP);
        if matches!(result, Ok(Step::Done(_))) {
            return;
        }
        assert_eq!(result, Err(ValidateError::SourceInterrupted));
    }
    panic!("fixture did not finish");
}

#[derive(Default)]
struct LiveRows {
    steps: u64,
    dir_shape_bytes: usize,
    spill_shape_bytes: usize,
    todo_capacity: usize,
}

thread_local! {
    static LIVE_ROWS: std::cell::RefCell<Option<LiveRows>> = const { std::cell::RefCell::new(None) };
}

/// Measures shape and worklist capacity while the charged traversal still owns them.
pub(super) fn observe_live_rows(shape: &Shape, dir: Option<&DirWalk<'_>>) {
    LIVE_ROWS.with_borrow_mut(|rows| {
        let Some(rows) = rows else { return };
        let shape_bytes =
            (shape.leaves.capacity() + shape.interior_widths.capacity()) * size_of::<(u32, u64)>();
        let shape_allowance = TREE_CURSOR_BYTES_PER_STEP - TREE_CURSOR_RETAINED_BYTES_PER_STEP;
        assert!(shape_bytes as u64 <= shape.work() * shape_allowance);
        if let Some(dir) = dir {
            let todo = dir.todo.capacity();
            assert!(todo as u64 <= 6 * rows.steps);
            if !shape.interior_widths.is_empty() {
                rows.dir_shape_bytes = shape_bytes;
            }
            rows.todo_capacity = rows.todo_capacity.max(todo);
        } else if !shape.interior_widths.is_empty() {
            rows.spill_shape_bytes = shape_bytes;
        }
    });
}

#[test]
fn cursor_memory_meter_sees_a_live_directory_worklist_and_indexed_spill() {
    let grain_count = crate::manifest::GRAINLIST_LEAF_MAX_REFS + 1;
    let (root, nodes) = cursor_fixture(grain_count);
    let mut cursor = TreeCursor::new(root);
    let mut meter = Meter {
        nodes: &nodes,
        allowed: u64::MAX,
        steps: 0,
    };
    LIVE_ROWS.with_borrow_mut(|rows| *rows = Some(LiveRows::default()));
    let result = with_resident(cursor.resume_with(&mut meter));
    let live = LIVE_ROWS.with_borrow_mut(|rows| rows.take().unwrap());
    assert!(matches!(result, Ok(Step::Done(_))));
    assert!(
        live.dir_shape_bytes > 0,
        "the meter missed the directory shape"
    );
    assert!(
        live.spill_shape_bytes > 0,
        "the meter missed the indexed spill shape"
    );
    assert!(
        live.todo_capacity >= 260,
        "the meter missed the live directory worklist"
    );
}
