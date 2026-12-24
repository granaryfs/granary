// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
#![cfg(test)]

//! [`validate_changed_dirs`] against the whole-tree walk: the same verdict on
//! generated edits, what is skipped, and what the cost depends on.

use super::*;

/// The length of the one [`Model::File`] whose grain has no mapping.
const UNMAPPED: u32 = 99;

/// The grain that every [`Meter`] refuses references to.
fn unmapped() -> GrainId {
    gid(&format!("in-{UNMAPPED}"))
}

/// Drives a check over a store and counts what it asks for.
struct Meter<'a> {
    store: &'a Store,
    /// The walk is interrupted once this many steps are charged.
    limit: u64,
    /// The one read after this many is interrupted.
    reads: usize,
    /// The one file reference after this many is interrupted.
    file_refs: u64,
    nodes: Vec<GrainId>,
    steps: u64,
    refs: u64,
}

impl<'a> Meter<'a> {
    fn new(store: &'a Store) -> Self {
        Self {
            store,
            limit: u64::MAX,
            reads: usize::MAX,
            file_refs: u64::MAX,
            nodes: Vec::new(),
            steps: 0,
            refs: 0,
        }
    }

    fn check(
        &mut self,
        root: GrainId,
        base: Option<&ValidatedTree>,
    ) -> Result<ValidatedTree, ValidateError> {
        with_resident(validate_changed_dirs(root, base, self))
    }

    /// The whole-tree walk that the incremental check has to agree with.
    fn walk(&mut self, root: GrainId) -> Result<(), ValidateError> {
        match with_resident(TreeCursor::new(root).resume_with(self))? {
            Step::Done(_) => Ok(()),
            Step::Need(id) => Err(ValidateError::MissingObject { id }),
        }
    }

    fn cost(&self) -> (usize, u64, u64) {
        (self.nodes.len(), self.steps, self.refs)
    }
}

impl TreeSource for Meter<'_> {
    async fn node(&mut self, id: GrainId) -> Result<Vec<u8>, ValidateError> {
        self.nodes.push(id);
        if self.nodes.len() - 1 == self.reads {
            return Err(ValidateError::SourceInterrupted);
        }
        self.store
            .get(&id)
            .cloned()
            .ok_or(ValidateError::MissingObject { id })
    }

    async fn charge(&mut self, steps: u64) -> Result<(), ValidateError> {
        self.steps += steps;
        if self.steps > self.limit {
            return Err(ValidateError::SourceInterrupted);
        }
        Ok(())
    }

    async fn file_ref(&mut self, reference: GrainRef) -> Result<(), ValidateError> {
        self.refs += 1;
        if self.refs - 1 == self.file_refs {
            return Err(ValidateError::SourceInterrupted);
        }
        if reference.id == unmapped() {
            return Err(ValidateError::MissingObject { id: reference.id });
        }
        Ok(())
    }
}

/// Validates the whole tree at `root`, which must be valid.
#[track_caller]
fn validated(store: &Store, root: GrainId) -> ValidatedTree {
    Meter::new(store)
        .check(root, None)
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Asserts that the incremental check of `root` agrees with the whole-tree
/// walk, first error included. Returns the verdict and what it cost.
#[track_caller]
fn agrees<'a>(
    label: &str,
    store: &'a Store,
    base: Option<&ValidatedTree>,
    root: GrainId,
) -> (Result<ValidatedTree, ValidateError>, Meter<'a>) {
    let mut meter = Meter::new(store);
    let got = meter.check(root, base);
    let whole = Meter::new(store).walk(root);
    assert_eq!(
        got.clone().map(|tree| tree.root()),
        whole.map(|()| root),
        "{label}"
    );
    (got, meter)
}

// ---- generated edits ----------------------------------------------

/// A model of a tree that can also be encoded wrongly on purpose.
#[derive(Debug, Clone)]
enum Model {
    Dir(BTreeMap<String, Model>, Option<Fault>),
    /// An inline file with one grain of this length.
    File(u32),
    /// A file with a spilled list of 129 grains named after the seed, whose
    /// entry declares this many bytes too many.
    Spill(u32, u64),
    Fifo,
    /// A directory entry naming this id, whatever it is.
    Raw(GrainId),
}

/// A defect in one directory's own B-tree, near leaf `at`. A directory of a
/// single leaf gets an entry for a missing child instead.
#[derive(Debug, Clone, Copy)]
struct Fault {
    kind: FaultKind,
    at: usize,
}

#[derive(Debug, Clone, Copy)]
enum FaultKind {
    /// The separator of a leaf is not its first name.
    Separator,
    /// The declared entry count of a leaf is wrong.
    Count,
    /// Two leaves are filled differently from the balanced split.
    Fill,
    /// A leaf is left out, if two others remain.
    DroppedLeaf,
    /// A leaf starts with the last name of the leaf before it.
    RepeatedName,
    /// A leaf starts before the last name of the leaf before it.
    Overlap,
    /// A leaf is replaced by a file's grain list.
    WrongType,
}

const FAULTS: [FaultKind; 7] = [
    FaultKind::Separator,
    FaultKind::Count,
    FaultKind::Fill,
    FaultKind::DroppedLeaf,
    FaultKind::RepeatedName,
    FaultKind::Overlap,
    FaultKind::WrongType,
];

/// A spilled list of `count` one-byte grains named after `seed`.
fn spill_into(store: &mut Store, seed: u32, count: u32) -> GrainId {
    let refs: Vec<GrainRef> = (0..count)
        .map(|i| gref(&format!("sp-{seed}-{}", i % 129), 1))
        .collect();
    let list = build_grain_list(&refs).unwrap_or_else(|e| panic!("{e}"));
    built_into(store, list)
}

/// The name right after `n`.
fn after(n: &Name) -> Name {
    let mut bytes = n.as_bytes().to_vec();
    bytes.push(b'!');
    Name::new(bytes).unwrap_or_else(|e| panic!("{e}"))
}

impl Model {
    /// This directory's entries.
    fn entries(&mut self) -> &mut BTreeMap<String, Model> {
        match self {
            Model::Dir(entries, _) => entries,
            other => panic!("not a directory: {other:?}"),
        }
    }

    fn encode(&self, n: &str, store: &mut Store) -> DirEntry {
        match self {
            Model::Dir(children, fault) => {
                let mut entries: Vec<DirEntry> =
                    children.iter().map(|(n, m)| m.encode(n, store)).collect();
                let id = match fault {
                    Some(fault) if entries.len() > DIR_LEAF_MAX_ENTRIES as usize => {
                        faulty_dir(store, &entries, *fault)
                    }
                    Some(_) => {
                        entries.pop();
                        entries.push(dir_entry("~absent", gid("absent child")));
                        dir_into(store, &entries)
                    }
                    None => dir_into(store, &entries),
                };
                dir_entry(n, id)
            }
            Model::Raw(id) => dir_entry(n, *id),
            Model::File(len) => inline_file(n, &format!("in-{len}"), *len),
            Model::Spill(seed, extra) => {
                let list = spill_into(store, *seed, 129);
                spill_entry(n, 129 + extra, 129, list)
            }
            Model::Fifo => DirEntry {
                name: name(n),
                kind: EntryKind::Fifo,
            },
        }
    }

    fn encode_root(&self, store: &mut Store) -> GrainId {
        match self.encode("root", store).kind {
            EntryKind::Dir { child } => child,
            other => panic!("not a directory: {other:?}"),
        }
    }
}

/// Encodes a directory of several leaves under one interior, with `fault`.
fn faulty_dir(store: &mut Store, entries: &[DirEntry], fault: Fault) -> GrainId {
    let mut leaves: Vec<Vec<DirEntry>> = Vec::new();
    let mut rest = entries;
    for take in split_counts(entries.len(), DIR_LEAF_MAX_ENTRIES as usize) {
        let (leaf, tail) = rest.split_at(take);
        leaves.push(leaf.to_vec());
        rest = tail;
    }
    // Always a leaf with one before it.
    let at = 1 + fault.at % (leaves.len() - 1);
    let last_before = leaves[at - 1].len() - 1;
    match fault.kind {
        FaultKind::Fill if last_before + 1 == DIR_LEAF_MAX_ENTRIES as usize => {
            leaves[at - 1].pop();
        }
        FaultKind::Fill => {
            let moved = leaves[at].remove(0);
            leaves[at - 1].push(moved);
        }
        FaultKind::RepeatedName => {
            leaves[at][0].name = leaves[at - 1][last_before].name.clone();
        }
        FaultKind::Overlap => {
            leaves[at][0].name = after(&leaves[at - 1][last_before - 1].name);
        }
        FaultKind::DroppedLeaf if leaves.len() > 2 => {
            leaves.remove(at);
        }
        _ => {}
    }
    let mut rows: Vec<InteriorChild> = leaves
        .iter()
        .map(|leaf| {
            let bytes = node::encode_dir_leaf(leaf).unwrap_or_else(|e| panic!("{e}"));
            let child = GrainId::of(&bytes);
            store.insert(child, bytes);
            InteriorChild {
                first_key: leaf[0].name.clone(),
                child,
                subtree_entry_count: leaf.len() as u64,
            }
        })
        .collect();
    match fault.kind {
        // Still sorted, and still after every name of the leaf before.
        FaultKind::Separator => rows[at].first_key = after(&leaves[at - 1][last_before].name),
        FaultKind::Count => rows[at - 1].subtree_entry_count += 1,
        FaultKind::WrongType => rows[at - 1].child = spill_into(store, 0, 129),
        _ => {}
    }
    interior_into(store, &rows)
}

fn interior_into(store: &mut Store, rows: &[InteriorChild]) -> GrainId {
    let bytes = node::encode_dir_interior(rows).unwrap_or_else(|e| panic!("{e}"));
    let id = GrainId::of(&bytes);
    store.insert(id, bytes);
    id
}

/// How deep the generated trees nest below their root.
const TREE_DEPTH: usize = 2;

/// xorshift64 numbers, so every run generates the same cases.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 11) % n as u64).unwrap_or(0)
    }

    fn seed(&mut self) -> u32 {
        1 + u32::try_from(self.below(5)).unwrap_or(0)
    }

    /// Names that fall before, among and after a wide directory's own.
    fn name(&mut self) -> String {
        match self.below(3) {
            0 => format!("a{}", self.below(8)),
            1 => format!("w{:04}x", self.below(1200)),
            _ => format!("z{}", self.below(8)),
        }
    }

    /// A directory with subdirectories up to `depth` levels deep. The root and
    /// one in three of the others are several leaves wide.
    fn dir(&mut self, depth: usize) -> Model {
        let mut entries = BTreeMap::new();
        if depth == TREE_DEPTH || self.below(3) == 0 {
            for i in 0..300 + self.below(900) {
                let model = if i % 97 == 0 {
                    Model::Spill(self.seed(), 0)
                } else {
                    Model::Fifo
                };
                entries.insert(format!("w{i:04}"), model);
            }
        }
        for _ in 0..=self.below(4) {
            let model = self.entry(depth);
            entries.insert(self.name(), model);
        }
        Model::Dir(entries, None)
    }

    fn entry(&mut self, depth: usize) -> Model {
        match self.below(5) {
            0 => Model::File(self.seed()),
            1 => Model::Spill(self.seed(), 0),
            2 | 3 if depth > 0 => self.dir(depth - 1),
            _ => Model::Dir(BTreeMap::new(), None),
        }
    }

    /// Walks down to a random directory, stopping early now and then.
    fn pick<'m>(&mut self, at: &'m mut Model) -> &'m mut Model {
        let dirs: Vec<String> = at
            .entries()
            .iter()
            .filter(|(_, m)| matches!(m, Model::Dir(..)))
            .map(|(n, _)| n.clone())
            .collect();
        if dirs.is_empty() || self.below(4) == 0 {
            return at;
        }
        let chosen = &dirs[self.below(dirs.len())];
        match at.entries().get_mut(chosen) {
            Some(child) => self.pick(child),
            None => panic!("listed above"),
        }
    }

    /// A random entry of `dir`.
    fn existing(&mut self, dir: &mut Model) -> Option<(String, Model)> {
        let entries = dir.entries();
        let at = self.below(entries.len().max(1));
        entries.iter().nth(at).map(|(n, m)| (n.clone(), m.clone()))
    }

    /// Applies one random edit somewhere in `tree`.
    fn edit(&mut self, tree: &mut Model) {
        let from = self.pick(tree);
        let copied = self.existing(from).map_or(Model::Fifo, |(_, m)| m);
        let (new_name, entry, edit) = (self.name(), self.entry(1), self.below(8));
        let dir = self.pick(tree);
        let existing = self.existing(dir);
        let entries = dir.entries();
        match (edit, existing) {
            (0, Some((n, _))) => {
                entries.remove(&n);
            }
            // A rename.
            (1, Some((n, m))) => {
                entries.remove(&n);
                entries.insert(new_name, m);
            }
            // The name for something else; files and directories swap.
            (2 | 3, Some((n, _))) => {
                entries.insert(n, entry);
            }
            // Something from elsewhere, under a new or an old name.
            (4, _) => {
                entries.insert(new_name, copied);
            }
            (5, Some((n, _))) => {
                entries.insert(n, copied);
            }
            _ => {
                entries.insert(new_name, entry);
            }
        }
    }

    /// Plants one defect somewhere in `tree`; `known` are ids it may name.
    fn plant(&mut self, tree: &mut Model, known: &[GrainId]) {
        // Half of the defects go in the root, which is wide.
        let dir = if self.below(2) == 0 {
            tree
        } else {
            self.pick(tree)
        };
        let n = self.name();
        match self.below(7) {
            0 if !known.is_empty() => {
                let id = known[self.below(known.len())];
                dir.entries().insert(n, Model::Raw(id));
            }
            0 | 1 => {
                dir.entries().insert(n, Model::Raw(gid("nowhere")));
            }
            // Sound in structure; only the source can refuse it.
            3 => {
                dir.entries().insert(n, Model::File(UNMAPPED));
            }
            // A wrong size over a grain list that is itself sound, on a file
            // the base has if there is one.
            2 => {
                let spill = dir.entries().iter().find_map(|(n, m)| match m {
                    Model::Spill(seed, _) => Some((n.clone(), *seed)),
                    _ => None,
                });
                let (n, seed) = spill.unwrap_or((n, 1));
                dir.entries().insert(n, Model::Spill(seed, 1));
            }
            _ => {
                let kind = FAULTS[self.below(FAULTS.len())];
                let at = self.below(8);
                if let Model::Dir(_, fault) = dir {
                    *fault = Some(Fault { kind, at });
                }
            }
        }
    }
}

/// Sound edits, edits that plant a defect, and edits on a base that is itself
/// invalid (for which there is no `ValidatedTree`) all get the verdict and
/// first error of the whole-tree walk.
#[test]
fn generated_edits_agree_with_the_whole_walk() {
    let (mut accepted, mut with_skips, mut refused, mut bad_bases) = (0u32, 0u32, 0u32, 0u32);
    let mut errors: BTreeMap<String, u32> = BTreeMap::new();
    for case in 0..300u64 {
        let mut numbers = Numbers(case.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut store = Store::new();
        let mut tree = numbers.dir(TREE_DEPTH);
        if case % 8 == 0 {
            numbers.plant(&mut tree, &[]);
        }
        let root = tree.encode_root(&mut store);
        let mut base = agrees(&format!("case {case}, base"), &store, None, root)
            .0
            .ok();
        bad_bases += u32::from(base.is_none());
        // Several releases in a row, each against the last good one.
        for release in 0..5 {
            for _ in 0..=numbers.below(3) {
                numbers.edit(&mut tree);
            }
            let mut next = tree.clone();
            if numbers.below(2) == 0 {
                let known: Vec<GrainId> = store.keys().copied().collect();
                numbers.plant(&mut next, &known);
            }
            let root = next.encode_root(&mut store);
            let label = format!("case {case}, release {release}");
            let (got, meter) = agrees(&label, &store, base.as_ref(), root);
            match got {
                Ok(valid) => {
                    let mut whole = Meter::new(&store);
                    assert_eq!(whole.check(root, None).as_ref(), Ok(&valid), "{label}");
                    accepted += 1;
                    with_skips += u32::from(base.is_some() && meter.steps < whole.steps);
                    base = Some(valid);
                    tree = next;
                }
                Err(e) => {
                    refused += 1;
                    let kind = format!("{e:?}");
                    let kind = kind.split([' ', '(']).next().unwrap_or_default();
                    *errors.entry(kind.to_owned()).or_default() += 1;
                }
            }
        }
    }
    println!(
        "{accepted} accepted, {with_skips} with skips, {refused} refused {errors:?}, {bad_bases} bad bases"
    );
    assert!(with_skips > 300 && refused > 500 && bad_bases > 30);
    for kind in [
        "MissingObject",
        "WrongObjectType",
        "SeparatorMismatch",
        "CrossNodeOrder",
        "FillNotCanonical",
        "CountMismatch",
    ] {
        assert!(errors.get(kind).is_some_and(|n| *n > 10), "too few {kind}");
    }
}

/// Every fixture of the whole-tree walk, with valid trees from its own store as
/// the base: all of them, or a spread in the larger stores.
#[test]
fn fixtures_agree_with_the_whole_walk_on_any_base() {
    let mut pairs = 0;
    for (label, _, root, store) in all_fixtures() {
        let _ = agrees(label, &store, None, root);
        for id in store.keys().step_by(store.len().div_ceil(20)) {
            if let Ok(base) = Meter::new(&store).check(*id, None) {
                let _ = agrees(label, &store, Some(&base), root);
                pairs += 1;
            }
        }
    }
    println!("{pairs} pairs");
    assert!(pairs > 40, "{pairs}");
}

// ---- what may be skipped ------------------------------------------

/// An invalid tree has no `ValidatedTree`. A made-up one, which only this
/// module can build, shows what that prevents: the defect is skipped.
#[test]
fn an_invalid_base_gives_no_proof_to_skip_by() {
    let (bad, mut store) = separator_fault();
    let old = dir_into(&mut store, &[dir_entry("bad", bad)]);
    let new = dir_into(
        &mut store,
        &[dir_entry("bad", bad), inline_file("f", "f", 1)],
    );
    let refused = Err(ValidateError::SeparatorMismatch);
    assert_eq!(Meter::new(&store).check(old, None), refused);
    assert_eq!(Meter::new(&store).check(new, None), refused);
    let made_up = ValidatedTree::unproven(old);
    assert!(Meter::new(&store).check(new, Some(&made_up)).is_ok());
}

/// An id is skipped only where the base has it: at another path, or known to
/// the base only as something else, it is checked in full.
#[test]
fn a_directory_is_checked_wherever_the_base_does_not_have_it() {
    let mut store = Store::new();
    let kept = dir_into(&mut store, &[inline_file("f", "kept", 1)]);
    let old = dir_into(
        &mut store,
        &[dir_entry("d", kept), inline_file("g", "g", 1)],
    );
    let base = validated(&store, old);

    let same = dir_into(&mut store, &[dir_entry("d", kept)]);
    let (_, meter) = agrees("same path", &store, Some(&base), same);
    assert!(!meter.nodes.contains(&kept));

    let renamed = dir_into(&mut store, &[dir_entry("c", kept)]);
    let (_, meter) = agrees("renamed", &store, Some(&base), renamed);
    assert!(meter.nodes.contains(&kept));

    let moved = dir_into(&mut store, &[dir_entry("e", kept), dir_entry("g", kept)]);
    let (_, meter) = agrees("moved, and over a file", &store, Some(&base), moved);
    assert_eq!(meter.nodes.iter().filter(|id| **id == kept).count(), 1);
    assert_eq!(meter.refs, 1);

    // `hidden` is valid content of a base file, but not a valid directory.
    let hidden = dir_into(&mut store, &[dir_entry("x", gid("absent"))]);
    let content = |n: &str| DirEntry {
        name: name(n),
        kind: EntryKind::File {
            exec: false,
            size: 9,
            grains: FileGrains::Inline(vec![GrainRef {
                id: hidden,
                unpacked_len: 9,
            }]),
        },
    };
    let old = dir_into(&mut store, &[content("d")]);
    let new = dir_into(&mut store, &[dir_entry("d", hidden)]);
    let base = validated(&store, old);
    let (got, _) = agrees("a file's content", &store, Some(&base), new);
    let id = gid("absent");
    assert_eq!(got, Err(ValidateError::MissingObject { id }));
}

/// A leaf's id does not carry its separator, nor that the next leaf starts
/// after its last name. The base shows both, and only for its own neighbours.
#[test]
fn a_leaf_is_skipped_only_between_the_separators_of_the_base() {
    let mut store = Store::new();
    let entries = fifo_entries(513);
    let leaf = |store: &mut Store, entries: &[DirEntry]| InteriorChild {
        first_key: entries[0].name.clone(),
        child: dir_into(store, entries),
        subtree_entry_count: entries.len() as u64,
    };
    let (a, b, c) = (
        leaf(&mut store, &entries[..171]),
        leaf(&mut store, &entries[171..342]),
        leaf(&mut store, &entries[342..]),
    );

    // The base ends with `b`, so it says nothing about what may follow it.
    let old = dir_into(&mut store, &entries[..342]);
    let base = validated(&store, old);
    let mut tail = entries[342..].to_vec();
    tail[0].name = entries[341].name.clone();
    let repeats = leaf(&mut store, &tail);
    let new = interior_into(&mut store, &[a.clone(), b.clone(), repeats]);
    let (got, _) = agrees("a repeated name", &store, Some(&base), new);
    assert_eq!(got, Err(ValidateError::CrossNodeOrder));

    // A separator inside the leaf it introduces.
    let old = dir_into(&mut store, &entries);
    let base = validated(&store, old);
    let mut inside = b;
    inside.first_key = after(&inside.first_key);
    let new = interior_into(&mut store, &[a, inside, c]);
    let (got, _) = agrees("a separator too late", &store, Some(&base), new);
    assert_eq!(got, Err(ValidateError::SeparatorMismatch));
}

/// Of two defects the first in name order is reported, as by the whole walk.
#[test]
fn the_first_of_two_defects_is_reported() {
    let mut store = Store::new();
    let empty = dir_into(&mut store, &[]);
    let old = dir_into(&mut store, &[dir_entry("a", empty), dir_entry("b", empty)]);
    let base = validated(&store, old);
    let id = gid("absent a");
    let defects = [dir_entry("a", id), dir_entry("b", gid("absent b"))];
    let new = dir_into(&mut store, &defects);
    let (got, _) = agrees("two defects", &store, Some(&base), new);
    assert_eq!(got, Err(ValidateError::MissingObject { id }));
}

/// The leaf order between two interiors is checked too. The base cannot vouch
/// for the last leaf of an interior, whatever follows that interior there.
#[test]
fn the_last_leaf_of_an_interior_is_never_skipped() {
    let mut store = Store::new();
    let old = dir_into(&mut store, &fifo_entries(70_000));
    let base = validated(&store, old);
    let rows = |store: &Store, id: GrainId| {
        let (_, cursor) = encoding::open_envelope(&store[&id]).unwrap_or_else(|e| panic!("{e}"));
        node::decode_dir_interior(cursor).unwrap_or_else(|e| panic!("{e}"))
    };
    let mut top = rows(&store, old);
    let left = rows(&store, top[0].child);
    let mut right = rows(&store, top[1].child);
    let entries_of = |store: &Store, id: GrainId| {
        validate_dir_btree(&id, &|id| store.get(id).cloned())
            .unwrap_or_else(|e| panic!("{e}"))
            .0
    };
    let before = entries_of(&store, left[left.len() - 1].child);
    let mut leaf = entries_of(&store, right[0].child);
    // The right interior now starts inside the left one's last leaf.
    leaf[0].name = after(&before[before.len() - 2].name);
    right[0].first_key = leaf[0].name.clone();
    right[0].child = dir_into(&mut store, &leaf);
    top[1].first_key = leaf[0].name.clone();
    top[1].child = interior_into(&mut store, &right);
    let new = interior_into(&mut store, &top);
    let (got, _) = agrees("across interiors", &store, Some(&base), new);
    assert_eq!(got, Err(ValidateError::CrossNodeOrder));
}

/// Below the depth limit nothing can be valid, so the base is not read there.
#[test]
fn the_base_is_not_read_past_the_depth_limit() {
    let mut store = Store::new();
    let old = dir_into(&mut store, &fifo_entries(300));
    let base = validated(&store, old);
    let row = |n: &str, child: GrainId, count: u64| InteriorChild {
        first_key: name(n),
        child,
        subtree_entry_count: count,
    };
    let absent = gid("absent");
    let pair = [row("n00000", absent, 1), row("n00001", absent, 1)];
    let mut child = interior_into(&mut store, &pair);
    for _ in 1..DEPTH_MAX {
        // A count that no leaf has, so that these levels do not ask the base.
        let pair = [row("n00000", child, 1_000), row("n00001", absent, 1)];
        child = interior_into(&mut store, &pair);
    }
    let (got, meter) = agrees("too deep", &store, Some(&base), child);
    assert_eq!(got, Err(ValidateError::DepthExceeded));
    assert!(!meter.nodes.contains(&old));
}

/// References of changed files reach the source, and its refusal is passed on.
#[test]
fn a_changed_file_must_be_mapped() {
    let mut store = Store::new();
    let old = dir_into(&mut store, &[inline_file("f", "old", 1)]);
    let new = dir_into(
        &mut store,
        &[inline_file("f", &format!("in-{UNMAPPED}"), 1)],
    );
    let base = validated(&store, old);
    let (got, _) = agrees("unmapped", &store, Some(&base), new);
    assert_eq!(got, Err(ValidateError::MissingObject { id: unmapped() }));
    // The structure alone is sound.
    assert!(validate_dir_tree(&new, &|id| store.get(id).cloned()).is_ok());
}

/// Without its base nodes a directory is checked in full. Nothing below an
/// unchanged directory is read, so a node lost there is not noticed.
#[test]
fn lost_nodes_of_the_base() {
    let (old, mut store) = nested_6x4x3();
    let base = validated(&store, old);
    let mut entries = validate_dir_btree(&old, &|id| store.get(id).cloned())
        .unwrap_or_else(|e| panic!("{e}"))
        .0;
    let EntryKind::Dir { child: unchanged } = entries[0].kind else {
        panic!("a directory of directories");
    };
    entries.push(inline_file("z", "z", 1));
    let new = dir_into(&mut store, &entries);
    let (_, meter) = agrees("nothing lost", &store, Some(&base), new);
    assert_eq!(meter.nodes, [new, old]);

    let mut lost = store.clone();
    lost.remove(&old);
    let (_, meter) = agrees("the old root", &lost, Some(&base), new);
    // Both roots and the thirty nodes below them.
    assert_eq!(meter.nodes.len(), 32);
    lost.insert(old, b"damaged".to_vec());
    let (_, meter) = agrees("a damaged old root", &lost, Some(&base), new);
    assert_eq!(meter.nodes.len(), 32);

    store.remove(&unchanged);
    let refused = Err(ValidateError::MissingObject { id: unchanged });
    assert_eq!(Meter::new(&store).check(new, None), refused);
    assert!(Meter::new(&store).check(new, Some(&base)).is_ok());
}

/// A base node lost or damaged half way through a directory ends the skipping
/// there: what follows is checked in full and the base is not read again.
#[test]
fn a_base_leaf_lost_half_way_ends_the_skipping() {
    let mut store = Store::new();
    let edited = dir_into(&mut store, &[inline_file("f", "edited", 1)]);
    let mut entries = packages(&mut store, 1_000);
    let old = dir_into(&mut store, &entries);
    let base = validated(&store, old);
    let (_, cursor) = encoding::open_envelope(&store[&old]).unwrap_or_else(|e| panic!("{e}"));
    let leaves = node::decode_dir_interior(cursor).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(leaves.len(), 4);
    // One changed child in each leaf, so that all four are looked up.
    for at in [10, 260, 510, 760] {
        entries[at] = dir_entry(&format!("p{at:06}"), edited);
    }
    let new = dir_into(&mut store, &entries);
    let (_, meter) = agrees("nothing lost", &store, Some(&base), new);
    // Five nodes on each side, and the edited child once.
    assert_eq!(meter.nodes.len(), 11);

    let mut damaged = store.clone();
    damaged.insert(leaves[1].child, b"damaged".to_vec());
    store.remove(&leaves[1].child);
    for (label, store) in [("lost", &store), ("damaged", &damaged)] {
        let (got, meter) = agrees(label, store, Some(&base), new);
        assert!(got.is_ok(), "{label}");
        assert!(meter.nodes.contains(&leaves[1].child), "{label}");
        assert!(!meter.nodes.contains(&leaves[2].child), "{label}");
        assert!(!meter.nodes.contains(&leaves[3].child), "{label}");
        // The children in the last three leaves that did not change.
        assert_eq!(meter.nodes.len(), 5 + 3 + 1 + 747, "{label}");
    }
}

/// A leaf or a grain list that is skipped in a changed directory is not read
/// either, so its loss goes unnoticed as well.
#[test]
fn a_lost_node_that_is_skipped_goes_unnoticed() {
    let mut store = Store::new();
    let list = spill_into(&mut store, 1, 129);
    let mut entries = fifo_entries(600);
    entries[590] = spill_entry("n00590", 129, 129, list);
    let old = dir_into(&mut store, &entries);
    let base = validated(&store, old);
    let first_leaf = dir_into(&mut store, &entries[..200]);
    entries[599] = inline_file("n00599", "new", 1);
    let new = dir_into(&mut store, &entries);
    for id in [first_leaf, list] {
        let mut incomplete = store.clone();
        assert!(incomplete.remove(&id).is_some());
        let refused = Err(ValidateError::MissingObject { id });
        assert_eq!(Meter::new(&incomplete).walk(new), refused);
        assert!(Meter::new(&incomplete).check(new, Some(&base)).is_ok());
    }
}

/// Any charge, read or file reference can be interrupted, also
/// while the base is being read; it never turns into a verdict.
#[test]
fn an_interruption_is_passed_on() {
    let mut numbers = Numbers(7);
    let mut store = Store::new();
    let mut tree = wide_model(600);
    let base = tree.encode_root(&mut store);
    let base = validated(&store, base);
    numbers.edit(&mut tree);
    tree.entries().insert("w0300".into(), Model::Spill(9, 0));
    let new = tree.encode_root(&mut store);
    let (_, meter) = agrees("no limit", &store, Some(&base), new);
    let interrupted = Err(ValidateError::SourceInterrupted);
    for limit in 0..meter.steps {
        let mut short = Meter::new(&store);
        short.limit = limit;
        assert_eq!(short.check(new, Some(&base)), interrupted, "{limit}");
    }
    for reads in 0..meter.nodes.len() {
        let mut short = Meter::new(&store);
        short.reads = reads;
        assert_eq!(short.check(new, Some(&base)), interrupted, "{reads}");
    }
    assert!(meter.refs > 0);
    for refs in 0..meter.refs {
        let mut short = Meter::new(&store);
        short.file_refs = refs;
        assert_eq!(short.check(new, Some(&base)), interrupted, "{refs}");
    }
}

fn wide_model(n: u32) -> Model {
    let entries = (0..n).map(|i| (format!("w{i:04}"), Model::Spill(1 + i % 5, 0)));
    Model::Dir(entries.collect(), None)
}

// ---- cost ---------------------------------------------------------

/// `n` packages of three files, each its own directory, in one directory.
fn packages(store: &mut Store, n: u32) -> Vec<DirEntry> {
    (0..n)
        .map(|i| {
            let files: Vec<DirEntry> = (0..3)
                .map(|f| inline_file(&format!("f{f}"), &format!("p{i}-{f}"), 1))
                .collect();
            let child = dir_into(store, &files);
            dir_entry(&format!("p{i:06}"), child)
        })
        .collect()
}

/// The same small changes cost exactly the same however large the rest of the
/// tree is, while the whole walk grows with it.
#[test]
fn a_small_change_costs_the_same_at_every_tree_size() {
    let mut costs = Vec::new();
    let mut whole_nodes = Vec::new();
    for n in [100, 1_000, 10_000] {
        let mut store = Store::new();
        let all = packages(&mut store, n);
        let cold = dir_into(&mut store, &all);
        let hot = dir_into(&mut store, &all[..50]);
        let old = dir_into(
            &mut store,
            &[dir_entry("cold", cold), dir_entry("hot", hot)],
        );
        let base = validated(&store, old);

        // One changed file.
        let edited = dir_into(&mut store, &[inline_file("f0", "edited", 1)]);
        let mut entries = all[..50].to_vec();
        entries[20] = dir_entry("p000020", edited);
        let hot = dir_into(&mut store, &entries);
        let new = dir_into(
            &mut store,
            &[dir_entry("cold", cold), dir_entry("hot", hot)],
        );
        let edit = agrees("edit", &store, Some(&base), new).1.cost();

        // One new package of 1,000 files.
        let files: Vec<DirEntry> = (0..1_000)
            .map(|i| inline_file(&format!("f{i:04}"), &format!("new-{i}"), 1))
            .collect();
        let package = dir_into(&mut store, &files);
        let new = [
            dir_entry("cold", cold),
            dir_entry("hot", hot),
            dir_entry("new", package),
        ];
        let new = dir_into(&mut store, &new);
        let mut meter = Meter::new(&store);
        let added = meter.check(new, Some(&base)).map(|_| meter.cost());
        costs.push((edit, added));

        let mut whole = Meter::new(&store);
        let _ = whole.check(old, None);
        whole_nodes.push(whole.nodes.len());
    }
    println!("{costs:?}, whole walk {whole_nodes:?}");
    // Reads, steps and references. The edit reads the root and `hot`, old and
    // new, and the new package: with inline files only, there is nothing to
    // look up in the old one.
    assert_eq!(costs[0], ((5, 116, 1), Ok((10, 1128, 1001))));
    assert!(costs.iter().all(|c| *c == costs[0]), "{costs:?}");
    assert!(whole_nodes[2] > 90 * whole_nodes[0], "{whole_nodes:?}");
}

/// In one very wide directory a change inside a child reads the changed leaf,
/// the interiors and one more leaf for each of them, and costs a step for
/// every other leaf. The figures are reads, steps and references.
#[test]
fn a_change_below_a_wide_directory_reads_few_of_its_leaves() {
    for (n, edit, insert, whole) in [
        (2_000u32, (7, 1034, 1), (16, 3043, 2), 11),
        (20_000, (7, 1259, 1), (60, 14446, 2), 82),
        (200_000, (21, 4933, 1), (418, 106_510, 2), 789),
    ] {
        let mut store = Store::new();
        let same = dir_into(&mut store, &[inline_file("f", "same", 1)]);
        let edited = dir_into(&mut store, &[inline_file("f", "edited", 1)]);
        let mut entries: Vec<DirEntry> = (0..n)
            .map(|i| dir_entry(&format!("p{i:06}"), same))
            .collect();
        let old = dir_into(&mut store, &entries);
        let base = validated(&store, old);
        let middle = entries.len() / 2;
        entries[middle] = dir_entry(&format!("p{middle:06}"), edited);
        let new = dir_into(&mut store, &entries);
        let (_, meter) = agrees("edit", &store, Some(&base), new);
        assert_eq!(meter.cost(), edit, "{n}");
        let mut walk = Meter::new(&store);
        assert_eq!(walk.walk(new), Ok(()));
        assert_eq!(walk.nodes.len(), whole, "{n}");

        // A new name moves entries between leaves up to the balanced split.
        entries.insert(middle, dir_entry(&format!("p{:06}x", middle - 1), same));
        let new = dir_into(&mut store, &entries);
        let (_, meter) = agrees("insert", &store, Some(&base), new);
        assert_eq!(meter.cost(), insert, "{n}");
    }
}

/// An unchanged file's grain list is not read again when its directory
/// changes; a wrong size or count over the same list is still refused.
#[test]
fn an_unchanged_large_file_costs_nothing() {
    let mut costs = Vec::new();
    for count in [129, 300_000] {
        let mut store = Store::new();
        let list = spill_into(&mut store, 1, count);
        let size = u64::from(count);
        let big = spill_entry("big", size, count, list);
        let old = dir_into(&mut store, std::slice::from_ref(&big));
        let base = validated(&store, old);
        let new = dir_into(&mut store, &[big, inline_file("f", "f", 1)]);
        let damaged = gid("damaged");
        store.insert(damaged, b"other bytes".to_vec());
        let mut refs = vec![gref("other", 1); count as usize];
        refs[7].id = unmapped();
        let refused = build_grain_list(&refs).unwrap_or_else(|e| panic!("{e}"));
        let refused = built_into(&mut store, refused);
        let (_, meter) = agrees("beside", &store, Some(&base), new);
        assert!(!meter.nodes.contains(&list));
        costs.push(meter.cost());
        for wrong in [
            spill_entry("big", size + 1, count, list),
            spill_entry("big", size, count + 1, list),
            // The same size and count over another list, which is absent,
            // damaged or refers to a grain without a mapping.
            spill_entry("big", size, count, gid("absent")),
            spill_entry("big", size, count, damaged),
            spill_entry("big", size, count, refused),
        ] {
            let new = dir_into(&mut store, &[wrong]);
            let (got, _) = agrees("wrong claim", &store, Some(&base), new);
            assert!(got.is_err());
        }
    }
    assert_eq!(costs, [(2, 7, 1); 2]);
}

/// The executable bit is not part of what a grain list proves, so a file that
/// gains, keeps or loses it keeps its list.
#[test]
fn an_executable_keeps_its_grain_list() {
    let mut store = Store::new();
    let list = spill_into(&mut store, 1, 129);
    let file = |exec| DirEntry {
        name: name("f"),
        kind: EntryKind::File {
            exec,
            size: 129,
            grains: FileGrains::Spill {
                grain_count: 129,
                root: list,
            },
        },
    };
    for (was, is) in [(false, true), (true, true), (true, false)] {
        let old = dir_into(&mut store, &[file(was)]);
        let base = validated(&store, old);
        let new = dir_into(&mut store, &[file(is), inline_file("g", "g", 1)]);
        let (_, meter) = agrees("executable", &store, Some(&base), new);
        assert_eq!(meter.nodes, [new, old], "{was} {is}");
    }
}

/// Directories of 256 names that each replace one of 200,000, with names from
/// as many of its leaves, do not have all of those read again and again.
#[test]
fn reads_of_a_much_wider_base_are_bounded() {
    let mut store = Store::new();
    let same = dir_into(&mut store, &[inline_file("f", "same", 1)]);
    let entries: Vec<DirEntry> = (0..200_000)
        .map(|i| dir_entry(&format!("p{i:06}"), same))
        .collect();
    let wide = dir_into(&mut store, &entries);
    let old: Vec<DirEntry> = (0..20)
        .map(|i| dir_entry(&format!("n{i:02}"), wide))
        .collect();
    let old = dir_into(&mut store, &old);
    let base = validated(&store, old);
    let new: Vec<DirEntry> = (0..20usize)
        .map(|i| {
            let thin: Vec<DirEntry> = entries.iter().skip(i).step_by(782).cloned().collect();
            dir_entry(&format!("n{i:02}"), dir_into(&mut store, &thin))
        })
        .collect();
    let new = dir_into(&mut store, &new);
    let (_, meter) = agrees("thin", &store, Some(&base), new);
    let mut whole = Meter::new(&store);
    assert_eq!(whole.walk(new), Ok(()));
    println!("incremental {:?}, whole {:?}", meter.cost(), whole.cost());
    // The root, the twenty directories and `same`.
    assert_eq!(whole.nodes.len(), 22);
    // Past the bound `same` is no longer found in the base, so it is checked.
    // On top come the old root and eight nodes for each directory.
    assert_eq!(meter.nodes.len(), 22 + 1 + 20 * 8);
}

/// Once the reads of a base directory are used up, an entry of the last leaf
/// read from it is not used either.
#[test]
fn nothing_is_skipped_once_the_base_reads_are_used_up() {
    let mut store = Store::new();
    let same = dir_into(&mut store, &[inline_file("f", "same", 1)]);
    let list = spill_into(&mut store, 1, 129);
    let mut entries: Vec<DirEntry> = (0..70_000)
        .map(|i| dir_entry(&format!("p{i:06}"), same))
        .collect();
    // 274 leaves in two interiors; the first leaves hold 256 names each.
    let cached = 13 * 256 + 1;
    entries[cached] = spill_entry(&format!("p{cached:06}"), 129, 129, list);
    let old = dir_into(&mut store, &entries);
    let base = validated(&store, old);
    let (_, cursor) = encoding::open_envelope(&store[&old]).unwrap_or_else(|e| panic!("{e}"));
    let interiors = node::decode_dir_interior(cursor).unwrap_or_else(|e| panic!("{e}"));

    // The new root and its first leaf allow sixteen reads: the old root, its
    // first interior and fourteen leaves. The second leaf claims to start in
    // the second interior, but starts with a file of the last leaf read.
    let first: Vec<DirEntry> = entries.iter().step_by(256).take(14).cloned().collect();
    let row = |first_key: &Name, child: GrainId, count: u64| InteriorChild {
        first_key: first_key.clone(),
        child,
        subtree_entry_count: count,
    };
    let rows = [
        row(&first[0].name, dir_into(&mut store, &first), 14),
        row(
            &interiors[1].first_key,
            dir_into(&mut store, &entries[cached..=cached]),
            1,
        ),
        row(&after(&interiors[1].first_key), gid("absent"), 1),
    ];
    let new = interior_into(&mut store, &rows);
    let (got, meter) = agrees("used up", &store, Some(&base), new);
    assert_eq!(got, Err(ValidateError::SeparatorMismatch));
    // The new root, its two leaves, the list, and sixteen of the base.
    assert_eq!(meter.nodes.len(), 3 + 1 + 16);
    assert!(meter.nodes.contains(&list));
}

/// Within the bound a directory can lose most of its names without a new
/// check of the children that stay.
#[test]
fn a_directory_that_shrank_keeps_its_unchanged_children() {
    let mut store = Store::new();
    let all = packages(&mut store, 1_000);
    let old = dir_into(&mut store, &all);
    let base = validated(&store, old);
    let kept: Vec<DirEntry> = all.iter().step_by(4).cloned().collect();
    let new = dir_into(&mut store, &kept);
    let (_, meter) = agrees("shrank", &store, Some(&base), new);
    // The new directory, and the old one's interior and four leaves.
    assert_eq!(meter.nodes.len(), 6);
}

/// Nesting is a list on the heap: an edit below ten thousand levels costs two
/// nodes a level and does not use the native stack.
#[test]
fn a_change_at_the_bottom_of_a_deep_chain() {
    let (old, mut store) = nested_chain(10_000);
    let base = validated(&store, old);
    let mut child = dir_into(&mut store, &[inline_file("f", "f", 1)]);
    for _ in 0..10_000 {
        child = dir_into(&mut store, &[dir_entry("d", child)]);
    }
    let (_, meter) = agrees("deep", &store, Some(&base), child);
    // The empty directory at the bottom of the base is never looked into.
    assert_eq!(meter.nodes.len(), 20_001);
}
