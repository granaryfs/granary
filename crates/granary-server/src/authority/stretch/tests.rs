// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU64;
use std::ops::Range;

use granary_core::encoding::DecodeError;
use granary_core::hash::{GrainIdHasher, HashAlgorithm};
use granary_core::lists::build::{build_file, build_folder};
use granary_core::lists::change::{FolderChange, ListChangeError};
use granary_core::lists::file::{FileRow, hash_piece};
use granary_core::lists::folder::{FolderEntry, FolderEntryKind, FolderPart};
use granary_core::lists::read::ListReadError;
use granary_core::lists::validate::{validate_folder, validate_folder_change, validate_tree};
use granary_core::manifest::SymlinkTarget;
use granary_core::sheaf::Timestamp;

use super::*;

const PROFILES: [(FolderProfile, usize); 2] = [
    (FolderProfile::WORKING, 15_360),
    (FolderProfile::COMPATIBILITY, 16_384),
];

/// Computes the raw predicate directly from the test grammar.
fn raw(profile: FolderProfile, height: u8, name: &Name) -> bool {
    let mut h = GrainIdHasher::new(HashAlgorithm::Blake3);
    h.update(b"granary-folder-list-cut\0");
    h.update(&[height]);
    h.update(name.as_bytes());
    let id = h.finalize();
    let number = u64::from_le_bytes(*id.digest().first_chunk().unwrap());
    number.is_multiple_of(profile.divisor())
}

// The ordered name and link fixtures adapt Apache-2.0 tests from
// granary-core's folder builder.

/// Varies a suffix without changing the name's ordinal or encoded width.
fn name(ordinal: usize, width: usize, accepts: impl Fn(&Name) -> bool) -> Name {
    (0..=u32::MAX)
        .map(|salt| {
            let mut bytes = format!("{ordinal:08x}{salt:08x}").into_bytes();
            bytes.resize(width, 0x80);
            Name::new(bytes).unwrap()
        })
        .find(accepts)
        .unwrap()
}

/// Makes one folder occurrence or a link of the specified target length.
fn entry(name: Name, target_len: usize) -> FolderEntry {
    let kind = if target_len == 0 {
        FolderEntryKind::Folder(FolderContent::Empty)
    } else {
        FolderEntryKind::Symlink(SymlinkTarget::new(vec![b'x'; target_len]).unwrap())
    };
    FolderEntry {
        name,
        kind,
        policy: (target_len == 4096).then_some(NonZeroU64::MAX),
        mtime: (target_len == 4096).then_some(Timestamp { secs: -2, nanos: 3 }),
    }
}

/// Generates quiet leaves, except at the indicated raw rows, with quiet upper keys.
fn rows(profile: FolderProfile, count: usize, ends: &[usize], width: usize) -> Vec<FolderEntry> {
    (0..count)
        .map(|i| {
            let n = name(2 * i, if width == 4096 { 255 } else { 16 }, |n| {
                raw(profile, 0, n) == ends.contains(&i) && !raw(profile, 1, n)
            });
            entry(n, width)
        })
        .collect()
}

/// Names an occurrence without changing the nested content.
fn folder(bytes: &[u8], content: FolderContent) -> FolderEntry {
    FolderEntry {
        name: Name::new(bytes.to_vec()).unwrap(),
        kind: FolderEntryKind::Folder(content),
        policy: None,
        mtime: None,
    }
}

struct Part {
    bytes: Vec<u8>,
    height: u8,
    rows: usize,
}

#[derive(Debug, Default)]
struct Reads {
    attempted: BTreeMap<u8, usize>,
    resident_by_id: BTreeMap<GrainId, usize>,
    failed: usize,
    rows: usize,
    bytes: usize,
}

impl Reads {
    /// Asserts attempted reads by height and resident part, row and byte counts.
    #[track_caller]
    fn assert_work(&self, attempts: [usize; 3], distinct: usize, rows: usize, bytes: usize) {
        let actual = [0, 1, 2].map(|height| self.attempted.get(&height).copied().unwrap_or(0));
        assert_eq!(
            (
                actual,
                self.attempted.len(),
                self.resident_by_id.len(),
                self.rows,
                self.bytes
            ),
            (
                attempts,
                attempts.iter().filter(|&&n| n != 0).count(),
                distinct,
                rows,
                bytes
            )
        );
    }
}

struct Fixture {
    profile: FolderProfile,
    limit: usize,
    parts: BTreeMap<GrainId, Part>,
    file_parts: BTreeMap<GrainId, Vec<u8>>,
    piece_lengths: BTreeMap<GrainId, u64>,
}

impl Fixture {
    fn new(profile: FolderProfile, limit: usize) -> Self {
        Self {
            profile,
            limit,
            parts: BTreeMap::new(),
            file_parts: BTreeMap::new(),
            piece_lengths: BTreeMap::new(),
        }
    }

    /// Builds canonical physical parts and records their decoded work coordinates.
    fn build(&mut self, rows: impl IntoIterator<Item = FolderEntry>) -> FolderContent {
        build_folder(self.profile, rows.into_iter().map(Ok), |id, bytes| {
            let (height, rows) =
                match FolderPart::decode(bytes, self.profile, RecordOperation::Decide).unwrap() {
                    FolderPart::Leaf(rows) => (0, rows.len()),
                    FolderPart::Upper { height, rows } => (height, rows.len()),
                };
            self.parts.insert(
                id,
                Part {
                    bytes: bytes.to_vec(),
                    height,
                    rows,
                },
            );
            Ok::<_, io::Error>(())
        })
        .unwrap()
    }

    /// Returns bytes only when the entire resident value fits the supplied cap.
    fn fetch(&self, id: GrainId, cap: usize) -> io::Result<Option<&[u8]>> {
        let bytes = if let Some(bytes) = self.file_parts.get(&id) {
            Some(bytes.as_slice())
        } else {
            assert_eq!(cap, self.profile.byte_limit());
            self.parts.get(&id).map(|part| part.bytes.as_slice())
        };
        match bytes {
            Some(bytes) if bytes.len() <= cap => Ok(Some(bytes)),
            Some(_) => Err(io::Error::other("fixture part exceeded cap")),
            None => Ok(None),
        }
    }

    /// Returns the immediate leaf part IDs of a height-one fixture.
    fn leaf_ids(&self, content: FolderContent) -> Vec<GrainId> {
        let FolderContent::List(root) = content else {
            unreachable!()
        };
        let FolderPart::Upper { height: 1, rows } = FolderPart::decode(
            &self.parts[&root.id].bytes,
            self.profile,
            RecordOperation::Decide,
        )
        .unwrap() else {
            unreachable!()
        };
        rows.into_iter().map(|row| row.id).collect()
    }

    /// Issues whole-tree evidence separately from the admission measurement.
    fn proof(&self, root: FolderContent) -> ValidatedTree {
        validate_tree(
            root,
            self.profile,
            RecordOperation::Decide,
            |id, cap| self.fetch(id, cap),
            |_| unreachable!("fixture has no files with pieces"),
        )
        .unwrap()
    }

    /// Validates a parent against resident parts and lengths scoped to the supplied volume.
    fn parent_proof<'a>(
        &self,
        volume: &'a VolumeName,
        version: GrainId,
        root: FolderContent,
        profile: FolderProfile,
        operation: RecordOperation,
    ) -> VerifiedParent<'a> {
        VerifiedParent::validate(
            volume,
            version,
            root,
            profile,
            operation,
            |actual, id, cap| {
                assert_eq!(actual, volume, "part fetch volume");
                self.fetch(id, cap)
            },
            |actual, id| {
                assert_eq!(actual, volume, "piece length volume");
                Ok(self.piece_lengths[&id])
            },
        )
        .unwrap()
    }

    /// Runs admission and the independent decision, then compares their exact outcomes.
    #[track_caller]
    fn compare(
        &self,
        old: Option<FolderContent>,
        final_root: FolderContent,
        expected: Option<&StretchLimitExceeded>,
    ) -> Reads {
        let volume = VolumeName::from_bytes(b"test-volume").unwrap();
        let version = GrainId::of(b"authorized test version");
        let parent = old.map(|root| {
            self.parent_proof(
                &volume,
                version,
                root,
                self.profile,
                RecordOperation::Decide,
            )
        });
        let final_tree = self.proof(final_root);
        let parent =
            old.zip(parent.as_ref())
                .map_or(PublicationParent::FirstImport, |(root, proof)| {
                    PublicationParent::Version {
                        version,
                        root,
                        proof: Some(proof),
                    }
                });
        let mut reads = Reads::default();
        let actual = check_stretch_limit(&volume, self.profile, &parent, &final_tree, |id, cap| {
            let part = &self.parts[&id];
            *reads.attempted.entry(part.height).or_default() += 1;
            let bytes = self.fetch(id, cap);
            if let Ok(Some(bytes)) = bytes {
                *reads.resident_by_id.entry(id).or_default() += 1;
                reads.rows += part.rows;
                reads.bytes += bytes.len();
            } else {
                reads.failed += 1;
            }
            bytes
        });
        let actual = match actual {
            Ok(()) => None,
            Err(StretchCheckError::StretchLimitExceeded(error)) => Some(error),
            Err(error) => panic!("unexpected checked failure {error:?}"),
        };
        assert_eq!(
            self.reference(old, final_root, &mut Vec::new()).as_ref(),
            expected,
            "reference"
        );
        assert_eq!(actual.as_ref(), expected, "direct admission");
        reads
    }

    /// Visits all immediate rows by height, annotating each with its final leaf name.
    fn collect(&self, root: FolderContent, levels: &mut BTreeMap<u8, Vec<Row>>) -> Option<Name> {
        let FolderContent::List(root) = root else {
            return None;
        };
        let bytes = &self.parts[&root.id].bytes;
        match FolderPart::decode(bytes, self.profile, RecordOperation::Decide).unwrap() {
            FolderPart::Leaf(entries) => {
                let last = entries.last().unwrap().name.clone();
                levels
                    .entry(0)
                    .or_default()
                    .extend(entries.into_iter().map(Row::Leaf));
                Some(last)
            }
            FolderPart::Upper { height, rows } => {
                let mut last = None;
                for row in rows {
                    last = self.collect(
                        FolderContent::List(granary_core::lists::folder::FolderRoot {
                            id: row.id,
                            height: height - 1,
                            totals: row.totals,
                        }),
                        levels,
                    );
                    levels
                        .entry(height)
                        .or_default()
                        .push(Row::Upper(row, last.clone().unwrap()));
                }
                last
            }
        }
    }

    /// Recomputes the admission decision from complete row vectors and explicit windows.
    fn reference(
        &self,
        old: Option<FolderContent>,
        candidate: FolderContent,
        path: &mut Vec<Name>,
    ) -> Option<StretchLimitExceeded> {
        let mut after = BTreeMap::new();
        self.collect(candidate, &mut after);
        let mut before = BTreeMap::new();
        if let Some(old) = old {
            self.collect(old, &mut before);
        }
        let old_leaves: BTreeMap<_, _> = before
            .get(&0)
            .into_iter()
            .flatten()
            .map(|row| (row.first(), row))
            .collect();
        let mut inserted = old.is_none();
        for row in after.get(&0).into_iter().flatten() {
            let old_row = old_leaves.get(row.first());
            inserted |= old_row.is_none();
            if let Some(child) = row.folder() {
                path.push(row.first().clone());
                let error = self.reference(old_row.and_then(|row| row.folder()), child, path);
                path.pop();
                if error.is_some() {
                    return error;
                }
            }
        }
        if inserted {
            for (height, rows) in after {
                let old_rows = before.get(&height).map_or(&[][..], Vec::as_slice);
                let old_ranges = stretches(self.profile, height, old_rows);
                for range in stretches(self.profile, height, &rows) {
                    if range.len() <= self.limit {
                        continue;
                    }
                    let stretch = &rows[range];
                    if old_ranges.iter().any(|r| old_rows[r.clone()] == *stretch) {
                        continue;
                    }
                    return Some(refusal(
                        path,
                        height,
                        stretch[0].first(),
                        stretch.last().unwrap().last(),
                    ));
                }
            }
        }
        None
    }
}

#[derive(PartialEq, Eq)]
enum Row {
    Leaf(FolderEntry),
    Upper(granary_core::lists::folder::FolderChild, Name),
}

impl Row {
    /// Returns the row's name or its first immediate descendant's name.
    fn first(&self) -> &Name {
        match self {
            Self::Leaf(row) => &row.name,
            Self::Upper(row, _) => &row.first_name,
        }
    }

    /// Returns the last name below this row within the immediate folder.
    fn last(&self) -> &Name {
        match self {
            Self::Leaf(row) => &row.name,
            Self::Upper(_, last) => last,
        }
    }

    fn folder(&self) -> Option<FolderContent> {
        match self {
            Self::Leaf(FolderEntry {
                kind: FolderEntryKind::Folder(content),
                ..
            }) => Some(*content),
            _ => None,
        }
    }
}

/// Segments one complete height using its actual preceding raw decisions.
fn stretches(profile: FolderProfile, height: u8, rows: &[Row]) -> Vec<Range<usize>> {
    let raw_ends: Vec<_> = rows
        .iter()
        .map(|row| raw(profile, height, row.first()))
        .collect();
    let mut start = 0;
    let mut ranges = Vec::new();
    for (i, end) in raw_ends.iter().enumerate().skip(24) {
        if *end && !raw_ends[i - 24..i].contains(&true) {
            ranges.push(start..i + 1);
            start = i + 1;
        }
    }
    if start < rows.len() {
        ranges.push(start..rows.len());
    }
    ranges
}

fn refusal(path: &[Name], height: u8, first: &Name, last: &Name) -> StretchLimitExceeded {
    StretchLimitExceeded {
        folder: path.to_vec(),
        height,
        first_name: first.clone(),
        last_name: last.clone(),
    }
}

#[test]
fn import_and_new_folder_check_inclusive_natural_and_eof_limits() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        for count in [0, limit, limit + 1, limit + 2] {
            for natural in [false, true] {
                let ends: Vec<_> = (natural && count != 0)
                    .then(|| count - 1)
                    .into_iter()
                    .collect();
                let entries = rows(profile, count, &ends, 1);
                let content = fixture.build(entries.iter().cloned());
                let expected = (count > limit)
                    .then(|| refusal(&[], 0, &entries[0].name, &entries[count - 1].name));
                fixture.compare(None, content, expected.as_ref());
                let nested = folder(b"new", content);
                let path = [nested.name.clone()];
                let candidate = fixture.build([nested]);
                let expected = (count > limit)
                    .then(|| refusal(&path, 0, &entries[0].name, &entries[count - 1].name));
                fixture.compare(Some(FolderContent::Empty), candidate, expected.as_ref());
            }
        }
    }
}

#[test]
fn insertion_at_first_middle_last_and_separator_checks_final_count() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        for count in [limit, limit + 1] {
            let entries = rows(profile, count, &[], 1);
            let candidate = fixture.build(entries.iter().cloned());
            for inserted in [0, count / 2, count - 1, profile.row_limit()] {
                let old = fixture.build(
                    entries
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| *index != inserted)
                        .map(|(_, row)| row.clone()),
                );
                let expected = (count > limit)
                    .then(|| refusal(&[], 0, &entries[0].name, &entries[count - 1].name));
                fixture.compare(Some(old), candidate, expected.as_ref());
            }
        }
    }
}

#[test]
fn forced_cuts_preserve_counts_and_raw_history() {
    for (profile, limit) in PROFILES {
        for width in [1, 4096] {
            for count in [1100, limit, limit + 1] {
                let mut fixture = Fixture::new(profile, limit);
                let entries = rows(profile, count, &[], width);
                let content = fixture.build(entries.iter().cloned());
                let expected = (count > limit)
                    .then(|| refusal(&[], 0, &entries[0].name, &entries[count - 1].name));
                let reads = fixture.compare(None, content, expected.as_ref());
                if width == 4096 {
                    let (attempts, distinct, examined, bytes) = match (profile, count) {
                        (_, 1100) => ([38, 1, 0], 39, 1138, 4_842_088),
                        (FolderProfile::WORKING, 15_360) => ([530, 2, 1], 533, 15_892, 67_612_996),
                        (FolderProfile::WORKING, 15_361) => ([530, 2, 1], 533, 15_893, 67_617_385),
                        (FolderProfile::COMPATIBILITY, 16_384) => {
                            ([565, 2, 1], 568, 16_951, 72_120_352)
                        }
                        (FolderProfile::COMPATIBILITY, 16_385) => {
                            ([565, 2, 1], 568, 16_952, 72_124_741)
                        }
                        _ => unreachable!(),
                    };
                    reads.assert_work(attempts, distinct, examined, bytes);
                }
            }
            let first_part = if width == 1 { profile.row_limit() } else { 29 };
            let entries = rows(profile, first_part + 2, &[first_part], width);
            let mut fixture = Fixture::new(profile, limit);
            let content = fixture.build(entries);
            let mut levels = BTreeMap::new();
            fixture.collect(content, &mut levels);
            assert_eq!(
                stretches(profile, 0, &levels[&0]),
                [0..first_part + 1, first_part + 1..first_part + 2]
            );
            let widths: Vec<_> = fixture
                .leaf_ids(content)
                .into_iter()
                .map(|id| fixture.parts[&id].rows)
                .collect();
            assert_eq!(widths, [first_part, 1, 1]);
            fixture.compare(None, content, None);
        }
    }
}

#[test]
fn removal_merges_stretches_and_suppressed_raw_ends_keep_their_history() {
    for (profile, limit) in PROFILES {
        for ends in [&[24][..], &[24, 26][..]] {
            let mut fixture = Fixture::new(profile, limit);
            let entries = rows(profile, limit + 2, ends, 1);
            let old = fixture.build(entries.iter().cloned());
            let mut levels = BTreeMap::new();
            fixture.collect(old, &mut levels);
            assert_eq!(stretches(profile, 0, &levels[&0]), [0..25, 25..limit + 2]);
            for removed in [0, 24] {
                if removed == 24 && ends.len() > 1 {
                    continue;
                }
                let candidate = fixture.build(
                    entries
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != removed)
                        .map(|(_, row)| row.clone()),
                );
                levels.clear();
                fixture.collect(candidate, &mut levels);
                let ranges = stretches(profile, 0, &levels[&0]);
                assert_eq!(ranges.len(), 1);
                assert_eq!(ranges[0], 0..limit + 1);
                fixture.compare(Some(old), candidate, None);
            }
        }
    }
}

#[test]
fn insertion_in_a_sibling_does_not_apply_to_a_removal_folder() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = rows(profile, limit + 2, &[24], 1);
        let old_a = fixture.build(entries.iter().cloned());
        entries.remove(24);
        let new_a = fixture.build(entries);
        let new_b = fixture.build([entry(Name::new(b"one".to_vec()).unwrap(), 1)]);
        let old = fixture.build([folder(b"a", old_a), folder(b"b", FolderContent::Empty)]);
        let candidate = fixture.build([folder(b"a", new_a), folder(b"b", new_b)]);
        fixture.compare(Some(old), candidate, None);
    }
}

#[test]
fn replacement_with_folder_checks_only_new_occurrence_and_shared_root_checks_each_path() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = rows(profile, limit + 1, &[], 1);
        let old = fixture.build(entries.iter().cloned());
        let legal = fixture.build(rows(profile, limit, &[], 1));
        let path = [entries[0].name.clone()];
        entries[0].kind = FolderEntryKind::Folder(legal);
        let candidate = fixture.build(entries.iter().cloned());
        fixture.compare(Some(old), candidate, None);
        let excessive = rows(profile, limit + 1, &[], 1);
        let child = fixture.build(excessive.iter().cloned());
        entries[0].kind = FolderEntryKind::Folder(child);
        let candidate = fixture.build(entries);
        let expected = Some(refusal(
            &path,
            0,
            &excessive[0].name,
            &excessive[limit].name,
        ));
        fixture.compare(Some(old), candidate, expected.as_ref());
        let old = fixture.build([folder(b"a", child)]);
        let candidate = fixture.build([folder(b"a", child), folder(b"b", child)]);
        let expected = Some(refusal(
            &[Name::new(b"b".to_vec()).unwrap()],
            0,
            &excessive[0].name,
            &excessive[limit].name,
        ));
        let reads = fixture.compare(Some(old), candidate, expected.as_ref());
        let [
            FolderContent::List(old_root),
            FolderContent::List(new_root),
            FolderContent::List(child_root),
        ] = [old, candidate, child]
        else {
            unreachable!("fixture roots must be nonempty");
        };
        let mut child_ids = fixture.leaf_ids(child);
        child_ids.push(child_root.id);
        let (child_rows, child_bytes) = child_ids
            .iter()
            .map(|id| &fixture.parts[id])
            .fold((0, 0), |(rows, bytes), part| {
                (rows + part.rows, bytes + part.bytes.len())
            });
        reads.assert_work(
            [68, 2, 0],
            36,
            2 * child_rows + 3,
            2 * child_bytes
                + fixture.parts[&old_root.id].bytes.len()
                + fixture.parts[&new_root.id].bytes.len(),
        );
        let accepted_bytes = if profile == FolderProfile::WORKING {
            [542_203, 2_168_656, 4_337_260]
        } else {
            [578_043, 2_312_016, 4_623_980]
        };
        for ((copies, attempts), bytes) in [(1, [34, 1, 0]), (4, [133, 4, 0]), (8, [265, 8, 0])]
            .into_iter()
            .zip(accepted_bytes)
        {
            let shared =
                fixture.build((0..copies).map(|i| folder(format!("path-{i}").as_bytes(), child)));
            let FolderContent::List(shared_root) = shared else {
                unreachable!("fixture roots must be nonempty");
            };
            let reads = fixture.compare(Some(shared), shared, None);
            reads.assert_work(attempts, 35, copies * (child_rows + 1), bytes);
            let expected = child_ids
                .iter()
                .map(|&id| (id, copies))
                .chain([(shared_root.id, 1)])
                .collect();
            assert_eq!(reads.resident_by_id, expected);
        }
    }
}

#[test]
fn unchanged_excess_can_shift_ordinal_or_have_an_edited_neighbour() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let entries = rows(profile, 51 + limit + 1, &[24, 50], 1);
        let candidate = fixture.build(entries.iter().cloned());
        let old = fixture.build(entries[25..].iter().cloned());
        fixture.compare(Some(old), candidate, None);
        let old = fixture.build(
            entries
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != 32)
                .map(|(_, row)| row.clone()),
        );
        fixture.compare(Some(old), candidate, None);
    }
}

#[test]
fn inherited_excess_refuses_changed_equal_or_smaller_stretches_and_accepts_repairs() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        for removed in [1, 2] {
            let old_rows = rows(profile, limit + removed, &[], 1);
            let old = fixture.build(old_rows.iter().cloned());
            let mut entries = old_rows[removed..].to_vec();
            let inserted = name(1, 16, |n| !raw(profile, 0, n));
            entries.insert(0, entry(inserted, 1));
            let candidate = fixture.build(entries.iter().cloned());
            fixture.compare(
                Some(old),
                candidate,
                Some(&refusal(&[], 0, &entries[0].name, &entries[limit].name)),
            );
            let mut repaired = old_rows;
            repaired.insert(29, entry(name(57, 16, |n| raw(profile, 0, n)), 1));
            let candidate = fixture.build(repaired);
            fixture.compare(Some(old), candidate, None);
        }
    }
}

/// Checks admission after cuts move and checks both mixed edit orders through replay.
#[test]
fn moved_cut_and_distant_removal_check_stretches_without_inserted_rows() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = rows(profile, 25 + limit, &[24], 1);
        let old = fixture.build(entries.iter().cloned());
        entries.insert(24, entry(name(47, 16, |n| raw(profile, 0, n)), 1));
        let candidate = fixture.build(entries.iter().cloned());
        fixture.compare(
            Some(old),
            candidate,
            Some(&refusal(
                &[],
                0,
                &entries[25].name,
                &entries[limit + 25].name,
            )),
        );

        let removal = 25 + profile.row_limit();
        let mut entries = rows(profile, limit + 27, &[24, removal], 1);
        let old = fixture.build(entries.iter().cloned());
        let mut surviving_ids = fixture.leaf_ids(old);
        let widths = (
            fixture.parts[&surviving_ids[1]].rows,
            fixture.parts[&surviving_ids[2]].rows,
        );
        surviving_ids.remove(2);
        let removed = entries.remove(removal).name;
        let candidate = fixture.build(entries.iter().cloned());
        let removal_reuses_parts = fixture.leaf_ids(candidate) == surviving_ids;
        fixture.compare(Some(old), candidate, None);
        let added = entry(name(1, 16, |n| !raw(profile, 0, n)), 1);
        entries.insert(1, added.clone());
        let candidate = fixture.build(entries.iter().cloned());
        let mixed_edit_reuses_parts = fixture.leaf_ids(candidate)[1..] == surviving_ids[1..];
        assert_eq!(
            (widths, removal_reuses_parts, mixed_edit_reuses_parts),
            ((profile.row_limit(), 1), true, true),
            "the single removed row follows a full part and leaves the joined stretch's surviving IDs in order",
        );
        let expected = refusal(&[], 0, &entries[26].name, &entries.last().unwrap().name);
        let fetch = |id, cap| fixture.fetch(id, cap);
        let base = validate_folder(old, profile, RecordOperation::Decide, fetch).unwrap();
        let removal = FolderChange::Remove(removed);
        let insertion = FolderChange::Put(added);
        validate_folder_change(
            &base,
            candidate,
            [Ok(insertion.clone()), Ok(removal.clone())],
            fetch,
            fetch,
        )
        .unwrap();
        let reversed =
            validate_folder_change(&base, candidate, [Ok(removal), Ok(insertion)], fetch, fetch);
        assert!(
            matches!(
                reversed,
                Err(ListChangeError::Value(ListEncodeError::Folder(
                    DecodeError::Invalid {
                        what: "folder row name order"
                    }
                )))
            ),
            "{reversed:?}"
        );
        fixture.compare(Some(old), candidate, Some(&expected));
    }
}

#[test]
fn finish_order_prefers_nested_earlier_sibling_then_first_stretch() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = rows(profile, 2 * limit + 3, &[limit, 2 * limit + 2], 1);
        let excessive = fixture.build(entries.iter().cloned());
        fixture.compare(
            None,
            excessive,
            Some(&refusal(&[], 0, &entries[0].name, &entries[limit].name)),
        );
        let early = fixture.build(
            entries
                .iter()
                .cloned()
                .chain([folder(b"nested", excessive)]),
        );
        entries.extend([folder(b"a", early), folder(b"\x80", excessive)]);
        let root = fixture.build(entries.iter().cloned());
        let path = [
            Name::new(b"a".to_vec()).unwrap(),
            Name::new(b"nested".to_vec()).unwrap(),
        ];
        fixture.compare(
            None,
            root,
            Some(&refusal(&path, 0, &entries[0].name, &entries[limit].name)),
        );
    }
}

/// Builds small legal leaf stretches whose separators form one excessive upper stretch.
fn upper_rows(profile: FolderProfile, limit: usize) -> Vec<FolderEntry> {
    (0..(limit + 3) * 25)
        .map(|i| {
            let separator = i % 25 == 0;
            let upper_end = i / 25 == limit + 1;
            let key = name(2 * i, 16, |n| {
                raw(profile, 0, n) == (i % 25 == 24)
                    && (!separator || raw(profile, 1, n) == upper_end)
            });
            entry(key, usize::from(i != (limit + 2) * 25 - 1))
        })
        .collect()
}

#[test]
fn upper_child_reference_change_checks_actual_endpoint_and_lower_height_wins() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = upper_rows(profile, limit);
        let endpoint = (limit + 2) * 25 - 1;
        let child = fixture.build([entry(Name::new(b"descendant".to_vec()).unwrap(), 1)]);
        entries[endpoint].kind = FolderEntryKind::Folder(child);
        let old = fixture.build(entries.iter().cloned());
        fixture.compare(
            None,
            old,
            Some(&refusal(&[], 1, &entries[0].name, &entries[endpoint].name)),
        );
        entries[1].kind = FolderEntryKind::Symlink(SymlinkTarget::new(vec![b'y']).unwrap());
        let replacement = fixture.build(entries.iter().cloned());
        fixture.compare(Some(old), replacement, None);
        let after = (limit + 2) * 25;
        entries.insert(
            after + 1,
            entry(name(2 * after + 1, 16, |n| !raw(profile, 0, n)), 1),
        );
        let candidate = fixture.build(entries.iter().cloned());
        fixture.compare(
            Some(old),
            candidate,
            Some(&refusal(&[], 1, &entries[0].name, &entries[endpoint].name)),
        );

        let start = entries.len();
        entries.extend(
            (0..=limit).map(|i| entry(name(2 * (start + i), 16, |n| !raw(profile, 0, n)), 1)),
        );
        let candidate = fixture.build(entries.iter().cloned());
        fixture.compare(
            None,
            candidate,
            Some(&refusal(
                &[],
                0,
                &entries[start].name,
                &entries.last().unwrap().name,
            )),
        );
    }
}

/// Accepts an insertion beyond the upper stretch when its child references are unchanged.
#[test]
fn insertion_outside_inherited_excessive_upper_stretch_is_accepted() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = upper_rows(profile, limit);
        let old = fixture.build(entries.iter().cloned());
        let after = (limit + 2) * 25;
        fixture.compare(
            None,
            old,
            Some(&refusal(&[], 1, &entries[0].name, &entries[after - 1].name)),
        );
        entries.insert(
            after + 1,
            entry(name(2 * after + 1, 16, |n| !raw(profile, 0, n)), 1),
        );
        let candidate = fixture.build(entries);
        fixture.compare(Some(old), candidate, None);
    }
}

#[test]
fn same_name_replacement_moves_byte_cut_and_upper_separator_without_inserting() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let mut entries = upper_rows(profile, limit);
        for i in 0..30 {
            let key = name(i, 255, |n| {
                raw(profile, 0, n) == (i == 29) && !raw(profile, 1, n)
            });
            entries.insert(i, entry(key, if i == 29 { 1 } else { 4096 }));
        }
        entries.drain(30..55);
        let old = fixture.build(entries.iter().cloned());
        let mut before = BTreeMap::new();
        fixture.collect(old, &mut before);
        let old_upper_count = before[&1].len();
        drop(before);

        entries[29].kind = FolderEntryKind::Symlink(SymlinkTarget::new(vec![b'y'; 4096]).unwrap());
        let candidate = fixture.build(entries);
        let mut after = BTreeMap::new();
        fixture.collect(candidate, &mut after);
        assert_eq!(after[&1].len(), old_upper_count + 1);
        assert!(stretches(profile, 1, &after[&1])[0].len() > limit);
        drop(after);
        fixture.compare(Some(old), candidate, None);
    }
}

#[test]
fn first_import_retains_only_the_first_excess() {
    let (profile, limit) = PROFILES[0];
    let mut fixture = Fixture::new(profile, limit);
    let root = fixture.build(rows(profile, 2 * (limit + 1), &[limit], 1));
    let mut frame = FolderFrame::new::<io::Error>(profile, None, root).unwrap();
    assert!(
        frame
            .next_folder(profile, limit.try_into().unwrap(), &mut |id, cap| fixture
                .fetch(id, cap))
            .unwrap()
            .is_none()
    );
    assert_eq!(frame.candidate.excess.len(), 1);
}

/// Refuses the second excess when an insertion leaves the first excess unchanged.
#[test]
fn insertion_in_second_stretch_refuses_it_after_unchanged_first_excess() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let entries = rows(profile, 2 * (limit + 1), &[limit], 1);
        let old = fixture.build(entries[..entries.len() - 1].iter().cloned());
        let candidate = fixture.build(entries.iter().cloned());
        fixture.compare(
            Some(old),
            candidate,
            Some(&refusal(
                &[],
                0,
                &entries[limit + 1].name,
                &entries.last().unwrap().name,
            )),
        );
    }
}

/// Accepts both inherited excesses until an interior part of the second changes.
#[test]
fn insertion_after_two_excesses_checks_the_middle_of_the_second() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let first = limit + 1;
        let end = 2 * first;
        let mut entries = rows(profile, end + 2, &[first - 1, end - 1], 1);
        let old = fixture.build(entries.iter().cloned());
        let inserted = name(2 * end + 1, 16, |n| {
            !raw(profile, 0, n) && !raw(profile, 1, n)
        });
        entries.insert(end + 1, entry(inserted, 1));
        let insertion_only = fixture.build(entries.iter().cloned());
        fixture.compare(Some(old), insertion_only, None);

        // The short links hit the row cap, so the midpoint lies in an interior leaf.
        entries[first + first / 2].kind =
            FolderEntryKind::Symlink(SymlinkTarget::new(vec![b'y']).unwrap());
        let changed = fixture.build(entries.iter().cloned());
        let parts_per_excess = first.div_ceil(profile.row_limit());
        let [old_parts, changed_parts] = [old, changed].map(|root| {
            let mut levels = BTreeMap::new();
            fixture.collect(root, &mut levels);
            let leaves = &levels[&0];
            assert_eq!(
                stretches(profile, 0, leaves),
                [0..first, first..end, end..leaves.len()]
            );
            assert_eq!(leaves[first].first(), &entries[first].name);
            assert_eq!(leaves[end - 1].first(), &entries[end - 1].name);

            let ids = fixture.leaf_ids(root);
            assert_eq!(ids.len(), 2 * parts_per_excess + 1);
            ids[parts_per_excess..2 * parts_per_excess].to_vec()
        });
        assert_eq!(old_parts.first(), changed_parts.first());
        assert_eq!(old_parts.last(), changed_parts.last());
        let middle = (first / 2) / profile.row_limit();
        assert_ne!(old_parts[middle], changed_parts[middle]);
        assert_eq!(
            fixture.parts[&old_parts[middle]].bytes.len(),
            fixture.parts[&changed_parts[middle]].bytes.len()
        );
        fixture.compare(
            Some(old),
            changed,
            Some(&refusal(
                &[],
                0,
                &entries[first].name,
                &entries[end - 1].name,
            )),
        );
    }
}

/// Checks that both scans drop retained excesses before a failing suffix read.
#[test]
fn removal_only_releases_excess_before_scanning_parent_suffix() {
    let (profile, limit) = PROFILES[0];
    let mut fixture = Fixture::new(profile, limit);
    let entries = rows(profile, 2 * (limit + 1), &[limit], 1);
    let old = fixture.build(entries.iter().cloned());
    // Reaching the second stretch emits the parent's first excess before candidate EOF.
    let candidate = fixture.build(entries[..=limit + 1].iter().cloned());
    let mut frame = FolderFrame::new::<io::Error>(profile, Some(old), candidate).unwrap();
    let missing = *fixture.leaf_ids(old).last().unwrap();
    let result = frame.next_folder(profile, limit.try_into().unwrap(), &mut |id, cap| {
        if id == missing {
            return Ok(None);
        }
        fixture.fetch(id, cap)
    });
    assert!(
        matches!(result, Err(ListValidationError::Read(ListReadError::MissingPart { id })) if id == missing)
    );
    assert_eq!(
        (frame.candidate.excess.len(), frame.parent.excess.len()),
        (0, 0)
    );
}

/// Exercises both volume-scoped proof callbacks using a file with two distinct pieces.
#[test]
fn parent_proof_reads_parts_and_piece_lengths_in_supplied_volume() {
    let (profile, limit) = PROFILES[0];
    let mut fixture = Fixture::new(profile, limit);
    let pieces = [hash_piece(b"a").unwrap(), hash_piece(b"bc").unwrap()];
    let lengths = pieces.into_iter().zip([1, 2]);
    fixture.piece_lengths.extend(lengths.clone());
    let content = build_file(
        lengths.map(|(id, length)| {
            Ok(FileRow {
                id,
                length,
                repeat_count: 1,
            })
        }),
        |id, bytes| {
            fixture.file_parts.insert(id, bytes.to_vec());
            Ok::<_, io::Error>(())
        },
    )
    .unwrap();
    let root = fixture.build([FolderEntry {
        kind: FolderEntryKind::File {
            content,
            executable: false,
        },
        ..entry(Name::new(b"file".to_vec()).unwrap(), 0)
    }]);
    let volume = VolumeName::from_bytes(b"test-volume").unwrap();
    let mut requested_pieces = Vec::new();
    VerifiedParent::validate(
        &volume,
        GrainId::of(b"authorized parent"),
        root,
        profile,
        RecordOperation::Decide,
        |actual, id, cap| {
            assert_eq!(actual, &volume, "part fetch volume");
            fixture.fetch(id, cap)
        },
        |actual, id| {
            assert_eq!(actual, &volume, "piece length volume");
            requested_pieces.push(id);
            Ok(fixture.piece_lengths[&id])
        },
    )
    .unwrap();
    assert_eq!(requested_pieces, pieces);
}

#[test]
fn required_version_evidence_fail_closed() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let volume = VolumeName::from_bytes(b"test-volume").unwrap();
        let final_root = fixture.build([entry(Name::new(b"candidate".to_vec()).unwrap(), 1)]);
        let candidate = fixture.proof(final_root);
        let version = GrainId::of(b"authorized parent");
        let other = GrainId::of(b"other version");
        let wrong_operation = validate_tree(
            final_root,
            profile,
            RecordOperation::Read,
            |id, cap| fixture.fetch(id, cap),
            |_| unreachable!("fixture has no files with pieces"),
        )
        .unwrap();
        let other_profile = if profile == FolderProfile::WORKING {
            FolderProfile::COMPATIBILITY
        } else {
            FolderProfile::WORKING
        };
        for (checked, birth) in [(&candidate, other_profile), (&wrong_operation, profile)] {
            let result = check_stretch_limit(
                &volume,
                birth,
                &PublicationParent::FirstImport,
                checked,
                |id, cap| fixture.fetch(id, cap),
            );
            assert!(
                matches!(result, Err(StretchCheckError::CandidateEvidence)),
                "{result:?}"
            );
        }
        let other_volume = VolumeName::from_bytes(b"other-volume").unwrap();
        let refused = [FolderContent::Empty, final_root].map(|parent_root| {
            let decide = RecordOperation::Decide;
            let checked = fixture.parent_proof(&volume, version, parent_root, profile, decide);
            let mismatched = [
                (&volume, other, profile, decide),
                (&other_volume, version, profile, decide),
                (&volume, version, other_profile, decide),
                (&volume, version, profile, RecordOperation::Read),
            ]
            .map(|(volume, version, profile, operation)| {
                fixture.parent_proof(volume, version, parent_root, profile, operation)
            });
            let check = |root, proof| {
                check_stretch_limit(
                    &volume,
                    profile,
                    &PublicationParent::Version {
                        version,
                        root,
                        proof,
                    },
                    &candidate,
                    |id, cap| fixture.fetch(id, cap),
                )
            };
            assert!(check(parent_root, Some(&checked)).is_ok());
            let wrong_root = if parent_root == final_root {
                FolderContent::Empty
            } else {
                final_root
            };
            [
                (parent_root, None),
                (wrong_root, Some(&checked)),
                (parent_root, Some(&mismatched[0])),
                (parent_root, Some(&mismatched[1])),
                (parent_root, Some(&mismatched[2])),
                (parent_root, Some(&mismatched[3])),
            ]
            .map(|(root, proof)| {
                matches!(check(root, proof), Err(StretchCheckError::ParentEvidence))
            })
        });
        assert_eq!(
            refused, [[true; 6]; 2],
            "missing, root, version, volume, profile, operation for empty and nonempty parents"
        );
    }
}

#[test]
fn required_part_evidence_fails_closed() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let entries = rows(profile, limit + 2, &[], 1);
        let parent_root = fixture.build(entries[..limit].iter().cloned());
        let final_root = fixture.build(entries);
        let volume = VolumeName::from_bytes(b"test-volume").unwrap();
        let candidate = fixture.proof(final_root);
        let version = GrainId::of(b"authorized parent");
        let parent = fixture.parent_proof(
            &volume,
            version,
            parent_root,
            profile,
            RecordOperation::Decide,
        );
        let (FolderContent::List(old_root), FolderContent::List(root)) = (parent_root, final_root)
        else {
            unreachable!()
        };
        let leaves = fixture.leaf_ids(final_root);
        let last = *leaves.last().unwrap();
        let binding = PublicationParent::Version {
            version,
            root: parent_root,
            proof: Some(&parent),
        };
        let work = if profile == FolderProfile::WORKING {
            [(513, 19_577), (0, 0), (1025, 39_073), (30_785, 1_083_897)]
        } else {
            [(545, 20_697), (0, 0), (1089, 41_313), (32_833, 1_155_577)]
        };
        for ((missing, attempts, distinct), (examined, bytes)) in [
            (old_root.id, [1, 2, 0], 2),
            (root.id, [0, 1, 0], 0),
            (leaves[1], [3, 2, 0], 3),
            (last, [65, 2, 0], 34),
        ]
        .into_iter()
        .zip(work)
        {
            let mut reads = Reads::default();
            let error = check_stretch_limit(&volume, profile, &binding, &candidate, |id, cap| {
                let part = &fixture.parts[&id];
                *reads.attempted.entry(part.height).or_default() += 1;
                if id == missing {
                    reads.failed += 1;
                    return Ok(None);
                }
                *reads.resident_by_id.entry(id).or_default() += 1;
                reads.rows += part.rows;
                reads.bytes += part.bytes.len();
                fixture.fetch(id, cap)
            });
            assert!(
                matches!(error, Err(StretchCheckError::Validation(ListValidationError::Read(ListReadError::MissingPart { id }))) if id == missing),
                "{error:?}"
            );
            assert_eq!(reads.failed, 1);
            reads.assert_work(attempts, distinct, examined, bytes);
        }
        for corrupt in [old_root.id, root.id, leaves[1], last] {
            let error = check_stretch_limit(&volume, profile, &binding, &candidate, |id, cap| {
                if id == corrupt {
                    return Ok(Some(&b"corrupt part"[..]));
                }
                fixture.fetch(id, cap)
            });
            assert!(
                matches!(
                    error,
                    Err(StretchCheckError::Validation(ListValidationError::Read(_)))
                ),
                "{error:?}"
            );
        }
        let error = check_stretch_limit(
            &volume,
            profile,
            &PublicationParent::FirstImport,
            &candidate,
            |_, _| Err::<Option<&[u8]>, _>(io::Error::other("resident read failed")),
        );
        assert!(
            matches!(error, Err(StretchCheckError::Validation(
            ListValidationError::Read(ListReadError::Fetch { id, .. })
        )) if id == root.id),
            "{error:?}"
        );
    }
}

/// Checks every part of two distinct inherited children exactly once per path.
#[test]
fn unchanged_folder_uses_one_resident_scan_per_occurrence() {
    for (profile, limit) in PROFILES {
        let mut fixture = Fixture::new(profile, limit);
        let left = fixture.build(rows(profile, limit + 1, &[], 1));
        let right = fixture.build(rows(profile, limit + 1, &[], 2));
        let root = fixture.build([folder(b"a", left), folder(b"b", right)]);
        let expected: BTreeMap<_, _> = fixture.parts.keys().map(|&id| (id, 1)).collect();
        let reads = fixture.compare(Some(root), root, None);
        assert_eq!(
            (reads.resident_by_id, reads.failed),
            (expected, 0),
            "read each part of the root and both inherited children exactly once"
        );
    }
}
