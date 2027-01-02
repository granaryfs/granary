// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::convert::Infallible;

use crate::encoding::record::RecordOperation;
use crate::hash::GrainId;
use crate::lists::build::{build_file, build_folder};
use crate::lists::change::FolderChange;
use crate::lists::file::{
    FileChild, FileContent, FilePart, FileRoot, FileRow, FileTotals, hash_piece,
};
use crate::lists::folder::{
    FolderContent, FolderEntry, FolderEntryKind, FolderPart, FolderProfile, FolderRoot,
    FolderTotals,
};
use crate::lists::read::{ListReadError, PieceAt, entries_from, piece_at};
use crate::lists::validate::{
    ListValidationError, validate_file, validate_folder, validate_folder_change, validate_tree,
};
use crate::manifest::{Name, SymlinkTarget};

/// Compares bounded list walks with flat oracles and checks rehashed edges in lists and trees.
///
/// # Panics
/// Panics when a built list fails validation, a read or the totals of the
/// folder's tree disagree with the oracle, or validation fails to report
/// the expected error for a rehashed edge (`TotalsMismatch` for files and
/// `SeparatorMismatch` for folders).
pub fn list_walk_probe(data: &[u8]) {
    match WalkInput::parse(data) {
        Some(WalkInput::File {
            offset,
            rehash,
            rows,
        }) => check_file_walk(offset, rehash, rows),
        Some(WalkInput::Folder { flags, rows }) => check_folder_walk(flags, rows),
        None => {}
    }
}

enum WalkInput<'a> {
    File {
        offset: u8,
        rehash: bool,
        rows: &'a [u8],
    },
    Folder {
        flags: u8,
        rows: &'a [u8],
    },
}

impl<'a> WalkInput<'a> {
    /// Uses the low bit of the first byte to select a walk, then decodes its controls.
    fn parse(data: &'a [u8]) -> Option<Self> {
        let [mode, flags, rows @ ..] = data else {
            return None;
        };
        Some(if mode & 1 == 0 {
            Self::File {
                offset: flags >> 1,
                rehash: flags & 1 != 0,
                rows,
            }
        } else {
            Self::Folder {
                flags: *flags,
                rows,
            }
        })
    }
}

/// Checks file reads against expanded piece runs and optionally checks a rehashed edge.
fn check_file_walk(sampled_offset: u8, rehash: bool, data: &[u8]) {
    let rows: Vec<_> = data
        .iter()
        .take(64)
        .map(|&byte| {
            let length = 1 + usize::from((byte >> 2) % 4);
            let plain = [byte; 4];
            let piece = plain
                .get(..length)
                .unwrap_or_else(|| panic!("bounded piece length"));
            FileRow {
                id: hash_piece(piece).unwrap_or_else(|error| panic!("bounded piece: {error}")),
                length: length as u64,
                repeat_count: 1 + u64::from(byte % 4),
            }
        })
        .collect();
    let mut parts = BTreeMap::<GrainId, Vec<u8>>::new();
    let content = build_file(rows.iter().copied().map(Ok), |id, bytes| {
        parts.insert(id, bytes.to_vec());
        Ok::<_, Infallible>(())
    })
    .unwrap_or_else(|error| panic!("bounded input must build: {error}"));

    let mut points = Vec::new();
    let mut lengths = BTreeMap::new();
    let sampled_run = usize::from(sampled_offset).checked_rem(rows.len());
    let mut run_start = None;
    for (index, row) in rows.iter().enumerate() {
        // Sampling a run also reaches boundaries beyond the raw flag offset.
        if Some(index) == sampled_run {
            run_start = Some(points.len() as u64);
        }
        lengths.insert(row.id, row.length);
        for _ in 0..row.repeat_count {
            points.extend((0..row.length).map(|offset_in_piece| PieceAt {
                id: row.id,
                length: row.length,
                offset_in_piece,
            }));
        }
    }
    let length = points.len() as u64;
    let piece_length = |id| {
        Ok(lengths
            .get(&id)
            .copied()
            .unwrap_or_else(|| panic!("unrecognized piece: {id}")))
    };
    let fetch = |id, cap| {
        let bytes = parts.get(&id).map(Vec::as_slice);
        assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
        Ok::<_, Infallible>(bytes)
    };
    let checked = validate_file(content, fetch, piece_length)
        .unwrap_or_else(|error| panic!("builder output must validate: {error}"));
    assert_eq!(
        checked.totals(),
        FileTotals {
            byte_count: length,
            piece_count: rows.iter().map(|row| row.repeat_count).sum(),
        }
    );
    for offset in [
        0,
        u64::from(sampled_offset),
        length.saturating_sub(1),
        length,
        u64::MAX,
    ]
    .into_iter()
    .chain(run_start)
    {
        let expected = usize::try_from(offset)
            .ok()
            .and_then(|index| points.get(index))
            .copied();
        let actual = piece_at(&checked, offset, fetch)
            .unwrap_or_else(|error| panic!("validated file must be readable: {error}"));
        assert_eq!(actual, expected);
    }

    if rehash && let FileContent::List(root) = content {
        check_rehashed_edge(root, fetch, piece_length);
    }
}

/// Checks folder edits, ordered reads, tree totals and a bad separator in a nested folder.
fn check_folder_walk(flags: u8, data: &[u8]) {
    let profile = if flags & 2 == 0 {
        FolderProfile::WORKING
    } else {
        FolderProfile::COMPATIBILITY
    };
    let operation = RecordOperation::Read;
    let rows: Vec<_> = (0x80..0xc0)
        .zip(data)
        .map(|(ordinal, &byte)| {
            let name = Name::new(vec![ordinal, 0x80 | byte])
                .unwrap_or_else(|error| panic!("probe name: {error}"));
            let kind = if flags & 1 == 0 {
                FolderEntryKind::Folder(FolderContent::Empty)
            } else {
                let target = SymlinkTarget::new(vec![byte.max(1); 4096])
                    .unwrap_or_else(|error| panic!("probe link: {error}"));
                FolderEntryKind::Symlink(target)
            };
            FolderEntry {
                name,
                kind,
                policy: None,
                mtime: None,
            }
        })
        .collect();
    let mut parts = BTreeMap::new();
    let content = build_folder_parts(profile, rows.iter().cloned(), &mut parts);
    let retired = Name::new(vec![0xc0]).unwrap_or_else(|error| panic!("probe name: {error}"));
    let base = build_folder_parts(
        profile,
        rows.iter().step_by(2).cloned().chain([FolderEntry {
            name: retired.clone(),
            kind: FolderEntryKind::Folder(FolderContent::Empty),
            policy: None,
            mtime: None,
        }]),
        &mut parts,
    );
    let fetch = |id, cap| {
        let bytes = parts.get(&id).map(Vec::as_slice);
        assert!(bytes.is_none_or(|bytes| bytes.len() <= cap));
        Ok::<_, Infallible>(bytes)
    };
    let folder = validate_folder(content, profile, operation, fetch)
        .unwrap_or_else(|error| panic!("builder output must validate: {error}"));
    let base = validate_folder(base, profile, operation, fetch)
        .unwrap_or_else(|error| panic!("base folder must validate: {error}"));
    let edits = rows
        .iter()
        .skip(1)
        .step_by(2)
        .cloned()
        .map(FolderChange::Put)
        .chain([FolderChange::Remove(retired)])
        .map(Ok);
    let changed = validate_folder_change(&base, content, edits, fetch, fetch)
        .unwrap_or_else(|error| panic!("incremental folder must match the rebuild: {error}"));
    let tree = validate_tree(content, profile, operation, fetch, |_| {
        panic!("folder probe has no pieces")
    })
    .unwrap_or_else(|error| panic!("built tree must validate: {error}"));
    // These rows contain only empty folders and symlinks.
    assert_eq!(
        tree.totals(),
        FolderTotals {
            name_count: rows.len() as u64,
            ..FolderTotals::default()
        }
    );
    let index = usize::from(flags >> 2 & 0x1f);
    for proof in [&folder, &changed] {
        for start in [None, rows.get(index).map(|row| &row.name)] {
            let actual = entries_from(proof, start, fetch).map(|row| {
                row.unwrap_or_else(|error| panic!("checked folder read: {error}"))
                    .entry
            });
            let expected = rows
                .iter()
                .filter(|row| start.is_none_or(|name| row.name >= *name));
            assert!(actual.eq(expected.cloned()));
        }
    }

    if let FolderContent::List(root) = content
        && root.height == 1
        && let Some(parent) = rows.first()
    {
        check_rehashed_folder_edge(root, profile, operation, parent.clone(), &mut parts);
    }
}

/// Builds a bounded probe folder and records its emitted parts.
fn build_folder_parts(
    profile: FolderProfile,
    rows: impl IntoIterator<Item = FolderEntry>,
    parts: &mut BTreeMap<GrainId, Vec<u8>>,
) -> FolderContent {
    build_folder(profile, rows.into_iter().map(Ok), |id, bytes| {
        parts.insert(id, bytes.to_vec());
        Ok::<_, Infallible>(())
    })
    .unwrap_or_else(|error| panic!("bounded folder must build: {error}"))
}

/// Checks one forged separator both directly and inside a containing folder.
fn check_rehashed_folder_edge(
    root: FolderRoot,
    profile: FolderProfile,
    operation: RecordOperation,
    mut parent: FolderEntry,
    parts: &mut BTreeMap<GrainId, Vec<u8>>,
) {
    let root_bytes = parts
        .get(&root.id)
        .unwrap_or_else(|| panic!("probe root missing"));
    let FolderPart::Upper {
        height,
        rows: mut children,
    } = FolderPart::decode(root_bytes, profile, operation)
        .unwrap_or_else(|error| panic!("probe root: {error}"))
    else {
        panic!("height one must be an upper part");
    };
    let child = children
        .first_mut()
        .unwrap_or_else(|| panic!("upper part has no rows"));
    let child_bytes = parts
        .get(&child.id)
        .unwrap_or_else(|| panic!("probe child missing"));
    let FolderPart::Leaf(mut entries) = FolderPart::decode(child_bytes, profile, operation)
        .unwrap_or_else(|error| panic!("probe child: {error}"))
    else {
        panic!("child of height one must be a leaf");
    };
    let first = entries
        .first_mut()
        .unwrap_or_else(|| panic!("leaf has no entries"));
    let mut name = first.name.as_bytes().to_vec();
    name.push(b'x');
    first.name = Name::new(name).unwrap_or_else(|error| panic!("changed probe name: {error}"));
    let child_bytes = FolderPart::Leaf(entries)
        .encode(profile)
        .unwrap_or_else(|error| panic!("re-encoded child: {error}"));
    let child_id = GrainId::of(&child_bytes);
    child.id = child_id;
    let root_bytes = FolderPart::Upper {
        height,
        rows: children,
    }
    .encode(profile)
    .unwrap_or_else(|error| panic!("re-encoded root: {error}"));
    let id = GrainId::of(&root_bytes);
    parts.insert(child_id, child_bytes);
    parts.insert(id, root_bytes);
    let forged = FolderContent::List(FolderRoot { id, ..root });
    parent.kind = FolderEntryKind::Folder(forged);
    let tree = build_folder_parts(profile, [parent], parts);
    let fetch = |id, _| Ok::<_, Infallible>(parts.get(&id).map(Vec::as_slice));
    let result = validate_folder(forged, profile, operation, fetch);
    assert!(matches!(result, Err(ListValidationError::SeparatorMismatch { id }) if id == child_id));
    let result = validate_tree(tree, profile, operation, fetch, |_| {
        panic!("folder probe has no pieces")
    });
    assert!(matches!(result, Err(ListValidationError::SeparatorMismatch { id }) if id == child_id));
}

/// Asserts that a bad child total fails even when the parent has a fresh ID.
fn check_rehashed_edge<'a>(
    root: FileRoot,
    fetch: impl Fn(GrainId, usize) -> Result<Option<&'a [u8]>, Infallible>,
    piece_length: impl FnMut(GrainId) -> Result<u64, Infallible>,
) {
    // All prepared content fits one leaf and at most 1,024 logical bytes.
    let mut wrong = FileChild {
        id: root.id,
        totals: root.totals,
    };
    wrong.totals.byte_count = root.totals.byte_count.saturating_add(1);
    let upper = FilePart::Upper {
        height: 1,
        rows: vec![
            wrong,
            FileChild {
                id: root.id,
                totals: root.totals,
            },
        ],
    };
    let bytes = upper
        .encode()
        .unwrap_or_else(|error| panic!("locally valid parent: {error}"));
    let id = GrainId::of(&bytes);
    let forged = FileContent::List(FileRoot {
        id,
        height: 1,
        totals: FileTotals {
            byte_count: root.totals.byte_count.saturating_mul(2).saturating_add(1),
            piece_count: root.totals.piece_count.saturating_mul(2),
        },
    });
    let result = validate_file(
        forged,
        |requested, cap| {
            if requested == id {
                Ok(Some(bytes.as_slice()))
            } else {
                fetch(requested, cap)
            }
        },
        piece_length,
    );
    assert!(
        matches!(result, Err(ListValidationError::Read(ListReadError::TotalsMismatch { id })) if id == root.id)
    );
}

#[cfg(test)]
mod tests;
