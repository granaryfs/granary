// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The two journal limits on parent folders, for a whole tree.

use super::incremental::dir;
use super::*;
use granary_core::overlay_journal::{PATH_BYTES_MAX, PATH_DEPTH_MAX};

/// Whether a mount starts on `entries` and whether a commit may publish them.
fn answers(entries: &[OverlayEntry]) -> [Result<(), String>; 2] {
    [
        Namespace::base(entries).map(|_| ()),
        crate::overlay_store::validate_tree_paths(entries, |_, _| ()),
    ]
    .map(|answer| answer.map_err(|error| error.to_string()))
}

/// Folders with these names, each in the one before, and in the last of them a
/// folder or an empty file `last`.
fn nested(names: &[String], file: bool) -> Vec<OverlayEntry> {
    let mut path = String::new();
    let mut entries = Vec::new();
    for name in names.iter().map(String::as_str).chain(["last"]) {
        path = if path.is_empty() {
            name.into()
        } else {
            format!("{path}/{name}")
        };
        entries.push(dir(&path));
    }
    if file {
        entries.last_mut().unwrap().kind = OverlayKind::File {
            content: Some(GrainId::of(b"")),
        };
    }
    entries
}

/// Both checks refuse with the count found and the limit.
fn refused(count: usize, counted: &str, limit: usize) -> [Result<(), String>; 2] {
    let text = format!("overlay refused: path bounds: {count} {counted}, limit {limit}");
    [Err(text.clone()), Err(text)]
}

/// An entry may have 128 parent folders, whether it is a file or a folder.
#[test]
fn a_tree_may_have_entries_in_the_deepest_folder_the_journal_can_name() {
    for file in [false, true] {
        let tree = |parents: usize| nested(&vec!["d".to_owned(); parents], file);
        assert_eq!(answers(&tree(PATH_DEPTH_MAX)), [Ok(()), Ok(())]);
        assert_eq!(
            answers(&tree(PATH_DEPTH_MAX + 1)),
            refused(PATH_DEPTH_MAX + 1, "parent folders", PATH_DEPTH_MAX)
        );
    }
}

/// The names of the parent folders are counted without separators and without
/// the entry's own name.
#[test]
fn a_tree_may_use_every_byte_the_journal_has_for_parent_names() {
    let mut names = vec!["n".repeat(255); PATH_BYTES_MAX / 255];
    names.push("n".repeat(PATH_BYTES_MAX % 255));
    assert_eq!(answers(&nested(&names, true)), [Ok(()), Ok(())]);
    names.last_mut().unwrap().push('n');
    assert_eq!(
        answers(&nested(&names, true)),
        refused(
            PATH_BYTES_MAX + 1,
            "bytes of parent folder names",
            PATH_BYTES_MAX
        )
    );
}

/// Only the first offending path reaches the callback, and success is silent.
#[test]
fn validation_warns_once_for_the_first_path_past_a_journal_limit() {
    let mut entries = nested(&vec!["d".to_owned(); PATH_DEPTH_MAX + 1], false);
    let first = entries.last().unwrap().path.clone();
    entries.push(
        nested(&vec!["e".to_owned(); PATH_DEPTH_MAX + 1], true)
            .pop()
            .unwrap(),
    );
    let mut warned = Vec::new();
    let limit = JournalPathLimit::ParentFolders(PATH_DEPTH_MAX + 1);
    assert!(
        crate::overlay_store::validate_tree_paths(&entries[..=PATH_DEPTH_MAX], |path, limit| {
            warned.push((path.to_vec(), limit));
        })
        .is_ok()
    );
    assert!(warned.is_empty());
    assert!(matches!(
        crate::overlay_store::validate_tree_paths(&entries, |path, limit| {
            warned.push((path.to_vec(), limit));
        }),
        Err(OverlayError::PathLimit(found)) if found == limit
    ));
    assert_eq!(warned, [(first, limit)]);
}
