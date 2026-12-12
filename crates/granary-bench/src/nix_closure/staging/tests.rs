// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::symlink;

use super::super::path_info::{Entry, NarHash, ObjectInfo};
use super::super::plan::plan;
use super::*;

fn scratch(name: &str) -> PathBuf {
    // Process-unique: two `cargo nextest` runs in two worktrees would
    // otherwise delete each other's fixtures.
    let dir = std::env::temp_dir().join(format!(
        "granary-bench-nix-staging-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn obj(i: usize, name: &str) -> StoreBasename {
    StoreBasename::parse(&format!("{i:032}-{name}")).expect("basename")
}

/// A synthetic plan of `names` with no references, every one a root.
fn plan_of(names: &[&StoreBasename]) -> ClosurePlan {
    let entries = names
        .iter()
        .map(|n| {
            Entry::Valid(ObjectInfo {
                name: (*n).clone(),
                nar_hash: NarHash::parse(&format!("sha256-{}=", "A".repeat(43))).expect("hash"),
                nar_size: 1,
                references: Vec::new(),
            })
        })
        .collect();
    let roots: Vec<StoreBasename> = names.iter().map(|n| (*n).clone()).collect();
    plan(&roots, entries).expect("plan")
}

#[track_caller]
fn refused(root: &Path, p: &ClosurePlan) -> Vec<StagingProblem> {
    check(root, p).expect_err("must be refused").problems
}

#[test]
fn directory_file_and_symlink_objects_are_distinguished() {
    let root = scratch("kinds");
    let dir = obj(1, "pkg");
    let file = obj(2, "script.sh");
    let link = obj(3, "alias");
    let empty = obj(4, "empty");
    fs::create_dir_all(root.join(dir.as_str()).join("bin")).expect("mkdir");
    fs::write(root.join(dir.as_str()).join("bin/tool"), b"#!/bin/sh\n").expect("write");
    symlink("tool", root.join(dir.as_str()).join("bin/t")).expect("symlink");
    fs::write(root.join(file.as_str()), b"echo hi\n").expect("write");
    fs::set_permissions(root.join(file.as_str()), fs::Permissions::from_mode(0o555))
        .expect("chmod");
    symlink(dir.store_path(), root.join(link.as_str())).expect("symlink");
    fs::create_dir(root.join(empty.as_str())).expect("mkdir");

    let staged = check(&root, &plan_of(&[&dir, &file, &link, &empty])).expect("representable");
    let kind = |n: &StoreBasename| {
        staged
            .iter()
            .find(|s| &s.name == n)
            .map(|s| s.kind.clone())
            .expect("staged")
    };
    assert_eq!(
        kind(&dir),
        ObjectKind::Directory {
            files: 1,
            bytes: 10
        }
    );
    assert_eq!(kind(&file), ObjectKind::File { exec: true, len: 8 });
    assert_eq!(
        kind(&link),
        ObjectKind::Symlink {
            target: SymlinkTarget::new(dir.store_path().into_bytes()).expect("target")
        }
    );
    assert_eq!(kind(&empty), ObjectKind::Directory { files: 0, bytes: 0 });
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reserved_gran_prefix_names_the_object_and_relative_path_and_keeps_bytes() {
    let root = scratch("gran");
    let pkg = obj(1, "pkg");
    let nested = root.join(pkg.as_str()).join("share/doc");
    fs::create_dir_all(&nested).expect("mkdir");
    fs::write(nested.join(".granite.txt"), b"kept").expect("write");

    let problems = refused(&root, &plan_of(&[&pkg]));
    assert_eq!(
        problems,
        [StagingProblem::Unrepresentable {
            object: pkg.clone(),
            relative: PathBuf::from("share/doc/.granite.txt"),
            why: "bad name: name starts with reserved prefix '.gran'".to_owned(),
        }]
    );
    // Refused, not renamed or removed.
    assert_eq!(
        fs::read(nested.join(".granite.txt")).expect("read"),
        b"kept"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn nested_reserved_names_keep_distinct_non_utf8_bytes_in_diagnostics() {
    use granary_core::manifest::Name;

    let pkg = obj(1, "pkg");
    let root = Path::new(pkg.as_str());
    // Feed the walker refusals directly on filesystems that reject these bytes.
    for (raw, escaped) in [(b".gran\xfe", r".gran\xFE"), (b".gran\xff", r".gran\xFF")] {
        let error = CorpusError::BadName {
            path: root.join("share").join(OsStr::from_bytes(raw)),
            source: Name::new(raw.to_vec()).expect_err("reserved name"),
        };
        let diagnostic = inside(&pkg, root, &error).to_string();
        assert!(
            diagnostic.contains(&format!(r#""share/{escaped}""#)),
            "{diagnostic}"
        );
    }
}

#[test]
fn special_files_inside_and_at_the_top_are_refused() {
    use std::os::unix::fs::DirBuilderExt;

    // The nested socket also needs room for a full Nix store basename.
    // The default macOS temporary path can exceed sockaddr_un's limit.
    let root = Path::new("/tmp").join(format!("granary-nix-sock-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .expect("short socket scratch directory");
    let pkg = obj(1, "pkg");
    let top = obj(2, "sock");
    fs::create_dir_all(root.join(pkg.as_str()).join("run")).expect("mkdir");
    let _inner = std::os::unix::net::UnixListener::bind(root.join(pkg.as_str()).join("run/s"))
        .expect("bind");
    let _outer = std::os::unix::net::UnixListener::bind(root.join(top.as_str())).expect("bind");

    let problems = refused(&root, &plan_of(&[&pkg, &top]));
    assert_eq!(
        problems,
        [
            StagingProblem::Unrepresentable {
                object: pkg,
                relative: PathBuf::from("run/s"),
                why: "unsupported file type (not a file, directory or symlink)".to_owned(),
            },
            StagingProblem::Unrepresentable {
                object: top,
                relative: PathBuf::new(),
                why: "not a directory, regular file or symlink".to_owned(),
            },
        ]
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn missing_and_extra_entries_are_refused() {
    let root = scratch("set");
    let a = obj(1, "a");
    let b = obj(2, "b");
    fs::write(root.join(a.as_str()), b"x").expect("write");
    fs::write(root.join("stray"), b"x").expect("write");

    let problems = refused(&root, &plan_of(&[&a, &b]));
    assert_eq!(
        problems,
        [
            StagingProblem::Missing(b),
            StagingProblem::Extra("stray".into()),
        ]
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn distinct_non_utf8_extras_are_counted_and_escaped_in_byte_order() {
    let root = scratch("invalid-names");
    let a = obj(1, "a");
    fs::write(root.join(a.as_str()), b"x").expect("write");
    // Some filesystems reject these names before read_dir can return them.
    let entries = [
        OsStr::new(a.as_str()),
        OsStr::from_bytes(b"\xff"),
        OsStr::from_bytes(b"\xfe"),
    ];
    let err = check_entries(
        &root,
        &plan_of(&[&a]),
        entries.map(|name| Ok(name.to_owned())),
    )
    .expect_err("strays");
    assert_eq!(err.total, 2);
    assert_eq!(
        err.to_string(),
        r#"staging refused: 2 problem(s); "\xFE": staged but not in the plan; "\xFF": staged but not in the plan"#
    );
    fs::remove_dir_all(&root).expect("cleanup");
}

#[test]
fn diagnostics_are_bounded_and_counted() {
    let root = scratch("bounded");
    let a = obj(1, "a");
    fs::write(root.join(a.as_str()), b"x").expect("write");
    for i in 0..30 {
        fs::write(root.join(format!("stray-{i:02}")), b"x").expect("write");
    }
    let err = check(&root, &plan_of(&[&a])).expect_err("strays");
    assert_eq!(err.total, 30);
    assert_eq!(err.problems.len(), MAX_DIAGNOSTICS);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn an_absent_staging_root_is_refused() {
    let root = scratch("absent").join("nope");
    let a = obj(1, "a");
    let problems = refused(&root, &plan_of(&[&a]));
    assert_eq!(problems.len(), 2);
    assert!(matches!(
        problems.last(),
        Some(StagingProblem::Unreadable(_))
    ));
}
