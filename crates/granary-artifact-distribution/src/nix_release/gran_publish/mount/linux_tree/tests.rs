// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::fs;
use std::io::Read as _;

use super::*;
use crate::nix_release::tests::Scratch;

fn local_tree(mountpoint: PathBuf) -> LinuxTree {
    let fd = open(&mountpoint, OPEN_FLAGS | OFlag::O_DIRECTORY, Mode::empty()).unwrap();
    let device = fstat(&fd).unwrap().st_dev;
    LinuxTree {
        mountpoint,
        mount: Mount {
            id: mount_id(&fd).unwrap(),
            device: format!("{}:{}", major(device), minor(device)),
        },
    }
}

fn entry_names(tree: &LinuxTree, directory: &Directory) -> Vec<OsString> {
    let mut names = Vec::new();
    tree.children(directory, |name| {
        names.push(name.to_owned());
        Ok(())
    })
    .unwrap();
    names
}

#[test]
fn opened_root_must_match_the_observed_mount_id() {
    let scratch = Scratch::new();
    let mut tree = local_tree(scratch.0.clone());
    tree.mount.id += 1;
    let error = tree.open_root().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("differs from the verified GranaryFS mount")
    );
}

#[test]
fn refuses_a_regular_file_with_multiple_links() {
    let scratch = Scratch::new();
    let file = scratch.0.join("file");
    fs::write(&file, b"data").unwrap();
    let tree = local_tree(scratch.0.clone());
    let root = tree.open_root().unwrap();
    assert!(matches!(
        tree.open_child(&root, OsStr::new("file")).unwrap(),
        MountedEntry::File(_, 4)
    ));
    fs::hard_link(&file, scratch.0.join("other")).unwrap();
    let error = tree.open_child(&root, OsStr::new("file")).unwrap_err();
    assert_eq!(error.to_string(), "linked or special entry");
}

#[test]
fn every_listing_starts_at_the_first_entry_and_keeps_raw_names() {
    let scratch = Scratch::new();
    let name = OsStr::from_bytes(b"entry-\xff");
    fs::write(scratch.0.join(name), b"data").unwrap();
    let tree = local_tree(scratch.0.clone());
    let root = tree.open_root().unwrap();
    for listing in ["first", "second"] {
        assert_eq!(entry_names(&tree, &root), [name], "{listing} listing");
    }
}

#[test]
fn replacing_an_ancestor_cannot_hide_an_extra_entry_from_the_opened_root() {
    let scratch = Scratch::new();
    let ancestor = scratch.0.join("ancestor");
    let mountpoint = ancestor.join("mount");
    fs::create_dir_all(mountpoint.join("nar")).unwrap();
    fs::write(mountpoint.join("nar/extra"), b"original").unwrap();
    let tree = local_tree(mountpoint.clone());
    let root = tree.open_root().unwrap();

    fs::rename(&ancestor, scratch.0.join("renamed")).unwrap();
    fs::create_dir_all(mountpoint.join("nar")).unwrap();
    assert!(!mountpoint.join("nar/extra").exists());

    let MountedEntry::Directory(nar) = tree.open_child(&root, OsStr::new("nar")).unwrap() else {
        panic!("nar must still be a directory");
    };
    assert_eq!(entry_names(&tree, &nar), [OsStr::new("extra")]);
    let MountedEntry::File(mut extra, _) = tree.open_child(&nar, OsStr::new("extra")).unwrap()
    else {
        panic!("extra must still be a file");
    };
    let mut data = Vec::new();
    extra.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"original");
}
