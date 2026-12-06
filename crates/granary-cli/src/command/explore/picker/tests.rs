// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::os::unix::{ffi::OsStringExt as _, fs::symlink};

use super::*;
use crate::tests::ScratchDir;

fn list_path(path: &Path) -> io::Result<Listing> {
    list(Arc::new(open_root(path)?))
}

fn reply(picker: &mut Picker) -> Result<Reply, String> {
    picker
        .pending
        .take()
        .unwrap()
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap()
}

const SIZE: Size = Size {
    cols: 104,
    rows: 20,
};

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "plants raw names, a link and a regular file only inside the picker test fixture"
)]
fn names_keep_native_bytes_but_use_safe_display_labels() {
    let root = ScratchDir::new();
    let (bytes, label) = if cfg!(target_os = "linux") {
        (b".raw\x1b\xff".as_slice(), r".raw\x1B\xFF")
    } else {
        (b".raw\x1b".as_slice(), r".raw\x1B")
    };
    let name = OsString::from_vec(bytes.to_vec());
    fs::create_dir(root.0.join(&name)).unwrap();
    symlink(root.0.join(&name), root.0.join("link")).unwrap();
    fs::write(root.0.join("file"), b"x").unwrap();

    let listing = list_path(&root.0).unwrap();
    let raw = listing
        .entries
        .iter()
        .find(|entry| entry.name == name)
        .unwrap();
    assert!(matches!(
        raw.metadata,
        Ok(VerifyChildMetadata::Directory { .. })
    ));
    let mut picker = Picker {
        listing: Some(listing),
        ..Picker::default()
    };
    let frame = picker.frame(SIZE, Appearance::Plain);
    assert!(frame.contains(label));
    assert!(frame.contains("link") && frame.contains("Symlink"));
    assert!(frame.contains("file") && frame.contains("File"));
    let mut links = picker.listing.as_ref().unwrap().entries.iter();
    let current = picker.listing.as_ref().unwrap().current_index();
    picker.selection = links.position(|entry| entry.name == "link").unwrap() + current + 1;
    assert!(!picker.key(&Key::Enter, SIZE, Appearance::Plain));
    assert_eq!(
        reply(&mut picker).err().unwrap(),
        "Choose a directory. Links are shown for reference."
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates disposable entries inside the picker test fixture"
)]
fn listing_is_bounded_and_reports_the_cap() {
    let root = ScratchDir::new();
    for index in 0..=ENTRY_LIMIT {
        fs::write(root.0.join(format!("entry-{index}")), b"").unwrap();
    }

    let listing = list_path(&root.0).unwrap();
    assert_eq!(listing.entries.len(), ENTRY_LIMIT);
    assert!(listing.capped);
    let picker = Picker {
        listing: Some(listing),
        ..Picker::default()
    };
    assert!(
        picker
            .frame(SIZE, Appearance::Plain)
            .contains("Listing capped")
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "replaces a listed directory and plants conflicting markers in the picker's scratch fixture"
)]
fn row_and_typed_child_routes_refuse_a_stale_identity_before_classifying() {
    let root = ScratchDir::new();
    let selected = root.0.join("selected");
    fs::create_dir(&selected).unwrap();
    let listing = list_path(&root.0).unwrap();
    let selection = listing.current_index() + 1;
    let mut picker = Picker {
        listing: Some(listing),
        selection,
        ..Picker::default()
    };
    fs::rename(&selected, root.0.join("original")).unwrap();
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("granary-store"), "granary-store-version 1\n").unwrap();
    fs::write(selected.join("granary-cache"), "granary-cache-version 1\n").unwrap();

    let refusal = "This entry changed. Refresh and select it again.";
    for key in [Key::Enter, Key::Right] {
        assert!(!picker.key(&key, SIZE, Appearance::Plain));
        assert_eq!(reply(&mut picker).err().unwrap(), refusal);
    }
    for path in [PathBuf::from("./selected/."), root.0.join("./selected//.")] {
        assert!(!picker.key(&Key::Character('E'), SIZE, Appearance::Plain));
        picker.editor.as_mut().unwrap().text = path.into_os_string().into_string().unwrap();
        assert!(!picker.key(&Key::Enter, SIZE, Appearance::Plain));
        assert_eq!(reply(&mut picker).err().unwrap(), refusal);
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "moves and replaces the browsed folder inside the picker path fixture"
)]
fn relative_typed_paths_refuse_a_stale_folder_label_but_absolute_paths_open() {
    let scratch = ScratchDir::new();
    let folder = scratch.0.join("folder");
    let moved = scratch.0.join("moved");
    let relative = Path::new("nested/target");
    fs::create_dir_all(folder.join(relative)).unwrap();
    let mut picker = Picker {
        listing: Some(list_path(&folder).unwrap()),
        ..Picker::default()
    };
    fs::rename(&folder, &moved).unwrap();

    let refusal = "This folder's path changed. Type a full path.";
    picker.entered_path(relative.to_owned());
    assert_eq!(reply(&mut picker).err().as_deref(), Some(refusal));
    fs::create_dir_all(folder.join(relative)).unwrap();
    picker.entered_path(relative.to_owned());
    assert_eq!(reply(&mut picker).err().as_deref(), Some(refusal));

    let absolute = moved.join(relative);
    picker.entered_path(absolute.clone());
    let Reply::Listed(listing, _) = reply(&mut picker).unwrap() else {
        panic!("the absolute path must open independently of the stale label");
    };
    assert_eq!(listing.root.path(), absolute);
}

#[test]
fn typed_folder_label_chooses_the_current_folder_like_dot() {
    let scratch = ScratchDir::new();
    let listing = list_path(&scratch.0).unwrap();
    let mut picker = Picker {
        selection: listing.current_index(),
        listing: Some(listing),
        ..Picker::default()
    };
    let refusal = "Choose a Granary store or cache folder.";
    picker.choose(false);
    assert_eq!(reply(&mut picker).err().as_deref(), Some(refusal));
    for path in [PathBuf::from("."), scratch.0.clone(), scratch.0.join(".")] {
        picker.entered_path(path);
        assert_eq!(reply(&mut picker).err().as_deref(), Some(refusal));
    }
}

#[test]
fn leaving_a_pending_read_discards_a_late_confirmation() {
    let root = ScratchDir::new();
    let held = open_root(&root.0).unwrap();
    let (sender, pending) = mpsc::channel();
    let mut picker = Picker {
        pending: Some(pending),
        ..Picker::default()
    };
    assert!(!picker.needs_initial_listing());
    assert!(picker.key(&Key::Escape, SIZE, Appearance::Plain));
    sender
        .send(Ok(Reply::Selected(Candidate::new(
            root.0.clone(),
            VerifyRootKind::Store,
            Arc::new(held),
        ))))
        .unwrap_or_else(|_| panic!("picker dropped the active worker"));
    assert!(matches!(picker.poll(), Update::Changed));
    assert!(picker.needs_initial_listing());
}

#[test]
fn initial_listing_is_needed_after_a_confirmation_without_a_listing() {
    let scratch = ScratchDir::new();
    let (sender, pending) = mpsc::channel();
    let mut picker = Picker {
        pending: Some(pending),
        ..Picker::default()
    };
    sender
        .send(Ok(Reply::Selected(Candidate::new(
            scratch.0.clone(),
            VerifyRootKind::Store,
            Arc::new(open_root(&scratch.0).unwrap()),
        ))))
        .unwrap_or_else(|_| panic!("picker dropped the active worker"));
    assert!(!picker.needs_initial_listing());
    assert!(matches!(picker.poll(), Update::Selected(_)));
    assert!(picker.needs_initial_listing());

    picker.notice = Some("The folder read ended early.".into());
    assert!(!picker.needs_initial_listing());
    picker.notice = None;
    picker.listing = Some(list_path(&scratch.0).unwrap());
    assert!(!picker.needs_initial_listing());
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates a file inside the picker layout fixture"
)]
fn roomy_picker_uses_the_demo_layout_without_pin_to_bottom() {
    let root = ScratchDir::new();
    fs::write(root.0.join("sample.txt"), b"abc").unwrap();
    let listing = list_path(&root.0).unwrap();
    let selection = listing.current_index() + 1;
    let mut picker = Picker {
        listing: Some(listing),
        selection,
        ..Picker::default()
    };
    let size = Size {
        cols: 120,
        rows: 60,
    };
    let frame = picker.frame(
        size,
        Appearance::Color(Some(super::super::BadgeColors::RGB)),
    );
    assert!(frame.contains(super::super::BADGE[0].0));
    for text in [
        "Name",
        "Kind",
        "Size",
        "Details",
        "sample.txt",
        "3 B",
        "I Hide details",
    ] {
        assert!(frame.contains(text), "missing {text:?}");
    }
    assert!(
        !frame.contains("\x1b[60;1H"),
        "footer should follow the content"
    );

    let compact = Size { cols: 40, rows: 12 };
    let frame = picker.frame(compact, Appearance::Plain);
    assert!(frame.contains("I Details"));
    assert!(!frame.contains("Size"));
    picker.key(&Key::Character('I'), compact, Appearance::Plain);
    let frame = picker.frame(compact, Appearance::Plain);
    assert!(frame.contains("Details"));
    assert!(frame.contains("Esc Back"));
    assert!(!frame.contains("Use this folder"));
    let frame = picker.frame(size, Appearance::Plain);
    assert!(frame.contains("I Hide details"));
    assert!(frame.contains("sample.txt"));
    assert_eq!(picker.selection, selection);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "creates a long directory path inside the picker layout fixture"
)]
fn a_clipped_wide_details_pane_can_open_in_full() {
    let root = ScratchDir::new();
    let deep = root.0.join("folder/".repeat(32));
    fs::create_dir_all(&deep).unwrap();
    let mut picker = Picker {
        listing: Some(list_path(&deep).unwrap()),
        ..Picker::default()
    };
    let size = Size {
        cols: 104,
        rows: 15,
    };
    let appearance = Appearance::Color(Some(super::super::BadgeColors::ANSI));
    assert!(picker.frame(size, appearance).contains("D Full details"));
    assert!(!picker.key(&Key::Character('d'), size, appearance));
    let details = picker.frame(size, appearance);
    assert!(details.contains("Kind  Folder"));
    assert!(!details.contains("Use this folder"));
    let compact = Size { cols: 40, rows: 12 };
    assert!(
        !picker
            .frame(compact, Appearance::Plain)
            .contains("Use this folder")
    );
    assert!(!picker.key(&Key::Escape, size, appearance));
    assert!(picker.frame(size, appearance).contains("Use this folder"));
}

#[test]
fn escape_at_the_resize_cue_dismisses_details_before_leaving_the_picker() {
    let root = ScratchDir::new();
    let mut picker = Picker {
        listing: Some(list_path(&root.0).unwrap()),
        ..Picker::default()
    };
    let compact = Size { cols: 40, rows: 12 };
    let tiny = Size { cols: 17, rows: 5 };
    assert!(!picker.key(&Key::Character('I'), compact, Appearance::Plain));
    assert!(picker.frame(tiny, Appearance::Plain).contains("Esc Back"));
    assert!(!picker.key(&Key::Escape, tiny, Appearance::Plain));
    assert!(
        picker
            .frame(compact, Appearance::Plain)
            .contains("Use this folder")
    );
}

#[test]
fn filesystem_root_omits_parent_and_left_keeps_the_selection() {
    let mut picker = Picker {
        listing: Some(Listing {
            root: Arc::new(open_root(Path::new("/")).unwrap()),
            entries: Vec::new(),
            capped: false,
        }),
        ..Picker::default()
    };
    let frame = picker.frame(SIZE, Appearance::Plain);
    assert!(frame.contains("> .  Use this folder"));
    assert!(!frame.contains("..  Parent folder"));
    assert!(!frame.contains("Left Parent"));
    assert!(!picker.key(&Key::Left, SIZE, Appearance::Plain));
    assert!(picker.pending.is_none());
    assert_eq!(picker.selection, 0);
    assert!(
        picker
            .frame(SIZE, Appearance::Plain)
            .contains("At filesystem root.")
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "moves a browsed directory between parents inside the picker path fixture"
)]
fn bare_dotdot_opens_the_held_directorys_actual_parent() {
    let root = ScratchDir::new();
    let old = root.0.join("old");
    let child = old.join("child");
    let new = root.0.join("new");
    fs::create_dir_all(&child).unwrap();
    fs::create_dir(&new).unwrap();
    let mut picker = Picker {
        listing: Some(list_path(&child).unwrap()),
        ..Picker::default()
    };

    picker.entered_path("..".into());
    let Reply::Listed(parent, Some(Highlight::Entry(name))) = reply(&mut picker).unwrap() else {
        panic!("ascend must list the parent and highlight the child");
    };
    assert_eq!(name, "child");
    assert_eq!(parent.root.path(), old);

    fs::rename(&child, new.join("child")).unwrap();
    fs::create_dir(&child).unwrap();
    picker.entered_path("..".into());
    let Reply::Listed(parent, _) = reply(&mut picker).unwrap() else {
        panic!("ascend must list the moved directory's parent");
    };
    assert_eq!(parent.root.path(), child.join(".."));
    assert_eq!(
        parent.root.identity().unwrap(),
        open_root(&new).unwrap().identity().unwrap()
    );
    assert!(parent.entries.iter().any(|entry| entry.name == "child"));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "sets up an ancestor alias inside the picker path fixture"
)]
fn explicit_paths_keep_ancestor_aliases_and_resolve_trailing_dotdot_once() {
    let root = ScratchDir::new();
    let actual = root.0.join("actual");
    fs::create_dir_all(actual.join("child")).unwrap();
    let alias = root.0.join("alias");
    symlink(&actual, &alias).unwrap();

    assert!(list_path(&alias).is_err());
    let listing = list_path(&alias.join("child")).unwrap();
    assert_eq!(listing.root.path(), alias.join("child"));
    let parent = listing.root.open_parent().unwrap();
    assert_eq!(parent.path(), alias.join("child/.."));
    assert_eq!(
        parent.identity().unwrap(),
        open_root(&actual).unwrap().identity().unwrap()
    );

    let mut picker = Picker {
        listing: Some(listing),
        ..Picker::default()
    };
    picker.entered_path("../child/..".into());
    let Reply::Listed(listing, _) = reply(&mut picker).unwrap() else {
        panic!("the typed path names the actual folder");
    };
    assert_eq!(listing.root.identity().unwrap(), parent.identity().unwrap());
    assert_eq!(
        listing.root.path().file_name(),
        Some(std::ffi::OsStr::new("actual"))
    );
}

#[test]
fn refusal_bytes_are_escaped_and_the_notice_wraps() {
    let root = ScratchDir::new();
    let picker = Picker {
        listing: Some(list_path(&root.0).unwrap()),
        notice: Some("cannot read \x1b\n0123456789ABCDEFGHIJKLMNO".into()),
        ..Picker::default()
    };
    let frame = picker.frame(Size { cols: 24, rows: 12 }, Appearance::Plain);
    assert!(frame.contains(r"cannot read \x1B\x0A"));
    assert!(frame.contains("ABCDEFGHIJKLMNO"));
    assert!(frame.contains("Use this folder"));
}
