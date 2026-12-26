// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The times a writable mount's backend answers for local changes, and what
//! a landing and an adopted head do to them.

use super::*;
use granary_core::sheaf::Timestamp;
use granary_fuse::{MountBackend as _, OverlayMutation as M};

/// `secs` as a backend answers a time.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a backend answers no time for what never changed"
)]
const fn at(secs: i64) -> Option<Timestamp> {
    Some(Timestamp { secs, nanos: 0 })
}

/// Set the fixture's clock to `secs`.
fn set_clock(state: &Mutex<AuthorityState>, secs: i64) {
    // The clock reads one second past the tick, in milliseconds.
    state.lock().unwrap().tick = u64::try_from((secs - 1) * 1000).unwrap();
}

/// The path of `path`, the root's when empty.
fn located(path: &[u8]) -> Vec<granary_core::manifest::Name> {
    if path.is_empty() {
        vec![]
    } else {
        path_names(path)
    }
}

fn shown(mount: &mut Mount, path: &[u8]) -> Option<Timestamp> {
    mount.overlay_path(&located(path)).unwrap().node.modified
}

fn write(mount: &mut Mount, object: u64, bytes: &[u8]) {
    mount.prepare_object(object).unwrap();
    mount
        .overlay_mutate(M::BoundWrite {
            object,
            offset: 0,
            bytes,
            append: false,
        })
        .unwrap();
}

/// Open `path`, overwrite its start with `bytes`, and close it.
fn edit(mount: &mut Mount, path: &[u8], bytes: &[u8]) {
    let object = mount.overlay_open(&path_names(path)).unwrap().unwrap();
    write(mount, object, bytes);
    mount.overlay_close(object).unwrap();
}

impl HookedMount {
    fn at(&self, secs: i64) -> std::sync::MutexGuard<'_, Mount> {
        set_clock(&self.state, secs);
        self.mount()
    }
    fn land(&self, entropy: u8) {
        let lane = self.construct(entropy).unwrap();
        let result = self.drive(&lane, entropy + 10);
        assert!(landed(&result), "premise: {}", refusal(&result));
    }
    /// Publish a head over the served `f.txt` that rewrites `sub/g.txt` at
    /// the same size, signed at [`stamp`], and adopt it.
    fn adopt_a_rewrite(&self) {
        let file = self.read_path(b"f.txt").unwrap();
        let head = publish_source(&self.tree, &self.runtime, |source| {
            write_operation_source(source, &file);
            std::fs::write(source.join("sub/g.txt"), rewritten()).unwrap();
        });
        let result = self.runtime.block_on(self.engine.adopt_head(head));
        assert!(
            matches!(result, Ok(Adopted::Installed)),
            "premise: {result:?}"
        );
    }
    /// The time the last installed view gave to what it changed.
    fn installed_time(&self) -> Option<Timestamp> {
        self.changes().last().unwrap().time
    }
}

/// A mount that never attaches a sync engine shows each change's time through
/// every answer that carries a file's metadata. Its files start at the clock,
/// as the version it serves was signed later than the clock says.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "each answer builds on the changes made before it"
)]
fn every_answer_shows_the_time_of_the_last_change() {
    let (tree, paths) = (mounted_operation_tree(), Paths::new());
    let (ready, state, _) = attempt(&input(&tree, &paths), &tree, "valid", &Events::default());
    let attachment = ready.unwrap().attach();
    assert_eq!(
        (
            Some(attachment.snapshot.timestamp()),
            Some(attachment.snapshot.shown_time())
        ),
        (Some(stamp()), at(1)),
        "(signed time, the time the files start with)"
    );
    let mut mount = attachment.backend;
    let mount = &mut mount;
    let f = path_names(b"f.txt");
    assert_eq!(shown(mount, b"f.txt"), None);

    set_clock(&state, 10);
    let object = mount.overlay_open(&f).unwrap().unwrap();
    write(mount, object, b"one");
    let first = shown(mount, b"f.txt");
    set_clock(&state, 11);
    write(mount, object, b"two");
    assert_eq!(
        (
            first,
            shown(mount, b"f.txt"),
            mount.overlay_object(object).unwrap().modified,
        ),
        (at(10), at(11), at(11)),
        "(first write, an equal-length write by path, by object)"
    );

    set_clock(&state, 12);
    let size = u64::try_from(FILE_CONTENT.len()).unwrap();
    let truncated = mount.overlay_setattr(&f, Some(size), None).unwrap();
    set_clock(&state, 13);
    let exec = mount.overlay_setattr(&f, None, Some(true)).unwrap();
    assert_eq!(
        (truncated.node.modified, exec.node.exec, exec.node.modified),
        (at(12), true, at(12)),
        "(truncate to the same size, exec bit, its time)"
    );

    set_clock(&state, 14);
    let made = path_names(b"sub/made");
    mount
        .overlay_mutate(M::Create {
            path: &made,
            kind: granary_vfs::NodeKind::Dir,
            exec: false,
        })
        .unwrap();
    set_clock(&state, 15);
    let new = path_names(b"new.txt");
    mount
        .overlay_mutate(M::Create {
            path: &new,
            kind: granary_vfs::NodeKind::File,
            exec: false,
        })
        .unwrap();
    let listed: BTreeMap<_, _> = mount
        .overlay_nodes()
        .unwrap()
        .into_iter()
        .map(|node| (names(&node.path), node.modified))
        .collect();
    let expected = [
        ("", at(15)),
        ("empty", None),
        ("f.txt", at(12)),
        ("new.txt", at(15)),
        ("original-link", None),
        ("sub", at(14)),
        ("sub/g.txt", None),
        ("sub/made", at(14)),
    ]
    .map(|(path, time)| (path.to_owned(), time));
    assert_eq!(listed, BTreeMap::from(expected));
    for (path, time) in listed {
        assert_eq!(shown(mount, path.as_bytes()), time, "{path:?} by path");
    }
    let directory = mount.overlay_directory(&path_names(b"sub"), None).unwrap();
    let children = mount.overlay_children(&directory.cursor).unwrap().entries;
    assert_eq!(
        (
            directory.directory.node.modified,
            directory.parent.node.modified,
            children
                .iter()
                .map(|child| child.node.modified)
                .collect::<Vec<_>>(),
        ),
        (at(14), at(15), vec![None, at(14)]),
        "(a directory listing's own time, its parent's, its children's)"
    );

    set_clock(&state, 16);
    mount.prepare_detach(&f).unwrap();
    mount
        .overlay_mutate(M::Remove {
            path: &f,
            directory: false,
        })
        .unwrap();
    let unlinked = mount.overlay_object(object).unwrap().modified;
    set_clock(&state, 17);
    write(mount, object, b"six");
    assert_eq!(
        (
            shown(mount, b""),
            unlinked,
            mount.overlay_object(object).unwrap().modified,
        ),
        (at(16), at(12), at(17)),
        "(the directory a name left, the open file without a name, its next write)"
    );
    mount.overlay_close(object).unwrap();
}

/// The mount's own commit moves no time, also with the file open. Combined
/// with another writer's version, that writer's paths get the signed time of
/// the merged version.
#[test]
fn a_landing_gives_a_time_only_to_what_another_writer_changed() {
    for rebased in [false, true] {
        let fixture = HookedMount::new();
        set_clock(&fixture.state, 10);
        let object = fixture.dirty();
        fixture
            .at(11)
            .overlay_mutate(M::Create {
                path: &path_names(b"new.txt"),
                kind: granary_vfs::NodeKind::File,
                exec: false,
            })
            .unwrap();
        set_clock(&fixture.state, 20);
        if rebased {
            rebasing_head(&fixture);
        }
        fixture.land(70);
        let seq = fixture.pin().1;
        let signed = root::decode_root(&fixture.store_root(seq))
            .unwrap()
            .timestamp;
        let after = {
            let mut mount = fixture.at(30);
            (
                shown(&mut mount, b"f.txt"),
                mount.overlay_object(object).unwrap().modified,
                shown(&mut mount, b""),
            )
        };
        write(&mut fixture.at(30), object, b"next");
        assert_eq!(
            (
                Some(signed),
                fixture.installed_time(),
                after,
                shown(&mut fixture.mount(), b"f.txt"),
            ),
            (
                at(20),
                rebased.then_some(signed),
                (at(10), at(10), at(11)),
                at(30),
            ),
            "rebased={rebased}: (signed time, the view's time, own times after the landing, \
             the next write)"
        );
        fixture.close(object);
    }
}

/// An adopted head shows its signed time only if that is later than what the
/// mount showed before and not ahead of the clock. An open file it replaces
/// keeps the time of its last change here.
#[test]
fn an_adopted_head_looks_newer_than_what_was_built_before_it() {
    let signed = stamp().secs;
    for (case, edited, arrived, expected) in [
        ("signed after the build", signed - 10, signed + 20, signed),
        ("signed at the build", signed, signed + 20, signed + 20),
        (
            "signed before the build",
            signed + 10,
            signed + 20,
            signed + 20,
        ),
        ("signed ahead of the clock", 10, 20, 20),
    ] {
        let fixture = HookedMount::new();
        edit(&mut fixture.at(edited), b"sub/g.txt", b"mine");
        fixture.land(70);
        let g = path_names(b"sub/g.txt");
        let object = fixture.mount().overlay_open(&g).unwrap().unwrap();
        set_clock(&fixture.state, arrived);
        fixture.adopt_a_rewrite();
        let mut mount = fixture.mount();
        assert_eq!(
            (
                mount.replaced_for_test(object).is_some(),
                mount.overlay_object(object).unwrap().modified,
                shown(&mut mount, b"sub/g.txt"),
            ),
            (true, at(edited), None),
            "{case}: (replaced, the open file's time, the new file's own)"
        );
        mount.overlay_close(object).unwrap();
        drop(mount);
        assert_eq!(fixture.installed_time(), at(expected), "{case}");
    }
}
