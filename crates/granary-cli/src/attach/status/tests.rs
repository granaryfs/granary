// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The mount tables here are made up, so no process answers and no record
//! exists. The daemon tests cover both with real mounts.

#![cfg(test)]

use super::*;

#[test]
fn every_reason_has_its_own_word() {
    let codes: std::collections::BTreeSet<_> = Reason::ALL.map(Reason::code).into();
    let texts: std::collections::BTreeSet<_> = Reason::ALL.map(Reason::text).into();
    assert_eq!((codes.len(), texts.len()), (9, 9));
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    const OWNER: u32 = 4_000_000_001;

    /// A row of the mount table. The root mount is 1.
    fn row(id: u32, parent: u32, path: &str, kind: &str, source: &str, options: &str) -> String {
        format!("{id} {parent} 0:{id} / {path} ro,nosuid,nodev - {kind} {source} ro,{options}\n")
    }

    fn gran(id: u32, path: &str, source: &str, mark: u32) -> String {
        let options = format!("user_id={OWNER},group_id=0,max_read={mark}");
        row(id, 1, path, "fuse.gran", source, &options)
    }

    fn looks(selection: &Selection, before: &str, after: &str) -> Vec<Mount> {
        let root = row(1, 0, "/", "ext4", "/dev/vda", "rw");
        let mut tables = [before, after]
            .map(|table| format!("{root}{table}"))
            .into_iter();
        let mounts = mounts_with(selection, OWNER, || {
            Ok(tables.next().expect("a third look").into_bytes())
        })
        .unwrap();
        assert_eq!(tables.next(), None, "the table was read only once");
        mounts
    }

    /// Path, name, owner and reason of every mount, which must all be unknown.
    fn unknown(mounts: Vec<Mount>) -> Vec<(String, Option<String>, Option<u32>, Reason)> {
        mounts
            .into_iter()
            .map(|mount| {
                let State::Unknown(reason) = mount.state else {
                    panic!("{mount:?}");
                };
                let path = mount.path.into_os_string().into_string().unwrap();
                (path, mount.name, mount.owner, reason)
            })
            .collect()
    }

    const MARK: u32 = 0x4000_0001;

    /// The second look decides which mounts are shown, and an answer or a record
    /// from before counts only for a mount that did not change.
    #[test]
    fn the_second_table_decides() {
        let first = gran(50, "/a", "example.com/tools", MARK);
        let above = row(60, 50, "/a", "tmpfs", "other", "rw");
        let inside = row(60, 50, "/a/b", "tmpfs", "other", "rw");
        let mut cases = 0;
        for (name, after, expected) in [
            ("the same", first.clone(), Some(Reason::NoRecord)),
            ("gone", String::new(), None),
            (
                "only another random number",
                gran(50, "/a", "example.com/tools", MARK + 1),
                Some(Reason::Changed),
            ),
            (
                "another mount ID",
                gran(51, "/a", "example.com/tools", MARK),
                Some(Reason::Changed),
            ),
            (
                "another source",
                gran(50, "/a", "example.com/other", MARK),
                Some(Reason::Changed),
            ),
            ("covered", first.clone() + &above, Some(Reason::Covered)),
            (
                "one inside",
                first.clone() + &inside,
                Some(Reason::NoRecord),
            ),
        ] {
            let found = unknown(looks(&Selection::All, &first, &after));
            let reasons: Vec<_> = found.iter().map(|mount| mount.3).collect();
            assert_eq!(reasons, Vec::from_iter(expected), "{name}");
            cases += 1;
        }
        assert_eq!(cases, 7);
        let new = unknown(looks(&Selection::All, "", &first));
        assert_eq!(
            new,
            [(
                "/a".to_owned(),
                Some("example.com/tools".to_owned()),
                Some(OWNER),
                Reason::Changed
            )]
        );
        // Moved: it is gone from one path and new at the other.
        let moved = gran(50, "/b", "example.com/tools", MARK);
        let found = unknown(looks(&Selection::All, &first, &moved));
        assert_eq!((found[0].0.as_str(), found[0].3), ("/b", Reason::Changed));
        assert_eq!(found.len(), 1);
    }

    /// A FUSE mount at or above the folder with the control files counts, and no
    /// other one.
    #[test]
    fn a_runtime_folder_on_a_fuse_mount_is_left_alone() {
        let ours = gran(50, "/a", "example.com/tools", MARK);
        let run = format!("/run/user/{OWNER}");
        let mut cases = 0;
        for (path, kind, can_hang) in [
            ("/run", "fuse.sshfs", true),
            ("/run/user", "fuse", true),
            (&run, "fuse.gran", true),
            (&format!("{run}/granary-umount"), "fuse", true),
            (&format!("{run}/granary-umount/x"), "fuse", false),
            (&format!("{run}/gvfs"), "fuse.gvfsd-fuse", false),
            (&format!("{run}0"), "fuse", false),
            ("/run/user/1", "fuse", false),
            ("/", "fuse.fuse-overlayfs", false),
            (&run, "tmpfs", false),
            ("/sys/fs/fuse/connections", "fusectl", false),
        ] {
            let table = ours.clone() + &row(60, 1, path, kind, "other", "rw");
            let found = unknown(looks(&Selection::Path("/a".into()), &table, &table));
            let expected = if can_hang {
                Reason::RuntimeFolder
            } else {
                Reason::NoRecord
            };
            assert_eq!(found[0].3, expected, "{kind} at {path}");
            cases += 1;
        }
        assert_eq!(cases, 11);
    }

    /// Two mounts of ours at one path: only the upper one can be used.
    #[test]
    fn a_mount_below_another_is_covered() {
        let options = format!("user_id={OWNER},max_read={MARK}");
        let table =
            gran(50, "/a", "gran", MARK) + &row(51, 50, "/a", "fuse.gran", "gran", &options);
        let reasons: Vec<_> = unknown(looks(&Selection::All, &table, &table))
            .iter()
            .map(|mount| mount.3)
            .collect();
        assert_eq!(reasons, [Reason::Covered, Reason::NoRecord]);
    }

    #[test]
    fn only_rows_that_look_like_ours_are_shown() {
        let options = format!("user_id={OWNER},group_id=0");
        let table = [
            row(40, 1, "/tmpfs", "tmpfs", "gran", "rw"),
            row(41, 1, "/sshfs", "fuse.sshfs", "gran", &options),
            row(42, 1, "/remote", "fuse", "host:/tools", &options),
            row(43, 1, "/no-mark", "fuse", "example.com/tools", &options),
            row(44, 1, "/no-user", "fuse.gran", "gran", "group_id=0"),
            row(45, 1, "/other", "fuse.gran", "gran", "user_id=4000000002"),
        ]
        .concat();
        let shown = |path: &str, name: Option<&str>, owner, reason| {
            (path.to_owned(), name.map(str::to_owned), owner, reason)
        };
        assert_eq!(
            unknown(looks(&Selection::All, &table, &table)),
            [
                shown(
                    "/no-mark",
                    Some("example.com/tools"),
                    Some(OWNER),
                    Reason::NotRecorded
                ),
                shown("/no-user", None, None, Reason::NotRecorded),
                shown("/other", None, Some(4_000_000_002), Reason::OtherUser),
            ]
        );
    }

    #[test]
    fn a_path_or_a_name_selects() {
        let table = [
            gran(50, "/a\\040b", "example.com/tools", MARK),
            gran(51, "/c", "example.com/tools", MARK),
            gran(52, "/d", "example.com/tools2", MARK),
            gran(53, "/e", "gran", MARK),
        ]
        .concat();
        let paths = |selection| -> Vec<_> {
            unknown(looks(&selection, &table, &table))
                .into_iter()
                .map(|mount| mount.0)
                .collect()
        };
        assert_eq!(paths(Selection::All), ["/a b", "/c", "/d", "/e"]);
        assert_eq!(paths(Selection::Path("/a b".into())), ["/a b"]);
        assert_eq!(paths(Selection::Path("/a".into())), [""; 0]);
        assert_eq!(
            paths(Selection::Name("example.com/tools".to_owned())),
            ["/a b", "/c"]
        );
        assert_eq!(paths(Selection::Name("gran".to_owned())), ["/e"]);
    }

    /// A table that cannot be read must not look like a machine without mounts.
    #[test]
    fn an_unreadable_table_is_an_error() {
        let torn = || Ok(b"50 1 0:50 / /a\n".to_vec());
        mounts_with(&Selection::All, OWNER, torn).unwrap_err();
        let mut reads = 0;
        let error = mounts_with(&Selection::All, OWNER, || {
            reads += 1;
            if reads == 1 {
                return Ok(row(1, 0, "/", "ext4", "/dev/vda", "rw").into_bytes());
            }
            Err(std::io::Error::other("no second look"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "no second look");
    }
}
