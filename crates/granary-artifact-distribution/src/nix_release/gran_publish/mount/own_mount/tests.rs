// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::os::fd::AsRawFd as _;

use super::*;

const AT: &str = "/verify/mount";

/// One row of a mount table.
fn row(id: u64, device: &str, at: &str, filesystem: &str) -> String {
    format!("{id} 25 {device} / {at} ro,nosuid shared:1 - {filesystem} ro,user_id=0\n")
}

fn own(unique: Option<u64>) -> OwnMount {
    OwnMount {
        mount: Mount {
            id: 48,
            device: "0:31".into(),
        },
        unique,
    }
}

/// Looks at one table after the other. A kernel that knows unique IDs answers
/// `at` for each path.
fn is_present(own: &OwnMount, tables: &[&str], at: Option<(&str, u64)>) -> io::Result<bool> {
    let mut tables = tables.iter();
    own.is_present_in(
        || Ok(tables.next().expect("another look").as_bytes().to_vec()),
        |path, id| {
            assert_eq!(id, 48);
            at.filter(|(expected, _)| path == Path::new(expected))
                .map(|(_, unique)| unique)
        },
    )
}

#[test]
fn another_mount_with_our_old_id_is_not_ours() {
    let base = row(25, "8:1", "/", "ext4 /dev/sda1");
    let same = base.clone() + &row(48, "0:31", "/other", "fuse.gran gran");
    let known = own(Some(900));

    assert!(!is_present(&known, &[&base], None).unwrap());
    // The ID and the device are the same, but not the unique ID.
    assert!(!is_present(&known, &[&same], Some(("/other", 901))).unwrap());
    // It went away while we looked.
    assert!(!is_present(&known, &[&same, &base], None).unwrap());

    // No kernel gives a mount another device or filesystem.
    for unique in [Some(900), None] {
        for other in [
            row(48, "0:32", "/other", "fuse.gran gran"),
            row(48, "0:31", "/other", "tmpfs tmpfs"),
            row(48, "0:31", "/other", "fuse.sshfs host:"),
            row(48, "0:31", "/other", "fuse.sshfs gran"),
            row(48, "0:31", "/other", "fuse.gran host:"),
        ] {
            let table = base.clone() + &other;
            assert!(
                !is_present(&own(unique), &[&table], None).unwrap(),
                "{other}"
            );
        }
    }
}

#[test]
fn our_mount_is_found_at_another_path() {
    for (at, path) in [
        (AT, AT),
        ("/moved/mount", "/moved/mount"),
        (r"/re\040named/mount", "/re named/mount"),
    ] {
        let table = row(25, "8:1", "/", "ext4 /dev/sda1") + &row(48, "0:31", at, "fuse.gran gran");
        assert!(
            is_present(&own(Some(900)), &[&table], Some((path, 900))).unwrap(),
            "{at}"
        );
    }
}

#[test]
fn a_mount_that_may_be_ours_counts_as_present() {
    let table = row(48, "0:31", "/other", "fuse.gran gran");
    // A kernel without unique IDs.
    assert!(is_present(&own(None), &[&table], None).unwrap());
    // The unique ID cannot be read, because the path is hidden or not allowed.
    let tables = [&*table; LOOKS];
    assert!(is_present(&own(Some(900)), &tables, None).unwrap());
}

#[test]
fn a_replacement_is_not_detached() {
    let same = own(None).mount;
    let mut other_device = same.clone();
    other_device.device = "0:32".into();
    let mut other_id = same.clone();
    other_id.id = 49;
    // An outer `None` stands for a question that must not come.
    for (own_unique, found, unique, detached) in [
        (Some(900), &same, Some(Some(900)), true),
        // Only the unique ID differs.
        (Some(900), &same, Some(Some(901)), false),
        // Without both unique IDs, only the ID and the device can tell.
        (Some(900), &same, Some(None), true),
        (None, &same, None, true),
        (Some(900), &other_device, None, false),
        (Some(900), &other_id, None, false),
        (None, &other_id, None, false),
    ] {
        let mut unmounted = Vec::new();
        let result = detach_with(
            Some(&own(own_unique)),
            Path::new(AT),
            |path| {
                assert_eq!(path, Path::new(AT));
                Ok(Some(found.clone()))
            },
            |path, id| {
                assert_eq!((path, id), (Path::new(AT), 48));
                unique.expect("a needless question")
            },
            |path| {
                unmounted.push(path.to_owned());
                Ok(())
            },
        );
        let case = format!("{own_unique:?} {found:?} {unique:?}");
        if detached {
            result.unwrap();
            assert_eq!(unmounted, [PathBuf::from(AT)], "{case}");
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{case}");
            assert_eq!(error.to_string(), "refusing to detach a replaced mount");
            assert!(unmounted.is_empty(), "{case}");
        }
    }
}

#[test]
fn only_a_mount_that_is_there_is_detached() {
    let detach = |own, found| {
        let mut unmounted = false;
        let unmount = |_: &Path| {
            unmounted = true;
            Ok(())
        };
        detach_with(own, Path::new(AT), |_| found, |_, _| None, unmount).map(|()| unmounted)
    };
    let own = own(None);
    assert!(!detach(Some(&own), Ok(None)).unwrap());
    // Before readiness, the tool knows no mount of its own.
    assert!(detach(None, Ok(Some(own.mount.clone()))).unwrap());
    let unreadable = detach(Some(&own), Err(io::ErrorKind::PermissionDenied.into()));
    assert_eq!(
        unreadable.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn an_id_that_only_begins_with_ours_is_not_ours() {
    let table = row(25, "8:1", "/", "ext4 /dev/sda1") + &row(480, "0:31", AT, "fuse.gran gran");
    assert!(!is_present(&own(None), &[&table], None).unwrap());
    let table = row(25, "8:1", "/", "ext4 /dev/sda1") + &row(4, "0:31", AT, "fuse.gran gran");
    assert!(!is_present(&own(None), &[&table], None).unwrap());
}

#[test]
fn an_unreadable_table_or_row_is_an_error() {
    let unreadable = || Err(io::ErrorKind::PermissionDenied.into());
    let error = own(None).is_present_in(unreadable, |_, _| None);
    assert_eq!(error.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

    let refused = |table: &str| {
        let error = is_present(&own(None), &[table], None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{table}");
        error.to_string()
    };
    let ours = row(48, "0:31", AT, "fuse.gran gran");
    let base = row(25, "8:1", "/", "ext4 /dev/sda1");
    let cut_off = (1..ours.len()).map(|end| &ours[..end]);
    let torn = "truncated or malformed /proc/self/mountinfo row (not a complete mount line: a \
                bare ` - ` separator with >= 6 fields before and >= 3 after, a root, an absolute \
                mount point, ro or rw options and a final newline); refusing to report a mount \
                state from a torn read";
    for last in cut_off.chain(["48 25 0:31 /\n"]) {
        assert_eq!(refused(last), torn, "{last}");
        // A complete row before it does not help.
        assert_eq!(refused(&(base.clone() + last)), torn, "{last}");
    }
    for table in ["", "\n"] {
        assert_eq!(
            refused(table),
            "/proc/self/mountinfo had no complete mount row (empty or truncated read); refusing \
             to report a mount state from it"
        );
    }
}

/// Uses two mounts that every Linux has.
#[test]
fn the_kernel_names_a_unique_id_only_for_the_mount_with_the_given_id() {
    let id = |path: &str| {
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        mount_id(&rustix::fs::open(path, flags, Mode::empty()).unwrap()).unwrap()
    };
    let [root, proc] = ["/", "/proc"].map(id);
    assert_ne!(root, proc);
    let ask = || [("/", root), ("/proc", proc)].map(|(path, id)| unique_id(Path::new(path), id));
    let unique = ask();
    assert_eq!(ask(), unique);
    assert_eq!(unique_id(Path::new("/proc"), root), None);

    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut numbers = release.split(|c: char| !c.is_ascii_digit());
    let mut number = || numbers.next().unwrap().parse::<u32>().unwrap();
    if (number(), number()) >= (6, 8) {
        let [root_unique, proc_unique] = unique.map(|unique| unique.expect("no unique ID"));
        assert_ne!(root_unique, proc_unique);
        assert_ne!(proc_unique, proc);
    }
}

/// A lookup that asks the filesystem could wait for the process of a mount.
#[test]
fn a_path_outside_the_kernel_cache_has_no_unique_id() {
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let proc = rustix::fs::open("/proc", flags, Mode::empty()).unwrap();
    let id = mount_id(&proc).unwrap();
    // Nobody looked for this file before.
    let fresh = fs::File::open("/proc").unwrap();
    let unseen = format!("/proc/self/fdinfo/{}", fresh.as_raw_fd());
    assert_eq!(unique_id(Path::new(&unseen), id), None);
    assert!(fs::exists(unseen).unwrap());
}
