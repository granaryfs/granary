// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::MetadataExt as _;

use rustix::fs::{XattrFlags, fsetxattr};

use super::access::tests::acl;
use super::access::{ACCESS_ACL, DEFAULT_ACL};
use super::*;
use crate::cache::{Cache, CacheOrigin};
use crate::fsguard::testutil::{create_dir, remove_file, set_mode, symlink, write};
use crate::overlay_test_support::ScratchDir;

/// The directories of `my-org.com/tools` below a scratch directory.
struct Fixture {
    folders: BootFolders,
    volume: ConfiguredVolume,
    scratch: ScratchDir,
}

/// Every path of the fixture, in the order of the checks.
const ENTRIES: [(&str, Rule); 6] = [
    ("gran", Rule::MountParent),
    ("gran/my-org.com", Rule::MountParent),
    ("gran/my-org.com/tools", Rule::Mountpoint),
    ("granary", Rule::CacheParent),
    ("granary/my-org.com", Rule::CacheParent),
    ("granary/my-org.com/tools", Rule::Cache),
];

impl Fixture {
    fn new() -> Self {
        let fixture = Self::without_bases();
        for base in ["gran", "granary"] {
            create_dir(&fixture.path(base));
            set_mode(&fixture.path(base), 0o755);
        }
        fixture
    }

    fn without_bases() -> Self {
        let scratch = ScratchDir::new();
        Self {
            folders: BootFolders::new(
                scratch.0.clone(),
                scratch.0.join("gran"),
                scratch.0.join("granary"),
                nix::unistd::geteuid().as_raw(),
            ),
            volume: ConfiguredVolume::parse(b"my-org.com/tools").unwrap(),
            scratch,
        }
    }

    fn prepared() -> Self {
        let fixture = Self::new();
        fixture.prepare().unwrap();
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.scratch.0.join(name)
    }

    fn exists(&self, name: &str) -> bool {
        std::fs::symlink_metadata(self.path(name)).is_ok()
    }

    fn prepare(&self) -> Result<(), BootFolderError> {
        self.folders.prepare(&self.volume)
    }

    fn check(&self) -> Result<(), BootFolderError> {
        self.folders.check(&self.volume)
    }

    fn open(&self, name: impl AsRef<Path>) -> File {
        let scratch = at::anchor(&self.scratch.0, false).unwrap();
        name.as_ref()
            .iter()
            .try_fold(scratch, |parent, name| at::directory(&parent, name))
            .unwrap()
    }

    fn set_acl(&self, name: &str, attribute: &str, value: &[u8]) {
        fsetxattr(self.open(name), attribute, value, XattrFlags::empty()).unwrap();
    }

    /// Move the directory `from` to the name `to`, also in another directory.
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let place = |name: &str| {
            let (parent, leaf) = name.rsplit_once('/').unwrap_or(("", name));
            (self.open(parent), leaf.to_owned())
        };
        let ((source, old), (target, new)) = (place(from), place(to));
        let moved = self.open(from);
        at::rename_file(&moved, &source, old.as_ref(), &target, new.as_ref())
    }

    /// Name, inode, mode, link count and change time of every entry.
    fn listing(&self) -> Vec<(PathBuf, u64, u32, u64, i64, i64)> {
        let mut found = Vec::new();
        let mut open = vec![PathBuf::new()];
        while let Some(path) = open.pop() {
            let meta = std::fs::symlink_metadata(self.scratch.0.join(&path)).unwrap();
            if meta.is_dir() {
                let directory = self.open(&path);
                let names = at::entry_names(&directory).unwrap();
                open.extend(names.map(|name| path.join(name.unwrap())));
            }
            let time = (meta.ctime(), meta.ctime_nsec());
            found.push((path, meta.ino(), meta.mode(), meta.nlink(), time.0, time.1));
        }
        found.sort_unstable();
        found
    }

    fn modes(&self) -> Vec<u32> {
        ENTRIES
            .iter()
            .map(|(name, _)| std::fs::symlink_metadata(self.path(name)).unwrap().mode() & 0o7777)
            .collect()
    }

    /// Both functions refuse `name` with `reason` and change nothing.
    fn assert_refused(&self, name: &str, reason: &str) {
        let before = self.listing();
        // Without the last slash of an empty name.
        let path: PathBuf = self.path(name).components().collect();
        for result in [self.prepare(), self.check()] {
            let error = result.unwrap_err().to_string();
            assert_eq!(error, format!("{}: {reason}", path.display()));
        }
        assert_eq!(self.listing(), before, "{name}: {reason}");
    }
}

const NEW_MODES: [u32; 6] = [0o755, 0o755, 0o500, 0o755, 0o755, 0o700];
const NONE: u32 = u32::MAX;

/// Manual preparation uses the same directory modes and checks without visiting the cache.
#[test]
fn manual_preparation_creates_only_guarded_mountpoint_directories() {
    let fixture = Fixture::without_bases();
    let prepare = || fixture.folders.prepare_mountpoint(&fixture.volume);
    let check = || fixture.folders.check_mountpoint(&fixture.volume);
    let base = fixture.path("gran");
    let organization = fixture.path("gran/my-org.com");
    let target = fixture.path("gran/my-org.com/tools");
    assert!(matches!(check(), Err(BootFolderError::MissingBase { .. })));
    assert!(matches!(
        prepare(),
        Err(BootFolderError::MissingBase { .. })
    ));
    assert!(!fixture.exists("gran"));

    let other = fixture.path("other");
    create_dir(&other);
    symlink(&other, &base);
    assert!(matches!(check(), Err(BootFolderError::Unsafe { .. })));
    assert!(matches!(prepare(), Err(BootFolderError::Unsafe { .. })));
    remove_file(&base);
    create_dir(&base);
    set_mode(&base, 0o777);
    assert!(matches!(check(), Err(BootFolderError::Unsafe { .. })));
    assert!(matches!(prepare(), Err(BootFolderError::Unsafe { .. })));
    assert!(!fixture.exists("gran/my-org.com"));
    set_mode(&base, 0o755);

    symlink(&other, &organization);
    assert!(matches!(check(), Err(BootFolderError::Unsafe { .. })));
    assert!(matches!(prepare(), Err(BootFolderError::Unsafe { .. })));
    remove_file(&organization);
    write(&organization, b"not a directory");
    assert!(matches!(prepare(), Err(BootFolderError::Unsafe { .. })));
    remove_file(&organization);
    assert!(!check().unwrap());
    prepare().unwrap();
    assert!(check().unwrap());
    assert_eq!(
        fixture.open("gran/my-org.com").metadata().unwrap().mode() & 0o7777,
        0o755
    );
    assert_eq!(
        fixture
            .open("gran/my-org.com/tools")
            .metadata()
            .unwrap()
            .mode()
            & 0o7777,
        0o500
    );
    assert!(!fixture.exists("granary"));

    unlinkat(
        fixture.open("gran/my-org.com"),
        "tools",
        UnlinkatFlags::RemoveDir,
    )
    .unwrap();
    symlink(&other, &target);
    assert!(matches!(check(), Err(BootFolderError::Unsafe { .. })));
    assert!(matches!(prepare(), Err(BootFolderError::Unsafe { .. })));
    assert_eq!(at::entry_names(&fixture.open("other")).unwrap().count(), 0);
}

#[test]
fn missing_directories_get_their_modes_and_existing_ones_stay() {
    let fixture = Fixture::new();
    let error = fixture.check().unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "{} is missing. Run `gran prepare-mount my-org.com/tools`",
            fixture.path("gran/my-org.com").display()
        )
    );
    let check_cache = || fixture.folders.check_cache(&fixture.volume);
    assert_eq!(
        check_cache().unwrap_err().to_string(),
        format!(
            "{} is missing. Run `gran prepare-mount my-org.com/tools`",
            fixture.path("granary/my-org.com").display()
        )
    );
    fixture.prepare().unwrap();
    assert_eq!(fixture.modes(), NEW_MODES);
    // The mountpoint is no part of the question about the cache.
    set_mode(&fixture.path("gran/my-org.com"), 0o777);
    check_cache().unwrap();
    set_mode(&fixture.path("gran/my-org.com"), 0o755);
    let before = fixture.listing();
    assert_eq!(before.len(), 1 + ENTRIES.len());
    fixture.prepare().unwrap();
    fixture.check().unwrap();
    assert_eq!(fixture.listing(), before);

    // `sudo gran mount` made the cache of the organization with mode 0700.
    set_mode(&fixture.path("granary/my-org.com"), 0o700);
    fixture.prepare().unwrap();
    fixture.check().unwrap();
}

#[test]
fn a_missing_base_is_refused_with_its_command() {
    let fixture = Fixture::without_bases();
    let organization_missing = format!(
        "{} is missing. Run `gran prepare-mount my-org.com/tools`",
        fixture.path("gran/my-org.com").display()
    );
    for base in ["gran", "granary"] {
        let path = fixture.path(base);
        let before = fixture.listing();
        let missing_base = format!(
            "{path} is missing. If its filesystem is mounted, create it with sudo mkdir -m 755 \
             {path}",
            path = path.display()
        );
        assert_eq!(fixture.prepare().unwrap_err().to_string(), missing_base);
        // The check refuses the first missing directory, which is one of the
        // volume once the first base is there.
        let expected = if base == "gran" {
            missing_base
        } else {
            organization_missing.clone()
        };
        assert_eq!(fixture.check().unwrap_err().to_string(), expected);
        assert_eq!(fixture.listing(), before);
        create_dir(&path);
        set_mode(&path, 0o755);
    }
    assert_eq!(
        fixture.check().unwrap_err().to_string(),
        organization_missing
    );
    fixture.prepare().unwrap();
}

/// The modes and ACLs of new directories do not depend on the umask, on a
/// default ACL or on a setgid bit of the parent.
#[test]
fn new_directories_inherit_nothing() {
    // The umask belongs to the process, so each one is set in a child.
    const CHILD: &str = "GRANARY_BOOT_FOLDERS_UMASK";
    const NAME: &str = "fsguard::boot_folders::tests::new_directories_inherit_nothing";
    let Some(mask) = std::env::var_os(CHILD) else {
        let passed = format!("test {NAME} ... ok");
        for mask in ["777", "0"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, mask)
                .output()
                .unwrap();
            let stdout = std::str::from_utf8(&output.stdout).unwrap();
            assert!(
                output.status.success() && stdout.lines().any(|line| line == passed),
                "{mask}: {output:?}"
            );
        }
        return;
    };
    let mask = libc::mode_t::from_str_radix(mask.to_str().unwrap(), 8).unwrap();
    for (granting, setgid) in [(false, 0), (true, 0), (false, 0o2000), (true, 0o2000)] {
        let fixture = Fixture::new();
        for base in ["gran", "granary"] {
            if granting {
                let entries = [
                    (0x01, 7, NONE),
                    (0x02, 7, 65533),
                    (0x04, 7, NONE),
                    (0x10, 7, NONE),
                    (0x20, 7, NONE),
                ];
                fixture.set_acl(base, DEFAULT_ACL, &acl(&entries));
            }
            set_mode(&fixture.path(base), 0o755 | setgid);
        }
        let previous = umask(Mode::from_bits_truncate(mask));
        let result = fixture.prepare();
        umask(previous);
        result.unwrap();
        let base = 0o755 | setgid;
        assert_eq!(fixture.modes(), [base, 0o755, 0o500, base, 0o755, 0o700]);
        for (name, _) in ENTRIES {
            let file = fixture.open(name);
            for attribute in [ACCESS_ACL, DEFAULT_ACL] {
                assert_eq!(
                    rustix::fs::fgetxattr_query(&file, attribute).is_ok(),
                    granting && !name.contains('/') && attribute == DEFAULT_ACL,
                    "{name}: {attribute}"
                );
            }
        }
    }
}

#[test]
fn every_directory_is_checked_by_its_mode() {
    const WRITE: &str = "other users can write to it";
    const SEARCH: &str = "not every user can go through it";
    const ACCESS: &str = "other users have access to it";
    let fixture = Fixture::prepared();
    for (name, rule) in ENTRIES {
        let (accepted, refused): (&[u32], &[(u32, &str)]) = match rule {
            Rule::MountParent => (
                &[0o711, 0o1755, 0o2755],
                &[(0o775, WRITE), (0o1777, WRITE), (0o757, WRITE)],
            ),
            Rule::CacheParent => (
                &[0o700, 0o711, 0o2755],
                &[(0o775, WRITE), (0o1777, WRITE), (0o757, WRITE)],
            ),
            Rule::Mountpoint | Rule::Cache => (
                &[0o500, 0o700, 0o2700],
                &[
                    (0o750, ACCESS),
                    (0o701, ACCESS),
                    (0o720, ACCESS),
                    (0o704, ACCESS),
                ],
            ),
            Rule::ManualMountpoint => unreachable!("fixture lists only boot rules"),
        };
        let original = std::fs::symlink_metadata(fixture.path(name))
            .unwrap()
            .mode()
            & 0o7777;
        for mode in accepted {
            set_mode(&fixture.path(name), *mode);
            fixture.prepare().unwrap();
            fixture.check().unwrap();
        }
        for (mode, reason) in refused {
            set_mode(&fixture.path(name), *mode);
            fixture.assert_refused(name, reason);
        }
        if rule == Rule::MountParent {
            for mode in [0o700, 0o754, 0o745] {
                set_mode(&fixture.path(name), mode);
                fixture.assert_refused(name, SEARCH);
            }
        }
        set_mode(&fixture.path(name), original);
    }
    fixture.check().unwrap();
}

/// Whether a mount would open its cache in the directory `root`.
fn opens_as_cache(root: &Path) -> bool {
    let origin = CacheOrigin {
        endpoint_url: "https://example.com".to_owned(),
        pin_set_digest: CacheOrigin::pin_set_digest(&[]),
        root_key_id: None,
    };
    match Cache::open_existing(root, 1_000_000, &origin) {
        Ok(cache) => Cache::close(cache).is_ok(),
        Err(error) => {
            assert!(error.to_string().contains("writable by group"), "{error}");
            false
        }
    }
}

/// Existing manual leaves can give other users read and search access.
#[test]
fn manual_mountpoint_checks_effective_acl_write_access() {
    let fixture = Fixture::prepared();
    let target = "gran/my-org.com/tools";
    let other = fixture.folders.owner ^ 1;
    for (permissions, mask, accepted) in [(7, 7, false), (7, 5, true), (5, 7, true)] {
        fixture.set_acl(
            target,
            ACCESS_ACL,
            &acl(&[
                (0x01, 7, NONE),
                (0x02, permissions, other),
                (0x04, 5, NONE),
                (0x10, mask, NONE),
                (0x20, 5, NONE),
            ]),
        );
        let result = fixture.folders.check_mountpoint(&fixture.volume);
        if accepted {
            assert!(result.unwrap());
        } else {
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("other users can write to it"),
                "{error}"
            );
        }
    }
}

#[test]
fn every_directory_is_checked_by_its_acl() {
    const USER: u16 = 0x02;
    const GROUP: u16 = 0x08;
    let fixture = Fixture::prepared();
    for (name, rule) in ENTRIES {
        let private = matches!(rule, Rule::Mountpoint | Rule::Cache);
        let class = if private { 0 } else { 5 };
        let with = |tag: u16, permissions: u16, id: u32, mask: u16| {
            let mut entries = vec![(0x01, 7, NONE), (0x04, class, NONE)];
            entries.insert(if tag == USER { 1 } else { 2 }, (tag, permissions, id));
            entries.extend([(0x10, mask, NONE), (0x20, class, NONE)]);
            acl(&entries)
        };
        let reason = if private {
            "other users have access to it"
        } else {
            "other users can write to it"
        };
        let owner = fixture.folders.owner;
        let other = owner ^ 1;
        for value in [
            with(USER, 7, other, 7),
            with(GROUP, 7, 1000, 7),
            // Other users can be in the group with the number of the owner.
            with(GROUP, 7, owner, 7),
        ] {
            fixture.set_acl(name, ACCESS_ACL, &value);
            fixture.assert_refused(name, reason);
        }
        if private {
            // Reading and searching are access too.
            for value in [
                with(USER, 4, other, 7),
                with(USER, 1, other, 7),
                with(GROUP, 4, 1000, 7),
                with(GROUP, 1, 1000, 7),
            ] {
                fixture.set_acl(name, ACCESS_ACL, &value);
                fixture.assert_refused(name, reason);
            }
        }
        // The mask takes the permission away.
        fixture.set_acl(name, ACCESS_ACL, &with(USER, 7, other, class));
        fixture.prepare().unwrap();
        fixture.check().unwrap();
        // An entry for the owner gives nothing to anybody else, but its mask is
        // in the mode, which opening the cache judges alone.
        for mask in [5, 7] {
            fixture.set_acl(name, ACCESS_ACL, &with(USER, 7, owner, mask));
            if rule == Rule::Cache {
                assert_eq!(opens_as_cache(&fixture.path(name)), mask == 5);
            }
            if rule == Rule::Cache && mask == 7 {
                fixture.assert_refused(
                    name,
                    "permissions 770 grant unsafe access to group or other",
                );
            } else {
                fixture.prepare().unwrap();
                fixture.check().unwrap();
            }
        }
        if !private {
            for value in [
                with(USER, 4, other, 7),
                with(GROUP, 0, 1000, 7),
                with(USER, 5, other, 4),
            ] {
                fixture.set_acl(name, ACCESS_ACL, &value);
                if rule == Rule::MountParent {
                    fixture.assert_refused(name, "not every user can go through it");
                } else {
                    fixture.check().unwrap();
                }
            }
            // Linux uses the entry of the owner class for the owner.
            fixture.set_acl(name, ACCESS_ACL, &with(USER, 0, owner, 7));
            fixture.check().unwrap();
        }
        let own = [(0x01, 7, NONE), (0x04, class, NONE), (0x20, class, NONE)];
        fixture.set_acl(name, ACCESS_ACL, &acl(&own));
        fixture.check().unwrap();
    }
}

#[test]
fn only_a_real_directory_of_the_owner_is_accepted() {
    const KIND: &str = "not a directory, or a symbolic link to one";
    let fixture = Fixture::prepared();
    for (name, _) in ENTRIES {
        let path = fixture.path(name);
        // Moving it to another parent needs write access to it.
        let aside = Path::new(name).with_file_name("aside");
        let aside = aside.to_str().unwrap();
        fixture.rename(name, aside).unwrap();
        write(&path, b"");
        fixture.assert_refused(name, KIND);
        remove_file(&path);
        for target in [fixture.path(aside), PathBuf::from("missing")] {
            symlink(&target, &path);
            fixture.assert_refused(name, KIND);
            remove_file(&path);
        }
        fixture.rename(aside, name).unwrap();
    }
    fixture.check().unwrap();

    // Only root can give a directory away, so the expected owner changes.
    let uid = fixture.folders.owner;
    let other = Fixture {
        folders: BootFolders {
            owner: uid ^ 1,
            ..fixture.folders.clone()
        },
        ..fixture
    };
    let reason = format!("entry is owned by uid {uid}, expected {}", uid ^ 1);
    other.assert_refused("", &reason);
    for (name, rule) in ENTRIES {
        let path = other.path(name);
        let error = other
            .folders
            .checked(other.open(name), path.clone(), rule)
            .err()
            .unwrap();
        assert_eq!(error.to_string(), format!("{}: {reason}", path.display()));
    }
}

#[test]
fn a_mountpoint_with_entries_is_refused_and_a_cache_is_not() {
    let fixture = Fixture::prepared();
    write(&fixture.path("granary/my-org.com/tools/marker"), b"");
    fixture.prepare().unwrap();
    fixture.check().unwrap();
    let mountpoint = fixture.path("gran/my-org.com/tools");
    set_mode(&mountpoint, 0o700);
    write(&mountpoint.join("file"), b"");
    fixture.assert_refused("gran/my-org.com/tools", "it is not empty");
}

/// The bases of a real system: one below the root, one with directories above.
#[test]
fn every_directory_above_a_base_is_checked() {
    let mut fixture = Fixture::without_bases();
    for name in ["gran", "var", "var/cache", "var/cache/granary", "disk"] {
        create_dir(&fixture.path(name));
        set_mode(&fixture.path(name), 0o755);
    }
    fixture.folders.caches = fixture.path("var/cache/granary");
    fixture.prepare().unwrap();
    fixture.check().unwrap();
    let unsafe_mode =
        |mode: u32| format!("permissions {mode:03o} grant unsafe access to group or other");
    for name in ["", "var", "var/cache"] {
        for mode in [0o775, 0o757] {
            set_mode(&fixture.path(name), mode);
            fixture.assert_refused(name, &unsafe_mode(mode));
        }
        set_mode(&fixture.path(name), 0o755);
    }

    // The cache is on another disk, first with one link and then with two.
    let cache = fixture.path("var/cache");
    fixture.rename("var/cache", "disk/cache").unwrap();
    create_dir(&fixture.path("links"));
    symlink(Path::new("../disk/cache"), &fixture.path("links/second"));
    for target in ["../disk/cache", "/disk/cache", "./../links/second/."] {
        symlink(Path::new(target), &cache);
        fixture.prepare().unwrap();
        fixture.check().unwrap();
        // Somebody else could replace what the link leads to.
        set_mode(&fixture.path("disk"), 0o777);
        fixture.assert_refused("disk", &unsafe_mode(0o777));
        set_mode(&fixture.path("disk"), 0o755);
        remove_file(&cache);
    }
    // The second link is in a directory of everybody.
    set_mode(&fixture.path("links"), 0o777);
    symlink(Path::new("../links/second"), &cache);
    fixture.assert_refused("links", &unsafe_mode(0o777));
    remove_file(&cache);

    write(&fixture.path("file"), b"");
    for (target, expected) in [
        ("cache", "var/cache: Too many levels of symbolic links"),
        (
            "../nowhere",
            "var/cache/granary is missing. If its filesystem",
        ),
        ("../file", "file: not a directory"),
    ] {
        symlink(Path::new(target), &cache);
        for result in [fixture.prepare(), fixture.check()] {
            let error = result.unwrap_err().to_string();
            let expected = fixture.path(expected);
            assert!(error.starts_with(expected.to_str().unwrap()), "{error}");
        }
        remove_file(&cache);
    }
}

/// Nothing is created for a volume if a later directory is refused.
#[test]
fn a_refused_directory_stops_every_creation() {
    let fixture = Fixture::new();
    create_dir(&fixture.path("granary/my-org.com"));
    set_mode(&fixture.path("granary/my-org.com"), 0o777);
    let before = fixture.listing();
    let error = fixture.prepare().unwrap_err().to_string();
    assert!(error.contains("granary/my-org.com: other users"), "{error}");
    assert_eq!(fixture.listing(), before);
}

/// A stop after any step leaves directories that the next start completes.
#[test]
fn a_new_start_completes_a_stopped_one() {
    let mut stop_after = 0;
    loop {
        let fixture = Fixture::new();
        let mut steps = 0;
        let result = fixture
            .folders
            .prepare_with(&fixture.volume, &mut |_, path| {
                // No directory has its final name before it is finished.
                for (name, rule) in ENTRIES {
                    if let Ok(meta) = std::fs::symlink_metadata(fixture.path(name)) {
                        assert_eq!(meta.mode() & 0o7777, rule.new_mode().bits(), "{path:?}");
                    }
                }
                steps += 1;
                if steps > stop_after {
                    Err(io::Error::other("stopped"))
                } else {
                    Ok(())
                }
            });
        if result.is_ok() {
            break;
        }
        stop_after += 1;
        fixture.prepare().unwrap();
        fixture.check().unwrap();
        assert_eq!(fixture.modes(), NEW_MODES);
        assert_eq!(fixture.listing().len(), 1 + ENTRIES.len());
    }
    // Four directories with the steps from `Created` to `Renamed`.
    assert_eq!(stop_after, 16);
}

#[test]
fn a_foreign_temporary_directory_is_refused() {
    let temporary = "gran/.my-org.com.new";
    let refused = |fixture: &Fixture, reason: &str| {
        let before = fixture.listing();
        let error = fixture.prepare().unwrap_err().to_string();
        assert_eq!(
            error,
            format!("{}: {reason}", fixture.path(temporary).display())
        );
        assert_eq!(fixture.listing(), before);
    };
    let fixture = Fixture::new();
    let path = fixture.path(temporary);
    write(&path, b"");
    refused(&fixture, "not a directory, or a symbolic link to one");
    remove_file(&path);
    create_dir(&fixture.path("target"));
    symlink(&fixture.path("target"), &path);
    refused(&fixture, "not a directory, or a symbolic link to one");
    remove_file(&path);
    create_dir(&path);
    write(&path.join("file"), b"");
    refused(&fixture, "it is not empty");
    remove_file(&path.join("file"));
    // An access list of the parent can deny even its owner everything.
    set_mode(&path, 0);
    fixture.prepare().unwrap();

    let uid = fixture.folders.owner;
    let parent = Folder {
        file: at::anchor(&fixture.scratch.0, false).unwrap(),
        path: fixture.scratch.0.clone(),
    };
    let foreign = BootFolders {
        owner: uid ^ 1,
        ..fixture.folders.clone()
    };
    let target = fixture.path("target");
    let error = foreign
        .remove_leftover(&parent, OsStr::new("target"), &target)
        .unwrap_err();
    assert!(
        error.to_string().contains("entry is owned by uid"),
        "{error}"
    );
    assert!(at::directory(&parent.file, OsStr::new("target")).is_ok());
}

/// A directory that is replaced by a link after it was opened is not followed.
#[test]
fn a_link_that_appears_after_the_open_is_not_followed() {
    for name in ["gran/my-org.com", "granary/my-org.com"] {
        let fixture = Fixture::new();
        for name in ["gran/my-org.com", "granary/my-org.com"] {
            create_dir(&fixture.path(name));
            set_mode(&fixture.path(name), 0o755);
        }
        let path = fixture.path(name);
        let target = fixture.path("target");
        create_dir(&target);
        fixture
            .folders
            .prepare_with(&fixture.volume, &mut |step, opened| {
                if step == Step::Opened && opened == path {
                    fixture.rename(name, "aside")?;
                    symlink(&target, &path);
                }
                Ok(())
            })
            .unwrap();
        let target = fixture.open("target");
        let names = at::entry_names(&target).unwrap();
        assert_eq!(names.count(), 0);
        let moved = at::kind(&fixture.open("aside"), OsStr::new("tools")).unwrap();
        assert_eq!(moved, at::EntryKind::Directory);
        fixture.assert_refused(name, "not a directory, or a symbolic link to one");
    }
}

/// A new directory is checked as an existing one before it gets its name.
#[test]
fn a_new_directory_that_is_opened_to_others_gets_no_name() {
    let fixture = Fixture::new();
    let error = fixture
        .folders
        .prepare_with(&fixture.volume, &mut |step, path| {
            if step == Step::ModeSet {
                set_mode(path, 0o777);
            }
            Ok(())
        })
        .unwrap_err();
    assert!(error.to_string().ends_with("other users can write to it"));
    assert_eq!(
        std::fs::symlink_metadata(fixture.path("gran/my-org.com"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    // The next start removes what the refused one left.
    assert!(fixture.exists("gran/.my-org.com.new"));
    fixture.prepare().unwrap();
    assert!(!fixture.exists("gran/.my-org.com.new"));
    assert_eq!(fixture.modes(), NEW_MODES);
}

/// A mount by hand makes cache directories without the lock.
#[test]
fn a_directory_that_appears_meanwhile_is_checked_and_not_replaced() {
    let name = "granary/my-org.com";
    let appears = |mode: u32| {
        let fixture = Fixture::new();
        let path = fixture.path(name);
        let mut inode = 0;
        let result = fixture
            .folders
            .prepare_with(&fixture.volume, &mut |step, created| {
                if step == Step::ModeSet && created == fixture.path("granary/.my-org.com.new") {
                    create_dir(&path);
                    set_mode(&path, mode);
                    inode = std::fs::symlink_metadata(&path)?.ino();
                }
                Ok(())
            })
            .map_err(|error| error.to_string());
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!((meta.ino(), meta.mode() & 0o7777), (inode, mode));
        assert!(!fixture.exists("granary/.my-org.com.new"));
        (fixture, result)
    };
    let (fixture, result) = appears(0o700);
    result.unwrap();
    fixture.check().unwrap();
    let (fixture, result) = appears(0o777);
    assert_eq!(
        result.unwrap_err(),
        format!(
            "{}: other users can write to it",
            fixture.path(name).display()
        )
    );
}

/// Old kernels and some filesystems have no rename that replaces nothing.
#[test]
fn a_rename_without_help_of_the_kernel_replaces_nothing_it_sees() {
    for code in [libc::ENOSYS, libc::EINVAL] {
        let fixture = Fixture::new();
        let parent = at::anchor(&fixture.scratch.0, false).unwrap();
        let rename = |to: &str| {
            rename_new_with(
                &fixture.open("gran"),
                &parent,
                OsStr::new("gran"),
                OsStr::new(to),
                |_, _, _| Err(io::Error::from_raw_os_error(code)),
            )
        };
        assert!(!rename("granary").unwrap());
        assert!(fixture.exists("gran"));
        assert!(rename("new").unwrap());
        assert!(!fixture.exists("gran"));
        assert!(fixture.exists("new"));
    }
    let fixture = Fixture::new();
    let error = rename_new_with(
        &fixture.open("gran"),
        &at::anchor(&fixture.scratch.0, false).unwrap(),
        OsStr::new("gran"),
        OsStr::new("new"),
        |_, _, _| Err(io::Error::from_raw_os_error(libc::EACCES)),
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
}
