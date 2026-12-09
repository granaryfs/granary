// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::fs::{File, symlink_metadata};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use granary_net::connection_card::{CardError, DecodedCard, ProfileName, decode, encode};
use granary_net::pin::SpkiPin;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, open};
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{UnlinkatFlags, geteuid, linkat, mkdir, symlinkat, unlinkat};

use super::{
    ProfileDirectory, ProfileLocation, ProfileMatches, ProfileStore, ProfileStoreError, RECORD_MAX,
    SaveFault,
};
use crate::fsguard::profile::MAX_REOPENS;
#[cfg(target_vendor = "apple")]
use crate::fsguard::testutil::{add_acl, remove_acl};
use crate::fsguard::testutil::{mkfifo, within_deadline};
use crate::overlay_test_support::ScratchDir;

const CASES: &str = include_str!("../../../granary-net/tests/fixtures/connection_card_cases.txt");

fn fixture(name: &str) -> Vec<u8> {
    let hex = CASES
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find_map(|(case, rest)| (case == name).then_some(rest.split_once('\t').unwrap().1))
        .unwrap();
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn record(line: &[u8]) -> Vec<u8> {
    [b"granary-profile-v1\n", line, b"\n"].concat()
}

fn alias() -> ProfileName {
    ProfileName::parse(b"alias").unwrap()
}

fn store(location: ProfileLocation) -> ProfileStore {
    ProfileStore::new(location, geteuid().as_raw())
}

fn open_fixture(path: &Path, flags: OFlag, mode: libc::mode_t) -> File {
    open(
        path,
        flags | OFlag::O_NOFOLLOW,
        Mode::from_bits_truncate(mode),
    )
    .unwrap()
    .into()
}

fn set_mode(path: &Path, mode: libc::mode_t) {
    let file = open_fixture(path, OFlag::O_RDONLY, 0);
    fchmod(&file, Mode::from_bits_truncate(mode)).unwrap();
}

fn write(path: &Path, bytes: &[u8]) {
    open_fixture(
        path,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC,
        0o600,
    )
    .write_all(bytes)
    .unwrap();
}

fn read(path: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    open_fixture(path, OFlag::O_RDONLY, 0)
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

fn dir(path: &Path) {
    mkdir(path, Mode::S_IRWXU).unwrap();
}

fn symlink(target: &Path, path: &Path) {
    symlinkat(target, AT_FDCWD, path).unwrap();
}

fn unlink(path: &Path) {
    unlinkat(AT_FDCWD, path, UnlinkatFlags::NoRemoveDir).unwrap();
}

fn assert_absent(path: &Path) {
    assert_eq!(
        symlink_metadata(path).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

fn locations(base: &Path) -> [(ProfileLocation, &str); 3] {
    [
        (
            ProfileLocation::XdgConfig(base.to_owned()),
            "granary/profiles",
        ),
        (
            ProfileLocation::Home(base.to_owned()),
            ".config/granary/profiles",
        ),
        (ProfileLocation::Override(base.to_owned()), ""),
    ]
}

#[test]
fn profile_store_loads_canonical_card() {
    let scratch = ScratchDir::new();
    let expiry = fixture("expiry-v1");
    let exact_record = record(&expiry);
    let real = scratch.0.join("real");
    let ancestor = scratch.0.join("ancestor");
    dir(&real);
    symlink(&real, &ancestor);

    for (index, relative) in ["granary/profiles", ".config/granary/profiles", ""]
        .into_iter()
        .enumerate()
    {
        let actual_base = real.join(format!("base-{index}"));
        let via_link = ancestor.join(format!("base-{index}"));
        let (location, _) = locations(&via_link)[index].clone();
        let store = store(location);
        if !relative.is_empty() {
            dir(&actual_base);
        }
        assert!(store.load(&alias()).unwrap().is_none());
        assert_absent(&actual_base.join(relative));
        let mut parent = actual_base.clone();
        if relative.is_empty() {
            dir(&parent);
        } else {
            for child in relative.split('/') {
                parent.push(child);
                dir(&parent);
            }
        }
        let target = parent.join("alias.card");
        write(&target, &exact_record);
        set_mode(&target, 0o400);
        let loaded = store.load(&alias()).unwrap().unwrap();
        assert_eq!(loaded.card().suggested_profile.as_str(), "demo");
        assert_eq!(loaded.canonical_text().as_bytes(), expiry);
        assert!(
            store
                .load(&ProfileName::parse(b"demo").unwrap())
                .unwrap()
                .is_none()
        );
        assert_eq!(read(&target), exact_record);
    }

    let missing = scratch.0.join("missing-xdg");
    assert!(
        store(ProfileLocation::XdgConfig(missing.clone()))
            .load(&alias())
            .unwrap()
            .is_none()
    );
    assert_absent(&missing);

    let target = real.join("alias.card");
    let store = store(ProfileLocation::Override(real));
    let mut no_final_lf = exact_record.clone();
    assert_eq!(no_final_lf.pop(), Some(b'\n'));
    let invalid_records = [
        record(&fixture("expiry-v1-uppercase")),
        record(&[b" ".as_slice(), &expiry].concat()),
        record(&[expiry.as_slice(), b"\t"].concat()),
        [b"granary-profile-v2\n".as_slice(), &expiry, b"\n"].concat(),
        no_final_lf,
        [exact_record.as_slice(), b"\n"].concat(),
        record(&fixture("unsupported-critical-field")),
    ];
    for bytes in invalid_records {
        write(&target, &bytes);
        assert!(matches!(
            store.load(&alias()),
            Err(ProfileStoreError::InvalidRecord { .. })
        ));
        assert_eq!(read(&target), bytes);
    }
    let max_card = fixture("max-size-extension");
    let max_record = record(&max_card);
    assert_eq!(max_record.len(), 1677);
    write(&target, &max_record);
    let loaded = store.load(&alias()).unwrap().unwrap();
    assert_eq!(loaded.canonical_text().as_bytes(), max_card);

    let oversized = vec![b'x'; 1678];
    write(&target, &oversized);
    assert!(matches!(
        store.load(&alias()),
        Err(ProfileStoreError::InvalidRecord { reason, .. })
            if reason == "profile record exceeds the byte limit"
    ));
    assert_eq!(read(&target), oversized);
    let no_publisher = record(&fixture("missing-publisher-key"));
    assert_eq!(
        decode(&fixture("missing-publisher-key")),
        Err(CardError::MissingPublisherKey)
    );
    write(&target, &no_publisher);
    assert!(matches!(
        store.load(&alias()),
        Err(ProfileStoreError::MissingPublisherKey { .. })
    ));
    assert_eq!(read(&target), no_publisher);
}

#[test]
fn profile_store_refuses_unsafe_entries() {
    let scratch = ScratchDir::new();
    let base = scratch.0.join("base");
    let link = scratch.0.join("link");
    let non_dir = scratch.0.join("non-dir");
    dir(&base);
    let bytes = record(&fixture("demo-v1"));
    write(&non_dir, &bytes);
    symlink(&base, &link);
    let mut trailing_slash = link.as_os_str().to_owned();
    trailing_slash.push("/");
    for path in [&link, Path::new(&trailing_slash), &non_dir, &link.join(".")] {
        for (location, _) in locations(path) {
            assert!(
                matches!(
                    store(location).load(&alias()),
                    Err(ProfileStoreError::UnsafeLocation { .. })
                ),
                "{}",
                path.display()
            );
        }
    }
    for mode in [0o720, 0o702] {
        set_mode(&base, mode);
        for (location, _) in locations(&base) {
            assert!(matches!(
                store(location).load(&alias()),
                Err(ProfileStoreError::UnsafeLocation { .. })
            ));
        }
    }
    set_mode(&base, 0o750);
    assert!(matches!(
        store(ProfileLocation::Override(base.clone())).load(&alias()),
        Err(ProfileStoreError::UnsafeLocation { .. })
    ));
    set_mode(&base, 0o700);
    for (location, _) in locations(&base) {
        let wrong_uid = geteuid().as_raw() ^ 1;
        assert!(matches!(
            ProfileStore::new(location, wrong_uid).load(&alias()),
            Err(ProfileStoreError::UnsafeLocation { .. })
        ));
    }
    assert!(matches!(
        store(ProfileLocation::Override(base.join("missing/leaf"))).load(&alias()),
        Err(ProfileStoreError::UnsafeLocation { .. })
    ));
    assert_absent(&base.join("missing"));

    let (home, managed) = check_managed_symlinks(&scratch.0, base);

    let target = managed.join("alias.card");
    write(&target, &bytes);
    for mode in [0o620, 0o602, 0o640] {
        set_mode(&target, mode);
        assert!(matches!(
            home.load(&alias()),
            Err(ProfileStoreError::UnsafeTarget { .. })
        ));
        assert_eq!(read(&target), bytes);
    }
    unlink(&target);

    symlink(&non_dir, &target);
    assert!(matches!(
        home.load(&alias()),
        Err(ProfileStoreError::UnsafeTarget { .. })
    ));
    assert_eq!(read(&non_dir), bytes);
    unlink(&target);
    linkat(AT_FDCWD, &non_dir, AT_FDCWD, &target, AtFlags::empty()).unwrap();
    assert!(matches!(
        home.load(&alias()),
        Err(ProfileStoreError::UnsafeTarget { .. })
    ));
    assert_eq!(read(&target), bytes);
    unlink(&target);

    mkfifo(&target);
    assert!(matches!(
        within_deadline("load a FIFO", move || home.load(&alias())),
        Err(ProfileStoreError::UnsafeTarget { .. })
    ));
    unlink(&target);

    #[cfg(target_vendor = "apple")]
    {
        let home = store(ProfileLocation::Override(managed));
        write(&target, &bytes);
        add_acl(&target, "everyone allow read");
        assert!(matches!(
            home.load(&alias()),
            Err(ProfileStoreError::UnsafeTarget { .. })
        ));
        assert_eq!(read(&target), bytes);
    }
}

#[test]
fn profile_store_refuses_unsafe_managed_directory_modes() {
    let scratch = ScratchDir::new();
    let base = scratch.0.join("base");
    dir(&base);
    let card = decode(&fixture("demo-v1")).unwrap();
    let name = alias();
    for (location, relative) in locations(&base) {
        let store = store(location.clone());
        store.save(&name, &card, None).unwrap();
        assert_eq!(store.load(&name).unwrap().as_ref(), Some(&card));

        let mut path = base.clone();
        for child in relative.split('/') {
            if !child.is_empty() {
                path.push(child);
            }
            let modes: &[libc::mode_t] = if child == ".config" {
                &[0o720, 0o702]
            } else {
                &[0o740, 0o720, 0o710, 0o704, 0o702, 0o701]
            };
            for &mode in modes {
                set_mode(&path, mode);
                let result = store.load(&name);
                assert!(
                    matches!(&result, Err(ProfileStoreError::UnsafeLocation { path: refused, .. }) if refused == &path),
                    "{location:?}, {} at mode {mode:03o}: {result:?}",
                    path.display()
                );
            }
            set_mode(&path, 0o700);
        }
    }
}

#[cfg(target_vendor = "apple")]
#[test]
fn profile_store_refuses_granting_directory_acls() {
    let scratch = ScratchDir::new();
    let card = decode(&fixture("demo-v1")).unwrap();
    let name = alias();
    let grant = "everyone allow list";
    let base = scratch.0.join("base");
    dir(&base);
    for (location, relative) in locations(&base) {
        let store = store(location);
        store.save(&name, &card, None).unwrap();
        assert_eq!(store.load(&name).unwrap().as_ref(), Some(&card));

        let mut path = base.clone();
        for child in std::iter::once("").chain(relative.split('/').filter(|s| !s.is_empty())) {
            if !child.is_empty() {
                path.push(child);
            }
            add_acl(&path, grant);
            assert_mode(&path, 0o700);
            let result = store.load(&name);
            assert!(
                matches!(&result, Err(ProfileStoreError::UnsafeLocation { path: refused, .. }) if refused == &path),
                "{} with a granting ACL: {result:?}",
                path.display()
            );
            remove_acl(&path, grant);
        }
    }
}

#[test]
fn profile_store_refuses_non_absolute_locations() {
    for base in [Path::new("relative"), Path::new("")] {
        for (location, _) in locations(base) {
            let result = store(location).load(&alias());
            assert!(
                matches!(&result, Err(ProfileStoreError::UnsafeLocation { path, reason })
                    if path == base && reason == "the profile base must be absolute"),
                "{base:?}: {result:?}"
            );
        }
    }
}

fn check_managed_symlinks(root: &Path, base: PathBuf) -> (ProfileStore, PathBuf) {
    let home = store(ProfileLocation::Home(base.clone()));
    let outside = root.join("outside");
    dir(&outside);
    let mut managed = base;
    for child in [".config", "granary", "profiles"] {
        managed.push(child);
        symlink(&outside, &managed);
        assert!(matches!(
            home.load(&alias()),
            Err(ProfileStoreError::UnsafeLocation { .. })
        ));
        unlink(&managed);
        dir(&managed);
    }

    (home, managed)
}

#[test]
fn profile_store_rechecks_snapshot_under_lock() {
    let scratch = ScratchDir::new();
    let location = ProfileLocation::Override(scratch.0.join("profiles"));
    let first = store(location.clone());
    let second = store(location);
    let name = alias();
    let target = scratch.0.join("profiles/alias.card");
    let initial = decode(&fixture("demo-v1")).unwrap();
    let extended = decode(&fixture("expiry-v1")).unwrap();
    let replacement = changed_card(&initial, &[[0x33; 32]], initial.card().publisher_key);

    first.save(&name, &initial, None).unwrap();
    assert_eq!(read(&target), record(&fixture("demo-v1")));
    let first_snapshot = first.load(&name).unwrap().unwrap();
    let second_snapshot = second.load(&name).unwrap().unwrap();
    assert_eq!(initial.card(), extended.card());
    second
        .save(&name, &extended, Some(&second_snapshot))
        .unwrap();
    assert!(matches!(
        first.save(&name, &replacement, Some(&first_snapshot)),
        Err(ProfileStoreError::Conflict { .. })
    ));
    assert_eq!(read(&target), record(&fixture("expiry-v1")));
    assert!(matches!(
        first.save(&name, &replacement, None),
        Err(ProfileStoreError::Conflict { .. })
    ));

    for mode in [0o620, 0o602, 0o640] {
        set_mode(&target, mode);
        assert!(matches!(
            first.save(&name, &replacement, Some(&extended)),
            Err(ProfileStoreError::UnsafeTarget { .. })
        ));
        assert_eq!(read(&target), record(&fixture("expiry-v1")));
        assert_absent(&target.with_file_name(".import.tmp"));
    }
    unlink(&target);
    assert!(matches!(
        first.save(&name, &replacement, Some(&extended)),
        Err(ProfileStoreError::Conflict { .. })
    ));
    assert_absent(&target);
}

#[test]
fn profile_store_interrupted_save_keeps_previous_record() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    let target = root.join("alias.card");
    let stage = root.join(".import.tmp");
    let name = alias();
    let mut store = store(ProfileLocation::Override(root.clone()));
    let initial = decode(&fixture("demo-v1")).unwrap();
    let extended = decode(&fixture("expiry-v1-uppercase")).unwrap();
    let initial_bytes = record(&fixture("demo-v1"));
    let extended_bytes = record(&fixture("expiry-v1"));

    store.save(&name, &initial, None).unwrap();
    assert_mode(&root, 0o700);
    assert_mode(&target, 0o600);
    assert_mode(&root.join(".import.lock"), 0o600);
    store.save_fault = Some(SaveFault::BeforeRename);
    assert!(matches!(
        store.save(&name, &extended, Some(&initial)),
        Err(ProfileStoreError::PreRenameIo { .. })
    ));
    assert_eq!(store.load(&name).unwrap(), Some(initial.clone()));
    assert_eq!(read(&target), initial_bytes);
    assert_eq!(read(&stage), extended_bytes);
    assert_mode(&stage, 0o600);

    store.save_fault = None;
    store.save(&name, &extended, Some(&initial)).unwrap();
    assert_eq!(read(&target), extended_bytes);
    assert_absent(&stage);

    symlink(&target, &stage);
    store.save_fault = Some(SaveFault::DirectorySync);
    assert!(matches!(
        store.save(&name, &initial, Some(&extended)),
        Err(ProfileStoreError::PostRenameSync { .. })
    ));
    assert_eq!(store.load(&name).unwrap(), Some(initial));
    assert_eq!(read(&target), initial_bytes);
    assert_absent(&stage);
}

#[test]
fn profile_store_reports_independent_matches() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    let store = store(ProfileLocation::Override(root.clone()));
    let input = decode(&fixture("demo-v1")).unwrap();
    let pin = input.card().pins[0];
    let key = input.card().publisher_key;
    let other_key = [0x22; 32];
    let pin_only = changed_card(&input, &[pin, [0x33; 32]], other_key);
    let publisher_only = changed_card(&input, &[[0x33; 32]], key);
    let unrelated = changed_card(&input, &[[0x33; 32]], other_key);

    assert_eq!(
        store.matches(&alias(), &input).unwrap(),
        ProfileMatches::default()
    );
    assert_absent(&root);
    for (name, card) in [
        ("pin-z", &pin_only),
        ("publisher", &publisher_only),
        ("alias", &input),
        ("other", &unrelated),
        ("pin-a", &pin_only),
        ("demo-backup", &input),
        ("demo", &input),
    ] {
        store
            .save(&ProfileName::parse(name.as_bytes()).unwrap(), card, None)
            .unwrap();
    }
    write(&root.join("bad.card"), b"corrupt");
    symlink(&root.join("alias.card"), &root.join("link.card"));
    write(&root.join("scratch"), b"ignored");
    let matches = store.matches(&alias(), &input).unwrap();
    let demo = ProfileName::parse(b"demo").unwrap();
    let backup = ProfileName::parse(b"demo-backup").unwrap();
    assert_eq!(
        matches.pin_matches,
        [
            (demo.clone(), pin),
            (backup.clone(), pin),
            (ProfileName::parse(b"pin-a").unwrap(), pin),
            (ProfileName::parse(b"pin-z").unwrap(), pin),
        ]
    );
    assert_eq!(
        matches.publisher_matches,
        [demo, backup, ProfileName::parse(b"publisher").unwrap()]
    );
    assert_eq!(
        matches.skipped,
        [OsString::from("bad.card"), OsString::from("link.card")]
    );
}

fn changed_card(input: &DecodedCard, pins: &[SpkiPin], key: [u8; 32]) -> DecodedCard {
    let mut card = input.card().clone();
    card.pins = pins.to_vec();
    card.publisher_key = key;
    decode(encode(&card).unwrap().as_bytes()).unwrap()
}

fn assert_mode(path: &Path, expected: u32) {
    assert_eq!(
        symlink_metadata(path).unwrap().mode() & 0o777,
        expected,
        "{}",
        path.display()
    );
}

#[test]
fn profile_store_refuses_busy_lock() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    let location = ProfileLocation::Override(root.clone());
    let first = store(location.clone());
    let second = store(location);
    let name = alias();
    let target = root.join("alias.card");
    let initial = decode(&fixture("demo-v1")).unwrap();
    let next = decode(&fixture("expiry-v1")).unwrap();
    first.save(&name, &initial, None).unwrap();

    let holder = open_fixture(&root.join(".import.lock"), OFlag::O_RDWR, 0);
    holder.try_lock().unwrap();
    let busy_name = name.clone();
    let busy_initial = initial.clone();
    let busy_next = next.clone();
    assert!(matches!(
        within_deadline("save while another handle holds .import.lock", move || {
            second.save(&busy_name, &busy_next, Some(&busy_initial))
        }),
        Err(ProfileStoreError::LockBusy)
    ));
    assert_eq!(read(&target), record(&fixture("demo-v1")));
    assert_absent(&root.join(".import.tmp"));

    drop(holder);
    first.save(&name, &next, Some(&initial)).unwrap();
    assert_eq!(read(&target), record(&fixture("expiry-v1")));
}

#[test]
fn profile_store_creates_only_below_admitted_directories() {
    let scratch = ScratchDir::new();
    let real = scratch.0.join("real");
    let ancestor = scratch.0.join("ancestor");
    dir(&real);
    symlink(&real, &ancestor);
    let name = alias();
    let card = decode(&fixture("expiry-v1-uppercase")).unwrap();
    let bytes = record(&fixture("expiry-v1"));

    let mut xdg = store(ProfileLocation::XdgConfig(ancestor.join("nested/config")));
    assert!(xdg.load(&name).unwrap().is_none());
    assert_absent(&real.join("nested"));
    xdg.save_fault = Some(SaveFault::BeforeRename);
    assert!(matches!(
        xdg.save(&name, &card, None),
        Err(ProfileStoreError::PreRenameIo { .. })
    ));
    assert!(xdg.load(&name).unwrap().is_none());
    xdg.save_fault = None;
    xdg.save(&name, &card, None).unwrap();
    for dir in [
        "nested",
        "nested/config",
        "nested/config/granary",
        "nested/config/granary/profiles",
    ] {
        assert_mode(&real.join(dir), 0o700);
    }
    assert_eq!(
        read(&real.join("nested/config/granary/profiles/alias.card")),
        bytes
    );

    dir(&real.join("home"));
    let home = store(ProfileLocation::Home(ancestor.join("home")));
    home.save(&name, &card, None).unwrap();
    for dir in [
        "home/.config",
        "home/.config/granary",
        "home/.config/granary/profiles",
    ] {
        assert_mode(&real.join(dir), 0o700);
    }
    assert_eq!(
        read(&real.join("home/.config/granary/profiles/alias.card")),
        bytes
    );

    let override_store = store(ProfileLocation::Override(ancestor.join("override/")));
    override_store.save(&name, &card, None).unwrap();
    assert_mode(&real.join("override"), 0o700);
    assert_eq!(read(&real.join("override/alias.card")), bytes);
    let missing_parent = store(ProfileLocation::Override(ancestor.join("missing/override")));
    assert!(matches!(
        missing_parent.save(&name, &card, None),
        Err(ProfileStoreError::UnsafeLocation { .. })
    ));
    assert_absent(&real.join("missing"));

    let unsafe_ancestor = real.join("shared");
    dir(&unsafe_ancestor);
    set_mode(&unsafe_ancestor, 0o770);
    let unsafe_xdg = store(ProfileLocation::XdgConfig(unsafe_ancestor.join("new/base")));
    assert!(matches!(
        unsafe_xdg.save(&name, &card, None),
        Err(ProfileStoreError::UnsafeLocation { .. })
    ));
    assert_absent(&unsafe_ancestor.join("new"));

    let base_link = real.join("base-link");
    symlink(&real, &base_link);
    let mut slash = base_link.as_os_str().to_owned();
    slash.push("/");
    for base in [&base_link, Path::new(&slash)] {
        for (location, _) in locations(base) {
            assert!(matches!(
                store(location).save(&name, &card, None),
                Err(ProfileStoreError::UnsafeLocation { .. })
            ));
        }
    }
    assert_absent(&real.join("alias.card"));
    assert_absent(&real.join("granary"));
    let managed_home = real.join("managed-home");
    dir(&managed_home);
    let home = store(ProfileLocation::Home(managed_home.clone()));
    let mut managed = managed_home;
    for child in [".config", "granary", "profiles"] {
        managed.push(child);
        symlink(&real, &managed);
        assert!(matches!(
            home.save(&name, &card, None),
            Err(ProfileStoreError::UnsafeLocation { .. })
        ));
        unlink(&managed);
        dir(&managed);
    }
    assert_absent(&real.join(".import.lock"));
    assert_absent(&managed.join("alias.card"));
}

#[test]
fn profile_store_refuses_missing_home_base() {
    let scratch = ScratchDir::new();
    let missing = scratch.0.join("missing-home");
    let store = store(ProfileLocation::Home(missing.clone()));
    let card = decode(&fixture("demo-v1")).unwrap();

    assert!(matches!(
        store.load(&alias()),
        Err(ProfileStoreError::UnsafeLocation { .. })
    ));
    assert_absent(&missing);
    assert!(matches!(
        store.save(&alias(), &card, None),
        Err(ProfileStoreError::UnsafeLocation { .. })
    ));
    assert_absent(&missing);
}

#[test]
fn profile_store_refuses_unsafe_lock() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    dir(&root);
    let lock = root.join(".import.lock");
    let outside = scratch.0.join("elsewhere");
    write(&outside, b"keep");
    let store = store(ProfileLocation::Override(root.clone()));
    let card = decode(&fixture("demo-v1")).unwrap();
    let assert_refusal = |result, expected: &str| {
        let Err(ProfileStoreError::UnsafeLocation { path, reason }) = result else {
            panic!(
                "expected unsafe lock at {} ({expected}), got {result:?}",
                lock.display()
            );
        };
        assert_eq!(path, lock);
        assert_eq!(reason, expected);
    };
    for hard in [false, true] {
        let expected = if hard {
            linkat(AT_FDCWD, &outside, AT_FDCWD, &lock, AtFlags::empty()).unwrap();
            format!(
                "{} has 2 links; a profile store file must have exactly one",
                lock.display()
            )
        } else {
            symlink(&outside, &lock);
            nix::errno::Errno::ELOOP.to_string()
        };
        assert_refusal(store.save(&alias(), &card, None), &expected);
        assert_eq!(read(&outside), b"keep");
        unlink(&lock);
    }

    for mode in [0o640, 0o620] {
        write(&lock, b"keep");
        set_mode(&lock, mode);
        assert_refusal(
            store.save(&alias(), &card, None),
            &format!("permissions {mode:03o} grant unsafe access to group or other"),
        );
        assert_eq!(read(&lock), b"keep");
        unlink(&lock);
    }

    #[cfg(target_vendor = "apple")]
    {
        write(&lock, b"keep");
        add_acl(&lock, "everyone allow read");
        assert_refusal(
            store.save(&alias(), &card, None),
            &format!(
                "{lock}: an ACL entry grants access; a profile store file must not carry any ACL ALLOW entry. Run: chmod -N {lock}",
                lock = lock.display()
            ),
        );
        assert_eq!(read(&lock), b"keep");
        unlink(&lock);
    }

    mkfifo(&lock);
    fchmod(
        open_fixture(&lock, OFlag::O_RDONLY | OFlag::O_NONBLOCK, 0),
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .unwrap();
    assert_eq!(symlink_metadata(&lock).unwrap().mode() & 0o777, 0o600);
    assert_refusal(
        within_deadline("save with a FIFO at .import.lock", move || {
            store.save(&alias(), &card, None)
        }),
        &format!("{} is not a regular file", lock.display()),
    );
    assert!(symlink_metadata(&lock).unwrap().file_type().is_fifo());
    assert_absent(&root.join("alias.card"));
    assert_absent(&root.join(".import.tmp"));
}

#[test]
fn profile_store_readers_see_whole_records_during_replacement() {
    let scratch = ScratchDir::new();
    let location = ProfileLocation::Override(scratch.0.join("profiles"));
    let target = location.base().join("alias.card");
    let writer = store(location.clone());
    let reader = store(location);
    let name = alias();
    let first = decode(&fixture("demo-v1")).unwrap();
    let second = decode(&fixture("expiry-v1")).unwrap();
    writer.save(&name, &first, None).unwrap();

    let ready = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| {
            ready.wait();
            for _ in 0..2048 {
                match reader.load(&name) {
                    Ok(Some(saved)) => assert!(saved == first || saved == second),
                    Err(ProfileStoreError::Conflict { path }) if path == target => {}
                    other => {
                        panic!("expected a whole record or a retryable conflict, got {other:?}")
                    }
                }
            }
        });
        ready.wait();
        let (mut old, mut new) = (&first, &second);
        for _ in 0..128 {
            writer.save(&name, new, Some(old)).unwrap();
            std::mem::swap(&mut old, &mut new);
        }
        reading.join().unwrap();
    });
}

#[test]
fn profile_store_read_replacement_retries_are_bounded() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    let location = ProfileLocation::Override(root.clone());
    let writer = store(location.clone());
    let name = alias();
    let first = decode(&fixture("demo-v1")).unwrap();
    let second = decode(&fixture("expiry-v1")).unwrap();
    writer.save(&name, &first, None).unwrap();
    let directory = ProfileDirectory::open(&location, geteuid().as_raw(), false)
        .unwrap()
        .unwrap();
    let (mut old, mut new) = (&first, &second);

    // Retire each opened inode before its link count is checked. Leave the
    // final open alone to verify that the last permitted attempt can succeed.
    let mut opens = 0;
    let saved = directory
        .read("alias.card", RECORD_MAX, || {
            opens += 1;
            if opens <= MAX_REOPENS {
                writer.save(&name, new, Some(old)).unwrap();
                std::mem::swap(&mut old, &mut new);
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(opens, MAX_REOPENS + 1);
    assert_eq!(saved, record(old.canonical_text().as_bytes()));

    // Replace the record on the last attempt too and require a conflict.
    opens = 0;
    let result = directory.read("alias.card", RECORD_MAX, || {
        opens += 1;
        assert!(opens <= MAX_REOPENS + 1);
        writer.save(&name, new, Some(old)).unwrap();
        std::mem::swap(&mut old, &mut new);
    });
    assert_eq!(opens, MAX_REOPENS + 1);
    assert!(
        matches!(result, Err(ProfileStoreError::Conflict { path }) if path == root.join("alias.card"))
    );
    assert_eq!(writer.load(&name).unwrap().as_ref(), Some(old));
}

#[test]
fn profile_store_reopens_an_unlinked_record_without_replacement() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    let location = ProfileLocation::Override(root.clone());
    let saved = store(location.clone());
    let name = alias();
    let card = decode(&fixture("demo-v1")).unwrap();
    saved.save(&name, &card, None).unwrap();
    let directory = ProfileDirectory::open(&location, geteuid().as_raw(), false)
        .unwrap()
        .unwrap();
    let target = root.join("alias.card");

    let result = directory.read("alias.card", RECORD_MAX, || unlink(&target));
    assert!(result.unwrap().is_none());
    assert!(saved.load(&name).unwrap().is_none());
}

#[test]
fn profile_store_checks_custody_of_nonregular_replacement() {
    let scratch = ScratchDir::new();
    let root = scratch.0.join("profiles");
    let location = ProfileLocation::Override(root.clone());
    let saved = store(location.clone());
    let card = decode(&fixture("demo-v1")).unwrap();
    saved.save(&alias(), &card, None).unwrap();
    let directory = ProfileDirectory::open(&location, geteuid().as_raw(), false)
        .unwrap()
        .unwrap();
    let target = root.join("alias.card");

    let result = directory.read("alias.card", RECORD_MAX, || {
        unlink(&target);
        symlink(Path::new("missing"), &target);
    });
    assert!(matches!(
        result,
        Err(ProfileStoreError::UnsafeTarget { path, reason })
            if path == target && reason == std::io::Error::from_raw_os_error(libc::ELOOP).to_string()
    ));
}
