// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::{ProfileStore, overlay_test_support::ScratchDir};
use granary_net::connection_card::{ProfileName, decode, fixtures::fixture};

#[test]
fn profile_open_reports_operational_errors_as_io() {
    let path = Path::new("/profiles/example.card");
    for errno in [
        libc::EMFILE,
        libc::ENFILE,
        libc::EIO,
        libc::ESTALE,
        libc::ENOMEM,
        libc::ETIMEDOUT,
        libc::EAGAIN,
        libc::ENOSPC,
        libc::EDQUOT,
        libc::EINTR,
    ] {
        let error = read_open_error(path, io::Error::from_raw_os_error(errno));
        match error {
            ProfileStoreError::PreRenameIo {
                path: reported,
                source,
            } => {
                assert_eq!(reported, path);
                assert_eq!(source.raw_os_error(), Some(errno));
            }
            other => panic!("expected I/O failure for errno {errno}, got {other:?}"),
        }
    }
}

#[test]
fn profile_open_preserves_unsafe_target_errors() {
    let path = Path::new("/profiles/example.card");
    let error = read_open_error(
        path,
        io::Error::new(io::ErrorKind::InvalidData, "not a regular file"),
    );
    assert!(matches!(
        error,
        ProfileStoreError::UnsafeTarget { path: reported, .. } if reported == path
    ));
}

const LEAF: &str = "alias.card";

fn alias() -> ProfileName {
    ProfileName::parse(b"alias").unwrap()
}

fn saved_profile() -> (ScratchDir, ProfileDirectory, ProfileStore) {
    let scratch = ScratchDir::new();
    let location = ProfileLocation::Override(scratch.0.join("profiles"));
    let uid = nix::unistd::geteuid().as_raw();
    let store = ProfileStore::new(location.clone(), uid);
    store
        .save(&alias(), &decode(&fixture("demo-v1")).unwrap(), None)
        .unwrap();
    let directory = ProfileDirectory::open(&location, uid, false)
        .unwrap()
        .unwrap();
    (scratch, directory, store)
}

#[test]
fn profile_store_read_replacement_retries_are_bounded() {
    fn profile_record(card: &[u8]) -> Vec<u8> {
        [b"granary-profile-v1\n", card, b"\n"].concat()
    }

    let (_scratch, directory, store) = saved_profile();
    let _lock = directory.try_lock().unwrap();
    // Retire every opened inode except the last permitted attempt.
    let expected = profile_record(&fixture("noncritical-extension"));
    let mut opens = 0;
    let saved = directory
        .read(LEAF, expected.len(), || {
            opens += 1;
            if opens < MAX_REOPENS {
                directory.publish(LEAF, &opens.to_le_bytes(), None).unwrap();
            } else if opens == MAX_REOPENS {
                directory.publish(LEAF, &expected, None).unwrap();
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(opens, MAX_REOPENS + 1);
    assert_eq!(saved, expected);

    // Replacing the last inode too must surface the conflict.
    let card = fixture("expiry-v1");
    let record = profile_record(&card);
    opens = 0;
    let result = directory.read(LEAF, record.len(), || {
        opens += 1;
        assert!(opens <= MAX_REOPENS + 1);
        if opens == MAX_REOPENS + 1 {
            directory.publish(LEAF, &record, None).unwrap();
        } else {
            directory.publish(LEAF, &opens.to_le_bytes(), None).unwrap();
        }
    });
    assert_eq!(opens, MAX_REOPENS + 1);
    assert!(
        matches!(result, Err(ProfileStoreError::Conflict { path }) if path == directory.path().join(LEAF))
    );
    assert_eq!(
        directory.read(LEAF, record.len(), || {}).unwrap().unwrap(),
        record
    );
    assert_eq!(store.load(&alias()).unwrap(), Some(decode(&card).unwrap()));
}

#[test]
fn profile_store_reopens_an_unlinked_record_without_replacement() {
    let (_scratch, directory, store) = saved_profile();
    let result = directory.read(LEAF, 16, || {
        at::unlink_file(&directory.directory, OsStr::new(LEAF)).unwrap();
    });
    assert!(result.unwrap().is_none());
    assert!(directory.read(LEAF, 16, || {}).unwrap().is_none());
    assert!(store.load(&alias()).unwrap().is_none());
}

#[test]
fn profile_store_checks_custody_of_nonregular_replacement() {
    let (_scratch, directory, _store) = saved_profile();
    let result = directory.read(LEAF, 16, || {
        at::unlink_file(&directory.directory, OsStr::new(LEAF)).unwrap();
        nix::unistd::symlinkat("missing", &directory.directory, LEAF).unwrap();
    });
    assert!(matches!(
        result,
        Err(ProfileStoreError::UnsafeTarget { path, reason })
            if path == directory.path().join(LEAF) && reason == io::Error::from_raw_os_error(libc::ELOOP).to_string()
    ));
}
