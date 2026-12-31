// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::{fsguard::create_regular_exclusive, open_directory, overlay_test_support::Paths};
use std::{io::Write as _, os::unix::fs::MetadataExt as _};

#[test]
fn ed25519_sidecar_open_errors_keep_their_wording() {
    use crate::fsguard::testutil::{create_dir, remove_file, set_mode, symlink, write};

    let fixture = Paths::new();
    let public = public_key_path(&fixture.seed);
    let path = public.display();
    symlink(&fixture.seed, &public);
    let error = read_public_key_sidecar(&public).unwrap_err();
    assert_eq!(
        error,
        format!("{path} is a symlink; the public key sidecar is refused rather than followed")
    );

    remove_file(&public);
    create_dir(&public);
    let error = read_public_key_sidecar(&public).unwrap_err();
    assert_eq!(
        error,
        format!("{path}: {path} is not a regular file (the public key beside the seed)")
    );

    if nix::unistd::geteuid().as_raw() != 0 {
        let denied = public.with_extension("denied");
        write(&denied, b"");
        set_mode(&denied, 0);
        let cause = io::Error::from_raw_os_error(libc::EACCES);
        let error = read_public_key_sidecar(&denied).unwrap_err();
        assert_eq!(
            error,
            format!(
                "{}: {cause} (the public key beside the seed)",
                denied.display()
            )
        );
    }
}

/// A failed open and either failed sync must identify the operation that stopped publication.
#[test]
fn publish_syncs_seed_then_parent_and_refuses_either_failure() {
    use crate::fsguard::at;
    use std::ffi::OsStr;

    let fixture = Paths::new();
    let root = fixture.seed.parent().unwrap();
    let held = open_directory(root).unwrap();
    let name = OsStr::new("keys");
    at::make_directory(&held, name, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let path = root.join(name).join("seed");
    let mut file = create_regular_exclusive(&path).unwrap();
    let (key, seed) = SigningKey::generate().unwrap();
    file.write_all(&seed).unwrap();
    let paths = signing_seed_paths(&path, file.metadata().unwrap().uid()).unwrap();
    let parent = open_directory(paths.seed().parent().unwrap()).unwrap();
    let expected = [
        FileIdentity::from_file(&file).unwrap(),
        FileIdentity::from_file(&parent).unwrap(),
    ];
    let control = paths.load().unwrap();
    assert_eq!(control.key.public_key(), key.public_key());
    for failure in [Some(1), Some(2), None] {
        let mut synced = Vec::new();
        let result = paths.load_for_publish_with(|mut descriptor| {
            use std::io::Seek as _;
            if synced.is_empty() {
                assert_eq!(descriptor.stream_position()?, 0, "seed read before sync");
            }
            synced.push(FileIdentity::from_file(descriptor)?);
            if Some(synced.len()) == failure {
                return Err(std::io::Error::other("injected sync failure"));
            }
            descriptor.sync_all()
        });
        if let Some(count) = failure {
            assert!(
                result.is_err(),
                "publish returned a key despite sync failure"
            );
            let error = result.err().unwrap();
            assert!(error.contains("injected sync failure"));
            let target = if count == 1 { "seed" } else { "directory" };
            assert!(
                error.contains(&format!("file system that can sync the {target}")),
                "{error}"
            );
            assert_eq!(synced, expected.get(..count).unwrap());
        } else {
            let loaded = result.unwrap();
            assert_eq!(synced, expected);
            assert_eq!(loaded.seed_identity, control.seed_identity);
            assert_eq!(loaded.key.public_key(), key.public_key());
        }
    }

    let error = paths
        .load_for_publish_with(|file| {
            file.sync_all()?;
            at::rename_file(&parent, &held, name, &held, OsStr::new("moved"))
        })
        .err()
        .unwrap();
    assert!(
        error.contains("cannot open signing seed directory") && error.contains("read permission"),
        "{error}"
    );
}
