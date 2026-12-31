// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::fsguard::open_regular_read;
use crate::fsguard::testutil::{create_dir, remove_file, set_mode, symlink, write};
use crate::overlay_test_support::{Paths, runtime_workspace_scratch};
use granary_store::crypto::{mldsa87, mldsa87_p384};
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags, renameat};
use nix::sys::stat::Mode;
use nix::unistd::{linkat, mkdir};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::process::Command;

const SUITE: SignatureSuite = SignatureSuite::Mldsa87;
const CHILD_PATH: &str = "GRANARY_TEST_SIGNING_KEY_DEATH_PATH";

/// Allocate key paths in this worktree's build directory.
fn paths() -> Paths {
    let base = runtime_workspace_scratch().unwrap();
    assert!(matches!(
        mkdir(&base, Mode::S_IRWXU),
        Ok(()) | Err(Errno::EEXIST)
    ));
    assert!(signing_seed_paths(&base.join("key"), uid()).is_ok());
    Paths::with_store_base(&base)
}

/// Reads the effective owner identity used by the custody checks.
fn uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Reads the fixture's planted public contents for a no-overwrite assertion.
fn read_public(path: &Path) -> Vec<u8> {
    let mut file = open_regular_read(path).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn creates_both_files_once_and_loads_the_same_key() {
    for suite in [SignatureSuite::Mldsa87, SignatureSuite::Mldsa87P384] {
        let fixture = paths();
        let created = create_signing_key(&fixture.seed, uid(), suite).unwrap();
        let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
        assert_eq!(
            key_paths.seed().symlink_metadata().unwrap().mode() & 0o077,
            0
        );
        let loaded = load_signing_key(&fixture.seed, uid()).unwrap();
        assert_eq!(loaded.signer.fingerprint(), created.signer.fingerprint());
        assert_eq!(loaded.key_identity, created.key_identity);
        let pin = loaded.signer.fingerprint();
        let input = [
            b"disk-loaded key".as_slice(),
            &[suite.algorithm() as u8],
            pin.digest(),
        ]
        .concat();
        let first = loaded.signer.sign(&input).unwrap();
        let second = loaded.signer.sign(&input).unwrap();
        assert_ne!(first, second);
        let verify = match suite {
            SignatureSuite::Mldsa87 => mldsa87::verify_pinned,
            SignatureSuite::Mldsa87P384 => mldsa87_p384::verify_pinned,
        };
        for signature in [&first, &second] {
            verify(pin, loaded.signer.public_key(), &input, signature).unwrap();
        }
        assert_eq!(
            format!("{loaded:?}"),
            format!(
                "LoadedSigner {{ signer: Signer {{ suite: {suite:?}, fingerprint: {pin:?}, .. }}, key_identity: {:?} }}",
                loaded.key_identity
            )
        );
        let error = create_signing_key(&fixture.seed, uid(), suite).unwrap_err();
        assert!(
            error.contains("both signing key files already exist"),
            "{error}"
        );
        assert_eq!(
            load_signing_key(&fixture.seed, uid()).unwrap().key_identity,
            created.key_identity
        );
    }
}

#[test]
fn public_file_alone_is_preserved() {
    let fixture = paths();
    let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    write(key_paths.public(), b"planted public data");
    for error in [
        create_signing_key(&fixture.seed, uid(), SUITE).unwrap_err(),
        load_signing_key(&fixture.seed, uid()).unwrap_err(),
    ] {
        assert!(error.ends_with(
            "public fingerprint file exists but the private signing key is missing, so keep the files and create a new pair at another path"
        ), "{error}");
    }
    assert_eq!(read_public(key_paths.public()), b"planted public data");
    assert!(!path_present(key_paths.seed()).unwrap());
}

#[test]
fn load_uses_private_mode_and_link_checks() {
    let fixture = paths();
    create_signing_key(&fixture.seed, uid(), SUITE).unwrap();
    set_mode(&fixture.seed, 0o640);
    let mode = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(mode.contains("permissions are 640"), "{mode}");
    set_mode(&fixture.seed, 0o400);
    load_signing_key(&fixture.seed, uid()).unwrap();
    let link = fixture.seed.with_extension("alias");
    linkat(AT_FDCWD, &fixture.seed, AT_FDCWD, &link, AtFlags::empty()).unwrap();
    let hard_link = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(hard_link.contains("link"), "{hard_link}");
    remove_file(&fixture.seed);
    symlink(&link, &fixture.seed);
    let symlink = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(symlink.contains("symlink"), "{symlink}");
}

#[test]
fn load_does_not_follow_the_public_sidecar() {
    let fixture = paths();
    create_signing_key(&fixture.seed, uid(), SUITE).unwrap();
    let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    let target = key_paths.public().with_extension("real");
    renameat(AT_FDCWD, key_paths.public(), AT_FDCWD, &target).unwrap();
    symlink(&target, key_paths.public());
    let error = load_signing_key(&fixture.seed, uid()).unwrap_err();
    let pair = format!(
        "{} and {}",
        key_paths.seed().display(),
        key_paths.public().display()
    );
    assert_eq!(error, format!("{pair}: public key sidecar is a symlink"));

    remove_file(key_paths.public());
    create_dir(key_paths.public());
    let error = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert_eq!(
        error,
        format!("{pair}: public key sidecar is not a regular file")
    );

    if uid() != 0 {
        let denied = target.with_extension("denied");
        create_signing_key(&denied, uid(), SUITE).unwrap();
        let sidecar = signing_seed_paths(&denied, uid()).unwrap();
        set_mode(sidecar.public(), 0);
        let error = load_signing_key(&denied, uid()).unwrap_err();
        let cause = io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(
            error,
            format!(
                "{} and {}: cannot open public key sidecar: {cause}",
                sidecar.seed().display(),
                sidecar.public().display()
            )
        );
    }
}

#[test]
fn signing_key_death_child() {
    let Some(path) = std::env::var_os(CHILD_PATH) else {
        return;
    };
    let paths = signing_seed_paths(Path::new(&path), uid()).unwrap();
    create_with(&paths, SUITE, || std::process::exit(91)).unwrap();
    panic!("the child survived the installed-private-file boundary");
}

#[test]
fn death_after_private_install_leaves_a_refused_partial_pair() {
    let fixture = paths();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signing_key_files::tests::signing_key_death_child",
        ])
        .env(CHILD_PATH, &fixture.seed)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(91));
    let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    let before = key_paths.seed().symlink_metadata().unwrap();
    assert!(!path_present(key_paths.public()).unwrap());
    for error in [
        create_signing_key(&fixture.seed, uid(), SUITE).unwrap_err(),
        load_signing_key(&fixture.seed, uid()).unwrap_err(),
    ] {
        assert!(
            error.ends_with("private signing key exists but its public fingerprint file is missing, so keep the files and create a new pair at another path"),
            "{error}"
        );
    }
    let after = key_paths.seed().symlink_metadata().unwrap();
    assert_eq!(
        (after.dev(), after.ino(), after.len()),
        (before.dev(), before.ino(), before.len())
    );
    assert!(!path_present(key_paths.public()).unwrap());
}

#[test]
fn load_refuses_a_private_file_owned_by_another_uid() {
    let fixture = paths();
    create_signing_key(&fixture.seed, uid(), SUITE).unwrap();
    let mut key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    let owner = key_paths.seed().symlink_metadata().unwrap().uid();
    let checked_uid = owner ^ 1;
    key_paths.set_euid_for_test(checked_uid);
    let error = load_from_paths(&key_paths).unwrap_err();
    assert!(
        error.contains(&format!(
            "owned by uid {owner}, but the running uid is {checked_uid}"
        )),
        "{error}"
    );
}

#[test]
fn path_presence_preserves_the_stat_error() {
    let fixture = paths();
    write(&fixture.seed, b"");
    let path = fixture.seed.join("child");
    let cause = io::Error::from_raw_os_error(libc::ENOTDIR);
    assert_eq!(
        path_present(&path),
        Err(format!("{}: {cause}", path.display()))
    );
}

#[cfg(target_vendor = "apple")]
#[test]
fn load_refuses_a_granting_acl_on_the_private_descriptor() {
    use crate::fsguard::testutil::{add_acl, remove_acl};

    let fixture = paths();
    create_signing_key(&fixture.seed, uid(), SUITE).unwrap();
    let entry = "everyone allow read";
    add_acl(&fixture.seed, entry);
    let error = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(error.contains("ACL"), "{error}");
    remove_acl(&fixture.seed, entry);
    load_signing_key(&fixture.seed, uid()).unwrap();
}

#[test]
fn creation_preserves_a_sidecar_that_appears_after_the_private_install() {
    let fixture = paths();
    let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    let error = create_with(&key_paths, SUITE, || {
        assert!(path_present(key_paths.seed()).unwrap());
        write(key_paths.public(), b"competing sidecar");
    })
    .unwrap_err();
    assert!(
        error.contains("public fingerprint file appeared during creation"),
        "{error}"
    );
    assert_eq!(read_public(key_paths.public()), b"competing sidecar");
    assert!(load_signing_key(&fixture.seed, uid()).is_err());
}

#[test]
fn load_refuses_overlength_files() {
    let fixture = paths();
    create_signing_key(&fixture.seed, uid(), SUITE).unwrap();
    let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    write(
        key_paths.public(),
        &[0; signing_key_file::PUBLIC_MAX_BYTES + 1],
    );
    let public = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(
        public.contains("public fingerprint file exceeds its size limit"),
        "{public}"
    );
    write(
        key_paths.seed(),
        &[0; signing_key_file::PRIVATE_MAX_BYTES + 1],
    );
    let private = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(
        private.contains("private signing key file exceeds its size limit"),
        "{private}"
    );
}

#[test]
fn load_refuses_another_keys_valid_public_fingerprint() {
    let fixture = paths();
    let first = create_signing_key(&fixture.seed, uid(), SUITE).unwrap();
    let other = create_signing_key(&fixture.seed.with_extension("second"), uid(), SUITE).unwrap();
    let key_paths = signing_seed_paths(&fixture.seed, uid()).unwrap();
    assert_ne!(first.signer.fingerprint(), other.signer.fingerprint());
    let wrong = other.signer.fingerprint().to_string();
    write(key_paths.public(), wrong.as_bytes());
    let error = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(
        error.contains("public fingerprint does not match the private key"),
        "{error}"
    );
}

#[test]
fn both_missing_files_are_reported() {
    let fixture = paths();
    let error = load_signing_key(&fixture.seed, uid()).unwrap_err();
    assert!(
        error.ends_with("both signing key files are missing"),
        "{error}"
    );
}

#[test]
fn restrictive_umask_reports_installed_pair() {
    const CHILD: &str = "GRANARY_TEST_SIGNING_KEY_UMASK_PATH";
    if let Some(path) = std::env::var_os(CHILD) {
        let path = Path::new(&path);
        nix::sys::stat::umask(Mode::S_IRUSR);
        let result = create_signing_key(path, uid(), SUITE);
        let paths = signing_seed_paths(path, uid()).unwrap();
        assert_eq!(
            paths.seed().symlink_metadata().unwrap().mode() & 0o777,
            0o200
        );
        assert_eq!(
            paths.public().symlink_metadata().unwrap().mode() & 0o777,
            0o266
        );
        if uid() != 0 {
            let error = result.unwrap_err();
            assert!(
                error.contains("both signing key files were installed"),
                "{error}"
            );
            assert!(error.ends_with("keep both files and check their permissions and fingerprint before loading again"), "{error}");
            set_mode(paths.seed(), 0o600);
            set_mode(paths.public(), 0o644);
            load_signing_key(path, uid()).unwrap();
        } else {
            result.unwrap();
        }
        return;
    }
    let fixture = paths();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signing_key_files::tests::restrictive_umask_reports_installed_pair",
        ])
        .env(CHILD, &fixture.seed)
        .status()
        .unwrap();
    assert!(result.success(), "{result}");
}
