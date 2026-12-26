// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! I/O of the check that `gran publish` makes before a new publication.

use super::*;
use crate::{LocalWorkRefusal, PublicationStoreError, PublicationStoreErrorKind};

/// The check on a store after a clean unmount, and its area.
fn check(
    io: &SimIo,
    client: &WritableStore<SimIo>,
) -> (std::path::PathBuf, Result<(), PublicationStoreError>) {
    let ownership = io
        .tree()
        .into_keys()
        .find(|path| path.ends_with("ownership"));
    let area = ownership.unwrap().parent().unwrap().to_owned();
    let result = check_for(
        io,
        &area,
        &client.snapshot().scope,
        &client.snapshot().volume,
    );
    (area, result)
}

/// The check on the mount state at `area`, for the given scope and volume.
fn check_for(
    io: &SimIo,
    area: &std::path::Path,
    scope: &granary_core::retained_submission::Scope,
    volume: &granary_core::root::VolumeName,
) -> Result<(), PublicationStoreError> {
    crate::writable_store::check_no_local_work(
        &mut io.clone(),
        &crate::FaultControl::default(),
        area,
        scope,
        volume,
    )
}

/// Every sync, listing, length and read of the mount state that fails is an I/O
/// error that names its own path. It is not reported as damage.
#[test]
fn a_failed_read_or_sync_is_an_io_error_of_its_own_file() {
    let (_scratch, io, client, _authority) = released_then_reopened();
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    for (operation, name) in [
        ("dir_sync", ""),
        ("dir_sync", "staging"),
        ("length", "journal"),
        ("sync", "journal"),
        ("length", "ownership"),
        ("length", "writer"),
        ("read", "writer"),
        ("read", "ownership"),
        ("read", "journal"),
        ("entries", "staging"),
    ] {
        let path = if name.is_empty() {
            area.clone()
        } else {
            area.join(name)
        };
        {
            let mut model = io.0.lock().unwrap();
            model.fail = Some(operation);
            model.fail_path = Some(path.clone());
            model.fail_error = Some(std::io::Error::from_raw_os_error(libc::EIO));
        }
        let error = check(&io, &client).1.unwrap_err();
        assert_eq!(
            (error.kind, error.path),
            (PublicationStoreErrorKind::MountStateIo, path),
            "{operation} {name}"
        );
        assert_eq!(io.0.lock().unwrap().fail, None, "{operation} {name}");
    }
    check(&io, &client).1.unwrap();
}

/// The check syncs what it reads, and changes no file.
#[test]
fn the_check_syncs_the_mount_state_and_writes_nothing() {
    let (_scratch, io, client, _authority) = released_then_reopened();
    let before = io.tree();
    io.0.lock().unwrap().trace.clear();
    let (area, result) = check(&io, &client);
    result.unwrap();
    assert_eq!(io.tree(), before);
    let synced: Vec<_> =
        io.0.lock()
            .unwrap()
            .trace
            .iter()
            .filter(|(operation, _)| !matches!(operation.as_str(), "length" | "read" | "entries"))
            .cloned()
            .collect();
    assert_eq!(
        synced,
        [
            ("dir_sync".to_owned(), area.clone()),
            ("dir_sync".to_owned(), area.join("staging")),
            ("sync".to_owned(), area.join("journal")),
        ]
    );
}

/// A store after a clean unmount with one exported file in `unmerged`, which
/// landed `ahead` versions after the journal's base.
fn exported(ahead: u64) -> (Scratch, SimIo, WritableStore<SimIo>) {
    let (scratch, mut io, client, _authority) = released_then_reopened();
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    let journal = area.join("journal");
    let mut header = codec::scan_journal(io.tree()[&journal].as_ref().unwrap())
        .unwrap()
        .header;
    header.next_stage_id = 100;
    let bytes = codec::encode_journal(&header, &[]).unwrap();
    io.resize(&journal, 0).unwrap();
    io.write_at(&journal, 0, &bytes).unwrap();
    header.base_seq += ahead;
    install_old_unmerged_export(&mut io, &area.join("unmerged"), &header);
    (scratch, io, client)
}

/// The kind and the file name of a refusal.
fn refusal(io: &SimIo, client: &WritableStore<SimIo>) -> (PublicationStoreErrorKind, String) {
    let error = check(io, client).1.unwrap_err();
    let name = error.path.file_name().unwrap().to_str().unwrap().to_owned();
    (error.kind, name)
}

#[test]
fn a_settled_export_does_not_hold_back_a_publication() {
    let (_scratch, io, client) = exported(0);
    let before = io.tree();
    io.0.lock().unwrap().trace.clear();
    let (area, result) = check(&io, &client);
    result.unwrap();
    assert_eq!(io.tree(), before);
    let model = io.0.lock().unwrap();
    assert!(
        model
            .trace
            .contains(&("dir_sync".into(), area.join("unmerged")))
    );
    assert_eq!(
        model
            .trace
            .iter()
            .filter(|(op, path)| op == "read" && *path == area.join("journal"))
            .count(),
        1
    );
}

#[test]
fn an_unresolved_export_is_unfinished_work() {
    let (_scratch, io, client) = exported(1);
    let writer = client.writer_uuid();
    assert_eq!(
        refusal(&io, &client).0,
        PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Unfinished { writer })
    );
}

/// A changed payload, a payload without its listing, a foreign name, and an
/// export without a journal.
#[test]
fn a_damaged_export_is_named_as_damage() {
    let damaged = PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged);
    for case in ["payload", "listing", "foreign", "journal"] {
        let (_scratch, mut io, client) = exported(0);
        let (area, clean) = check(&io, &client);
        clean.unwrap();
        let unmerged = area.join("unmerged");
        match case {
            "payload" => io
                .write_at(
                    &unmerged.join("0000000000000063"),
                    codec::STAGING_HEADER_LEN as u64,
                    b"X",
                )
                .unwrap(),
            "listing" => io.remove(&unmerged.join("0000000000000063.path")).unwrap(),
            "foreign" => io.create(&unmerged.join("foreign")).unwrap(),
            _ => io.remove(&area.join("journal")).unwrap(),
        }
        assert_eq!(
            refusal(&io, &client),
            (damaged.clone(), "unmerged".to_owned()),
            "{case}"
        );
    }
}

/// An export check names the folder and distinguishes I/O from custody failures.
#[test]
fn a_failed_listing_of_the_exports_is_an_io_error() {
    use std::io::{Error, ErrorKind};

    let (_scratch, io, client) = exported(0);
    let damaged = PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged);
    for (error, expected) in [
        (
            Error::from_raw_os_error(libc::EIO),
            PublicationStoreErrorKind::MountStateIo,
        ),
        (
            Error::from_raw_os_error(libc::EOPNOTSUPP),
            PublicationStoreErrorKind::MountStateIo,
        ),
        (
            Error::from_raw_os_error(libc::EACCES),
            PublicationStoreErrorKind::MountStateIo,
        ),
        (
            ErrorKind::TimedOut.into(),
            PublicationStoreErrorKind::MountStateIo,
        ),
        (Error::from_raw_os_error(libc::ENOENT), damaged.clone()),
        (Error::from_raw_os_error(libc::ENOTDIR), damaged.clone()),
        (Error::from_raw_os_error(libc::EISDIR), damaged.clone()),
        (Error::from_raw_os_error(libc::ELOOP), damaged.clone()),
        (Error::other("overlay custody owner/mode refused"), damaged),
    ] {
        let reason = error.to_string();
        io.0.lock().unwrap().unmerged_error = Some(error);
        assert_eq!(
            refusal(&io, &client),
            (expected, "unmerged".to_owned()),
            "{reason}"
        );
    }
}

/// An export directory whose persistence barrier fails is named in the I/O error.
#[test]
fn a_failed_export_sync_is_an_io_error() {
    let (_scratch, io, client) = exported(0);
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    {
        let mut model = io.0.lock().unwrap();
        model.fail = Some("dir_sync");
        model.fail_path = Some(area.join("unmerged"));
        model.fail_error = Some(std::io::Error::from_raw_os_error(libc::EIO));
    }
    assert_eq!(
        refusal(&io, &client),
        (PublicationStoreErrorKind::MountStateIo, "unmerged".into())
    );
    assert!(io.0.lock().unwrap().fail.is_none());
}

/// A missing journal alone looks clean. A staging file beside it shows that
/// the journal was lost.
#[test]
fn a_staging_file_without_a_journal_is_damage() {
    let (_scratch, mut io, client, _authority) = released_then_reopened();
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    io.remove(&area.join("journal")).unwrap();
    check(&io, &client).1.unwrap();
    io.create(&area.join("staging").join("0000000000000001"))
        .unwrap();
    assert_eq!(
        refusal(&io, &client),
        (
            PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged),
            "journal".into()
        )
    );
}

/// Without `ownership` and `journal`, a `writer` file of another volume is
/// damage at `writer`.
#[test]
fn a_writer_of_another_volume_is_damage_without_ownership() {
    let (_scratch, mut io, client, _authority) = released_then_reopened();
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    let snapshot = client.snapshot();
    let (scope, volume) = (&snapshot.scope, &snapshot.volume);
    let other = granary_core::root::VolumeName::from_bytes(b"other-volume").unwrap();
    assert_ne!(other, *volume);
    for name in ["ownership", "journal"] {
        io.remove(&area.join(name)).unwrap();
    }
    let tree = io.tree();
    assert!(tree.contains_key(&area.join("writer")));
    assert!(!tree.contains_key(&area.join("ownership")));
    assert!(!tree.contains_key(&area.join("journal")));
    // The same state for the writer's own volume passes the earlier steps.
    let writer = client.writer_uuid();
    assert_eq!(
        check_for(&io, &area, scope, volume).unwrap_err().kind,
        PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::OwnershipMissing { writer })
    );
    let error = check_for(&io, &area, scope, &other).unwrap_err();
    assert_eq!(
        (error.kind, error.path),
        (
            PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged),
            area.join("writer")
        )
    );
}

/// An `ownership` that fails its bindings is damage, also when its pins differ.
/// An intact one with other pins is `OtherPins`.
#[test]
fn ownership_that_fails_its_bindings_is_damage_even_with_other_pins() {
    let (_scratch, io, client, _authority) = released_then_reopened();
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    let snapshot = client.snapshot();
    let (scope, volume) = (snapshot.scope.clone(), snapshot.volume.clone());
    let mut pinned = scope.clone();
    pinned.pins.push([7; 32]);
    let mut endpoint = pinned.clone();
    endpoint.authority_base = b"https://other.invalid".to_vec();
    let mut context = pinned.clone();
    context.credential_context = b"another-writer".to_vec();
    let other = granary_core::root::VolumeName::from_bytes(b"other-volume").unwrap();
    assert!(pinned != scope && other != volume);
    let damaged = PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged);
    for (case, scope, volume, kind) in [
        ("bindings", &scope, &other, damaged.clone()),
        ("bindings and pins", &pinned, &other, damaged.clone()),
        ("endpoint and pins", &endpoint, &volume, damaged.clone()),
        ("context and pins", &context, &volume, damaged),
        (
            "pins",
            &pinned,
            &volume,
            PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::OtherPins {
                recorded: Box::new(scope.clone()),
                writer: snapshot.writer,
            }),
        ),
    ] {
        let error = check_for(&io, &area, scope, volume).unwrap_err();
        assert_eq!(
            (error.kind, error.path),
            (kind, area.join("ownership")),
            "{case}"
        );
    }
}

/// Without `ownership` and `journal`, exports that nothing can settle are
/// damage at `unmerged`.
#[test]
fn exports_without_ownership_and_journal_are_damage() {
    let (_scratch, mut io, client) = exported(0);
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    let export = area.join("unmerged").join("0000000000000063");
    assert!(io.tree().contains_key(&export));
    for name in ["ownership", "journal"] {
        io.remove(&area.join(name)).unwrap();
    }
    let tree = io.tree();
    assert!(tree.contains_key(&export));
    assert!(!tree.contains_key(&area.join("ownership")));
    assert!(!tree.contains_key(&area.join("journal")));
    let snapshot = client.snapshot();
    let error = check_for(&io, &area, &snapshot.scope, &snapshot.volume).unwrap_err();
    assert_eq!(
        (error.kind, error.path),
        (
            PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged),
            area.join("unmerged")
        )
    );
}

/// Without mount state files, an empty area is what an interrupted first start
/// leaves. A staging file in it shows that `ownership` was lost.
#[test]
fn a_staging_file_without_ownership_is_damage() {
    let (_scratch, mut io, client, _authority) = released_then_reopened();
    let (area, clean) = check(&io, &client);
    clean.unwrap();
    for name in ["ownership", "journal", "writer"] {
        io.remove(&area.join(name)).unwrap();
    }
    let snapshot = client.snapshot();
    let (scope, volume) = (&snapshot.scope, &snapshot.volume);
    check_for(&io, &area, scope, volume).unwrap();
    io.create(&area.join("staging").join("0000000000000001"))
        .unwrap();
    let error = check_for(&io, &area, scope, volume).unwrap_err();
    assert_eq!(
        (error.kind, error.path),
        (
            PublicationStoreErrorKind::LocalWork(LocalWorkRefusal::Damaged),
            area.join("ownership")
        )
    );
}
