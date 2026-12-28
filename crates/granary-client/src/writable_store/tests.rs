// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::overlay_store::tests::{SimIo, writable_store_fixture};
use crate::{OverlayDisk, PublicationStoreErrorKind};
use std::cell::Cell;
use std::fs;

#[test]
fn overflowing_carrier_refusals_warn_once_without_a_clock() {
    use crate::overlay_store::tests::{CapacityWarning, capacity_warning};

    let (_scratch, mut store) = writable_store_fixture();
    let cap = store.config.cap;
    let ((), reports) = crate::local_report::reports_of(|| {
        store.report_carrier_refusal(u64::MAX - 10);
        store.report_carrier_refusal(u64::MAX - 5);
        store.report_carrier_refusal(u64::MAX - codec::REPLACEMENT_RESERVE);
    });
    assert_eq!(
        reports,
        [
            capacity_warning(
                CapacityWarning::Carrier,
                None,
                cap,
                None,
                crate::local_report::CapRetry::Mount
            ),
            capacity_warning(
                CapacityWarning::Carrier,
                None,
                cap,
                Some(u64::MAX),
                crate::local_report::CapRetry::Mount
            )
        ]
    );
}

/// Plants a publication temporary in a foreign scope and volume.
fn plant_leftover(store: &WritableStore<SimIo>) -> (OverlayDisk, PathBuf) {
    let root = store.store.publication_root();
    let mut disk = OverlayDisk::new(root, store.config.euid);
    let publications = root.join("publications");
    disk.create_directory(&publications).unwrap();
    let scope = publications.join("a".repeat(64));
    disk.create_directory(&scope).unwrap();
    let leftover = scope.join("other.sub.tmp-9");
    crate::overlay_discard::tests::put(&leftover, b"leftover");
    (disk, leftover)
}

#[test]
fn publication_openers_admit_healthy_and_held_lane_stores() {
    for attached in [false, true] {
        let (_scratch, mut store) = writable_store_fixture();
        store.engine_attached = attached;
        if attached {
            store.close_sync_admission().unwrap();
        }
        let (mut disk, leftover) = plant_leftover(&store);

        let read = store.publication_read_transaction(|_| {
            assert_eq!(disk.read_at(&leftover, 0, 32).unwrap(), b"leftover");
            Ok("read")
        });
        assert_eq!(read.unwrap(), "read");
        assert_eq!(disk.read_at(&leftover, 0, 32).unwrap(), b"leftover");

        let write = store.publication_transaction(|_| {
            assert_eq!(
                fs::symlink_metadata(&leftover).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            Ok("write")
        });
        assert_eq!(write.unwrap(), "write");
    }
}

/// Checks that both transactions refuse with `expected`, leave the leftover in place and never call user code.
#[track_caller]
fn assert_publication_admission_refusal(store: &mut WritableStore<SimIo>, expected: &str) {
    let (mut disk, leftover) = plant_leftover(store);
    let publications = store.store.publication_root().join("publications");
    let called = Cell::new(false);
    let local = |_: &mut PublicationStore<'_>| {
        called.set(true);
        Ok(())
    };

    // Opening read-only would hit the injected enumeration error.
    store.store.publication_fail_directory.read = Some(publications);
    let read = store.publication_read_transaction(local);
    store.store.publication_fail_directory.read = None;

    // A writable open would remove the leftover before invoking its closure.
    let write = store.publication_transaction(local);
    let (
        Err(CoordinationError::Refused(read_reason)),
        Err(CoordinationError::Refused(write_reason)),
    ) = (&read, &write)
    else {
        panic!("expected {expected} from both transactions, got read={read:?}, write={write:?}");
    };
    assert_eq!((*read_reason, *write_reason), (expected, expected));
    assert!(!called.get());
    assert_eq!(disk.read_at(&leftover, 0, 32).unwrap(), b"leftover");
}

#[test]
fn publication_openers_require_a_lane_and_report_poison_first() {
    for (poisoned, expected) in [
        (false, "SyncCommitLaneRequired"),
        (true, "IntentPersistencePoisoned"),
    ] {
        let (_scratch, mut store) = writable_store_fixture();
        store.engine_attached = true;
        store.poisoned = poisoned;
        assert_publication_admission_refusal(&mut store, expected);
    }
}

#[test]
fn publication_openers_refuse_poison_without_an_engine() {
    let (_scratch, mut store) = writable_store_fixture();
    store.poisoned = true;
    assert_publication_admission_refusal(&mut store, "IntentPersistencePoisoned");
}

#[test]
fn publication_openers_refuse_poison_with_a_held_lane() {
    let (_scratch, mut store) = writable_store_fixture();
    store.engine_attached = true;
    store.close_sync_admission().unwrap();
    store.poisoned = true;
    assert_publication_admission_refusal(&mut store, "IntentPersistencePoisoned");
}

#[test]
fn publication_openers_use_the_configured_euid() {
    let (_scratch, mut store) = writable_store_fixture();
    let (mut disk, leftover) = plant_leftover(&store);
    store.config.euid = store.config.euid.wrapping_add(1);
    let called = Cell::new(false);
    let local = |_: &mut PublicationStore<'_>| {
        called.set(true);
        Ok(())
    };
    let read = store.publication_read_transaction(local);
    let write = store.publication_transaction(local);
    let (
        Err(CoordinationError::Publication(read_error)),
        Err(CoordinationError::Publication(write_error)),
    ) = (&read, &write)
    else {
        panic!(
            "expected custody refusals from both transactions, got read={read:?}, write={write:?}"
        );
    };
    for error in [read_error, write_error] {
        assert_eq!(error.kind, PublicationStoreErrorKind::Refused);
        assert!(store.store.publication_root().starts_with(&error.path));
        assert!(matches!(
            error.reason.as_str(),
            "store ancestor must be owned by root or the effective uid"
                | "store root must be owned by the effective uid"
        ));
    }
    assert!(!called.get());
    assert_eq!(disk.read_at(&leftover, 0, 32).unwrap(), b"leftover");
}

#[test]
fn publication_open_errors_skip_both_closures() {
    let (_scratch, mut store) = writable_store_fixture();
    let _leftover = plant_leftover(&store);
    let publications = store.store.publication_root().join("publications");
    store.store.publication_fail_directory.read = Some(publications.clone());
    let called = Cell::new(false);
    let local = |_: &mut PublicationStore<'_>| {
        called.set(true);
        Ok(())
    };

    for result in [
        store.publication_read_transaction(local),
        store.publication_transaction(local),
    ] {
        let Err(CoordinationError::Publication(error)) = result else {
            panic!("expected an opener error, got {result:?}");
        };
        assert_eq!(error.kind, PublicationStoreErrorKind::Io);
        assert_eq!(error.path, publications);
    }
    assert!(!called.get());
}

#[test]
fn publication_openers_propagate_closure_errors() {
    let (_scratch, mut store) = writable_store_fixture();
    let local = |_: &mut PublicationStore<'_>| {
        Err::<(), _>(PublicationStoreError {
            path: PathBuf::from("synthetic.sub"),
            reason: "closure refusal".to_owned(),
            kind: PublicationStoreErrorKind::Selection,
        })
    };

    for result in [
        store.publication_read_transaction(local),
        store.publication_transaction(local),
    ] {
        let Err(CoordinationError::Publication(error)) = result else {
            panic!("expected a closure error, got {result:?}");
        };
        assert_eq!(error.kind, PublicationStoreErrorKind::Selection);
        assert_eq!(error.path, PathBuf::from("synthetic.sub"));
        assert_eq!(error.reason, "closure refusal");
    }
}

#[test]
fn landed_publication_errors_preserve_unavailable_and_fail_closed_otherwise() {
    let error = |kind| PublicationStoreError {
        path: std::path::PathBuf::from("publication"),
        reason: "injected".to_owned(),
        kind,
    };
    let unavailable =
        landed_publication_error(error(crate::PublicationStoreErrorKind::Unavailable));
    let io = landed_publication_error(error(crate::PublicationStoreErrorKind::Io));
    let malformed = landed_publication_error(error(crate::PublicationStoreErrorKind::Refused));
    assert_eq!(
        (
            matches!(
                unavailable,
                CoordinationError::Publication(PublicationStoreError {
                    kind: crate::PublicationStoreErrorKind::Unavailable,
                    ..
                })
            ),
            matches!(
                &io,
                CoordinationError::Publication(PublicationStoreError {
                    kind: crate::PublicationStoreErrorKind::Io,
                    ..
                })
            ),
            crate::writable_start::coordination_class(&io),
            malformed.to_string(),
            3,
        ),
        (
            true,
            true,
            FailureClass::Io,
            "intent refused: IntentLandedReplayInvalid".to_owned(),
            3,
        ),
        "transient publication failure must retain its class while malformed facts fail closed"
    );
}

#[test]
fn coordination_measurement_cleanup_hashes_each_body_once() {
    let pending: Vec<_> = (0..8)
        .map(|n| Pending {
            operation: Operation::Register,
            body: vec![n],
            context: vec![],
            landing: false,
            journal_prefix: None,
            first: 0,
            expires: 1,
            eligible: 0,
            attempts: 1,
            terminal: false,
            answered: false,
            answer: vec![],
        })
        .collect();
    let mut measured = (0..16)
        .map(|n| (granary_core::hash::GrainId::of(&[n]), 1))
        .collect();
    let mut hashes = 0;
    retain_measurements(&pending, &mut measured, |body| {
        hashes += 1;
        granary_core::hash::GrainId::of(body)
    });
    assert_eq!(hashes, pending.len(), "linear pending-body hashing");
    assert_eq!(
        measured.len(),
        pending.len(),
        "only live measurement identities"
    );
}
