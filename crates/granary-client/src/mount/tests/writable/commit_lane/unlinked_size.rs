// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The size of an open file that lost its name around a truncate that waited
//! for a capture. Each step is the backend call that the FUSE adapter makes
//! for the system call beside it.

use super::shutdown::{HANG, ResumeOnDrop, create, fixture_with, start, wait_fired};
use super::*;
use granary_fuse::{MountBackend as _, OverlayMutation as M};

const WRITTEN: &[u8] = b"0123456789";
const KEPT: u64 = 4;

/// How the open file `a` loses its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detach {
    /// While the truncate waits: a second thread or process.
    UnlinkWhileTruncateWaits,
    /// Before the truncate: one thread is enough.
    UnlinkBeforeTruncate,
    /// Another file is renamed over it before the truncate.
    ReplaceBeforeTruncate,
}

/// Whose capture still holds the content at the truncate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capture {
    /// An fsync of the file.
    Fsync,
    /// The mount's own commit.
    Commit,
}

/// Takes the name of the open file `a`: by removing it, or by renaming `other`
/// over it.
fn detach(backend: &mut crate::WritableMount<Authority, OverlayDisk>, how: Detach) {
    let path = handler_path(b"a");
    backend.prepare_detach(&path).unwrap();
    let from = handler_path(b"other");
    backend
        .overlay_mutate(match how {
            Detach::ReplaceBeforeTruncate => M::Rename {
                from: &from,
                to: &path,
                no_replace: false,
            },
            _ => M::Remove {
                path: &path,
                directory: false,
            },
        })
        .unwrap();
}

/// A mount and its nameless open file, truncated from [`WRITTEN`] to [`KEPT`]
/// bytes by a truncate that waited. Nothing has looked at the file since.
fn truncated_without_a_name(how: Detach, capture: Capture) -> (EngineMount, u64) {
    let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
    let path = handler_path(b"a");
    // open(O_CREAT | O_RDWR), write
    create(fixture.ready.backend_for_test(), "a", WRITTEN);
    create(fixture.ready.backend_for_test(), "other", b"other");
    let backend = fixture.ready.backend_for_test();
    let object = backend.overlay_open(&path).unwrap().unwrap();
    backend.prepare_object(object).unwrap();

    let faults = fixture.faults.clone();
    let _resume = ResumeOnDrop(faults.clone());
    let mut synced = None;
    let mut committed = None;
    match capture {
        Capture::Fsync => {
            faults.arm("sync.capture", "after", 1, crate::FaultAction::Block);
            let sync = backend
                .prepare_sync(granary_fuse::MountSyncRequest::File {
                    object,
                    datasync: false,
                })
                .unwrap();
            synced = Some(start(sync));
            wait_fired(&faults, "sync.capture", "after");
        }
        Capture::Commit => {
            faults.arm("sync.commit", "captured", 1, crate::FaultAction::Block);
            committed = Some(start_construct_commit(
                &fixture.engine,
                &fixture.runtime,
                70,
            ));
            wait_fired(&faults, "sync.commit", "captured");
        }
    }
    // Tracing records the later points without a block, and the capture stays
    // held until the resume.
    faults.trace_sync();

    let backend = fixture.ready.backend_for_test();
    if how != Detach::UnlinkWhileTruncateWaits {
        detach(backend, how);
    }
    // ftruncate
    backend.prepare_object(object).unwrap();
    let truncate = M::BoundSetattr {
        object,
        size: Some(KEPT),
        exec: None,
    };
    assert_eq!(
        backend.overlay_mutate(truncate),
        Err(granary_fuse::WriteError::PendingShrink),
        "premise: the capture holds the truncate"
    );
    let retry = start(
        backend
            .prepare_shrink_retry(granary_fuse::MountShrinkRequest {
                inode: object,
                object: Some(object),
                path,
                size: KEPT,
                exec: None,
            })
            .unwrap(),
    );
    // The truncate has found the content held and registered for its wake.
    wait_fired(&faults, "sync.floor", "checked");
    if how == Detach::UnlinkWhileTruncateWaits {
        detach(backend, how);
    }
    assert_eq!(
        retry.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty),
        "premise: the truncate still waits"
    );
    faults.resume();
    retry.recv_timeout(HANG).unwrap().unwrap();
    if let Some(synced) = synced {
        // The fsync of a file that lost its name meanwhile may refuse.
        let _ = synced.recv_timeout(HANG).unwrap();
    }
    if let Some(committed) = committed {
        committed.recv_timeout(HANG).unwrap().unwrap();
    }
    (fixture, object)
}

/// Each first call after the truncate must see the new size by itself: any
/// other call before it would refresh the object.
#[test]
fn a_nameless_file_has_its_new_size_after_a_truncate_that_waited() {
    for how in [
        Detach::UnlinkWhileTruncateWaits,
        Detach::UnlinkBeforeTruncate,
        Detach::ReplaceBeforeTruncate,
    ] {
        for capture in [Capture::Fsync, Capture::Commit] {
            for first in ["fstat", "read", "append"] {
                let case = format!("{how:?}, {capture:?}, first={first}");
                let (mut fixture, object) = truncated_without_a_name(how, capture);
                let backend = fixture.ready.backend_for_test();
                match first {
                    "fstat" => {
                        assert_eq!(backend.overlay_object(object).unwrap().size, KEPT, "{case}");
                    }
                    // Across the new end: no old bytes and no error.
                    "read" => assert_eq!(
                        backend.read_object(object, 2, 100).unwrap(),
                        b"23",
                        "{case}"
                    ),
                    _ => {}
                }
                backend.prepare_object(object).unwrap();
                // O_APPEND ignores the offset, here the old end.
                backend
                    .overlay_mutate(M::BoundWrite {
                        object,
                        offset: 10,
                        bytes: b"XY",
                        append: true,
                    })
                    .unwrap();
                assert_eq!(
                    backend.read_object(object, 0, 100).unwrap(),
                    b"0123XY",
                    "{case}"
                );
            }
        }
    }
}

/// The size stays readable where the content does: a shutdown closes the
/// mount to changes only. The last close follows.
#[test]
fn a_nameless_file_keeps_its_new_size_once_changes_are_closed() {
    let (mut fixture, object) =
        truncated_without_a_name(Detach::UnlinkBeforeTruncate, Capture::Commit);
    let backend = fixture.ready.backend_for_test();
    backend
        .shared_mediator()
        .with(|store| {
            store.close_mutations();
            Ok(())
        })
        .unwrap();
    assert_eq!(backend.overlay_object(object).unwrap().size, KEPT);
    assert_eq!(backend.read_object(object, 0, 100).unwrap(), b"0123");
    backend.overlay_close(object).unwrap();
}
