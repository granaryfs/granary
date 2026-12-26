// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::filesystem::ReplyError;
use fuser::FileHandle;

pub(super) struct Job;
impl crate::MountSyncJob for Job {
    fn start(self: Box<Self>, completion: crate::SyncCompletion) {
        completion(Ok(()));
    }
}

#[derive(Clone, Default)]
pub(super) struct PendingSyncs(pub(super) Arc<Mutex<Vec<crate::SyncCompletion>>>);
impl std::fmt::Debug for PendingSyncs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PendingSyncs")
            .field(&self.0.lock().unwrap().len())
            .finish()
    }
}

pub(super) struct DeferredJob(pub(super) PendingSyncs);
impl crate::MountSyncJob for DeferredJob {
    fn start(self: Box<Self>, completion: crate::SyncCompletion) {
        self.0.0.lock().unwrap().push(completion);
    }
}

pub(super) struct FailingJob(pub(super) crate::MountSyncError);
impl crate::MountSyncJob for FailingJob {
    fn start(self: Box<Self>, completion: crate::SyncCompletion) {
        completion(Err(self.0));
    }
}

#[test]
fn sync_reply_delivers_one_terminal_for_success_failure_and_abandonment() {
    for (result, outcome) in [
        (Some(Ok(())), crate::CallbackOutcome::Ok),
        (
            Some(Err(crate::MountSyncError::Cancelled)),
            crate::CallbackOutcome::Cancelled,
        ),
        (
            Some(Err(crate::MountSyncError::Backend(crate::MountError::Io))),
            crate::CallbackOutcome::Failed(crate::MountError::Io),
        ),
        (None, crate::CallbackOutcome::Failed(crate::MountError::Io)),
    ] {
        let observer = Arc::new(Replies::default());
        let replies = Arc::new(Mutex::new(Vec::new()));
        let seen = replies.clone();
        let completion = super::super::sync::SyncReply::completion_for_test(
            observer.clone(),
            Box::new(move |result| {
                seen.lock().unwrap().push(result);
            }),
        );
        assert_eq!(
            (
                replies.lock().unwrap().len(),
                observer.0.lock().unwrap().len()
            ),
            (0, 0)
        );
        if let Some(result) = result {
            completion(result);
        } else {
            drop(completion);
        }
        let expected = result.unwrap_or(Err(crate::MountSyncError::Backend(crate::MountError::Io)));
        assert_eq!(
            (
                replies.lock().unwrap().clone(),
                observer.0.lock().unwrap().clone()
            ),
            (vec![expected], vec![(crate::Callback::Fsync, outcome)])
        );
    }
}

#[test]
fn sync_admission_checks_handle_kind_identity_removed_directory_and_ro_before_backend() {
    let mut fs = bound_adapter();
    let (attr, file) = fs
        .create_overlay(
            INodeNo::ROOT,
            b"file",
            NodeKind::File,
            0o644,
            Some(fuser::OpenFlags(2)),
        )
        .unwrap();
    let ino = INodeNo(attr.ino);
    let file = file.unwrap();
    let read_only = fs.open_flags_handle(ino, fuser::OpenFlags(0)).unwrap();
    let (directory, _) = fs
        .create_overlay(INodeNo::ROOT, b"dir", NodeKind::Dir, 0o755, None)
        .unwrap();
    let dir_ino = INodeNo(directory.ino);
    let dir = fs.opendir_handle(dir_ino).unwrap();
    assert!(fs.prepare_sync_reply(ino, read_only, false, false).is_ok());
    assert!(fs.prepare_sync_reply(ino, file, true, false).is_ok());
    assert!(fs.prepare_sync_reply(dir_ino, dir, false, true).is_ok());
    let object = fs
        .write_inner(|inner| Ok(*inner.object_handles.get(&u64::from(file)).unwrap()))
        .unwrap();
    assert_ne!(
        object,
        u64::from(ino),
        "fixture must distinguish kernel and overlay identities: object={object}, ino={ino:?}"
    );
    let targets = fs
        .write_inner(|inner| Ok(inner.backend.sync_objects.clone()))
        .unwrap();
    assert_eq!(
        targets,
        vec![object; 2],
        "sync used a kernel inode instead of the handle's bound object"
    );
    let calls = fs
        .write_inner(|inner| Ok(inner.backend.calls.clone()))
        .unwrap();
    assert_eq!(
        &calls[calls.len() - 3..],
        &["fsync", "fdatasync", "fsyncdir"]
    );
    assert_eq!(
        fs.prepare_sync_reply(ino, FileHandle(u64::MAX), false, false)
            .err(),
        Some(ReplyError::Errno(fuser::Errno::EBADF))
    );
    assert_eq!(
        fs.prepare_sync_reply(dir_ino, dir, false, false).err(),
        Some(ReplyError::Errno(fuser::Errno::EBADF))
    );
    assert_eq!(
        fs.prepare_sync_reply(ino, dir, false, true).err(),
        Some(ReplyError::Errno(fuser::Errno::EBADF))
    );
    fs.remove_overlay(INodeNo::ROOT, b"dir", true).unwrap();
    assert_eq!(
        fs.prepare_sync_reply(dir_ino, dir, false, true).err(),
        Some(ReplyError::Errno(fuser::Errno::EINVAL))
    );
    fs.writability = crate::MountWritability::ReadOnly;
    assert_eq!(
        fs.prepare_sync_reply(ino, read_only, true, false).err(),
        Some(ReplyError::Errno(fuser::Errno::ENOSYS))
    );
    let after = fs
        .write_inner(|inner| {
            Ok(inner
                .backend
                .calls
                .iter()
                .filter(|call| matches!(**call, "fsync" | "fdatasync" | "fsyncdir"))
                .count())
        })
        .unwrap();
    assert_eq!(after, 3, "invalid and RO requests reached sync admission");
}

#[test]
fn sync_error_keeps_backend_class_through_adapter_conversion() {
    for (error, outcome) in [
        (
            crate::MountSyncError::Backend(crate::MountError::Corrupt),
            crate::CallbackOutcome::Failed(crate::MountError::Corrupt),
        ),
        (
            crate::MountSyncError::Backend(crate::MountError::Stale),
            crate::CallbackOutcome::Failed(crate::MountError::Stale),
        ),
        (
            crate::MountSyncError::Backend(crate::MountError::Quota),
            crate::CallbackOutcome::Failed(crate::MountError::Quota),
        ),
        (
            crate::MountSyncError::InvalidHandle,
            crate::CallbackOutcome::Refused,
        ),
    ] {
        assert_eq!(
            (
                ReplyError::from(error).errno(),
                ReplyError::from(error).outcome()
            ),
            (error.errno(), outcome),
            "sync failure lost its closed diagnostic class: {error:?}"
        );
    }
}

#[test]
fn pending_setattr_invalid_modes_never_reach_retry() {
    for bound in [false, true] {
        let fs = bound_adapter();
        let (attr, fh) = fs
            .create_overlay(
                INodeNo::ROOT,
                b"mode",
                NodeKind::File,
                0o644,
                Some(fuser::OpenFlags(2)),
            )
            .unwrap();
        let ino = INodeNo(attr.ino);
        fs.write_overlay(ino, fh.unwrap(), 0, b"retained").unwrap();
        fs.write_inner(|inner| {
            inner.backend.shrink_floor = 8;
            Ok(())
        })
        .unwrap();
        let fh = if bound { fh } else { None };
        for mode in [0o600, 0o444, 0o655, 0o4644, 0o1644, u32::MAX] {
            let result = fs
                .setattr_result(ino, Some(mode), Some(0), false, fh)
                .map(|_| ())
                .map_err(ReplyError::errno);
            let calls = fs
                .write_inner(|inner| Ok(inner.backend.path_setattrs + inner.backend.bound_setattrs))
                .unwrap();
            assert_eq!(
                (result, calls),
                (Err(fuser::Errno::ENOTSUP), 0),
                "invalid mode {mode:o}, bound={bound}"
            );
        }
        let valid = fs
            .setattr_result(ino, Some(0o755), Some(0), false, fh)
            .map(|_| ());
        assert!(
            matches!(valid, Err(ReplyError::PendingShrink(_))),
            "valid mode must reach the pending backend: {valid:?}"
        );
    }
}

/// The size, the link count and the time, in seconds after the mount's start,
/// in the reply to a truncate.
type ShrinkReply = std::sync::mpsc::Receiver<Result<(u64, u32, u64), fuser::Errno>>;

/// Opens `retry` and asks for a truncate that has to wait, through the handle
/// or by name. Returns the inode, the open handle and the waiting file's
/// identity.
fn wait_to_shrink(fs: &GranaryFs<MutableBackend>, by_handle: bool) -> (INodeNo, FileHandle, u64) {
    let (ino, fh) = view::open_file(fs, 1, b"retry");
    let ino = INodeNo(ino);
    fs.write_overlay(ino, fh, 0, b"retained").unwrap();
    view::with(fs, |inner| inner.backend.shrink_floor = 8);
    match fs.setattr_result(ino, None, Some(0), false, by_handle.then_some(fh)) {
        Err(ReplyError::PendingShrink(inode)) => (ino, fh, inode),
        other => panic!("pending premise: {other:?}"),
    }
}

/// Resumes the waiting truncate of `inode`.
fn resume_shrink(
    fs: &GranaryFs<MutableBackend>,
    ino: INodeNo,
    fh: Option<FileHandle>,
    inode: u64,
) -> ShrinkReply {
    let (send, reply) = std::sync::mpsc::channel();
    let start = fs.mount_time;
    let retry = super::super::sync::SetattrRetry {
        inode,
        observation: None,
    };
    fs.resume_setattr_with(ino, fh, None, Some(0), retry, move |result| {
        let _ = send.send(result.map(|attr| {
            let time = attr.host_time().duration_since(start).unwrap();
            (attr.size, attr.nlink, time.as_secs())
        }));
    });
    reply
}

/// Takes the completion of an admitted truncate.
fn take_completion(fs: &GranaryFs<MutableBackend>) -> crate::SyncCompletion {
    view::with(fs, |inner| {
        let pending = inner.backend.pending_syncs.as_ref().unwrap();
        pending.0.lock().unwrap().pop().unwrap()
    })
}

/// Defers a path shrink and models its effect, seven seconds after the mount's
/// start, or a replacement at that path.
fn pending_setattr(
    fs: &GranaryFs<MutableBackend>,
    replace: bool,
) -> (crate::SyncCompletion, ShrinkReply) {
    let (ino, _, inode) = wait_to_shrink(fs, false);
    let path = vec![Name::new(b"retry".to_vec()).unwrap()];
    if replace {
        view::with(fs, |inner| {
            let node = inner.backend.nodes.get_mut(&path).unwrap();
            node.stage = Some(inode + 1);
            node.size = 77;
        });
    }
    let changed = view::after_start(fs, 7);
    let reply = resume_shrink(fs, ino, None, inode);
    view::with(fs, |inner| {
        let backend = &mut inner.backend;
        assert_eq!(backend.shrink_requests.last().unwrap().inode, inode);
        if !replace {
            let node = backend.nodes.get_mut(&path).unwrap();
            node.size = 0;
            node.modified = Some(changed);
        }
    });
    (take_completion(fs), reply)
}

/// A returned slot supplies fresh attributes only for the original identity.
#[test]
fn pending_setattr_keeps_identity_through_admission_and_final_attributes() {
    for replace in [false, true] {
        let fs = bound_adapter();
        let (completion, reply) = pending_setattr(&fs, replace);
        std::thread::spawn(move || completion(Ok(())));
        assert_eq!(
            reply.recv_timeout(view::BOUND).unwrap(),
            if replace {
                Err(fuser::Errno::ESTALE)
            } else {
                Ok((0, 1, 7))
            },
            "replace={replace}"
        );
    }
}

/// Detaches the inode of `retry`: an install replaces the file, or this mount
/// unlinks it.
fn detach(fs: &GranaryFs<MutableBackend>, replaced: bool) {
    if replaced {
        view::replace_file(fs, b"retry", 8);
    } else {
        fs.remove_overlay(INodeNo::ROOT, b"retry", false).unwrap();
    }
}

/// An install that replaces the file makes the truncate stale, so the kernel
/// looks the name up again. A file unlinked in this mount has no name left.
/// Each can happen before the retry is admitted and before its final
/// attributes.
#[test]
fn pending_setattr_by_name_is_stale_for_a_replaced_file_and_missing_for_an_unlinked_one() {
    for (replaced, admitted) in [(true, false), (true, true), (false, false), (false, true)] {
        let fs = bound_adapter();
        let (ino, fh, inode) = wait_to_shrink(&fs, false);
        fs.release_handle(fh, HandleKind::File).unwrap();
        if !admitted {
            detach(&fs, replaced);
        }
        let reply = resume_shrink(&fs, ino, None, inode);
        if admitted {
            detach(&fs, replaced);
            let completion = take_completion(&fs);
            std::thread::spawn(move || completion(Ok(())));
        }
        assert_eq!(
            reply.recv_timeout(view::BOUND).unwrap(),
            Err(if replaced {
                fuser::Errno::ESTALE
            } else {
                fuser::Errno::ENOENT
            }),
            "replaced={replaced}, admitted={admitted}"
        );
        if replaced {
            let entry = fs.lookup_entry(INodeNo::ROOT, b"retry").unwrap();
            assert_ne!(entry.ino, ino.0, "the name leads to the new file");
        }
    }
}

/// An open handle keeps its file, so a truncate through it still completes
/// when the file loses its name or is replaced while the truncate waits.
#[test]
fn pending_setattr_by_handle_completes_on_the_open_file() {
    for (replaced, admitted) in [(true, false), (true, true), (false, false), (false, true)] {
        let fs = bound_adapter();
        let (ino, fh, object) = wait_to_shrink(&fs, true);
        if !admitted {
            detach(&fs, replaced);
        }
        let changed = view::after_start(&fs, 7);
        let reply = resume_shrink(&fs, ino, Some(fh), object);
        if admitted {
            detach(&fs, replaced);
        }
        view::with(&fs, |inner| {
            let backend = &mut inner.backend;
            let request = backend.shrink_requests.last().unwrap();
            assert_eq!((request.object, request.size), (Some(object), 0));
            // The shrink takes effect on the open file, which has no name.
            backend.nodes.retain(|_, node| node.stage != Some(object));
            let node = &mut backend.objects.get_mut(&object).unwrap().0;
            node.size = 0;
            node.modified = Some(changed);
        });
        let completion = take_completion(&fs);
        std::thread::spawn(move || completion(Ok(())));
        assert_eq!(
            reply.recv_timeout(view::BOUND).unwrap(),
            Ok((0, 0, 7)),
            "replaced={replaced}, admitted={admitted}"
        );
    }
}

/// A write preparing another file delays the reply until the slot returns.
#[test]
fn pending_setattr_waits_for_preparation_before_refreshing_attributes() {
    let fs = bound_adapter();
    let (completion, reply) = pending_setattr(&fs, false);
    let (other, fh) = view::open_file(&fs, 1, b"other");
    let waited = view::signal_waits(&fs);
    let pending = Mutex::new(Some((completion, waited)));
    let (send, prepared) = std::sync::mpsc::channel();
    view::with(&fs, |inner| {
        inner.backend.prepare_hook = Some(view::PrepareHook(Arc::new(move || {
            let (completion, waited) = pending.lock().unwrap().take().unwrap();
            std::thread::spawn(move || completion(Ok(())));
            let _ = send.send(waited.recv_timeout(view::BOUND));
        })));
    });
    std::thread::spawn(move || fs.write_overlay(INodeNo(other), fh, 0, b"x").unwrap());
    let wait = prepared.recv_timeout(view::BOUND * 2).unwrap();
    assert_eq!(
        (reply.recv_timeout(view::BOUND), wait),
        (Ok(Ok((0, 1, 7))), Ok(()))
    );
}

/// Destroy wakes a waiting reply even if no preparation restores the slot.
#[test]
fn pending_setattr_fails_when_destroy_abandons_the_slot() {
    let mut fs = bound_adapter();
    let (completion, reply) = pending_setattr(&fs, false);
    let waited = view::signal_waits(&fs);
    let _taken = fs.inner.lock().unwrap().take().unwrap();
    std::thread::spawn(move || completion(Ok(())));
    waited.recv_timeout(view::BOUND).unwrap();
    std::thread::spawn(move || Filesystem::destroy(&mut fs));
    assert_eq!(reply.recv_timeout(view::BOUND), Ok(Err(fuser::Errno::EIO)));
}

#[test]
fn sync_write_dispatches_two_writes_per_flag_and_trusts_retained_handle_flags() {
    #[cfg(target_os = "linux")]
    const O_SYNC: i32 = 0x0010_1000;
    #[cfg(target_os = "macos")]
    const O_SYNC: i32 = 0x80;
    #[cfg(target_os = "linux")]
    const O_DSYNC: i32 = 0x1000;
    #[cfg(target_os = "macos")]
    const O_DSYNC: i32 = 0x0040_0000;
    for (name, flag, expected_sync) in [
        (b"sync".as_slice(), O_SYNC, "fsync"),
        (b"dsync".as_slice(), O_DSYNC, "fdatasync"),
        (b"both".as_slice(), O_SYNC | O_DSYNC, "fsync"),
    ] {
        let mut fs = bound_adapter();
        let observer = Arc::new(Replies::default());
        fs.observer = Some(observer.clone());
        let (attr, fh) = fs
            .create_overlay(
                INodeNo::ROOT,
                name,
                NodeKind::File,
                0o644,
                Some(fuser::OpenFlags(2 | flag)),
            )
            .unwrap();
        let ino = INodeNo(attr.ino);
        let fh = fh.unwrap();
        let object = fs
            .write_inner(|inner| Ok(*inner.object_handles.get(&u64::from(fh)).unwrap()))
            .unwrap();
        let mut replies = Vec::new();
        for (offset, payload) in [(0, b"alpha".as_slice()), (5, b"beta!".as_slice())] {
            let slot = Arc::new(Mutex::new(None));
            let out = slot.clone();
            // Pass request_flags without synchronous bits so the decision must
            // come from the handle's retained open flags.
            fs.write_with_sync(ino, fh, offset, payload, fuser::OpenFlags(2), move |res| {
                *out.lock().unwrap() = Some(res);
            });
            replies.push(slot.lock().unwrap().take());
        }
        // An explicit kernel FSYNC after synchronous WRITE goes through the
        // normal path and is never memo-skipped.
        assert!(fs.prepare_sync_reply(ino, fh, false, false).is_ok());
        let (calls, objects, size) = fs
            .write_inner(|inner| {
                Ok((
                    inner.backend.calls.clone(),
                    inner.backend.sync_objects.clone(),
                    inner.backend.overlay_object(object).unwrap().size,
                ))
            })
            .unwrap();
        assert_eq!(
            (
                replies,
                calls,
                objects,
                size,
                observer.0.lock().unwrap().clone(),
                observer.1.lock().unwrap().clone(),
            ),
            (
                vec![Some(Ok(5)), Some(Ok(5))],
                vec![
                    "create",
                    "write",
                    expected_sync,
                    "write",
                    expected_sync,
                    "fsync"
                ],
                vec![object; 3],
                10,
                vec![
                    (crate::Callback::Write, crate::CallbackOutcome::Ok),
                    (crate::Callback::Write, crate::CallbackOutcome::Ok),
                ],
                vec![(2, 2 | flag), (2, 2 | flag)],
            ),
            "flag={flag:#x}"
        );
    }
}

#[test]
fn sync_write_separate_requests_wait_for_their_jobs_and_pure_read_is_noop() {
    #[cfg(target_os = "linux")]
    const O_SYNC: i32 = 0x0010_1000;
    #[cfg(target_os = "macos")]
    const O_SYNC: i32 = 0x80;
    #[cfg(target_os = "linux")]
    const O_DSYNC: i32 = 0x1000;
    #[cfg(target_os = "macos")]
    const O_DSYNC: i32 = 0x0040_0000;
    let mut fs = bound_adapter();
    let observer = Arc::new(Replies::default());
    fs.observer = Some(observer.clone());
    let pending = Arc::new(Mutex::new(Vec::new()));
    fs.write_inner(|inner| {
        inner.backend.pending_syncs = Some(PendingSyncs(pending.clone()));
        Ok(())
    })
    .unwrap();
    let (attr, fh) = fs
        .create_overlay(
            INodeNo::ROOT,
            b"requests",
            NodeKind::File,
            0o644,
            Some(fuser::OpenFlags(2 | O_SYNC)),
        )
        .unwrap();
    let ino = INodeNo(attr.ino);
    let fh = fh.unwrap();

    let first_reply = Arc::new(Mutex::new(None));
    let out1 = first_reply.clone();
    fs.write_with_sync(ino, fh, 0, b"part1-", fuser::OpenFlags(2), move |res| {
        *out1.lock().unwrap() = Some(res);
    });
    assert_eq!(
        (*first_reply.lock().unwrap(), pending.lock().unwrap().len()),
        (None, 1),
        "first request replied before its sync job completed"
    );
    let job1 = pending.lock().unwrap().remove(0);
    job1(Ok(()));
    assert_eq!(*first_reply.lock().unwrap(), Some(Ok(6)));

    let second_reply = Arc::new(Mutex::new(None));
    let out2 = second_reply.clone();
    fs.write_with_sync(ino, fh, 6, b"part2!", fuser::OpenFlags(2), move |res| {
        *out2.lock().unwrap() = Some(res);
    });
    assert_eq!(
        (*second_reply.lock().unwrap(), pending.lock().unwrap().len()),
        (None, 1),
        "second request replied before its own sync job completed"
    );
    let job2 = pending.lock().unwrap().remove(0);
    job2(Ok(()));
    assert_eq!(
        (
            *second_reply.lock().unwrap(),
            fs.getattr_attr(ino).unwrap().size,
            observer.0.lock().unwrap().len(),
        ),
        (Some(Ok(6)), 12, 2)
    );

    // Pure synchronous reads have no write or sync effects.
    for sync in [O_SYNC, O_DSYNC] {
        let ro_fh = fs.open_flags_handle(ino, fuser::OpenFlags(sync)).unwrap();
        let before = fs
            .write_inner(|inner| Ok((inner.backend.calls.len(), inner.backend.sync_objects.len())))
            .unwrap();
        assert_eq!(fs.read_handle_bytes(ino, ro_fh, 0, 12).unwrap().len(), 12);
        let rejected = Arc::new(Mutex::new(None));
        let out = rejected.clone();
        fs.write_with_sync(ino, ro_fh, 0, b"nope", fuser::OpenFlags(sync), move |res| {
            *out.lock().unwrap() = Some(res);
        });
        let after = fs
            .write_inner(|inner| Ok((inner.backend.calls.len(), inner.backend.sync_objects.len())))
            .unwrap();
        assert_eq!(
            (*rejected.lock().unwrap(), after),
            (Some(Err(fuser::Errno::EBADF)), before),
            "pure synchronous read handle must not mutate or dispatch sync"
        );
        fs.release_handle(ro_fh, HandleKind::File).unwrap();
    }
}

#[test]
fn sync_write_error_returns_no_count_and_preserves_recoverable_capture() {
    #[cfg(target_os = "linux")]
    const O_SYNC: i32 = 0x0010_1000;
    #[cfg(target_os = "macos")]
    const O_SYNC: i32 = 0x80;
    for (error, expected_errno, expected_outcome) in [
        (
            crate::MountSyncError::Backend(crate::MountError::Io),
            fuser::Errno::EIO,
            crate::CallbackOutcome::Failed(crate::MountError::Io),
        ),
        (
            crate::MountSyncError::Backend(crate::MountError::Quota),
            fuser::Errno::EDQUOT,
            crate::CallbackOutcome::Failed(crate::MountError::Quota),
        ),
        (
            crate::MountSyncError::Backend(crate::MountError::Stale),
            fuser::Errno::ESTALE,
            crate::CallbackOutcome::Failed(crate::MountError::Stale),
        ),
        (
            crate::MountSyncError::Cancelled,
            fuser::Errno::EINTR,
            crate::CallbackOutcome::Cancelled,
        ),
    ] {
        let mut fs = bound_adapter();
        let observer = Arc::new(Replies::default());
        fs.observer = Some(observer.clone());
        let (attr, fh) = fs
            .create_overlay(
                INodeNo::ROOT,
                b"err",
                NodeKind::File,
                0o644,
                Some(fuser::OpenFlags(2 | O_SYNC)),
            )
            .unwrap();
        let ino = INodeNo(attr.ino);
        let fh = fh.unwrap();
        fs.write_inner(|inner| {
            inner.backend.sync_error = Some(error);
            Ok(())
        })
        .unwrap();
        let reply = Arc::new(Mutex::new(None));
        let out = reply.clone();
        fs.write_with_sync(
            ino,
            fh,
            0,
            b"recoverable",
            fuser::OpenFlags(2),
            move |res| {
                *out.lock().unwrap() = Some(res);
            },
        );
        assert_eq!(
            (
                *reply.lock().unwrap(),
                fs.getattr_attr(ino).unwrap().size,
                fs.read_handle_bytes(ino, fh, 0, 11).unwrap().len(),
                observer.0.lock().unwrap().clone(),
            ),
            (
                Some(Err(expected_errno)),
                11,
                11,
                vec![(crate::Callback::Write, expected_outcome)],
            ),
            "engine failure must return errno with no byte count while preserving local capture"
        );
        fs.write_inner(|inner| {
            inner.backend.sync_error = None;
            Ok(())
        })
        .unwrap();
        let retry = Arc::new(Mutex::new(None));
        let out = retry.clone();
        fs.write_with_sync(ino, fh, 11, b"!", fuser::OpenFlags(2), move |res| {
            *out.lock().unwrap() = Some(res);
        });
        assert_eq!(
            (*retry.lock().unwrap(), fs.getattr_attr(ino).unwrap().size),
            (Some(Ok(1)), 12)
        );
    }

    // Reuse SyncReply::completion_for_test to verify drop abandonment never maps to a count.
    let observer = Arc::new(Replies::default());
    let abandoned = Arc::new(Mutex::new(None));
    let out = abandoned.clone();
    let completion = super::super::sync::SyncReply::completion_for_test(
        observer.clone(),
        Box::new(move |result| {
            *out.lock().unwrap() =
                Some(result.map(|()| 11u32).map_err(crate::MountSyncError::errno));
        }),
    );
    drop(completion);
    assert_eq!(*abandoned.lock().unwrap(), Some(Err(fuser::Errno::EIO)));
}

#[derive(Debug, Default)]
struct CapturedWriteObserver(Arc<Mutex<Vec<crate::CallbackOutcome>>>);
impl crate::CallbackObserver for CapturedWriteObserver {
    fn begin(&self, _: crate::Callback) -> Option<Box<dyn crate::CallbackScope>> {
        None
    }
    fn completed(&self, _: crate::Callback, _: crate::CallbackOutcome) {}
    fn captured(&self, _: crate::Callback) -> Option<Box<dyn crate::DeferredCallbackScope>> {
        Some(Box::new(CapturedWrite {
            outcomes: self.0.clone(),
            finished: false,
        }))
    }
}
#[derive(Debug)]
struct CapturedWrite {
    outcomes: Arc<Mutex<Vec<crate::CallbackOutcome>>>,
    finished: bool,
}
impl crate::DeferredCallbackScope for CapturedWrite {
    fn completed(mut self: Box<Self>, outcome: crate::CallbackOutcome) {
        self.outcomes.lock().unwrap().push(outcome);
        self.finished = true;
    }
}
impl Drop for CapturedWrite {
    fn drop(&mut self) {
        if !self.finished {
            self.outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(crate::CallbackOutcome::Cancelled);
        }
    }
}

#[test]
fn sync_write_keeps_captured_scope_until_engine_outcome() {
    #[cfg(target_os = "linux")]
    const O_SYNC: i32 = 0x0010_1000;
    #[cfg(target_os = "macos")]
    const O_SYNC: i32 = 0x80;
    for result in [
        Some(Ok(())),
        Some(Err(crate::MountSyncError::Cancelled)),
        None,
    ] {
        let mut fs = bound_adapter();
        let observer = Arc::new(CapturedWriteObserver::default());
        fs.observer = Some(observer.clone());
        let pending = Arc::new(Mutex::new(Vec::new()));
        fs.write_inner(|inner| {
            inner.backend.pending_syncs = Some(PendingSyncs(pending.clone()));
            Ok(())
        })
        .unwrap();
        let (attr, fh) = fs
            .create_overlay(
                INodeNo::ROOT,
                b"scoped",
                NodeKind::File,
                0o644,
                Some(fuser::OpenFlags(2 | O_SYNC)),
            )
            .unwrap();
        let reply = Arc::new(Mutex::new(None));
        let out = reply.clone();
        fs.write_with_sync(
            INodeNo(attr.ino),
            fh.unwrap(),
            0,
            b"data",
            fuser::OpenFlags(2),
            move |res| {
                *out.lock().unwrap() = Some(res);
            },
        );
        let premise = (
            observer.0.lock().unwrap().clone(),
            *reply.lock().unwrap(),
            pending.lock().unwrap().len(),
        );
        assert_eq!(
            premise,
            (vec![], None, 1),
            "captured scope ended before the engine result"
        );
        let completion = pending.lock().unwrap().pop().unwrap();
        let expected = match result {
            Some(Ok(())) => crate::CallbackOutcome::Ok,
            Some(Err(_)) => crate::CallbackOutcome::Cancelled,
            None => crate::CallbackOutcome::Failed(crate::MountError::Io),
        };
        if let Some(result) = result {
            completion(result);
        } else {
            drop(completion);
        }
        assert_eq!(observer.0.lock().unwrap().as_slice(), &[expected]);
    }
}
