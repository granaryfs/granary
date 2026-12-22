// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The first change to a published file, which copies the file up: the two
//! land in one acquisition, and a refused change leaves the copy-up alone.

use super::*;

/// A change that copies `f.txt` up, by its entry and by what still needs the
/// file once its name is gone.
#[derive(Clone, Copy, Debug)]
enum FirstChange {
    BoundWrite,
    BoundSetattr,
    Write,
    Setattr,
    OverlaySetattr,
    RemoveOpen,
    RemoveLeased,
    RenameOverOpen,
    RenameOverLeased,
}
impl FirstChange {
    const ALL: [Self; 9] = [
        Self::BoundWrite,
        Self::BoundSetattr,
        Self::Write,
        Self::Setattr,
        Self::OverlaySetattr,
        Self::RemoveOpen,
        Self::RemoveLeased,
        Self::RenameOverOpen,
        Self::RenameOverLeased,
    ];

    /// Whether `f.txt` stays open across this change.
    fn holds_open(self) -> bool {
        matches!(
            self,
            Self::BoundWrite | Self::BoundSetattr | Self::RemoveOpen | Self::RenameOverOpen
        )
    }

    /// Prepare `f.txt`, clean, on `fixture` as this change finds it: held
    /// open, leased by a sync that has not started, or neither.
    fn prepare(
        self,
        fixture: &mut EngineMount,
    ) -> (u64, Option<Box<dyn granary_fuse::MountSyncJob>>) {
        let backend = fixture.ready.backend_for_test();
        let object = backend
            .overlay_open(&handler_path(b"f.txt"))
            .unwrap()
            .unwrap();
        backend.prepare_object(object).unwrap();
        let lease = match self {
            Self::RemoveLeased | Self::RenameOverLeased => Some(
                backend
                    .prepare_sync(granary_fuse::MountSyncRequest::File {
                        object,
                        datasync: false,
                    })
                    .unwrap(),
            ),
            _ => None,
        };
        if !self.holds_open() {
            backend.overlay_close(object).unwrap();
        }
        (object, lease)
    }

    /// Apply the change, asking for `size` bytes where it takes a size and
    /// writing at offset `size` where it writes. A rename moves a published
    /// file.
    fn apply(
        self,
        backend: &mut crate::WritableMount<Authority, OverlayDisk>,
        object: u64,
        size: u64,
    ) -> Result<(), granary_fuse::WriteError> {
        let file = handler_path(b"f.txt");
        match self {
            Self::BoundWrite => backend.overlay_mutate(M::BoundWrite {
                object,
                offset: size,
                bytes: b"first",
                append: false,
            }),
            Self::BoundSetattr => backend.overlay_mutate(M::BoundSetattr {
                object,
                size: Some(size),
                exec: Some(true),
            }),
            Self::Write => backend.overlay_mutate(M::Write {
                path: &file,
                offset: size,
                bytes: b"first",
                append: false,
            }),
            Self::Setattr => backend.overlay_mutate(M::Setattr {
                path: &file,
                size: Some(size),
                exec: Some(true),
            }),
            Self::OverlaySetattr => backend
                .overlay_setattr(&file, Some(size), Some(true))
                .map(|_| ()),
            Self::RemoveOpen | Self::RemoveLeased => backend.overlay_mutate(M::Remove {
                path: &file,
                directory: false,
            }),
            Self::RenameOverOpen | Self::RenameOverLeased => backend.overlay_mutate(M::Rename {
                from: &[handler_path(b"sub"), handler_path(b"g.txt")].concat(),
                to: &file,
                no_replace: false,
            }),
        }
    }

    /// The records the whole change journals after its copy-up.
    fn records(self) -> &'static [&'static str] {
        match self {
            Self::BoundWrite | Self::Write => &["WriteExtent"],
            Self::BoundSetattr | Self::Setattr | Self::OverlaySetattr => {
                &["Truncate", "SetattrExec"]
            }
            Self::RemoveOpen | Self::RemoveLeased => &["Delete"],
            Self::RenameOverOpen | Self::RenameOverLeased => &["Replace"],
        }
    }
}

/// The kinds of the records from the first copy-up on.
fn kinds_from_copy_up(records: &[granary_core::overlay_journal::Record]) -> Vec<&'static str> {
    records
        .iter()
        .map(crate::overlay_store::tests::indexes::corpus::record_kind)
        .skip_while(|kind| *kind != "StageBind")
        .collect()
}

impl EngineMount {
    /// Whether the store owes a commit.
    fn owes_commit(&mut self) -> bool {
        use crate::SyncRuntime as _;
        use crate::writable_store::sync_engine::CoalesceState;
        self.mediator()
            .with(|store| {
                store.coalesce_state(
                    &crate::SyncOptions::default(),
                    crate::TokioSyncRuntime.now(),
                )
            })
            .unwrap()
            != CoalesceState::Clean
    }

    /// The stage the first copy-up made.
    fn copy_up_stage(&self) -> u64 {
        use granary_core::overlay_journal::Record;
        self.records()
            .iter()
            .find_map(|record| match record {
                Record::StageBind { stage_id, .. } => Some(*stage_id),
                _ => None,
            })
            .unwrap()
    }

    /// How many holds `stage` has: they are released until none is left, then
    /// taken back.
    fn count_stage_holds(&mut self, stage: u64) -> u64 {
        self.mediator()
            .overlay_transaction(|overlay| {
                let mut holds = 0;
                while overlay.close_stage(stage).is_ok() {
                    holds += 1;
                }
                for _ in 0..holds {
                    overlay.hold_stage(stage)?;
                }
                Ok(holds)
            })
            .unwrap()
    }
}

/// A change and the copy-up it needs land in one acquisition: a latch set
/// right after the one that journals the copy-up finds the change already
/// recorded, and only the next mutation refuses. Case count 9.
#[test]
fn a_change_and_its_copy_up_are_one_acquisition() {
    use granary_core::overlay_journal::Record;
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for change in FirstChange::ALL {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let (object, _lease) = change.prepare(&mut fixture);
        latch_once_journaled(
            fixture.mediator(),
            fixture.journal(),
            Arc::new(|record| matches!(record, Record::StageBind { .. })),
        );
        let changed = change.apply(fixture.ready.backend_for_test(), object, 4);
        crate::writable_store::track_acquisitions_for_test(None);
        let next = fixture.ready.backend_for_test().overlay_mutate(M::Create {
            path: &handler_path(b"next"),
            kind: granary_vfs::NodeKind::File,
            exec: false,
        });
        observed.push(format!(
            "{change:?}: {changed:?}, {next:?}, {:?}",
            kinds_from_copy_up(&fixture.records())
        ));
        let kinds: Vec<_> = std::iter::once(&"StageBind")
            .chain(change.records())
            .collect();
        expected.push(format!(
            "{change:?}: Ok(()), {:?}, {kinds:?}",
            Err::<(), _>(CLOSING)
        ));
    }
    assert_eq!(observed, expected);
    assert_eq!(observed.len(), 9);
}

/// A change refused after its copy-up landed leaves the copy-up alone in the
/// journal, with the refusal answered as its own. The store, clean before,
/// owes a commit for it. The stage has the hold of the open handle or of the
/// lease, where there is one, before anything is tried again, and the lease
/// names the stage. The same change tried again lands without a second
/// copy-up, and closing the file's holders leaves no hold. A write or a
/// truncate is refused for room, and a delete or a rename by a failed journal
/// append. Case count 9.
#[test]
fn a_change_refused_after_its_copy_up_leaves_the_copy_up() {
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for change in FirstChange::ALL {
        let mut fixture = fixture_with(crate::SyncProfile::DurablePrepared);
        let (object, lease) = change.prepare(&mut fixture);
        let leased = lease.is_some();
        let owed_before = fixture.owes_commit();
        let for_room = change.records() != ["Delete"] && change.records() != ["Replace"];
        // More than the overlay's whole capacity.
        let size = if for_room { 1 << 40 } else { 4 };
        if !for_room {
            // The copy-up's record is the first append, the change's the second.
            fixture.faults.arm(
                "overlay.journal.append",
                "before",
                2,
                crate::FaultAction::Fail,
            );
        }
        let refused = change.apply(fixture.ready.backend_for_test(), object, size);
        let alone = kinds_from_copy_up(&fixture.records());
        let owed = fixture.owes_commit();
        let stage = fixture.copy_up_stage();
        let holds = fixture.count_stage_holds(stage);
        let names_stage = fixture
            .mediator()
            .with(|store| {
                Ok(store
                    .object_leases
                    .get(&object)
                    .map(|lease| lease.1 == Some(stage)))
            })
            .unwrap();
        let again = change.apply(fixture.ready.backend_for_test(), object, 4);
        let landed = kinds_from_copy_up(&fixture.records());
        if change.holds_open() {
            let backend = fixture.ready.backend_for_test();
            backend.overlay_close(object).unwrap();
        }
        drop(lease);
        let held = fixture
            .mediator()
            .with(|store| Ok(store.has_open_write_handles()))
            .unwrap();
        observed.push(format!(
            "{change:?}: {owed_before}, {refused:?}, {alone:?}, {owed}, {holds}, {names_stage:?}, {again:?}, {landed:?}, {held}"
        ));
        let kinds: Vec<_> = std::iter::once(&"StageBind")
            .chain(change.records())
            .collect();
        let error = if for_room {
            granary_fuse::MountError::NoSpace
        } else {
            granary_fuse::MountError::Io
        };
        expected.push(format!(
            "{change:?}: false, {:?}, [\"StageBind\"], true, {}, {:?}, Ok(()), {kinds:?}, false",
            Err::<(), _>(granary_fuse::WriteError::Backend(error)),
            u64::from(change.holds_open() || leased),
            leased.then_some(true),
        ));
    }
    assert_eq!(observed, expected);
    assert_eq!(observed.len(), 9);
}
