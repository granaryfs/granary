// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A head another writer published, adopted as the mount's view: the
//! production hook's checks before the private floor moves, its refusals
//! and closes, the install itself, and a restart after a cut at each step.

use super::*;
use crate::mount::tests::writable::commit_lane::{finish, shutdown};
use crate::overlay_test_support::{get_bin_table, put_bin_table};
use crate::sync::Adopted;
use crate::writable_store::sync_engine::AdoptionHold;

/// A file the remote head adds three directories deep.
const REMOTE_DEEP: &[u8] = b"a file the remote head adds three directories deep\n";

/// What an adoption ended with, as text.
fn outcome(result: &Result<Adopted, crate::CoordinationError>) -> String {
    format!("{result:?}")
}

/// What an adoption refused, or deferred before it accepts the root, leaves
/// as it found it: the pin, the mediator's base, the journal's bytes, the
/// private floor and the cached root at the head's seq.
type Untouched = (
    Option<Base>,
    Option<Base>,
    Vec<u8>,
    Option<u64>,
    Option<Vec<u8>>,
);

impl BoundMount {
    fn adopt(&self, seq: u64) -> Result<Adopted, crate::CoordinationError> {
        self.runtime.block_on(self.engine.adopt_head(seq))
    }
    pub(super) fn mediator(&self) -> crate::SharedWritableStore<OverlayDisk> {
        self.with_mount(|mount| mount.shared_mediator().clone())
            .expect("the adapter state is present")
    }
    fn pin(&self) -> Option<Base> {
        self.with_mount(|mount| mount.pinned_base_for_test())
    }
    fn base(&self) -> Option<Base> {
        self.mediator().with(|local| local.mount_base()).ok()
    }
    fn journal(&self) -> Vec<u8> {
        std::fs::read(overlay_area(&self.paths, &input(&self.tree, &self.paths)).join("journal"))
            .unwrap()
    }
    fn floor(&self) -> Option<u64> {
        let anchor = self
            .paths
            .cache
            .join("anchors")
            .join(format!("{}.mount", self.tree.volume.as_str()));
        let text = std::fs::read_to_string(anchor).ok()?;
        text.strip_prefix("seq ")?.trim_end().parse().ok()
    }
    fn cached_root(&self, seq: u64) -> Option<Vec<u8>> {
        std::fs::read(
            self.paths
                .cache
                .join("roots")
                .join(self.tree.volume.as_str())
                .join(format!("{seq:020}")),
        )
        .ok()
    }
    pub(super) fn untouched(&self, seq: u64) -> Untouched {
        (
            self.pin(),
            self.base(),
            self.journal(),
            self.floor(),
            self.cached_root(seq),
        )
    }
    /// Open `path`, write `bytes` at its start, and close it unless `keep`;
    /// the object, when kept.
    pub(super) fn write_path(&self, path: &[u8], bytes: &'static [u8], keep: bool) -> Option<u64> {
        use granary_fuse::{MountBackend as _, OverlayMutation as M};
        self.with_mount(|mount| {
            let object = mount.overlay_open(&path_names(path)).unwrap().unwrap();
            mount.prepare_object(object).unwrap();
            mount
                .overlay_mutate(M::BoundWrite {
                    object,
                    offset: 0,
                    bytes,
                    append: false,
                })
                .unwrap();
            if keep {
                return Some(object);
            }
            mount.overlay_close(object).unwrap();
            None
        })
        .flatten()
    }
    fn release(&self, object: u64) {
        use granary_fuse::MountBackend as _;
        self.with_mount(|mount| mount.overlay_close(object).unwrap());
    }
    pub(super) fn read(&self, path: &[u8]) -> Option<Result<Vec<u8>, granary_fuse::WriteError>> {
        use granary_fuse::MountBackend as _;
        self.with_mount(|mount| {
            let object = mount
                .overlay_open(&path_names(path))?
                .ok_or(granary_fuse::WriteError::Missing)?;
            let read = mount
                .prepare_object(object)
                .and_then(|()| mount.read_object(object, 0, 65_536));
            mount.overlay_close(object)?;
            read
        })
    }
    /// Returns notice attempts that passed the fixture's hold point.
    pub(super) fn sends(&self) -> Vec<u64> {
        self.gate.sends.lock().unwrap().clone()
    }
}

/// Each precondition alone, with the others met, against a head H that
/// adds one file: a closed view closes, a write-capable descriptor and each
/// piece of local or in-flight work defers, a head not above the pin, below
/// the shared floor or past what a journal header can carry is refused, and
/// with nothing held the head installs. Every case but the control leaves
/// the pin, the mediator's base, the journal, the private floor and the
/// cached root at the head's seq as they were: each check precedes the
/// session's first write. Case count 15.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of the fifteen preconditions over the same fixture"
)]
fn adoption_checks_every_precondition_before_the_floor_moves() {
    let installed = outcome(&Ok(Adopted::Installed));
    let deferred = outcome(&Ok(Adopted::Deferred));
    let refused = outcome(&Ok(Adopted::Refused {
        cause: crate::sync::refused("ViewHeadRefused"),
    }));
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for case in [
        "closed view",
        "write-capable descriptor",
        "no write-capable descriptor (control)",
        "dirty overlay",
        "commit construction",
        "projected sync",
        "retained sync",
        "mediator commit lane",
        "capture owing completion",
        "object lease",
        "stage handle",
        "retained registration",
        "head not above the pin",
        "head below the shared floor",
        "head at the counter maximum",
    ] {
        let fixture = BoundMount::new();
        disjoint_head(&fixture.tree, &fixture.runtime);
        let head = fixture.tree.seq + 1;
        let mut target = head;
        let mut kept = None;
        match case {
            "closed view" => {
                fixture.with_mount(Mount::close_view_for_test);
            }
            "write-capable descriptor" => *fixture.gate.writers.lock().unwrap() = Some(true),
            "dirty overlay" => {
                fixture.write_path(b"f.txt", b"local", false);
            }
            "commit construction" => fixture
                .engine
                .hold_adoption_for_test(crate::sync::EngineHold::Construction),
            "projected sync" => fixture
                .engine
                .hold_adoption_for_test(crate::sync::EngineHold::ProjectedSync),
            "retained sync" => fixture
                .engine
                .hold_adoption_for_test(crate::sync::EngineHold::RetainedSync),
            "mediator commit lane" | "capture owing completion" | "retained registration" => {
                let hold = match case {
                    "mediator commit lane" => AdoptionHold::CommitLane,
                    "capture owing completion" => AdoptionHold::CaptureQueue,
                    _ => AdoptionHold::Registration,
                };
                fixture
                    .mediator()
                    .with(|store| {
                        store.hold_adoption_for_test(hold);
                        Ok(())
                    })
                    .unwrap();
            }
            "object lease" => fixture
                .mediator()
                .with(|store| {
                    store.object_leases.insert(u64::MAX, (1, None));
                    Ok(())
                })
                .unwrap(),
            "stage handle" => kept = fixture.write_path(b"f.txt", b"local", true),
            "head not above the pin" => target = fixture.tree.seq,
            "head below the shared floor" => {
                let anchor = fixture
                    .paths
                    .cache
                    .join("anchors")
                    .join(fixture.tree.volume.as_str());
                std::fs::write(anchor, format!("seq {:020}\n", head + 1)).unwrap();
            }
            "head at the counter maximum" => {
                let (base_id, mut doc) =
                    root_doc(&fixture.tree, &fixture.runtime, fixture.tree.seq);
                doc.seq = u64::MAX - 1;
                doc.parent = Some(base_id);
                target = sign_and_put(&fixture.tree, &fixture.runtime, doc);
            }
            _ => {}
        }
        let before = fixture.untouched(target);
        let result = fixture.adopt(target);
        let after = fixture.untouched(target);
        let control = case.ends_with("(control)");
        let want = match case {
            "closed view" => outcome(&Ok(Adopted::Closed)),
            _ if control => installed.clone(),
            "head not above the pin"
            | "head below the shared floor"
            | "head at the counter maximum" => refused.clone(),
            _ => deferred.clone(),
        };
        observed.push((case, outcome(&result), control || after == before));
        expected.push((case, want, true));
        if control {
            assert_eq!(
                (fixture.pin().map(|pin| pin.1), fixture.floor()),
                (Some(head), Some(head)),
                "control: the pin and the private floor move to the head"
            );
        }
        if let Some(object) = kept {
            fixture.release(object);
        }
    }
    assert_eq!(observed, expected, "(case, outcome, nothing moved)");
    assert_eq!(observed.len(), 15);
}

/// A first write refused after its copy-up leaves the copy-up alone, which
/// defers a newer head. The driver commits it alone, the mount moves past the
/// head, and the file keeps its bytes.
#[test]
fn a_refused_first_write_does_not_hold_the_mount_behind_a_head() {
    use granary_fuse::{MountBackend as _, OverlayMutation as M};
    let fixture = BoundMount::new();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    let refused = fixture.with_mount(|mount| {
        let object = mount.overlay_open(&path_names(b"f.txt")).unwrap().unwrap();
        mount.prepare_object(object).unwrap();
        // Past the overlay's whole capacity.
        let refused = mount.overlay_mutate(M::BoundWrite {
            object,
            offset: 1 << 40,
            bytes: b"refused",
            append: false,
        });
        mount.overlay_close(object).unwrap();
        refused
    });
    let deferred = outcome(&fixture.adopt(head));
    let pinned = fixture.pin_seq();
    std::thread::scope(|threads| {
        let engine = fixture.engine.clone();
        let driver = threads.spawn(|| {
            fixture
                .runtime
                .block_on(engine.drive_live(crate::SyncOptions::default(), Entropy(93)))
        });
        let moved = eventually(|| fixture.pin_seq() == Some(head + 1));
        fixture
            .mediator()
            .with(|store| {
                store.close_mutations();
                Ok(())
            })
            .unwrap();
        fixture.engine.floor_changed_for_test().notify_waiters();
        assert_eq!(
            (moved, driver.join().unwrap()),
            (true, crate::LiveEnd::Latched)
        );
    });
    assert_eq!(
        (
            refused,
            deferred,
            pinned,
            fixture.engine.live_constructions_for_test(),
            fixture.read(b"f.txt"),
        ),
        (
            Some(Err(granary_fuse::WriteError::Backend(
                granary_fuse::MountError::NoSpace
            ))),
            outcome(&Ok(Adopted::Deferred)),
            Some(fixture.tree.seq),
            1,
            Some(Ok(FILE_CONTENT.to_vec())),
        ),
        "(the write, the adoption, the pin while the copy-up stood, constructions, the file)"
    );
}

/// A head whose time the kernel cannot hold is refused, and the view stays
/// open on its pin: the pin is still verified and served, with no notice attempted.
#[test]
fn adoption_refuses_a_root_whose_time_the_kernel_cannot_hold() {
    let fixture = BoundMount::bound(multi_thread(), |_| None);
    disjoint_head(&fixture.tree, &fixture.runtime);
    let (pin, floor) = (fixture.pin(), fixture.floor());
    let result = fixture.adopt(fixture.tree.seq + 1);
    // The notice thread sends independently of admission. Give any
    // unexpected revocation time to reach the fake notifier.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let sent = !fixture.sends().is_empty();
    assert_eq!(
        (
            outcome(&result),
            fixture.view_pending(),
            fixture.pin() == pin,
            fixture.floor() == floor,
            sent,
        ),
        (
            outcome(&Ok(Adopted::Refused {
                cause: crate::sync::refused("ViewTimeUnrepresentable")
            })),
            Some(false),
            true,
            true,
            false,
        ),
        "(outcome, view pending, pin unchanged, floor unchanged, notice attempted)"
    );
}

/// A node read that fails at the transport, or that the store answers with
/// a refused range, is "no answer yet": nothing changed, no gate was
/// entered, and the same head installs when tried again. A head whose new
/// node's frame does not verify is refused before the gate. Case count 3.
#[test]
fn adoption_answers_err_for_a_failed_node_read_and_refused_for_a_bad_one() {
    let mut cases = 0;
    for case in ["transport", "refused range", "frame"] {
        let fixture = BoundMount::new();
        disjoint_head(&fixture.tree, &fixture.runtime);
        let head = fixture.tree.seq + 1;
        let before = fixture.untouched(head);
        {
            let mut state = fixture.state.lock().unwrap();
            match case {
                "transport" => state.next_range_fault = Some(RangeFault::Unavailable),
                "refused range" => state.next_range_fault = Some(RangeFault::Refused),
                _ => state.next_range_fault = Some(RangeFault::Corrupt),
            }
        }
        let result = fixture.adopt(head);
        let first = (
            outcome(&result),
            fixture.untouched(head) == before,
            fixture.gate.attempts.load(Ordering::SeqCst),
        );
        if case == "frame" {
            assert_eq!(
                first,
                (
                    outcome(&Ok(Adopted::Refused {
                        cause: crate::sync::refused("SyncBase")
                    })),
                    true,
                    0
                ),
                "{case}: (outcome, nothing changed, gate attempts)"
            );
        } else {
            let kept = if case == "transport" {
                crate::OverlayError::ContentUnavailable.into()
            } else {
                crate::sync::binmap_error(crate::PublishError::Remote(
                    RootStoreError::RefusedResponse {
                        reason: "a range answer of another extent".to_owned(),
                        kind: granary_core::rootstore::RefusalKind::Extent,
                    },
                ))
            };
            assert_eq!(
                first,
                (outcome(&Err(kept)), true, 0),
                "{case}: (outcome, nothing changed, gate attempts)"
            );
            let again = fixture.adopt(head);
            assert_eq!(
                (outcome(&again), fixture.pin().map(|pin| pin.1)),
                (outcome(&Ok(Adopted::Installed)), Some(head)),
                "{case}: the same head installs when tried again"
            );
        }
        cases += 1;
    }
    assert_eq!(cases, 3);
}

/// A store that refuses the check under the gate serves nothing more, so
/// the adoption closes the view and the worker attempts a notice for the fixture's inode.
/// The private floor never moved.
#[test]
fn adoption_closes_on_a_store_that_refuses_its_check() {
    let fixture = BoundMount::new();
    disjoint_head(&fixture.tree, &fixture.runtime);
    fixture.write_path(b"f.txt", b"local", false);
    let mediator = fixture.mediator();
    let crate::overlay_store::OverlayQuery::Found(found) = mediator
        .overlay_transaction(|overlay| overlay.query_path(&handler_path(b"f.txt")))
        .unwrap()
    else {
        panic!("premise: f.txt is in the view")
    };
    let stage = found.entry.and_then(|entry| entry.stage_id).unwrap();
    let floor = fixture.floor();
    let faults = fixture.faults.clone();
    *fixture.gate.before_attempt.lock().unwrap() = Some(Box::new(move || {
        faults.arm(
            "overlay.stage.truncate",
            "before",
            1,
            crate::FaultAction::Fail,
        );
        let shrink = mediator.overlay_transaction(|overlay| overlay.truncate(stage, 2));
        assert!(shrink.is_err(), "premise: the shrink poisons the store");
    }));
    let result = fixture.adopt(fixture.tree.seq + 1);
    let sent = eventually(|| fixture.sends().len() == 1);
    assert_eq!(
        (
            outcome(&result),
            fixture.view_pending(),
            sent,
            fixture.sends(),
            fixture.floor() == floor,
        ),
        (
            outcome(&Ok(Adopted::Closed)),
            Some(true),
            true,
            vec![1],
            true
        ),
        "(outcome, view pending, notice attempted, attempted inodes, floor unchanged)"
    );
}

/// A head the mount cannot verify or serve is refused, and the mount keeps
/// serving its pin: the corrupt head omits a node from its binmap, the
/// unservable ones hold a symlink target the mount cannot return, landed by
/// a second writer, or a FIFO. None closes the view. Case count 3.
#[test]
fn adoption_refuses_a_head_it_cannot_verify_or_serve_and_keeps_serving() {
    let mut observed = Vec::new();
    for case in ["corrupt", "unservable", "fifo"] {
        let fixture = BoundMount::new();
        let head = match case {
            "corrupt" => {
                let (_, doc) = root_doc(&fixture.tree, &fixture.runtime, fixture.tree.seq);
                publish_without(
                    &fixture.tree,
                    &fixture.runtime,
                    fixture.tree.seq,
                    doc.manifest_root,
                )
            }
            "unservable" => fixture.tree.land_long_link(),
            _ => publish_with_fifo(&fixture.tree, &fixture.runtime, fixture.tree.seq),
        };
        let (pin, floor) = (fixture.pin(), fixture.floor());
        let result = fixture.adopt(head);
        observed.push((
            case,
            outcome(&result),
            fixture.view_pending(),
            fixture.pin() == pin && fixture.floor() == floor,
            fixture.read(b"sub/g.txt"),
        ));
    }
    let reason = |reason| {
        outcome(&Ok(Adopted::Refused {
            cause: crate::sync::refused(reason),
        }))
    };
    assert_eq!(
        observed,
        vec![
            (
                "corrupt",
                reason("SyncBase"),
                Some(false),
                true,
                Some(Ok(FILE_CONTENT.to_vec()))
            ),
            (
                "unservable",
                reason("ViewUnservable"),
                Some(false),
                true,
                Some(Ok(FILE_CONTENT.to_vec()))
            ),
            (
                "fifo",
                reason("ViewUnservable"),
                Some(false),
                true,
                Some(Ok(FILE_CONTENT.to_vec()))
            ),
        ],
        "(case, outcome, view pending, pin and floor unchanged, a clean read served)"
    );
}

/// A head that adds 510 directories, held in fewer than 20 structure
/// objects, is refused once its entries exceed the mount's workspace, with
/// nothing changed and before the install gate is entered. The same head
/// installs under the default workspace.
/// Case count 2.
#[test]
fn adoption_refuses_a_head_whose_entries_exceed_the_workspace() {
    let mut observed = Vec::new();
    for workspace in [Some(65_536), None] {
        let fixture = BoundMount::new();
        publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |source| {
            nest_directories(source, 8);
        });
        let head = fixture.tree.seq + 1;
        assert!(
            structure_nodes(&fixture.tree, &fixture.runtime, head).len() < 20,
            "premise: the 510 added directories share their nodes"
        );
        if let Some(bytes) = workspace {
            fixture
                .mediator()
                .with(|local| {
                    local.construction_workspace_bytes = bytes;
                    Ok(())
                })
                .unwrap();
        }
        let before = fixture.untouched(head);
        let result = fixture.adopt(head);
        observed.push((
            outcome(&result),
            fixture.untouched(head) == before,
            fixture.gate.attempts.load(Ordering::SeqCst) == 0,
            fixture.read(b"sub/g.txt"),
        ));
    }
    let served = || Some(Ok(FILE_CONTENT.to_vec()));
    assert_eq!(
        observed,
        vec![
            (
                outcome(&Ok(Adopted::Refused {
                    cause: crate::sync::refused("SyncWorkspaceExhausted")
                })),
                true,
                true,
                served(),
            ),
            (outcome(&Ok(Adopted::Installed)), false, false, served()),
        ],
        "(outcome, nothing changed, no gate attempt, a clean read served)"
    );
}

/// Publish, at the seq after `seq`, the root at `seq` with a FIFO added to
/// its root directory: a leaf new to every view, framed in a bin of its own
/// that the head's binmap maps. Its seq.
fn publish_with_fifo(tree: &PublishedTree, runtime: &tokio::runtime::Runtime, seq: u64) -> u64 {
    use granary_core::{binfmt, binmap, encoding};
    let remote = remote_handle(&tree.mem);
    let volume = tree.volume.as_str();
    let (parent, mut doc) = root_doc(tree, runtime, seq);
    let nodes = structure_nodes(tree, runtime, seq);
    let (kind, cursor) = encoding::open_envelope(&nodes[&doc.manifest_root]).unwrap();
    assert_eq!(
        kind,
        encoding::ObjectType::DirLeaf,
        "premise: the root is one leaf"
    );
    let mut entries = manifest::decode_dir_leaf(cursor).unwrap();
    entries.push(DirEntry {
        name: granary_core::manifest::Name::new(b"fifo".to_vec()).unwrap(),
        kind: EntryKind::Fifo,
    });
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let leaf = manifest::encode_dir_leaf(&entries).unwrap();
    let id = GrainId::of(&leaf);
    let frame = granary_store::codec::GrainCodec::new()
        .unwrap()
        .compress_grain(&leaf)
        .unwrap();
    let bin = binfmt::encode_bin(&[binfmt::PackedFrame { id, frame }]).unwrap();
    let located = binfmt::decode_bin(&bin).unwrap()[0];
    let digest = *GrainId::of(&bin).digest();
    runtime.block_on(async {
        remote.put_bin(&digest, bin).await.unwrap();
        let (mut index, mut bins) = get_bin_table(&remote, volume, &doc.binmap_index).await;
        let ordinal = u32::try_from(bins.len()).unwrap();
        bins.push(digest);
        let at = binmap::shard_for(&id, index.prefix_bits);
        let mut shard =
            binmap::decode_shard(&remote.get_meta(volume, &index.shards[at]).await.unwrap())
                .unwrap();
        shard.push(binmap::ShardEntry {
            id,
            bin_ordinal: ordinal,
            offset: located.offset,
            comp_len: located.comp_len,
        });
        shard.sort_by_key(|entry| entry.id);
        let bytes = binmap::encode_shard(&shard).unwrap();
        index.shards[at] = GrainId::of(&bytes);
        remote
            .put_meta(volume, &index.shards[at], bytes)
            .await
            .unwrap();
        doc.binmap_index = put_bin_table(&remote, volume, &index, &bins).await;
    });
    doc.manifest_root = id;
    doc.parent = Some(parent);
    doc.seq = seq + 1;
    sign_and_put(tree, runtime, doc)
}

/// The published tree, as a second writer reaches it: the same store,
/// volume and key.
fn second_writer(tree: &PublishedTree) -> PublishedTree {
    PublishedTree {
        seq: tree.seq,
        seed: tree.seed,
        remote: remote_handle(&tree.mem),
        mem: Arc::clone(&tree.mem),
        key: SigningKey::from_seed(&tree.seed).unwrap(),
        volume: tree.volume.clone(),
        file_id: tree.file_id,
        manifest_root: tree.manifest_root,
        binmap_index: tree.binmap_index,
        sheaf_head: tree.sheaf_head,
    }
}

impl PublishedTree {
    /// Land, from a second writer's mount, a head holding a symlink whose
    /// 4096-byte target no mount can return; its seq.
    pub(crate) fn land_long_link(&self) -> u64 {
        use granary_core::overlay_journal::{CreateKind, Location, Parent, Record};
        let mut writer = EngineMount::with_tree(Paths::new(), second_writer(self));
        writer
            .ready
            .backend_for_test()
            .shared_mediator()
            .overlay_transaction(|overlay| {
                overlay.namespace_record(Record::Create {
                    at: Location {
                        name: granary_core::manifest::Name::new(b"long-link".to_vec()).unwrap(),
                        parent: Parent::new(vec![]).unwrap(),
                    },
                    kind: CreateKind::Symlink {
                        target: granary_core::manifest::SymlinkTarget::new(vec![b't'; 4096])
                            .unwrap(),
                    },
                })
            })
            .unwrap();
        let lane = writer.construct(90).unwrap();
        let result = writer.drive(&lane, 91);
        assert!(landed(&result), "premise: the second writer's head lands");
        remote_seq(&writer.tree, &writer.runtime)
    }
}

/// An equivocating cached root at the head's seq closes the view and the
/// worker attempts a notice for the fixture's inode.
#[test]
fn adoption_closes_and_revokes_on_equivocation() {
    let fixture = BoundMount::new();
    let mut driver = RunningLoop::start(
        fixture.engine.clone(),
        crate::SyncOptions::default(),
        67,
        Events::default(),
    );
    driver.turn();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    fixture.plant_equivocation(head);
    let result = fixture.adopt(head);
    let facts = fixture.metrics.mount_facts().unwrap();
    assert_eq!(
        facts.publication_status().commits.stopped,
        Some(crate::CommitStopReason::ViewClosed)
    );
    driver.finish(crate::LiveEnd::Closed);
    assert_eq!(facts.publication_status().commits.last_failure, None);
    let sent = eventually(|| fixture.sends().len() == 1);
    assert_eq!(
        (
            outcome(&result),
            fixture.view_pending(),
            sent,
            fixture.sends()
        ),
        (outcome(&Ok(Adopted::Closed)), Some(true), true, vec![1]),
        "(outcome, view pending, notice attempted, attempted inodes)"
    );
}

/// The worker records the stop before returning the gate, keeping an earlier failure.
#[test]
fn adoption_records_the_stop_under_the_gate() {
    let fixture = BoundMount::new();
    let facts = fixture.metrics.mount_facts().unwrap().clone();
    let failure = crate::CommitFailure {
        code: granary_fuse::MountSyncError::Backend(granary_fuse::MountError::Access),
        at: 1,
    };
    facts.update_commit_status(|status| status.last_failure = Some(failure));
    let mut driver = RunningLoop::start(
        fixture.engine.clone(),
        crate::SyncOptions::default(),
        68,
        Events::default(),
    );
    driver.turn();
    let (send, receive) = std::sync::mpsc::channel();
    let worker_facts = facts.clone();
    *fixture.gate.after_action.lock().unwrap() = Some(Box::new(move || {
        send.send(worker_facts.publication_status().commits.stopped)
            .unwrap();
    }));
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    fixture.plant_equivocation(head);
    assert!(matches!(fixture.adopt(head), Ok(Adopted::Closed)));
    assert_eq!(
        receive.recv_timeout(BOUND).unwrap(),
        Some(crate::CommitStopReason::ViewClosed)
    );
    driver.finish(crate::LiveEnd::Closed);
    assert_eq!(
        facts.publication_status().commits.last_failure,
        Some(failure)
    );
}

/// The landed bytes of `f.txt`, a head over them that rewrites `sub/g.txt`
/// at the same size, adds a file three directories deep and removes
/// `original-link`, published by another writer; its seq.
fn remote_head(fixture: &HookedMount, landed_file: &[u8]) -> u64 {
    publish_source(&fixture.tree, &fixture.runtime, |source| {
        write_operation_source(source, landed_file);
        std::fs::write(source.join("sub/g.txt"), rewritten()).unwrap();
        std::fs::create_dir_all(source.join("a/b/c")).unwrap();
        std::fs::write(source.join("a/b/c/deep.txt"), REMOTE_DEEP).unwrap();
        std::fs::remove_file(source.join("original-link")).unwrap();
    })
}

/// The journal's header and scanned state.
fn journal_scan(fixture: &HookedMount) -> granary_core::overlay_journal::JournalScan {
    let bytes = std::fs::read(
        overlay_area(&fixture.paths, &input(&fixture.tree, &fixture.paths)).join("journal"),
    )
    .unwrap();
    granary_core::overlay_journal::scan_journal(&bytes).unwrap()
}

/// Publishing through an open descriptor leaves a copy that pickup retires
/// after the descriptor closes.
#[test]
fn adoption_retires_a_published_stage_after_last_close() {
    let fixture = HookedMount::new();
    let object = fixture.dirty();
    let lane = fixture.construct(70).unwrap();
    assert!(landed(&fixture.drive(&lane, 80)));
    let input = input(&fixture.tree, &fixture.paths);
    assert_eq!(captured_staging(&fixture.paths, &input).len(), 1);
    fixture.close(object);
    let landed_file = fixture.read_path(b"f.txt").unwrap();
    assert_eq!(landed_file, dirty_bytes());
    let head = remote_head(&fixture, &landed_file);
    let result = fixture.runtime.block_on(fixture.engine.adopt_head(head));
    assert_eq!(outcome(&result), outcome(&Ok(Adopted::Installed)));
    assert_eq!(journal_scan(&fixture).header.base_seq, head);
    assert!(captured_staging(&fixture.paths, &input).is_empty());
    assert_eq!(fixture.read_path(b"f.txt").unwrap(), landed_file);
    assert_eq!(fixture.read_path(b"a/b/c/deep.txt").unwrap(), REMOTE_DEEP);
}

/// A reader of the stage delays pickup until the last descriptor closes.
#[test]
fn adoption_waits_for_the_last_reader_of_a_published_stage() {
    use granary_fuse::MountBackend as _;

    let fixture = HookedMount::new();
    let writer = fixture.dirty();
    let reader = fixture
        .mount()
        .overlay_open(&handler_path(b"f.txt"))
        .unwrap()
        .unwrap();
    fixture.mount().prepare_object(reader).unwrap();
    let lane = fixture.construct(70).unwrap();
    assert!(landed(&fixture.drive(&lane, 80)));
    let head = remote_head(&fixture, FOREIGN_CONTENT);
    let adopt = || fixture.runtime.block_on(fixture.engine.adopt_head(head));
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Deferred)));
    fixture.close(writer);
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Deferred)));
    assert_eq!(
        fixture.mount().read_object(reader, 0, 65_536),
        Ok(dirty_bytes())
    );
    fixture.close(reader);
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Installed)));
    assert_eq!(fixture.read_path(b"f.txt"), Ok(FOREIGN_CONTENT.to_vec()));
}

/// A queued fsync owns a lease after its descriptor closes. The landing
/// keeps its stage, and a later fsync of the published file can finish too.
#[test]
fn adoption_waits_for_a_queued_fsync_and_resumes_after_fsync() {
    use granary_fuse::MountBackend as _;

    let fixture = HookedMount::new();
    let object = fixture.dirty();
    let job = prepare_file_sync(&fixture, object);
    let lane = fixture.construct(70).unwrap();
    fixture
        .faults
        .arm("sync.commit_wait", "before", 1, crate::FaultAction::Block);
    let _resume = ResumeOnDrop(&fixture.faults);
    let completed = shutdown::start(job);
    shutdown::wait_fired(&fixture.faults, "sync.commit_wait", "before");
    fixture.close(object);
    assert!(landed(&fixture.drive(&lane, 80)));
    let head = remote_head(&fixture, &dirty_bytes());
    let adopt = || fixture.runtime.block_on(fixture.engine.adopt_head(head));
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Deferred)));
    fixture.faults.resume();
    assert_eq!(completed.recv_timeout(BOUND).unwrap(), Ok(()));

    let reopened = fixture
        .mount()
        .overlay_open(&handler_path(b"f.txt"))
        .unwrap()
        .unwrap();
    fixture.mount().prepare_object(reopened).unwrap();
    let completed = shutdown::start(prepare_file_sync(&fixture, reopened));
    assert_eq!(completed.recv_timeout(BOUND).unwrap(), Ok(()));
    fixture.close(reopened);
    assert!(eventually(|| fixture
        .engine
        .adoption_blocked()
        .is_ok_and(|blocked| !blocked)));
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Installed)));
    assert_eq!(fixture.read_path(b"f.txt"), Ok(dirty_bytes()));
}

/// A whole-tree publication can keep a renamed or detached stage for an
/// open descriptor. Pickup waits for the descriptor and keeps the landed tree.
#[test]
fn adoption_retires_stages_held_through_a_published_rename_or_deletion() {
    use granary_fuse::{MountBackend as _, OverlayMutation as M};

    for rename in [false, true] {
        let fixture = HookedMount::new();
        let object = fixture.dirty();
        let from = handler_path(b"f.txt");
        let to = handler_path(b"renamed");
        fixture
            .mount()
            .overlay_mutate(if rename {
                M::Rename {
                    from: &from,
                    to: &to,
                    no_replace: true,
                }
            } else {
                M::Remove {
                    path: &from,
                    directory: false,
                }
            })
            .unwrap();
        fixture.runtime.block_on(async {
            fixture
                .engine
                .publish_sync(
                    crate::SyncTarget::Tree,
                    crate::SyncOptions::default(),
                    Entropy(80),
                )
                .wait()
                .await
                .unwrap();
        });
        let input = input(&fixture.tree, &fixture.paths);
        assert_eq!(captured_staging(&fixture.paths, &input).len(), 1);
        let head = publish_source(&fixture.tree, &fixture.runtime, |source| {
            write_operation_source(source, &dirty_bytes());
            if rename {
                std::fs::rename(source.join("f.txt"), source.join("renamed")).unwrap();
            } else {
                std::fs::remove_file(source.join("f.txt")).unwrap();
            }
            std::fs::write(source.join("remote.txt"), FOREIGN_CONTENT).unwrap();
        });
        let adopt = || fixture.runtime.block_on(fixture.engine.adopt_head(head));
        assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Deferred)));
        assert_eq!(
            fixture.mount().read_object(object, 0, 65_536),
            Ok(dirty_bytes())
        );
        // For the nameless copy, fsync can succeed after a write without
        // appending a FileSynced record. seal_file returns no mark for it.
        if !rename {
            fixture
                .mount()
                .overlay_mutate(M::BoundWrite {
                    object,
                    offset: 0,
                    bytes: b"nameless",
                    append: false,
                })
                .unwrap();
        }
        let completed = shutdown::start(prepare_file_sync(&fixture, object));
        assert_eq!(completed.recv_timeout(BOUND).unwrap(), Ok(()));
        fixture.close(object);
        assert!(eventually(|| fixture
            .engine
            .adoption_blocked()
            .is_ok_and(|blocked| !blocked)));
        assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Installed)));
        assert!(captured_staging(&fixture.paths, &input).is_empty());
        assert_eq!(
            fixture.read_path(b"f.txt"),
            Err(granary_fuse::WriteError::Missing)
        );
        if rename {
            assert_eq!(fixture.read_path(b"renamed"), Ok(dirty_bytes()));
        }
        assert_eq!(
            fixture.read_path(b"remote.txt"),
            Ok(FOREIGN_CONTENT.to_vec())
        );
    }
}

/// Each mutation after the landing defers pickup until it is published.
#[test]
#[expect(clippy::too_many_lines, reason = "one table of post-landing mutations")]
fn adoption_defers_unpublished_work_beside_a_published_stage() {
    use granary_fuse::{MountBackend as _, OverlayMutation as M};
    use granary_vfs::NodeKind;

    for case in [
        "create",
        "mkdir",
        "write",
        "other write",
        "resize",
        "regrow",
        "rename",
        "replace",
        "delete",
        "exec",
    ] {
        let fixture = HookedMount::new();
        let object = fixture.dirty();
        let lane = fixture.construct(70).unwrap();
        assert!(landed(&fixture.drive(&lane, 80)), "{case}");
        fixture.close(object);
        let file = handler_path(b"f.txt");
        let other = path_names(b"sub/g.txt");
        let new = handler_path(b"new");
        let mutate = |mutation| {
            fixture.mount().overlay_mutate(mutation).unwrap();
        };
        match case {
            "create" | "mkdir" => mutate(M::Create {
                path: &new,
                kind: if case == "create" {
                    NodeKind::File
                } else {
                    NodeKind::Dir
                },
                exec: false,
            }),
            "write" | "other write" => mutate(M::Write {
                path: if case == "write" { &file } else { &other },
                offset: 0,
                bytes: b"later",
                append: false,
            }),
            "resize" | "regrow" => {
                mutate(M::Setattr {
                    path: &file,
                    size: Some(3),
                    exec: None,
                });
                if case == "regrow" {
                    mutate(M::Setattr {
                        path: &file,
                        size: Some(FILE_CONTENT.len() as u64),
                        exec: None,
                    });
                }
            }
            "rename" | "replace" => mutate(M::Rename {
                from: &file,
                to: if case == "rename" { &new } else { &other },
                no_replace: false,
            }),
            "delete" => mutate(M::Remove {
                path: &file,
                directory: false,
            }),
            "exec" => mutate(M::Setattr {
                path: &file,
                size: None,
                exec: Some(true),
            }),
            _ => unreachable!(),
        }
        let head = publish_source(&fixture.tree, &fixture.runtime, |source| {
            write_operation_source(source, &dirty_bytes());
            std::fs::write(source.join("remote.txt"), FOREIGN_CONTENT).unwrap();
        });
        let input = input(&fixture.tree, &fixture.paths);
        let before = captured_records(&fixture.paths, &input);
        let local = fixture.read_path(b"f.txt");
        let facts = fixture.metrics.mount_facts().unwrap();
        let before_status = facts.publication_status();
        assert!(before_status.unpublished.unwrap().changes, "{case}");
        let result = fixture.runtime.block_on(fixture.engine.adopt_head(head));
        assert_eq!(outcome(&result), outcome(&Ok(Adopted::Deferred)), "{case}");
        assert_eq!(captured_records(&fixture.paths, &input), before, "{case}");
        assert_eq!(facts.publication_status(), before_status, "{case}");
        let lane = fixture.construct(90).unwrap();
        assert!(landed(&fixture.drive(&lane, 91)), "{case}");
        assert_eq!(fixture.pin().1, head + 1, "{case}");
        assert_eq!(
            fixture.read_path(b"remote.txt"),
            Ok(FOREIGN_CONTENT.to_vec())
        );
        assert_eq!(fixture.read_path(b"f.txt"), local, "{case}");
        assert_unpublished(&fixture, head + 1, 0, 0, false);
        match case {
            "create" | "mkdir" => {
                let kind = fixture.mount().overlay_path(&new).unwrap().node.kind;
                assert_eq!(
                    kind,
                    if case == "create" {
                        NodeKind::File
                    } else {
                        NodeKind::Dir
                    }
                );
            }
            "other write" => {
                let bytes = fixture.read_path(b"sub/g.txt").unwrap();
                assert!(bytes.starts_with(b"later"));
            }
            "regrow" => {
                let mut expected = dirty_bytes();
                expected[3..].fill(0);
                assert_eq!(local, Ok(expected));
            }
            "rename" => assert_eq!(fixture.read_path(b"new"), Ok(dirty_bytes())),
            "replace" => assert_eq!(fixture.read_path(b"sub/g.txt"), Ok(dirty_bytes())),
            "exec" => assert!(fixture.mount().overlay_path(&file).unwrap().node.exec),
            _ => {}
        }
        if case == "create" {
            let next = publish_source(&fixture.tree, &fixture.runtime, |source| {
                write_operation_source(source, &dirty_bytes());
            });
            let adopted = fixture.runtime.block_on(fixture.engine.adopt_head(next));
            assert_eq!(outcome(&adopted), outcome(&Ok(Adopted::Installed)));
            assert_unpublished(&fixture, next, 0, 0, false);
        }
    }
}

/// A complete frame lost after a second edit leaves a clean prefix, but
/// pickup must preserve the staged edit.
#[test]
fn adoption_defers_when_the_journal_loses_a_complete_write() {
    use granary_fuse::{MountBackend as _, OverlayMutation as M};

    let fixture = HookedMount::new();
    let object = fixture.dirty();
    let lane = fixture.construct(70).unwrap();
    assert!(landed(&fixture.drive(&lane, 80)));
    fixture.close(object);
    assert!(!fixture.engine.adoption_blocked().unwrap());
    let head = remote_head(&fixture, &dirty_bytes());
    let input = input(&fixture.tree, &fixture.paths);
    let path = overlay_area(&fixture.paths, &input).join("journal");
    let prefix = std::fs::read(&path).unwrap();
    let scan = journal_scan(&fixture);
    let before_edit = captured_staging(&fixture.paths, &input);
    assert_eq!(before_edit.len(), 1);
    fixture
        .mount()
        .overlay_mutate(M::Write {
            path: &handler_path(b"f.txt"),
            offset: 0,
            bytes: b"later",
            append: false,
        })
        .unwrap();
    assert_eq!(
        journal_scan(&fixture).state.next_seq(),
        scan.state.next_seq() + 1
    );
    let edited = captured_staging(&fixture.paths, &input);
    assert_eq!(edited.len(), 1);
    assert_ne!(edited, before_edit);
    std::fs::write(&path, &prefix).unwrap();

    let result = fixture.runtime.block_on(fixture.engine.adopt_head(head));
    assert_eq!(outcome(&result), outcome(&Ok(Adopted::Deferred)));
    assert_eq!(std::fs::read(&path).unwrap(), prefix);
    assert_eq!(captured_staging(&fixture.paths, &input), edited);
}

/// A change between the proof and the final comparison, also one that keeps
/// the length, defers adoption without reporting an operation failure or
/// changing the journal or stage.
#[test]
fn adoption_defers_when_the_proved_source_changes() {
    use crate::overlay_test_support::write;
    use granary_core::overlay_journal as journal;

    for same_length in [false, true] {
        let fixture = HookedMount::new();
        let object = fixture.dirty();
        let lane = fixture.construct(70).unwrap();
        assert!(landed(&fixture.drive(&lane, 80)));
        fixture.close(object);
        let head = remote_head(&fixture, &dirty_bytes());
        let input = input(&fixture.tree, &fixture.paths);
        let path = overlay_area(&fixture.paths, &input).join("journal");
        let mut changed = std::fs::read(&path).unwrap();
        let scan = journal_scan(&fixture);
        let staged = captured_staging(&fixture.paths, &input);
        assert_eq!(staged.len(), 1);
        let stage_id = scan.state.next_stage_id() - 1;
        if same_length {
            *changed.last_mut().unwrap() ^= 1;
        } else {
            changed.extend(
                journal::encode_record(
                    &scan.header,
                    scan.state.next_seq(),
                    &write(stage_id, 0, b"later"),
                )
                .unwrap(),
            );
            assert_eq!(
                journal::scan_journal(&changed).unwrap().end,
                journal::JournalEnd::Clean
            );
        }
        fixture.faults.arm(
            "overlay.replace.quiesced",
            "before",
            1,
            crate::FaultAction::Block,
        );
        let events = Events::default();
        let result = std::thread::scope(|threads| {
            let _resume = ResumeOnDrop(&fixture.faults);
            let adoption = threads.spawn(|| {
                tracing::subscriber::with_default(events.subscriber(), || {
                    fixture.runtime.block_on(fixture.engine.adopt_head(head))
                })
            });
            shutdown::wait_until("the adoption reaches its final comparison", || {
                !fixture.faults.fired().is_empty()
            });
            let written = std::fs::write(&path, &changed);
            fixture.faults.resume();
            written.unwrap();
            adoption.join().unwrap()
        });
        assert_eq!(outcome(&result), outcome(&Ok(Adopted::Deferred)));
        let failures = events.lines_of("op.failed");
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        assert_eq!(captured_staging(&fixture.paths, &input), staged);
    }
}

/// A whole-tree sync's retained capture delays pickup even with no descriptor.
#[test]
fn adoption_waits_for_a_whole_tree_capture_of_the_published_stage() {
    let fixture = HookedMount::new();
    let object = fixture.dirty();
    let mediator = fixture.mount().shared_mediator().clone();
    let capture = mediator
        .overlay_transaction(|overlay| overlay.seal_sync(crate::SyncTarget::Tree))
        .unwrap();
    fixture.close(object);
    let lane = fixture.construct(70).unwrap();
    assert!(landed(&fixture.drive(&lane, 80)));
    let head = remote_head(&fixture, &dirty_bytes());
    let adopt = || fixture.runtime.block_on(fixture.engine.adopt_head(head));
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Deferred)));
    mediator
        .with(|store| store.release_sync_boundary(&capture))
        .unwrap();
    assert_eq!(outcome(&adopt()), outcome(&Ok(Adopted::Installed)));
    assert_eq!(fixture.read_path(b"f.txt"), Ok(dirty_bytes()));
}

/// A cut in adoption leaves a restartable published base. In particular,
/// every cut before the directory sync leaves the staging file available.
#[test]
fn adoption_cuts_with_a_published_stage_restart_and_follow_later_heads() {
    use crate::FaultAction::Crash;

    for (seam, phase, renamed, unlinked) in [
        ("fuse.view.install", "before_switch", false, false),
        ("overlay.replace.quiesced", "before", false, false),
        ("overlay.retire.mark_clear", "before", false, false),
        ("overlay.retire.mark_clear", "after-sync", false, false),
        ("overlay.replace.build", "before", false, false),
        ("overlay.replace.build", "partial", false, false),
        ("overlay.replace.build", "after", false, false),
        ("overlay.replace.sync", "before", false, false),
        ("overlay.replace.sync", "after", false, false),
        ("overlay.replace.rename", "before", false, false),
        ("overlay.replace.rename", "after", true, false),
        ("overlay.replace.dir_sync", "before", true, false),
        ("overlay.replace.dir_sync", "after", true, false),
        ("overlay.replace.switched", "after", true, false),
        ("overlay.retire.unlink", "before", true, false),
        ("overlay.retire.unlink", "after-sync", true, true),
        ("fuse.view.install", "after_switch", true, true),
    ] {
        let fixture = HookedMount::new();
        let object = fixture.dirty();
        let lane = fixture.construct(70).unwrap();
        assert!(landed(&fixture.drive(&lane, 80)));
        fixture.close(object);
        let old = fixture.pin().1;
        let head = remote_head(&fixture, &dirty_bytes());
        fixture.faults.arm(seam, phase, 1, Crash);
        let result = fixture.runtime.block_on(fixture.engine.adopt_head(head));
        assert_ne!(outcome(&result), outcome(&Ok(Adopted::Installed)));
        assert!(
            fixture
                .faults
                .fired()
                .iter()
                .any(|f| f.name == seam && f.phase == phase)
                || fixture
                    .faults
                    .sync_fired()
                    .iter()
                    .any(|f| f.name == seam && f.phase == phase),
            "{seam}/{phase}: {result:?}"
        );
        assert_eq!(
            journal_scan(&fixture).header.base_seq,
            if renamed { head } else { old }
        );
        let HookedMount {
            mount,
            engine,
            runtime,
            paths,
            tree,
            state,
            faults,
            ..
        } = fixture;
        finish::stop_process(runtime, &faults, (mount, engine), &paths.store);
        let input = input(&tree, &paths);
        assert_eq!(
            captured_staging(&paths, &input).is_empty(),
            unlinked,
            "{seam}/{phase}"
        );
        let ready = restart_publishing(&input, &tree, &state).unwrap();
        assert!(
            captured_staging(&paths, &input).is_empty(),
            "{seam}/{phase}"
        );
        let fixture = HookedMount::from_engine_mount(EngineMount::attached(
            ready,
            state,
            multi_thread(),
            tree,
            paths,
        ));
        assert_eq!(fixture.pin().1, head, "{seam}/{phase}");
        assert_eq!(fixture.read_path(b"f.txt"), Ok(dirty_bytes()));
        assert_eq!(
            fixture.read_path(b"a/b/c/deep.txt"),
            Ok(REMOTE_DEEP.to_vec())
        );
        let later = publish_source(&fixture.tree, &fixture.runtime, |source| {
            write_operation_source(source, &dirty_bytes());
            std::fs::write(source.join("later.txt"), FOREIGN_CONTENT).unwrap();
        });
        let result = fixture.runtime.block_on(fixture.engine.adopt_head(later));
        assert_eq!(
            outcome(&result),
            outcome(&Ok(Adopted::Installed)),
            "{seam}/{phase}"
        );
        assert_eq!(
            fixture.read_path(b"later.txt"),
            Ok(FOREIGN_CONTENT.to_vec())
        );
    }
}

/// A clean mount adopts the head another writer published over its own
/// landing: the pin, the mediator's base, the engine's base and the private
/// floor move to the head, the journal is the head's header with no record
/// and the old counters, the view change names the head's paths, and the
/// view serves. A local write's fsync then registers a prepared root whose
/// parent is the head.
#[test]
fn adoption_installs_a_clean_mount_on_the_remote_head() {
    let fixture = HookedMount::new();
    let object = fixture.dirty();
    fixture.close(object);
    let lane = fixture.construct(70).unwrap();
    assert!(
        landed(&fixture.drive(&lane, 80)),
        "premise: the mount's own commit lands"
    );
    let before = journal_scan(&fixture);
    let records = captured_records(&fixture.paths, &input(&fixture.tree, &fixture.paths)).1;
    assert!(
        before.state.next_stage_id() > 1
            && before.state.highest_generation() > 0
            && records.len() == 1,
        "premise: the landing left counters past their start and one record: {records:?}"
    );
    let landed_file = fixture.read_path(b"f.txt").unwrap();
    let head = remote_head(&fixture, &landed_file);
    let head_bytes = fixture.store_root(head);
    let head_id = GrainId::of(&head_bytes);
    let result = fixture.runtime.block_on(fixture.engine.adopt_head(head));
    let after = journal_scan(&fixture);
    let records = captured_records(&fixture.paths, &input(&fixture.tree, &fixture.paths)).1;
    let paths: Vec<_> = fixture
        .changes()
        .last()
        .map(|change| {
            change
                .paths
                .iter()
                .map(|path| (names(&path.path), path.old.is_some(), path.new.is_some()))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        (
            outcome(&result),
            fixture.pin(),
            fixture.pin_bytes() == head_bytes,
            fixture.base().ok(),
            fixture.floor(),
            (after.header.base_root, after.header.base_seq),
            records.len(),
            (
                after.state.next_stage_id(),
                after.state.highest_generation()
            ) == (
                before.state.next_stage_id(),
                before.state.highest_generation()
            ),
            paths,
            fixture.mount().observe_engine_view().is_ok(),
        ),
        (
            outcome(&Ok(Adopted::Installed)),
            (head_id, head),
            true,
            Some((head_id, head)),
            Some(head),
            (head_id, head),
            0,
            true,
            vec![
                ("a".to_owned(), false, true),
                ("a/b".to_owned(), false, true),
                ("a/b/c".to_owned(), false, true),
                ("a/b/c/deep.txt".to_owned(), false, true),
                ("original-link".to_owned(), true, false),
                ("sub/g.txt".to_owned(), true, true),
            ],
            true,
        ),
        "(outcome, pin, pin bytes, mediator base, floor, journal base, records, \
         counters kept, view change, view served)"
    );
    let object = fixture.dirty();
    fixture.close(object);
    let synced = sync_tree(&fixture.engine, &fixture.runtime).map_err(|error| error.to_string());
    let registered = fixture.state.lock().unwrap().root.clone();
    let parent = root::decode_root(&registered)
        .ok()
        .and_then(|doc| doc.parent);
    assert_eq!(
        (synced, parent, fixture.read_path(b"a/b/c/deep.txt")),
        (Ok(()), Some(head_id), Ok(REMOTE_DEEP.to_vec())),
        "(the fsync, the registered root's parent: the engine's base, the head's file read)"
    );
}

/// What a restart after a cut found, as the start reports it.
fn started(
    result: &Result<crate::WritableReadiness<Authority, OverlayDisk>, WritableStartError>,
) -> &'static str {
    result
        .as_ref()
        .map_or_else(WritableStartError::name, |_| "Ok")
}

/// A restart after an adoption cut at each of its steps starts on the head
/// it discovers, H or a later H2: a refusal before the floor moved, a cut
/// after the floor moved and before the switch, a replacement cut at its
/// build, and one cut after its rename. Each starts with the journal, the
/// mediator's base, the pin and the private floor on that head, its journal
/// rewritten. A journal on H that later took a record of the mount's own
/// work is finished on H, its commit landing above the head discovered, H
/// or H2, which the start then serves with the journal, the mediator's
/// base, the pin and the floor on it. Every
/// cut is made on the store, in the order an adoption makes them: the
/// floor, then the journal. Case count 10.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of the five cuts, each restarted on two heads"
)]
fn adoption_crash_points_restart_on_the_discovered_head() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for cut in ["refused", "floor", "build", "rename", "own work"] {
        for later in [false, true] {
            let tree = mounted_operation_tree();
            let paths = Paths::new();
            let input = input(&tree, &paths);
            let (ready, state, _) = attempt(&input, &tree, "valid", &Events::default());
            let mut ready = ready.unwrap();
            disjoint_head(&tree, &runtime);
            let head = tree.seq + 1;
            let (head_id, _) = root_doc(&tree, &runtime, head);
            if cut != "refused" {
                let anchor = paths
                    .cache
                    .join("anchors")
                    .join(format!("{}.mount", tree.volume.as_str()));
                std::fs::write(anchor, format!("seq {head:020}\n")).unwrap();
            }
            if matches!(cut, "build" | "rename" | "own work") {
                let deadline =
                    crate::SyncRuntime::now(&FastWaitRuntime) + std::time::Duration::from_mins(1);
                let content = ready
                    .backend_for_test()
                    .sync_content(Arc::new(Authority::new(&tree, &state)))
                    .unwrap()
                    .with_deadline(Arc::new(FastWaitRuntime), deadline);
                let mediator = ready.backend_for_test().shared_mediator().clone();
                let published = runtime
                    .block_on(crate::sync::PublishedRoot::read(
                        &tree.remote,
                        &tree.volume,
                        head,
                        None,
                        &trusted(&tree),
                    ))
                    .unwrap();
                let (_, _, entries, _, _) = runtime
                    .block_on(crate::writable_start::adoption_verdict(
                        &published, &content,
                    ))
                    .unwrap()
                    .unwrap();
                let faults = mediator.with(|store| Ok(store.fault_control())).unwrap();
                match cut {
                    "build" => {
                        faults.arm(
                            "overlay.replace.build",
                            "partial",
                            1,
                            crate::FaultAction::Fail,
                        );
                    }
                    "rename" => {
                        faults.arm(
                            "overlay.replace.rename",
                            "after",
                            1,
                            crate::FaultAction::Fail,
                        );
                    }
                    _ => {}
                }
                let replaced = mediator.with(|store| store.replace_adopted(head_id, head, entries));
                assert_eq!(
                    replaced.is_ok(),
                    cut == "own work",
                    "{cut}: premise, the replacement is cut where armed: {replaced:?}"
                );
                if cut == "own work" {
                    use granary_core::overlay_journal::{Location, Parent, Record};
                    let at = |name: &[u8]| Location {
                        parent: Parent::root(),
                        name: granary_core::manifest::Name::new(name.to_vec()).unwrap(),
                    };
                    mediator
                        .overlay_transaction(|overlay| {
                            overlay.namespace_record(Record::Move {
                                from: at(b"f.txt"),
                                to: at(b"moved.txt"),
                            })
                        })
                        .unwrap();
                }
            }
            let floor_before = std::fs::read_to_string(
                paths
                    .cache
                    .join("anchors")
                    .join(format!("{}.mount", tree.volume.as_str())),
            )
            .ok()
            .and_then(|text| text.strip_prefix("seq ")?.trim_end().parse::<u64>().ok());
            assert_eq!(
                floor_before,
                Some(if cut == "refused" { tree.seq } else { head }),
                "{cut}: premise, the private floor the cut left"
            );
            drop(ready);
            let discovered = if later {
                publish_source(&tree, &runtime, |source| {
                    write_operation_source(source, FILE_CONTENT);
                    std::fs::write(source.join("later.txt"), b"a later head\n").unwrap();
                })
            } else {
                head
            };
            let (discovered_id, _) = root_doc(&tree, &runtime, discovered);
            let journal = overlay_area(&paths, &input).join("journal");
            let before = std::fs::read(&journal).unwrap();
            // A journal holding the mount's own work is finished first,
            // through an authority that takes its commit.
            let mut result = if cut == "own work" {
                restart_publishing(&input, &tree, &state)
            } else {
                restart(&input, &tree, &state)
            };
            let after = std::fs::read(&journal).unwrap();
            let header = granary_core::overlay_journal::scan_journal(&after)
                .unwrap()
                .header;
            let floor = std::fs::read_to_string(
                paths
                    .cache
                    .join("anchors")
                    .join(format!("{}.mount", tree.volume.as_str())),
            )
            .ok()
            .and_then(|text| text.strip_prefix("seq ")?.trim_end().parse::<u64>().ok());
            let bases = result.as_mut().ok().map(|ready| {
                let base = ready.mediator_for_test().mount_base().ok();
                (base, ready.verified_base().1)
            });
            observed.push((
                cut,
                later,
                started(&result),
                (header.base_root, header.base_seq),
                bases,
                floor,
                after == before,
            ));
            let on = (discovered_id, discovered);
            expected.push(match cut {
                // Finished on H: its commit lands above the head it
                // discovers, which the start then serves.
                "own work" => {
                    let landed = remote_seq(&tree, &runtime);
                    let landed = (root_doc(&tree, &runtime, landed).0, landed);
                    (
                        cut,
                        later,
                        "Ok",
                        landed,
                        Some((Some(landed), landed.1)),
                        Some(landed.1),
                        false,
                    )
                }
                _ => (
                    cut,
                    later,
                    "Ok",
                    on,
                    Some((Some(on), discovered)),
                    Some(discovered),
                    false,
                ),
            });
        }
    }
    assert_eq!(
        observed, expected,
        "(cut, a later head, start, journal base, (mediator base, pin seq), private floor, \
         journal bytes kept)"
    );
    assert_eq!(observed.len(), 10);
}

/// A head the pin has already passed is refused before its root is read or
/// its tree walked: a second head is adopted, then the first, whose new
/// node no view holds, is refused with no node read and no gate entered.
#[test]
fn a_stale_head_refuses_before_its_tree_is_walked() {
    let fixture = BoundMount::new();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let first = fixture.tree.seq + 1;
    let second = publish_source(&fixture.tree, &fixture.runtime, |source| {
        write_operation_source(source, FILE_CONTENT);
        std::fs::write(source.join("later.txt"), b"a later head\n").unwrap();
    });
    assert_eq!(
        outcome(&fixture.adopt(second)),
        outcome(&Ok(Adopted::Installed)),
        "premise: the later head installs"
    );
    let reads = || {
        (
            fixture.state.lock().unwrap().ranges.len(),
            fixture.gate.attempts.load(Ordering::SeqCst),
        )
    };
    let before = reads();
    let result = fixture.adopt(first);
    let after = reads();
    assert_eq!(
        (
            outcome(&result),
            after.0 - before.0,
            after.1 - before.1,
            fixture.pin().map(|pin| pin.1)
        ),
        (
            outcome(&Ok(Adopted::Refused {
                cause: crate::sync::refused("ViewHeadRefused")
            })),
            0,
            0,
            Some(second)
        ),
        "(outcome, node reads, gate attempts, pin seq)"
    );
}
