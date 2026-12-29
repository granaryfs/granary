// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The production view hook, bound to a writable adapter through a gate
//! that forwards to the real one and can be told to answer busy, to panic,
//! or to hold a revocation's sends.

use super::*;
use crate::overlay_test_support::current_thread_runtime;
use crate::writable_start::{GateAction, GateOutcome, InstallEffect, Projected, ViewGate};
use granary_fuse::{GranaryFs, SlotBusy, ViewHandle};
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

mod adoption;
mod observer;
mod profile;
mod revocation;
mod shutdown;

/// How long a row waits for another thread before it names the hang.
const BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// An answer the gate gives in place of trying the real adapter.
enum Forced {
    Busy(SlotBusy),
    /// `Taken`, with the slot returned before the hook can start to wait.
    TakenThenReturned,
    /// The install's action panics under the real gate.
    Panic,
}

/// The real adapter's gate, with the answers a row forces and a record of
/// what the hook asked of it.
struct TestGate {
    real: Projected<Mount, Authority, OverlayDisk>,
    forced: Mutex<VecDeque<Forced>>,
    always_taken: AtomicBool,
    attempts: AtomicUsize,
    finished: AtomicUsize,
    waker: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Each send waits here once armed.
    send_hold: Latch,
    failed_inodes: Mutex<Vec<u64>>,
    panicking_inode: Mutex<Option<u64>>,
    /// Notice attempts that passed the hold point, including failures.
    sends: Mutex<Vec<u64>>,
    /// Inode lists substituted for close effects (the fixture has no kernel handles).
    close_inodes: Mutex<VecDeque<Vec<u64>>>,
    /// Each attempted inode, recorded before the notifier waits.
    notices: Mutex<Vec<u64>>,
    /// The writer test's answer in place of the real adapter's, once set.
    writers: Mutex<Option<bool>>,
    /// Run once, on the install's blocking thread, before its first attempt.
    before_attempt: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once after the action while the adapter gate is still held.
    after_action: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl ViewGate<Authority, OverlayDisk> for TestGate {
    fn on_slot_returned(&self, waker: Arc<dyn Fn() + Send + Sync>) -> bool {
        *self.waker.lock().unwrap() = Some(waker.clone());
        self.real.on_slot_returned(waker)
    }
    fn has_slot_waker(&self) -> bool {
        self.real.has_slot_waker()
    }
    fn try_install(
        &self,
        action: &mut Option<GateAction<Authority, OverlayDisk>>,
    ) -> Result<Option<GateOutcome>, SlotBusy> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let before = self.before_attempt.lock().unwrap().take();
        if let Some(before) = before {
            before();
        }
        if self.always_taken.load(Ordering::SeqCst) {
            return Err(SlotBusy::Taken);
        }
        match self.forced.lock().unwrap().pop_front() {
            Some(Forced::Busy(busy)) => Err(busy),
            Some(Forced::TakenThenReturned) => {
                if let Some(waker) = self.waker.lock().unwrap().clone() {
                    waker();
                }
                Err(SlotBusy::Taken)
            }
            Some(Forced::Panic) => {
                let spent = action.take();
                let mut panics: Option<GateAction<Authority, OverlayDisk>> =
                    Some(Box::new(move |_, _| {
                        drop(spent);
                        panic!("an install action panicked under the gate")
                    }));
                self.real.try_install(&mut panics)
            }
            None => {
                let mut outcome = if self.after_action.lock().unwrap().is_none() {
                    self.real.try_install(action)?
                } else {
                    self.real
                        .handle
                        .try_install(|mount, adapter| {
                            let result = action.take().map(|action| action(mount, adapter));
                            if let Some(after) = self.after_action.lock().unwrap().take() {
                                after();
                            }
                            result
                        })
                        .map_err(|(busy, _)| busy)?
                };
                if let Some((_, Some(InstallEffect::Revoke(inodes)))) = &mut outcome {
                    *inodes = self
                        .close_inodes
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| vec![1]);
                }
                Ok(outcome)
            }
        }
    }
    fn finish_install(&self) {
        self.real.finish_install();
        self.finished.fetch_add(1, Ordering::SeqCst);
    }
    fn write_capable(&self, adapter: &granary_fuse::ViewAdapter<'_>) -> bool {
        self.writers
            .lock()
            .unwrap()
            .unwrap_or_else(|| self.real.write_capable(adapter))
    }
}

impl granary_fuse::ViewNotifier for TestGate {
    fn inval_inode(&self, ino: u64) -> std::io::Result<()> {
        self.notices.lock().unwrap().push(ino);
        self.send_hold.hold();
        self.sends.lock().unwrap().push(ino);
        let panicking_inode = *self.panicking_inode.lock().unwrap();
        assert_ne!(panicking_inode, Some(ino), "injected notice panic");
        if self.failed_inodes.lock().unwrap().contains(&ino) {
            return Err(std::io::Error::other("the kernel refused the send"));
        }
        Ok(())
    }
}

/// [`EngineMount`] served through a writable adapter, its engine's view
/// hook bound to that adapter through a [`TestGate`].
struct BoundMount {
    gate: Arc<TestGate>,
    start_observation: crate::writable_start::StartObservation,
    /// The test's own way to the adapter state.
    handle: ViewHandle<Mount>,
    engine: Arc<CommitEngine>,
    faults: crate::FaultControl,
    state: Arc<Mutex<AuthorityState>>,
    metrics: crate::ClientMetrics,
    tree: PublishedTree,
    // The adapter outlives every handle the rows use, the runtime outlives
    // the adapter, and the scratch directories go last.
    _fs: GranaryFs<Mount>,
    runtime: tokio::runtime::Runtime,
    paths: Paths,
}

impl BoundMount {
    fn new() -> Self {
        Self::with_runtime(multi_thread())
    }
    fn with_runtime(runtime: tokio::runtime::Runtime) -> Self {
        Self::bound(runtime, granary_fuse::kernel_time)
    }
    /// The mount with its hook bound, converting root times with
    /// `kernel_time`.
    fn bound(
        runtime: tokio::runtime::Runtime,
        kernel_time: crate::writable_start::KernelTime,
    ) -> Self {
        let (fixture, binding) = Self::unbound(runtime);
        binding
            .bind_gate(
                fixture.gate.clone(),
                kernel_time,
                Some(fixture.gate.clone()),
            )
            .unwrap();
        fixture
    }
    /// The mount with its hook bound, its syncs answering as `profile` says.
    fn with_profile(profile: crate::SyncProfile) -> Self {
        let (fixture, binding) = Self::unbound_as(multi_thread(), profile);
        binding
            .bind_gate(
                fixture.gate.clone(),
                granary_fuse::kernel_time,
                Some(fixture.gate.clone()),
            )
            .unwrap();
        fixture
    }
    /// The mount and the binding its attach left, not yet bound.
    fn unbound(
        runtime: tokio::runtime::Runtime,
    ) -> (Self, crate::ViewBinding<Authority, OverlayDisk>) {
        Self::unbound_as(runtime, crate::SyncProfile::default())
    }
    /// The mount and live binding its test-enabled attach left, not yet bound.
    fn unbound_live(
        runtime: tokio::runtime::Runtime,
    ) -> (Self, crate::ViewBinding<Authority, OverlayDisk>) {
        let EngineMount {
            ready,
            engine,
            runtime,
            faults,
            state,
            metrics,
            tree,
            paths,
        } = EngineMount::with_live(
            Paths::new(),
            mounted_operation_tree(),
            runtime,
            crate::SyncOptions {
                quiesce_delay: std::time::Duration::ZERO,
                max_coalesce_delay: std::time::Duration::ZERO,
                ..crate::SyncOptions::default()
            },
        );
        Self::from_engine_mount(ready, engine, runtime, faults, state, metrics, tree, paths)
    }
    /// [`Self::unbound`], its syncs answering as `profile` says.
    fn unbound_as(
        runtime: tokio::runtime::Runtime,
        profile: crate::SyncProfile,
    ) -> (Self, crate::ViewBinding<Authority, OverlayDisk>) {
        let EngineMount {
            ready,
            engine,
            runtime,
            faults,
            state,
            metrics,
            tree,
            paths,
        } = EngineMount::with_profile(Paths::new(), mounted_operation_tree(), runtime, profile);
        Self::from_engine_mount(ready, engine, runtime, faults, state, metrics, tree, paths)
    }
    /// Wraps an attached engine in the adapter and retains its observer starter.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fixture keeps the attached engine's independent test seams explicit"
    )]
    fn from_engine_mount(
        ready: crate::WritableReadiness<Authority, OverlayDisk>,
        engine: Arc<CommitEngine>,
        runtime: tokio::runtime::Runtime,
        faults: crate::FaultControl,
        state: Arc<Mutex<AuthorityState>>,
        metrics: crate::ClientMetrics,
        tree: PublishedTree,
        paths: Paths,
    ) -> (Self, crate::ViewBinding<Authority, OverlayDisk>) {
        let mut attachment = ready.attach();
        let binding = attachment.backend.take_view_binding().unwrap();
        let fs = GranaryFs::new(
            attachment.snapshot,
            attachment.backend,
            1,
            granary_fuse::MountWritability::Writable,
        )
        .unwrap();
        let gate = Arc::new(TestGate {
            real: Projected {
                handle: fs.view_handle(),
                project: |mount| mount,
            },
            forced: Mutex::default(),
            always_taken: AtomicBool::new(false),
            attempts: AtomicUsize::new(0),
            finished: AtomicUsize::new(0),
            waker: Mutex::default(),
            send_hold: Latch::default(),
            failed_inodes: Mutex::default(),
            panicking_inode: Mutex::default(),
            sends: Mutex::default(),
            close_inodes: Mutex::default(),
            notices: Mutex::default(),
            writers: Mutex::default(),
            before_attempt: Mutex::default(),
            after_action: Mutex::default(),
        });
        let fixture = Self {
            gate,
            start_observation: Arc::clone(&binding.start_observation_for_test),
            handle: fs.view_handle(),
            engine,
            faults,
            state,
            metrics,
            tree,
            _fs: fs,
            runtime,
            paths,
        };
        (fixture, binding)
    }
    /// Run `action` on the mount under the adapter gate; `None` when the
    /// gate cannot be taken.
    fn with_mount<T>(&self, action: impl FnOnce(&mut Mount) -> T) -> Option<T> {
        self.handle.try_install(|mount, _| action(mount)).ok()
    }
    /// Returns a fresh handle to the production adapter.
    #[expect(
        clippy::used_underscore_binding,
        reason = "the lifetime-holding adapter supplies the independent production view handle"
    )]
    fn view_handle(&self) -> ViewHandle<Mount> {
        self._fs.view_handle()
    }
    fn view_pending(&self) -> Option<bool> {
        self.with_mount(|mount| mount.view_pending_for_test())
    }
    fn pin_seq(&self) -> Option<u64> {
        self.with_mount(|mount| mount.pinned_base_for_test().1)
    }
    fn construct(&self, entropy: u8) -> crate::RetainedCommit {
        construct_commit(&self.engine, &self.runtime, entropy).unwrap()
    }
    fn drive(
        &self,
        lane: &crate::RetainedCommit,
        entropy: u8,
    ) -> Result<crate::PublicationResult, crate::CoordinationError> {
        drive_commit(&self.engine, &self.runtime, lane, entropy)
    }
    /// Drive `lane` with a deadline `seconds` away. The fixture runtime
    /// answers a sleep of five seconds or less at once, so a nearer
    /// deadline ends the landing before the install starts.
    fn drive_within(
        &self,
        lane: &crate::RetainedCommit,
        entropy: u8,
        seconds: u64,
    ) -> Result<crate::PublicationResult, crate::CoordinationError> {
        let deadline = crate::TokioSyncRuntime.now() + std::time::Duration::from_secs(seconds);
        self.runtime.block_on(Box::pin(self.engine.drive_commit(
            lane,
            &mut Entropy(entropy),
            &mut NoDelay,
            RecoveryIntent::Continue,
            crate::SyncOptions {
                deadline: Some(deadline),
                ..crate::SyncOptions::default()
            },
        )))
    }
    /// Treats the lane as retained unless the store reports it is absent.
    fn retained(&self) -> bool {
        self.with_mount(|mount| {
            let store = mount.shared_mediator();
            let loaded = store.with(load_retained_submission);
            !matches!(
                loaded,
                Err(crate::CoordinationError::Refused("SyncCommitLaneRequired"))
            )
        })
        .unwrap_or(true)
    }
    /// Plant a root at `seq`, validly signed by the volume's key, in the
    /// mount's cache, so a landing there is an equivocation.
    fn plant_equivocation(&self, seq: u64) {
        let forged = super::super::super::super::sign_root(
            &self.tree,
            &self.tree.key,
            &self.tree.volume,
            seq,
            1,
            [0xAA; 16],
        );
        let path = self
            .paths
            .cache
            .join("roots")
            .join(self.tree.volume.as_str())
            .join(format!("{seq:020}"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, forged).unwrap();
    }
}

/// The `mount.view` events `events` holds, as (installed, refused).
fn view_events(events: &Events) -> (usize, usize) {
    let text = String::from_utf8(events.0.lock().unwrap().clone()).unwrap();
    let view = |outcome: &str| {
        text.lines()
            .filter(|line| {
                line.contains("mount.view") && line.contains(&format!("\"outcome\":\"{outcome}\""))
            })
            .count()
    };
    (view("installed"), view("refused"))
}

/// A live loop starts only when the production binding succeeds. Attaching
/// the engine and the finish path's gate binding leave it parked. Case count 3.
#[test]
fn live_driver_starts_only_from_the_production_binding() {
    let unbound = BoundMount::unbound_live(multi_thread());
    unbound.0.write_path(b"f.txt", b"unbound", false);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let before_binding = unbound.0.engine.live_constructions_for_test();

    let gate_bound = BoundMount::unbound_live(multi_thread());
    gate_bound
        .1
        .bind_gate(
            gate_bound.0.gate.clone(),
            granary_fuse::kernel_time,
            Some(gate_bound.0.gate.clone()),
        )
        .unwrap();
    gate_bound.0.write_path(b"f.txt", b"gate-bound", false);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let after_gate = gate_bound.0.engine.live_constructions_for_test();

    let (production_mount, production_binding) = BoundMount::unbound_live(multi_thread());
    production_binding
        .bind(production_mount.view_handle(), |mount| mount)
        .unwrap();
    production_mount.write_path(b"f.txt", b"production", false);
    assert!(
        eventually(|| production_mount.pin_seq() == Some(2)),
        "the production binding did not start and land the live commit"
    );
    assert_eq!(
        (
            before_binding,
            after_gate,
            production_mount.engine.live_constructions_for_test(),
            production_mount.pin_seq(),
        ),
        (0, 0, 1, Some(2)),
        "(constructions after attach, after bind_gate, after bind, installed sequence)"
    );
}

/// The driver never seals a first write's copy-up without the write. The
/// writer is held right after the acquisition that journals the copy-up,
/// until the driver has sealed: the seal holds the write too, and one commit
/// publishes it.
#[test]
fn live_driver_seals_a_first_write_with_its_copy_up() {
    use super::super::shutdown::{journal_records, once_journaled};
    use crate::writable_store::sync_engine::LiveState;
    use granary_core::overlay_journal::Record;

    let (mount, binding) = BoundMount::unbound_live(multi_thread());
    binding.bind(mount.view_handle(), |mount| mount).unwrap();
    let mediator = mount.mediator();
    let journal = overlay_area(&mount.paths, &input(&mount.tree, &mount.paths)).join("journal");
    let sealed = Arc::new(Mutex::new(None));
    {
        let (sealed, sealing) = (sealed.clone(), journal.clone());
        once_journaled(
            journal,
            Arc::new(|record| matches!(record, Record::StageBind { .. })),
            Box::new(move || {
                let boundary = |records: &[(u64, Record)]| {
                    records.iter().find_map(|(_, record)| match record {
                        Record::CommitBoundary { through_seq, .. } => Some(*through_seq),
                        _ => None,
                    })
                };
                eventually(|| boundary(&journal_records(&sealing)).is_some());
                let records = journal_records(&sealing);
                let write = records.iter().find_map(|(seq, record)| {
                    matches!(record, Record::WriteExtent { .. }).then_some(*seq)
                });
                *sealed.lock().unwrap() = Some((
                    write.is_some(),
                    boundary(&records)
                        .zip(write)
                        .is_some_and(|(through, written)| through >= written),
                ));
            }),
        );
    }
    mount.write_path(b"f.txt", b"production", false);
    crate::writable_store::track_acquisitions_for_test(None);
    let settled = eventually(|| {
        mount.pin_seq() != Some(1)
            && matches!(
                mediator.with(|store| {
                    store.live_state(
                        &crate::SyncOptions::default(),
                        crate::TokioSyncRuntime.now(),
                    )
                }),
                Ok(LiveState::Clean)
            )
    });
    let published: Vec<_> = mount
        .state
        .lock()
        .unwrap()
        .publications
        .iter()
        .map(|bytes| {
            let root = granary_core::root::decode_root(bytes).unwrap();
            (root.seq, root.manifest_root != mount.tree.manifest_root)
        })
        .collect();
    assert_eq!(
        (
            settled,
            *sealed.lock().unwrap(),
            mount.engine.live_constructions_for_test(),
            published,
            mount
                .read(b"f.txt")
                .map(|read| read.unwrap().starts_with(b"production")),
        ),
        (true, Some((true, true)), 1, vec![(2, true)], Some(true)),
        "(settled, sealed with the write journaled and covered, constructions, published roots with their trees changed, the write served)"
    );
}

/// While the install waits for a gate another holder has, the sync runtime
/// keeps running other work and the engine's state lock stays free: the
/// gate is taken on the blocking seam, and the state lock only inside it.
#[test]
fn install_waits_for_the_adapter_without_holding_the_state_lock() {
    // A current-thread runtime, as production's: a second worker would keep
    // a heartbeat going while the install blocked the first.
    let fixture = BoundMount::with_runtime(current_thread_runtime());
    let lane = fixture.construct(70);
    let ticks = Arc::new(AtomicUsize::new(0));
    let beat = ticks.clone();
    drop(fixture.runtime.spawn(async move {
        loop {
            crate::TokioSyncRuntime
                .sleep(std::time::Duration::from_millis(1))
                .await;
            beat.fetch_add(1, Ordering::SeqCst);
        }
    }));
    let (observed, result) = std::thread::scope(|threads| {
        let driver = threads.spawn(|| fixture.drive(&lane, 80));
        let observed = fixture.with_mount(|_| {
            let reached = eventually(|| fixture.gate.attempts.load(Ordering::SeqCst) > 0);
            // The install's blocking thread is now waiting for this gate.
            std::thread::sleep(std::time::Duration::from_millis(50));
            let before = ticks.load(Ordering::SeqCst);
            let ticking = eventually(|| ticks.load(Ordering::SeqCst) > before + 10);
            (reached, ticking, fixture.engine.state_free_for_test())
        });
        (observed, driver.join().unwrap())
    });
    assert_eq!(
        (observed, refusal(&result), fixture.view_pending()),
        (Some((true, true, true)), "landed".to_owned(), Some(false)),
        "(premise: the install reached the gate, the runtime kept running, the state lock was free)"
    );
}

/// A landing answers and releases admission while a notice is still held.
#[test]
fn revocation_does_not_hold_admission_open() {
    let fixture = BoundMount::new();
    let lane = fixture.construct(70);
    fixture.plant_equivocation(2);
    let hold = &fixture.gate.send_hold;
    hold.arm();
    let (returned, entered, free_while_held) = std::thread::scope(|threads| {
        let _release = ReleaseOnDrop(hold);
        let (done, answered) = std::sync::mpsc::channel();
        let (fixture, lane) = (&fixture, &lane);
        threads.spawn(move || {
            let _ = done.send(fixture.drive(lane, 80));
        });
        let returned = answered.recv_timeout(BOUND).ok();
        let entered = hold.entered();
        let free = fixture.engine.admission_free_for_test();
        hold.release();
        (returned, entered, free)
    });
    let sent = eventually(|| fixture.gate.sends.lock().unwrap().len() == 1);
    assert_eq!(
        (
            returned.as_ref().map(refusal),
            entered,
            free_while_held,
            sent,
            fixture.gate.sends.lock().unwrap().len(),
            fixture.view_pending(),
        ),
        (
            Some("intent refused: ViewRootEquivocation".to_owned()),
            true,
            true,
            true,
            1,
            Some(true),
        ),
        "(caller answered while the send was held, send started, admission free, sent once)"
    );
}

/// Every way an install can end without reaching the mount's own install
/// releases the preparations waiting on it and reports the landing as not
/// installed: a slot not returned by the deadline, an adapter gone or
/// poisoned, and an action that panics under the gate, even when the
/// caller's deadline ends its wait first. A slot returned between the
/// attempt and the wait still wakes it, and it installs.
#[test]
fn an_install_releases_waiting_preparations_and_reports_every_exit() {
    let lost = "intent refused: ViewAdapterLost";
    let mut cases = 0;
    for (case, forced) in [
        ("deadline", None),
        ("abandoned", Some(Forced::Busy(SlotBusy::Abandoned))),
        ("poisoned", Some(Forced::Busy(SlotBusy::Poisoned))),
        ("panicked", Some(Forced::Panic)),
        ("returned", Some(Forced::TakenThenReturned)),
    ] {
        let fixture = BoundMount::new();
        let lane = fixture.construct(70);
        match forced {
            Some(forced) => fixture.gate.forced.lock().unwrap().push_back(forced),
            None => fixture.gate.always_taken.store(true, Ordering::SeqCst),
        }
        let events = Events::default();
        let result = tracing::subscriber::with_default(events.subscriber(), || {
            fixture.drive_within(&lane, 80, 8)
        });
        // A caller whose deadline passes first stops waiting; the install
        // still runs to its end.
        let finished = eventually(|| {
            fixture.gate.finished.load(Ordering::SeqCst) > 0 && view_events(&events) != (0, 0)
        });
        let observed = (
            refusal(&result),
            finished,
            view_events(&events),
            fixture.view_pending(),
            fixture.retained(),
            fixture.gate.sends.lock().unwrap().len(),
        );
        let expected = match case {
            "deadline" => (
                "intent refused: SyncDeadline",
                true,
                (0, 1),
                Some(false),
                true,
                0,
            ),
            "abandoned" | "poisoned" => (lost, true, (0, 1), Some(false), true, 0),
            // The panic poisons the real gate: nothing reads the view again.
            "panicked" => (lost, true, (0, 1), None, true, 0),
            _ => ("landed", true, (1, 0), Some(false), false, 0),
        };
        assert_eq!(
            observed,
            (
                expected.0.to_owned(),
                expected.1,
                expected.2,
                expected.3,
                expected.4,
                expected.5
            ),
            "{case}: (refusal, waiting preparations released, (installed, refused) events, \
             view pending, lane retained, sends)"
        );
        if case == "returned" {
            assert_eq!(fixture.gate.attempts.load(Ordering::SeqCst), 2, "{case}");
        }
        cases += 1;
    }
    assert_eq!(cases, 5);
}

/// A landing's rebuild that meets a node range read refused on the store's
/// response refuses with `SyncBaseRangeRefused`, neither a bad base nor an
/// outage; one refused at the transport keeps the store's class. The
/// refusal is the outer verdict, the one-shot fault was spent, no view is
/// pending, and the pin, the mediator's base, the journal, the private
/// floor and the cached root are as they were. The same rebuild, tried
/// again once the store answers, verifies and is servable. Case count 2.
#[test]
fn landing_rebuild_refuses_a_refused_node_range_by_name() {
    let mut cases = 0;
    for (case, fault, reads, expected) in [
        (
            "refused",
            RangeFault::Refused,
            1,
            crate::sync::refused("SyncBaseRangeRefused"),
        ),
        (
            "framing",
            RangeFault::Framing,
            1,
            crate::sync::binmap_error(crate::PublishError::Remote(
                RootStoreError::RefusedResponse {
                    reason: "a second trailer frame".to_owned(),
                    kind: granary_core::rootstore::RefusalKind::Framing,
                },
            )),
        ),
    ] {
        let fixture = BoundMount::new();
        disjoint_head(&fixture.tree, &fixture.runtime);
        let head = fixture.tree.seq + 1;
        let before = fixture.untouched(head);
        let deadline =
            crate::SyncRuntime::now(&FastWaitRuntime) + std::time::Duration::from_mins(1);
        let content = fixture
            .with_mount(|mount| {
                mount
                    .sync_content(Arc::new(Authority::new(&fixture.tree, &fixture.state)))
                    .unwrap()
                    .with_deadline(Arc::new(FastWaitRuntime), deadline)
            })
            .unwrap();
        let published = fixture
            .runtime
            .block_on(crate::sync::PublishedRoot::read(
                &fixture.tree.remote,
                &fixture.tree.volume,
                head,
                None,
                &trusted(&fixture.tree),
            ))
            .unwrap();
        let ranges = fixture.state.lock().unwrap().ranges.len();
        fixture.state.lock().unwrap().next_range_fault = Some(fault);

        let verdict = fixture
            .runtime
            .block_on(rebuild_verdict(&published, &content));

        let (spent, read) = {
            let state = fixture.state.lock().unwrap();
            (
                state.next_range_fault.is_none(),
                state.ranges.len() - ranges,
            )
        };
        assert_eq!(
            (
                format!("{:?}", verdict.map(|inner| inner.is_ok())),
                spent,
                read,
                fixture.view_pending(),
                fixture.untouched(head) == before,
            ),
            (
                format!("{:?}", Err::<bool, _>(expected)),
                true,
                reads,
                Some(false),
                true
            ),
            "{case}: (verdict, fault spent, range reads, view pending, nothing changed)"
        );
        let again = fixture
            .runtime
            .block_on(rebuild_verdict(&published, &content));
        assert_eq!(
            format!("{:?}", again.map(|inner| inner.is_ok())),
            "Ok(true)",
            "{case}: the same rebuild verifies and is servable when tried again"
        );
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// The mount accepts the landed root before the switch, so an install that
/// then stops short keeps the root cached and the private floor at its seq.
/// The landing's retry accepts the same root again and installs.
#[test]
fn a_retried_landing_after_a_kept_open_install_is_accepted() {
    let fixture = BoundMount::new();
    let lane = fixture.construct(70);
    fixture.faults.arm(
        "fuse.view.install",
        "before_switch",
        1,
        crate::FaultAction::Fail,
    );
    let first = fixture.drive(&lane, 80);
    let kept = (fixture.view_pending(), fixture.pin_seq());
    let resumed = fixture.drive(&lane, 81);
    assert_eq!(
        (
            refusal(&first),
            kept,
            refusal(&resumed),
            fixture.view_pending(),
            fixture.pin_seq(),
            fixture.gate.sends.lock().unwrap().len(),
        ),
        (
            "intent refused: SyncInjectedFault".to_owned(),
            (Some(false), Some(1)),
            "landed".to_owned(),
            Some(false),
            Some(2),
            0,
        )
    );
}

/// A root whose time the kernel cannot hold can never install, so its
/// landing closes the view and revokes it rather than leaving the view open
/// and the lane waiting for an install that cannot come.
#[test]
fn a_root_time_the_kernel_cannot_hold_closes_the_view() {
    let fixture = BoundMount::bound(multi_thread(), |_| None);
    let lane = fixture.construct(70);
    let events = Events::default();
    let result =
        tracing::subscriber::with_default(events.subscriber(), || fixture.drive(&lane, 80));
    let sent = eventually(|| fixture.gate.sends.lock().unwrap().len() == 1);
    assert_eq!(
        (
            refusal(&result),
            fixture.view_pending(),
            sent,
            view_events(&events)
        ),
        (
            "intent refused: ViewTimeUnrepresentable".to_owned(),
            Some(true),
            true,
            (0, 1)
        ),
        "(refusal, view pending, revoked, (installed, refused) events)"
    );
}

/// A binding refused because its engine already has a hook leaves the
/// adapter's one slot waker unregistered, for the binding that is bound.
#[test]
fn a_refused_binding_leaves_the_slot_waker_free() {
    struct Bound;
    impl MountViewHook for Bound {
        fn install(
            &self,
            _: crate::sync::PublishedRoot,
            _: tokio::time::Instant,
            _: LandedCommit,
        ) -> ViewInstall<'_> {
            Box::pin(async {
                (
                    Err(crate::sync::refused("ViewPending")),
                    PostAdmission::none(),
                )
            })
        }
        fn adopt(
            &self,
            _: crate::sync::PublishedRoot,
            _: tokio::time::Instant,
            _: AdoptionCommit,
        ) -> ViewInstall<'_, Adopted> {
            Box::pin(async {
                (
                    Err(crate::sync::refused("ViewPending")),
                    PostAdmission::none(),
                )
            })
        }
        fn close(&self, _: crate::CoordinationError, _: tokio::time::Instant) -> ViewInstall<'_> {
            Box::pin(async {
                (
                    Err(crate::sync::refused("ViewPending")),
                    PostAdmission::none(),
                )
            })
        }
    }
    let (fixture, binding) = BoundMount::unbound(multi_thread());
    fixture.engine.set_view_hook(Arc::new(Bound)).unwrap();
    let refused = binding
        .bind_gate(
            fixture.gate.clone(),
            granary_fuse::kernel_time,
            Some(fixture.gate.clone()),
        )
        .map_err(|error| error.to_string());
    let registered = fixture.gate.waker.lock().unwrap().is_some();
    let free = fixture.handle.on_slot_returned(Arc::new(|| ()));
    assert_eq!(
        (refused, registered, free),
        (Err("intent refused: ViewHookBound".to_owned()), false, true),
        "(the binding, its waker registered, a later waker registers)"
    );
}

/// A binding onto a handle whose slot already has a waker refuses before it
/// sets anything: the engine is left with no hook, free for a binding that
/// can register its waker.
#[test]
fn a_binding_onto_a_bound_slot_leaves_the_engine_unhooked() {
    struct Spare;
    impl MountViewHook for Spare {
        fn install(
            &self,
            _: crate::sync::PublishedRoot,
            _: tokio::time::Instant,
            _: LandedCommit,
        ) -> ViewInstall<'_> {
            Box::pin(async {
                (
                    Err(crate::sync::refused("ViewPending")),
                    PostAdmission::none(),
                )
            })
        }
        fn adopt(
            &self,
            _: crate::sync::PublishedRoot,
            _: tokio::time::Instant,
            _: AdoptionCommit,
        ) -> ViewInstall<'_, Adopted> {
            Box::pin(async {
                (
                    Err(crate::sync::refused("ViewPending")),
                    PostAdmission::none(),
                )
            })
        }
        fn close(&self, _: crate::CoordinationError, _: tokio::time::Instant) -> ViewInstall<'_> {
            Box::pin(async {
                (
                    Err(crate::sync::refused("ViewPending")),
                    PostAdmission::none(),
                )
            })
        }
    }
    let (fixture, binding) = BoundMount::unbound(multi_thread());
    assert!(
        fixture.handle.on_slot_returned(Arc::new(|| ())),
        "premise: another waker holds the slot"
    );
    let refused = binding
        .bind_gate(
            fixture.gate.clone(),
            granary_fuse::kernel_time,
            Some(fixture.gate.clone()),
        )
        .map_err(|error| error.to_string());
    // The engine takes a hook only if the refused binding set none.
    let unhooked = fixture.engine.set_view_hook(Arc::new(Spare)).is_ok();
    assert_eq!(
        (refused, unhooked),
        (Err("intent refused: ViewHookBound".to_owned()), true),
        "(the binding, the engine left without a hook)"
    );
}
