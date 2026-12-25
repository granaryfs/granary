// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Which whole binmaps a commit reads from the authority, and what a drive
//! holds of them.

use super::*;

/// How another writer changes the volume after the lane is sealed.
type OtherWriter = fn(&PublishedTree, &tokio::runtime::Runtime);

/// A lane under test with the binmap index of each root it can read: `B` the
/// base, `F` the first candidate and, after a lost race, `H` the other
/// writer's head. `M` is the root landed above `H`.
struct LaneMaps {
    fixture: HookedMount,
    lane: crate::RetainedCommit,
    maps: Vec<(char, GrainId)>,
}

impl LaneMaps {
    /// Seals a dirty `f.txt` over `tree`, then lets the other writer publish.
    fn over(tree: PublishedTree, other: Option<OtherWriter>) -> Self {
        let fixture = HookedMount::with_tree(Paths::new(), tree);
        fixture.dirty();
        fixture.state.lock().unwrap().meta_reads.clear();
        let lane = fixture.construct(70).unwrap();
        let initial = fixture.submission().unwrap().frozen.initial_root;
        let first = root::decode_root(&initial).unwrap().binmap_index;
        let mut held = Self {
            maps: vec![('F', first)],
            fixture,
            lane,
        };
        held.name('B', held.fixture.tree.seq);
        if let Some(publish) = other {
            publish(&held.fixture.tree, &held.fixture.runtime);
            held.name('H', held.fixture.tree.seq + 1);
        }
        held
    }
    fn lost_race() -> Self {
        Self::over(mounted_operation_tree(), Some(disjoint_head))
    }
    /// Names the binmap index of the root at `seq`.
    fn name(&mut self, letter: char, seq: u64) {
        let (_, doc) = root_doc(&self.fixture.tree, &self.fixture.runtime, seq);
        self.maps.push((letter, doc.binmap_index));
    }
    fn index(&self, letter: char) -> GrainId {
        self.maps
            .iter()
            .find(|(name, _)| *name == letter)
            .unwrap()
            .1
    }
    /// Drains the metadata log: one letter for each index read since the last
    /// drain, in order.
    fn take_maps(&mut self) -> String {
        let seq = remote_seq(&self.fixture.tree, &self.fixture.runtime);
        if seq == self.fixture.tree.seq + 2 {
            self.name('M', seq);
        }
        std::mem::take(&mut self.fixture.state.lock().unwrap().meta_reads)
            .iter()
            .filter_map(|id| self.maps.iter().find(|(_, index)| index == id))
            .map(|(letter, _)| letter)
            .collect()
    }
    fn meta(&self, id: &GrainId) -> Vec<u8> {
        let remote = remote_handle(&self.fixture.tree.mem);
        self.fixture
            .runtime
            .block_on(remote.get_meta(self.fixture.tree.volume.as_str(), id))
            .unwrap()
    }
    /// The objects of the map under `letter`, once for each place that names
    /// them: its index, its bin table and its shards.
    fn objects(&self, letter: char) -> Vec<GrainId> {
        let id = self.index(letter);
        let index = granary_core::binmap::decode_binmap_index(&self.meta(&id)).unwrap();
        [vec![id, index.bin_table], index.shards].concat()
    }
    /// A shard with entries that the base, the first candidate and the other
    /// writer's head share.
    fn shared_shard(&self) -> GrainId {
        let [first, head] = ['F', 'H'].map(|letter| self.objects(letter));
        self.objects('B')
            .into_iter()
            .skip(2)
            .find(|id| {
                first.contains(id)
                    && head.contains(id)
                    && !granary_core::binmap::decode_shard(&self.meta(id))
                        .unwrap()
                        .is_empty()
            })
            .expect("premise: the maps share a shard with entries")
    }
    fn resume(&self, entropy: u8) -> Result<crate::PublicationResult, crate::CoordinationError> {
        resume_commit(
            &self.fixture.engine,
            &self.fixture.runtime,
            &self.lane,
            entropy,
        )
    }
    /// Drives the lane, running `during` while the drive is held at `phase`.
    fn drive_held_at(
        &self,
        phase: &'static str,
        during: impl FnOnce(),
    ) -> Result<crate::PublicationResult, crate::CoordinationError> {
        self.fixture
            .faults
            .arm("sync.commit", phase, 1, crate::FaultAction::Block);
        std::thread::scope(|threads| {
            let _resume = ResumeOnDrop(&self.fixture.faults);
            let driving = threads.spawn(|| self.fixture.drive(&self.lane, 80));
            shutdown::wait_fired(&self.fixture.faults, "sync.commit", phase);
            during();
            self.fixture.faults.resume();
            driving.join().unwrap()
        })
    }
    /// Drives the lane past its deadline while its submit is held.
    fn drive_past_its_deadline(
        &self,
    ) -> Result<crate::PublicationResult, crate::CoordinationError> {
        // The clock stands still until the drive is held, however
        // long that takes.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let bound = std::time::Duration::from_secs(2);
        let started = runtime.block_on(async { crate::TokioSyncRuntime.now() });
        let lane = self.lane.clone().with_deadline(started + bound);
        let faults = &self.fixture.faults;
        faults.arm("sync.commit", "before_submit", 1, crate::FaultAction::Block);
        // Dropped before the runtime, which waits for the held submit.
        let _resume = ResumeOnDrop(faults);
        let (mut entropy, mut delay) = (Entropy(80), NoDelay);
        let mut driving = Box::pin(self.fixture.engine.drive_commit(
            &lane,
            &mut entropy,
            &mut delay,
            RecoveryIntent::Continue,
            crate::SyncOptions::default(),
        ));
        runtime.block_on(async {
            std::future::poll_fn(|context| {
                assert!(
                    driving.as_mut().poll(context).is_pending(),
                    "the drive ended before it was held"
                );
                if faults.sync_fired().is_empty() {
                    context.waker().wake_by_ref();
                    std::thread::yield_now();
                    return std::task::Poll::Pending;
                }
                std::task::Poll::Ready(())
            })
            .await;
            assert!(self.holds_maps(), "premise: the drive holds its maps");
            tokio::time::advance(bound).await;
            let result = driving.await;
            assert!(!self.holds_maps(), "the submit is still held");
            result
        })
    }
    /// Whether anything still holds the latest drive's maps.
    fn holds_maps(&self) -> bool {
        self.fixture.engine.drive_maps_for_test().strong_count() > 0
    }
}

/// The operation tree published once more with sixteen shards, so maps of
/// this volume share the shards that a change leaves alone.
fn wide_tree() -> PublishedTree {
    let mut tree = mounted_operation_tree();
    let scratch = ScratchDir::new();
    let source = scratch.0.join("wide");
    write_operation_source(&source, FILE_CONTENT);
    let summary = current_thread_runtime()
        .block_on(publish(
            &tree.remote,
            &Store::open(&scratch.0.join("publication")).unwrap(),
            &source,
            &tree.volume,
            &tree.key,
            &WriterIdentity::from_bytes(*b"foreign-writer!!"),
            stamp(),
            Policy { min_prefix_bits: 4 },
        ))
        .unwrap();
    tree.seq = summary.seq;
    tree.manifest_root = summary.manifest_root;
    tree.binmap_index = summary.binmap_index;
    tree.sheaf_head = summary.sheaf_head;
    tree
}

/// The whole maps one commit reads, from its construction to its new view.
/// The replacement is merged once, then again for each of its saves and for
/// its landing; only the first merge reads F, B and H from the authority.
#[test]
fn a_lost_race_reads_each_merged_map_once() {
    let mut cases = 0;
    for (other, accepted, expected) in [
        (None, 0, "BF"),
        (None, 1, "BF"),
        (Some(disjoint_head as OtherWriter), 0, "BHFBHMM"),
        (Some(disjoint_head as OtherWriter), 1, "BHFBHMM"),
    ] {
        let mut lane = LaneMaps::over(mounted_operation_tree(), other);
        lane.fixture.state.lock().unwrap().publish_accepted = accepted;
        let result = lane.fixture.drive(&lane.lane, 80);
        assert!(landed(&result), "{result:?}");
        let answered = {
            let state = lane.fixture.state.lock().unwrap();
            (state.publications.len(), state.publish_accepted)
        };
        assert_eq!(
            answered,
            (1, 0),
            "(publication sends, 202 answers left), lost race={}, answers 202={accepted}",
            other.is_some()
        );
        assert_eq!(
            lane.take_maps(),
            expected,
            "lost race={}, answers 202={accepted}",
            other.is_some()
        );
        cases += 1;
    }
    assert_eq!(cases, 4);
}

/// A drive that continues a saved replacement merges once more for its check
/// of the record. One that continues a landing cut before the new view also
/// reads the landed map again.
#[test]
fn each_further_drive_reads_the_merged_maps_once() {
    for (cut, before) in [("after_rebase", "BHFBH"), ("landed_refresh", "BHFBHM")] {
        let mut lane = LaneMaps::lost_race();
        lane.fixture
            .faults
            .arm("sync.commit", cut, 1, crate::FaultAction::Fail);
        let result = lane.fixture.drive(&lane.lane, 80);
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.to_string().contains("SyncInjectedFault")),
            "{cut}: {result:?}"
        );
        assert_eq!(lane.take_maps(), before, "{cut}");
        let eligible = lane
            .fixture
            .mount()
            .shared_mediator()
            .with(|store| {
                Ok(store
                    .snapshot()
                    .pending
                    .iter()
                    .find(|pending| pending.landing && !pending.terminal)
                    .map(|pending| pending.eligible))
            })
            .unwrap();
        if let Some(eligible) = eligible {
            lane.fixture.state.lock().unwrap().tick = eligible + 1;
        }
        let result = lane.resume(81);
        assert!(landed(&result), "{cut}: {result:?}");
        assert_eq!(lane.take_maps(), "FBHMM", "{cut}");
    }
}

/// An object that several merged maps name is read once, and so is one that a
/// single map names at several places.
#[test]
fn merged_maps_share_their_objects() {
    let mut lane = LaneMaps::over(wide_tree(), Some(disjoint_head));
    lane.shared_shard();
    lane.fixture.state.lock().unwrap().meta_reads.clear();
    let result = lane.fixture.drive(&lane.lane, 80);
    assert!(landed(&result), "{result:?}");
    let mut reads = lane.fixture.state.lock().unwrap().meta_reads.clone();
    lane.take_maps();
    let merged: BTreeSet<_> = ['F', 'B', 'H']
        .into_iter()
        .flat_map(|letter| lane.objects(letter))
        .collect();
    // The new head check reads its sheaf and its ancestors' sheaves, then
    // the head's binmap. The landing and the view read the landed binmap.
    let tree = &lane.fixture.tree;
    let sheaves = (1..=tree.seq + 1)
        .rev()
        .map(|seq| root_doc(tree, &lane.fixture.runtime, seq).1.sheaf_head);
    let mut expected = [lane.objects('H'), lane.objects('M'), lane.objects('M')].concat();
    expected.extend(sheaves);
    expected.extend(merged);
    reads.sort_unstable();
    expected.sort_unstable();
    assert_eq!(reads, expected);
}

/// Held copies that change in memory are read again, and the commit lands.
#[test]
fn a_changed_held_copy_is_read_again() {
    let mut lane = LaneMaps::lost_race();
    let result = lane.drive_held_at("before_submit", || {
        let maps = lane.fixture.engine.drive_maps_for_test().upgrade().unwrap();
        assert_eq!(maps.damage_for_test(), 9, "three objects of three maps");
    });
    assert!(landed(&result), "{result:?}");
    assert_eq!(lane.take_maps(), "BHFBHFBHMM");
}

/// A wrong answer to a merge's read refuses the drive, and the next lands.
#[test]
fn a_wrong_answer_is_refused_and_not_held() {
    let mut lane = LaneMaps::lost_race();
    let first = lane.index('F');
    lane.fixture.state.lock().unwrap().damaged_meta = vec![first];
    let result = lane.fixture.drive(&lane.lane, 80);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.to_string().contains("SyncCommitRebaseUnavailable")),
        "{result:?}"
    );
    assert_eq!(lane.fixture.state.lock().unwrap().publications.len(), 0);
    lane.fixture.state.lock().unwrap().damaged_meta.clear();
    lane.take_maps();
    let result = lane.resume(81);
    assert!(landed(&result), "{result:?}");
    assert_eq!(lane.take_maps(), "HFBHMM");
}

/// The landing reads the landed map from the authority: damage done to it
/// after the upload is refused there, also in a shard the drive holds. The
/// landing stays recorded, and a drive after the repair finishes it.
#[test]
fn a_damaged_landed_map_is_refused_at_the_landing() {
    for shared in [false, true] {
        let mut lane = LaneMaps::over(wide_tree(), Some(disjoint_head));
        let damaged = shared.then(|| lane.shared_shard());
        let result = lane.drive_held_at("landed_readback", || {
            assert!(lane.holds_maps());
            let tree = &lane.fixture.tree;
            let (_, landed) = root_doc(tree, &lane.fixture.runtime, tree.seq + 2);
            lane.fixture.state.lock().unwrap().damaged_meta =
                vec![damaged.unwrap_or(landed.binmap_index)];
        });
        assert_eq!(
            result.map_err(|error| error.to_string()).err().as_deref(),
            Some("intent refused: SyncCommitReadback"),
            "shared={shared}"
        );
        lane.take_maps();
        if let Some(damaged) = damaged {
            assert!(lane.objects('M').contains(&damaged));
        }
        let state = lane.fixture.state.clone();
        assert_eq!(state.lock().unwrap().publications.len(), 1);
        state.lock().unwrap().damaged_meta.clear();
        let result = lane.resume(81);
        assert!(landed(&result), "shared={shared}: {result:?}");
        assert_eq!(state.lock().unwrap().publications.len(), 1);
    }
}

/// A shard of the other writer's head that is damaged before the send, once
/// the drive holds it, does not stop the publication. The live loop then
/// retries the landing and finishes it by itself after the repair.
#[test]
fn the_live_loop_finishes_a_landing_after_its_map_is_repaired() {
    let lane = LaneMaps::over(wide_tree(), Some(disjoint_head));
    let shared = lane.shared_shard();
    let fixture = &lane.fixture;
    fixture
        .faults
        .arm("sync.commit", "before_submit", 1, crate::FaultAction::Block);
    let _resume = ResumeOnDrop(&fixture.faults);
    let mut driver = RunningLoop::start(
        fixture.engine.clone(),
        crate::SyncOptions::default(),
        90,
        Events::default(),
    );
    shutdown::wait_fired(&fixture.faults, "sync.commit", "before_submit");
    fixture.state.lock().unwrap().damaged_meta = vec![shared];
    fixture.faults.resume();
    assert!(
        within_five_seconds(|| !fixture.engine.live_pauses_for_test().is_empty()),
        "the loop pauses after the refused landing"
    );
    assert_eq!(
        (
            fixture.state.lock().unwrap().publications.len(),
            fixture.changes().len(),
        ),
        (1, 0),
        "(published, installed)"
    );
    driver.assert_running("the loop stopped on a map it can read later");
    fixture.state.lock().unwrap().damaged_meta.clear();
    driver.advance(std::time::Duration::from_secs(5));
    assert!(
        within_five_seconds(|| fixture.changes().len() == 1),
        "the loop finishes the recorded landing"
    );
    assert_eq!(fixture.state.lock().unwrap().publications.len(), 1);
    fixture.latch_live();
    driver.finish(crate::LiveEnd::Latched);
}

/// A drive that ends outside its merge worker frees its maps while the engine lives on.
#[test]
fn an_ended_drive_holds_no_maps() {
    let mut cases = 0;
    for case in [
        "landing",
        "error",
        "deadline",
        "conflict",
        "attempts used up",
        "final refusal",
    ] {
        let other: OtherWriter = if case == "conflict" {
            foreign_head
        } else {
            disjoint_head
        };
        let mut lane = LaneMaps::over(mounted_operation_tree(), Some(other));
        let result = match case {
            "error" => {
                lane.fixture.faults.arm(
                    "sync.commit",
                    "landed_readback",
                    1,
                    crate::FaultAction::Fail,
                );
                lane.fixture.drive(&lane.lane, 80)
            }
            "deadline" => lane.drive_past_its_deadline(),
            "attempts used up" => {
                lane.fixture.state.lock().unwrap().publish_refusals = usize::MAX;
                lane.fixture.drive(&lane.lane, 80)
            }
            "final refusal" => {
                lane.fixture.state.lock().unwrap().reject_publications = true;
                lane.fixture.drive(&lane.lane, 80)
            }
            _ => lane.fixture.drive(&lane.lane, 80),
        };
        let ended = match &result {
            Ok(result) => match &result.outcome {
                PublicationOutcome::Landed(_) => "landed".to_owned(),
                PublicationOutcome::Exhausted => "exhausted".to_owned(),
                PublicationOutcome::Refused => "refused".to_owned(),
                outcome => format!("{outcome:?}"),
            },
            Err(crate::CoordinationError::Fenced { .. }) => "fenced".to_owned(),
            Err(error) => error.to_string(),
        };
        let expected = match case {
            "landing" => "landed",
            "error" => "intent refused: SyncInjectedFault",
            "deadline" => "intent refused: SyncDeadline",
            "conflict" => "fenced",
            "attempts used up" => "exhausted",
            _ => "refused",
        };
        assert_eq!(ended, expected, "{case}");
        assert!(
            lane.take_maps().contains("FBH"),
            "premise: {case} read maps for a merge"
        );
        assert!(!lane.holds_maps(), "{case}");
        cases += 1;
    }
    assert_eq!(cases, 6);
}

/// The limit changes how often a map is read, not what lands.
#[test]
fn a_smaller_limit_only_reads_more() {
    let mut landings = Vec::new();
    for (held, expected) in [
        (None, "BHFBHMM".to_owned()),
        (Some(false), format!("BH{}MM", "FBH".repeat(7))),
        (Some(true), format!("BHFBH{}MM", "BH".repeat(6))),
    ] {
        let mut lane = LaneMaps::lost_race();
        if let Some(first) = held {
            // Nothing, or exactly the first map that a merge reads.
            let limit = if first {
                lane.objects('F')
                    .iter()
                    .map(|id| lane.meta(id).len() as u64)
                    .sum()
            } else {
                0
            };
            lane.fixture.engine.set_drive_maps_limit_for_test(limit);
        }
        let result = lane.fixture.drive(&lane.lane, 80);
        assert!(landed(&result), "{result:?}");
        assert_eq!(lane.take_maps(), expected);
        let seq = remote_seq(&lane.fixture.tree, &lane.fixture.runtime);
        landings.push(
            root_doc(&lane.fixture.tree, &lane.fixture.runtime, seq)
                .1
                .manifest_root,
        );
    }
    let [first, second, third] = landings[..] else {
        panic!("three limits were driven")
    };
    assert_eq!((first, first), (second, third));
}
