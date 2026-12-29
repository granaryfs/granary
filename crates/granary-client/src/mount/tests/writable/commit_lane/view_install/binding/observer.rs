// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Another writer's head observed through the bound engine: the advisory
//! deferral before any read, the reports a boundary owes, the refusal memo,
//! the closed latch, a dead store's close, and the mount's own boundary.

use super::*;
use crate::sync::{HeadObserver, Observed};

type Observer = HeadObserver<Authority, FastWaitRuntime>;

/// What an observation answered, as text.
#[expect(
    clippy::ref_option,
    reason = "each row borrows the answer it builds or receives, as text"
)]
fn observed(result: &Option<Result<Observed, crate::CoordinationError>>) -> String {
    format!("{result:?}")
}

impl BoundMount {
    /// An observer of the fixture's authority, armed with its engine, as
    /// the binding arms the mount's own.
    fn observer(&self) -> Arc<Observer> {
        let observer = Arc::new(HeadObserver::new(
            Arc::new(Authority::new(&self.tree, &self.state)),
            Arc::new(FastWaitRuntime),
            self.tree.volume.clone(),
            Arc::new(Time(self.state.clone())),
            crate::ViewMode::Default,
            Some(self.metrics.clone()),
        ));
        assert!(
            observer.arm(Arc::new(self.engine.clone())),
            "premise: the first arming"
        );
        observer
    }
    /// One boundary's observation, run to its end; `None` when the observer
    /// starts none.
    fn observe(
        &self,
        observer: &Arc<Observer>,
        writers: bool,
    ) -> Option<Result<Observed, crate::CoordinationError>> {
        let observation = observer.observe(writers)?;
        Some(
            self.runtime
                .block_on(observation)
                .expect("the observation ran"),
        )
    }
    /// (head probes, root reads, range reads) so far.
    fn reads(&self) -> (usize, usize, usize) {
        let state = self.state.lock().unwrap();
        (state.probes, state.root_reads, state.ranges.len())
    }
    /// Poison the mediator through a failed shrink of a staged `f.txt`.
    fn poison(&self) {
        self.write_path(b"f.txt", b"local", false);
        let mediator = self.mediator();
        let crate::overlay_store::OverlayQuery::Found(found) = mediator
            .overlay_transaction(|overlay| overlay.query_path(&handler_path(b"f.txt")))
            .unwrap()
        else {
            panic!("premise: f.txt is in the view")
        };
        let stage = found.entry.and_then(|entry| entry.stage_id).unwrap();
        self.faults.arm(
            "overlay.stage.truncate",
            "before",
            1,
            crate::FaultAction::Fail,
        );
        let shrink = mediator.overlay_transaction(|overlay| overlay.truncate(stage, 2));
        assert!(shrink.is_err(), "premise: the shrink poisons the store");
    }
}

/// Every `mount.view` event `events` holds, as (level, cause, outcome, seq).
fn view_event_fields(events: &Events) -> Vec<(String, String, String, String)> {
    let field = |line: &str, key: &str| {
        line.split(&format!("\"{key}\":"))
            .nth(1)
            .map(|rest| rest.trim_start_matches('"'))
            .and_then(|rest| rest.split(['"', ',', '}']).next())
            .unwrap_or_default()
            .to_owned()
    };
    String::from_utf8(events.0.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains("\"event\":\"mount.view\""))
        .map(|line| {
            (
                field(line, "level"),
                field(line, "cause"),
                field(line, "outcome"),
                field(line, "seq"),
            )
        })
        .collect()
}

/// How many `op.failed` events with `kind=view` `events` holds.
fn view_failures(events: &Events) -> usize {
    String::from_utf8(events.0.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| {
            line.contains("\"event\":\"op.failed\"") && line.contains("\"kind\":\"view\"")
        })
        .count()
}

/// The `outcome` of each `mount.view` event with `cause=adopted` that
/// `events` holds.
fn view_outcomes(events: &Events) -> Vec<String> {
    view_event_fields(events)
        .into_iter()
        .filter(|(_, cause, _, _)| cause == "adopted")
        .map(|(_, _, outcome, _)| outcome)
        .collect()
}

/// Every observation that reaches a verdict reports one `mount.view` event
/// at the head's seq with `cause=adopted`: installed and deferred at INFO, a
/// refusal before or under the gate and a close at WARN as refused. "No
/// answer yet" reports none. Case count 6.
#[test]
fn adoption_reports_each_verdict_as_an_adopted_view_event() {
    let mut observations = Vec::new();
    let mut expected = Vec::new();
    for case in [
        "installed",
        "deferred",
        "refused before the gate",
        "refused under the gate",
        "closed",
        "no answer yet",
    ] {
        let fixture = BoundMount::new();
        let observer = fixture.observer();
        disjoint_head(&fixture.tree, &fixture.runtime);
        let mut head = fixture.tree.seq + 1;
        match case {
            "deferred" => *fixture.gate.writers.lock().unwrap() = Some(true),
            "refused before the gate" => {
                // A head no journal header can carry as its base.
                let (base_id, mut doc) =
                    root_doc(&fixture.tree, &fixture.runtime, fixture.tree.seq);
                doc.seq = u64::MAX - 1;
                doc.parent = Some(base_id);
                head = sign_and_put(&fixture.tree, &fixture.runtime, doc);
            }
            "refused under the gate" => {
                let anchor = fixture
                    .paths
                    .cache
                    .join("anchors")
                    .join(fixture.tree.volume.as_str());
                std::fs::write(anchor, format!("seq {:020}\n", head + 1)).unwrap();
            }
            "closed" => fixture.plant_equivocation(head),
            "no answer yet" => {
                fixture.state.lock().unwrap().next_range_fault = Some(RangeFault::Unavailable);
            }
            _ => {}
        }
        let events = Events::default();
        let result = tracing::subscriber::with_default(events.subscriber(), || {
            fixture.observe(&observer, false)
        });
        let event = |level: &str, outcome: &str| {
            vec![(
                level.to_owned(),
                "adopted".to_owned(),
                outcome.to_owned(),
                head.to_string(),
            )]
        };
        observations.push((case, view_event_fields(&events)));
        expected.push((
            case,
            match case {
                "installed" => event("INFO", "installed"),
                "deferred" => event("INFO", "deferred"),
                "no answer yet" => vec![],
                _ => event("WARN", "refused"),
            },
        ));
        assert!(
            (case == "no answer yet") == result.as_ref().is_some_and(Result::is_err),
            "{case}: premise, the observation's answer is {}",
            observed(&result)
        );
    }
    assert_eq!(observations, expected, "(case, mount.view events)");
    assert_eq!(observations.len(), 6);
}

/// A mount holding work of its own defers before any root or range read,
/// and reports the deferral once per episode. Dirty: two boundaries over a
/// head H defer with no read and one event. The mount's own landing then
/// rebases onto H, and the next boundary finds the head unchanged at the
/// landed seq; a later head installs over the clean mount, and a new local
/// write defers again, reported again. Writer: a write-capable descriptor
/// defers with no read, and once it is closed the head installs. Case
/// count 2.
#[test]
fn observer_defers_without_network_and_reports_the_rising_edge() {
    let deferred = |seq| observed(&Some(Ok(Observed::Deferred(seq))));
    // Dirty.
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    fixture.write_path(b"f.txt", b"local", false);
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    let events = Events::default();
    let (deferrals, landing, later, again, outcomes) =
        tracing::subscriber::with_default(events.subscriber(), || {
            let mut deferrals = Vec::new();
            for _ in 0..2 {
                let (_, roots, ranges) = fixture.reads();
                let result = observed(&fixture.observe(&observer, false));
                let (_, after_roots, after_ranges) = fixture.reads();
                deferrals.push((
                    result,
                    after_roots - roots,
                    after_ranges - ranges,
                    view_outcomes(&events).len(),
                ));
            }
            let lane = fixture.construct(70);
            assert!(
                landed(&fixture.drive(&lane, 80)),
                "premise: the mount's own commit lands, rebased onto H"
            );
            let landed_seq = remote_seq(&fixture.tree, &fixture.runtime);
            let unchanged = observed(&fixture.observe(&observer, false));
            let landing = (unchanged, fixture.pin_seq(), landed_seq);
            let later = publish_source(&fixture.tree, &fixture.runtime, |source| {
                write_operation_source(source, FILE_CONTENT);
                std::fs::write(source.join("later.txt"), b"a later head\n").unwrap();
            });
            let later = (observed(&fixture.observe(&observer, false)), later);
            fixture.write_path(b"f.txt", b"again", false);
            let again = publish_source(&fixture.tree, &fixture.runtime, |source| {
                write_operation_source(source, FILE_CONTENT);
                std::fs::write(source.join("again.txt"), b"another head\n").unwrap();
            });
            let again = (observed(&fixture.observe(&observer, false)), again);
            (deferrals, landing, later, again, view_outcomes(&events))
        });
    let (landed_seq, later_seq, again_seq) = (landing.2, later.1, again.1);
    assert_eq!(
        (deferrals, landing, later, again, outcomes),
        (
            vec![(deferred(head), 0, 0, 1), (deferred(head), 0, 0, 1)],
            (
                observed(&Some(Ok(Observed::Unchanged))),
                Some(landed_seq),
                landed_seq
            ),
            (
                observed(&Some(Ok(Observed::Installed(later_seq)))),
                later_seq
            ),
            (deferred(again_seq), again_seq),
            vec![
                "deferred".to_owned(),
                "installed".to_owned(),
                "deferred".to_owned()
            ],
        ),
        "dirty: ((answer, root reads, range reads, events) per deferral, (answer after the \
         landing, pin, landed seq), (answer, later head), (answer, head of a second episode), \
         every event)"
    );

    // Writer.
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    let (_, roots, ranges) = fixture.reads();
    let writer = observed(&fixture.observe(&observer, true));
    let (_, after_roots, after_ranges) = fixture.reads();
    let closed = observed(&fixture.observe(&observer, false));
    assert_eq!(
        (writer, after_roots - roots, after_ranges - ranges, closed),
        (
            deferred(head),
            0,
            0,
            observed(&Some(Ok(Observed::Installed(head))))
        ),
        "writer: (answer with the descriptor held, root reads, range reads, answer once closed)"
    );
}

/// A head refused once is not tried again: a corrupt head at s is refused
/// and reported, the next boundary probing s reads no root and reports
/// nothing, and a valid head at s + 1 installs.
#[test]
fn observer_does_not_retry_a_refused_head() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    let (base_id, doc) = root_doc(&fixture.tree, &fixture.runtime, fixture.tree.seq);
    let corrupt = publish_without(
        &fixture.tree,
        &fixture.runtime,
        fixture.tree.seq,
        doc.manifest_root,
    );
    let events = Events::default();
    let observed_all = tracing::subscriber::with_default(events.subscriber(), || {
        let first = (
            observed(&fixture.observe(&observer, false)),
            view_outcomes(&events).len(),
        );
        let (_, roots, _) = fixture.reads();
        let second = observed(&fixture.observe(&observer, false));
        let (_, after_roots, _) = fixture.reads();
        let second = (second, after_roots - roots, view_outcomes(&events).len());
        let mut valid = doc.clone();
        valid.seq = corrupt + 1;
        valid.parent = Some(base_id);
        let valid = sign_and_put(&fixture.tree, &fixture.runtime, valid);
        let third = observed(&fixture.observe(&observer, false));
        (first, second, (third, valid), observer.state_for_test().0)
    });
    let valid = corrupt + 1;
    assert_eq!(
        observed_all,
        (
            (observed(&Some(Ok(Observed::HeadRefused(corrupt)))), 1),
            (observed(&Some(Ok(Observed::Unchanged))), 0, 1),
            (observed(&Some(Ok(Observed::Installed(valid)))), valid),
            corrupt,
        ),
        "((boundary 1, events), (boundary 2, root reads, events), (boundary 3, valid seq), \
         highest refused seq)"
    );
}

/// A closed view is not observed again: an equivocating cached root closes
/// the view at the first boundary, and the next starts no observation and
/// sends no probe.
#[test]
fn observer_stops_after_a_closed_view() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    fixture.plant_equivocation(head);
    let first = observed(&fixture.observe(&observer, false));
    let (probes, _, _) = fixture.reads();
    let second = observed(&fixture.observe(&observer, false));
    let (after, _, _) = fixture.reads();
    assert_eq!(
        (first, fixture.view_pending(), second, after - probes),
        (
            observed(&Some(Ok(Observed::Closed(Some(head))))),
            Some(true),
            observed(&None),
            0
        ),
        "(boundary 1, view pending, boundary 2, probes it sent)"
    );
}

/// A head whose new node failed to read at the transport is "no answer
/// yet": nothing is latched or reported, and the next boundary probes the
/// same head again and installs it.
#[test]
fn observer_retries_a_head_whose_node_read_failed() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    fixture.state.lock().unwrap().next_range_fault = Some(RangeFault::Unavailable);
    let events = Events::default();
    let first = tracing::subscriber::with_default(events.subscriber(), || {
        let result = fixture.observe(&observer, false);
        (
            observed(&result),
            observer.state_for_test().0,
            view_outcomes(&events).len(),
        )
    });
    let second = observed(&fixture.observe(&observer, false));
    let no_answer: Option<Result<Observed, crate::CoordinationError>> =
        Some(Err(crate::OverlayError::ContentUnavailable.into()));
    assert_eq!(
        (first, second, fixture.pin_seq()),
        (
            (observed(&no_answer), 0, 0),
            observed(&Some(Ok(Observed::Installed(head)))),
            Some(head)
        ),
        "((boundary 1, highest refused seq, events), boundary 2, pin seq)"
    );
}

/// A close of a dead store that never reached the gate closed nothing, so
/// the observer does not latch: the first boundary's close finds the adapter
/// gone and is "no answer yet", with the view open and nothing revoked. The
/// adapter answers again, and the next boundary closes and revokes the view
/// and latches.
#[test]
fn a_failed_close_does_not_latch_the_observer() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    disjoint_head(&fixture.tree, &fixture.runtime);
    fixture.poison();
    fixture
        .gate
        .forced
        .lock()
        .unwrap()
        .push_back(Forced::Busy(SlotBusy::Abandoned));
    let failed = observed(&fixture.observe(&observer, false));
    let first = (
        failed,
        fixture.view_pending(),
        fixture.sends().len(),
        observer.state_for_test().1,
    );
    let closed = observed(&fixture.observe(&observer, false));
    let sent = eventually(|| fixture.sends().len() == 1);
    let second = (
        closed,
        fixture.view_pending(),
        sent,
        observer.state_for_test().1,
    );
    let lost: Option<Result<Observed, crate::CoordinationError>> =
        Some(Err(crate::sync::refused("ViewAdapterLost")));
    assert_eq!(
        (first, second),
        (
            (observed(&lost), Some(false), 0, false),
            (
                observed(&Some(Ok(Observed::Closed(None)))),
                Some(true),
                true,
                true
            ),
        ),
        "((boundary 1, view pending, sends, latched), (boundary 2, view pending, revoked, latched))"
    );
}

/// A store that refuses its own base serves nothing more, so the next
/// boundary closes and revokes the view without reading the head's root or
/// any node, and the boundary after it observes nothing. No head was adopted
/// or refused, so the close reports only its own `op.failed{kind=view}`. Case poison: a
/// failed shrink poisons the mediator. Case fenced: a same-path conflict
/// fences it. Case count 2.
#[test]
fn a_dead_store_closes_the_view_at_the_next_boundary() {
    let mut observations = Vec::new();
    let mut expected = Vec::new();
    for case in ["poison", "fenced"] {
        let fixture = BoundMount::new();
        let observer = fixture.observer();
        if case == "poison" {
            disjoint_head(&fixture.tree, &fixture.runtime);
            fixture.poison();
        } else {
            fixture.write_path(b"f.txt", b"local", false);
            let lane = fixture.construct(70);
            foreign_head(&fixture.tree, &fixture.runtime);
            let fenced = fixture.drive(&lane, 80);
            assert!(
                matches!(fenced, Err(crate::CoordinationError::Fenced { .. })),
                "premise: the lane fences: {fenced:?}"
            );
        }
        let sends = fixture.sends().len();
        let (_, roots, ranges) = fixture.reads();
        let events = Events::default();
        let closed = tracing::subscriber::with_default(events.subscriber(), || {
            observed(&fixture.observe(&observer, false))
        });
        let reports = (view_event_fields(&events).len(), view_failures(&events));
        let sent = eventually(|| fixture.sends().len() == sends + 1);
        let (probes, after_roots, after_ranges) = fixture.reads();
        let next = observed(&fixture.observe(&observer, false));
        let (after_probes, _, _) = fixture.reads();
        observations.push((
            case,
            closed,
            reports,
            fixture.view_pending(),
            sent,
            after_roots - roots,
            after_ranges - ranges,
            next,
            after_probes - probes,
        ));
        expected.push((
            case,
            observed(&Some(Ok(Observed::Closed(None)))),
            (0, 1),
            Some(true),
            true,
            0,
            0,
            observed(&None),
            0,
        ));
    }
    assert_eq!(
        observations, expected,
        "(case, boundary, (mount.view events, op.failed view events), view pending, revoked, \
         root reads, range reads, next boundary, its probes)"
    );
    assert_eq!(observations.len(), 2);
}

/// The mount's own view boundary looks for heads once its binding has
/// armed it: bound, a boundary probes and installs the remote head;
/// attached but never bound, a boundary sends no probe and serves the
/// view it has.
#[test]
fn a_bound_mount_adopts_at_its_view_boundary_and_an_unbound_one_never_probes() {
    use granary_fuse::{BoundaryKind, BoundaryOutcome, MountBackend as _};
    let bound = BoundMount::new();
    let (unbound, _binding) = BoundMount::unbound(multi_thread());
    let mut observations = Vec::new();
    for (case, fixture) in [("bound", &bound), ("unbound", &unbound)] {
        disjoint_head(&fixture.tree, &fixture.runtime);
        let boundary = fixture
            .with_mount(|mount| mount.view_boundary())
            .flatten()
            .expect("premise: an attached engine gives the mount a boundary");
        let (probes, _, _) = fixture.reads();
        let outcome = boundary.wait(BoundaryKind::Open, &|| false);
        let (after, _, _) = fixture.reads();
        observations.push((case, outcome, after - probes, fixture.pin_seq()));
    }
    let head = bound.tree.seq + 1;
    assert_eq!(
        observations,
        vec![
            ("bound", BoundaryOutcome::Installed, 1, Some(head)),
            ("unbound", BoundaryOutcome::Served, 0, Some(head - 1)),
        ],
        "(case, boundary outcome, probes, pin seq)"
    );
}

/// Each bound landing clears an unreachable episode before either the gated
/// install or an unattended install begins. Case count 2.
#[test]
fn a_bound_hooks_refresh_clears_the_unreachable_state() {
    use granary_fuse::{BoundaryKind, BoundaryOutcome, MountBackend as _};
    let mut observed = Vec::new();
    let mut expected = Vec::new();
    for unattended in [false, true] {
        let fixture = if unattended {
            let (fixture, binding) = BoundMount::unbound(multi_thread());
            binding.bind_unattended_for_test().unwrap();
            fixture.engine.install_locally();
            fixture
        } else {
            BoundMount::new()
        };
        fixture.state.lock().unwrap().probe_fault = Some(RootStoreError::Backend("down".into()));
        let boundary = fixture
            .with_mount(|mount| mount.view_boundary())
            .flatten()
            .expect("premise: a bound engine gives the mount a boundary");
        let entered = boundary.wait(BoundaryKind::Open, &|| false);
        let stale = boundary
            .label()
            .and_then(Result::ok)
            .is_some_and(|label| label.starts_with(b"stale:"));
        assert_eq!(
            (entered, stale),
            (BoundaryOutcome::Served, true),
            "premise: the boundary entered the unreachable state"
        );
        let facts = fixture.metrics.mount_facts().unwrap();
        assert!(facts.unreachable_since().is_some());
        assert_eq!(facts.served_version(), Some(fixture.tree.seq));

        let (send, receive) = std::sync::mpsc::channel();
        let at_install = boundary.clone();
        *fixture.gate.before_attempt.lock().unwrap() = Some(Box::new(move || {
            let fresh = at_install
                .label()
                .and_then(Result::ok)
                .is_some_and(|label| label.starts_with(b"fresh:"));
            let _ = send.send(fresh);
        }));
        fixture.write_path(b"f.txt", b"landing", false);
        let lane = fixture.construct(61);
        let seq = fixture.tree.seq + 1;
        let events = Events::default();
        let landed = tracing::subscriber::with_default(events.subscriber(), || {
            fixture.drive(&lane, 62).unwrap()
        });
        let install_state = if unattended {
            None
        } else {
            receive.recv_timeout(BOUND).ok()
        };
        assert_eq!(facts.unreachable_since(), None);
        // Both installs bind the rebuilt pin. Only the gated install runs
        // the adapter callback checked below.
        assert_eq!(facts.served_version(), Some(seq));
        let rendered = fixture
            .metrics
            .snapshot()
            .unwrap()
            .render_prometheus()
            .unwrap();
        let gauge = rendered
            .lines()
            .find_map(|line| line.strip_prefix("granary_client_mount_view_stale "))
            .and_then(|value| value.parse::<u64>().ok());
        let fresh_events: Vec<_> = view_event_fields(&events)
            .into_iter()
            .filter(|(_, cause, outcome, _)| cause == "landed" && outcome == "fresh")
            .collect();
        observed.push((
            unattended,
            matches!(landed.outcome, crate::PublicationOutcome::Landed(_)),
            boundary
                .label()
                .and_then(Result::ok)
                .is_some_and(|label| label.starts_with(b"fresh:")),
            fresh_events,
            gauge,
            install_state,
        ));
        expected.push((
            unattended,
            true,
            true,
            vec![(
                "INFO".to_owned(),
                "landed".to_owned(),
                "fresh".to_owned(),
                seq.to_string(),
            )],
            Some(0),
            (!unattended).then_some(true),
        ));
    }
    assert_eq!(
        observed, expected,
        "(unattended, landed, fresh label, mount.view fresh events, gauge, fresh at install)"
    );
    assert_eq!(observed.len(), 2);
}

/// `gran status` shows the version that the mount serves, so a head of another
/// writer changes it when it is installed, and not when it is published.
#[test]
fn the_served_version_follows_an_adopted_head() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    let facts = fixture.metrics.mount_facts().unwrap();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    assert_eq!(facts.served_version(), Some(fixture.tree.seq));
    let adopted = fixture.observe(&observer, false);
    assert_eq!(
        observed(&adopted),
        observed(&Some(Ok(Observed::Installed(head))))
    );
    assert_eq!(facts.served_version(), Some(head));
}

/// The mount's observer applies the configured workspace and warns on installation.
#[test]
fn metadata_warning_follows_the_mount_owned_observer() {
    use granary_fuse::{BoundaryKind, BoundaryOutcome, MountBackend as _};

    let identity = "mount::tests::writable::commit_lane::view_install::binding::observer::metadata_warning_follows_the_mount_owned_observer";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }
    let reports = crate::local_report::local_capture();
    for (workspace, expected) in [
        (65_536, BoundaryOutcome::Served),
        (1_048_576, BoundaryOutcome::Installed),
    ] {
        let fixture = reporting_mount(workspace, crate::ViewMode::Default, Some(192 * 1_048_576));
        let boundary = fixture
            .with_mount(|mount| mount.view_boundary())
            .flatten()
            .unwrap();
        publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |path| {
            nest_directories(path, 8);
        });
        let head = fixture.tree.seq + 1;
        let baseline = reports.len();
        let _runtime = fixture.runtime.enter();
        assert_eq!(boundary.wait(BoundaryKind::Open, &|| false), expected);
        let installed = expected == BoundaryOutcome::Installed;
        assert_eq!(
            fixture.pin_seq(),
            Some(if installed { head } else { head - 1 })
        );
        assert_eq!(
            boundary.wait(BoundaryKind::Open, &|| false),
            BoundaryOutcome::Served
        );
        if installed {
            fixture.write_path(b"f.txt", b"second serving view", false);
            let lane = fixture.construct(63);
            assert!(matches!(
                fixture.drive(&lane, 64).unwrap().outcome,
                crate::PublicationOutcome::Landed(_)
            ));
            assert_eq!(fixture.pin_seq(), Some(head + 1));
        }
        let warnings = metadata_warnings(reports, baseline);
        assert_eq!(warnings.len(), usize::from(installed), "{warnings:?}");
        if installed {
            assert!(warnings[0].contains(&format!("version {head} uses about")));
        }
    }
}

/// The mount lands and serves the same version a constrained reader refuses.
#[test]
fn metadata_warning_follows_an_own_commit() {
    let identity = "mount::tests::writable::commit_lane::view_install::binding::observer::metadata_warning_follows_an_own_commit";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let subscriber = crate::subscriber(
        crate::LogFormat::Json,
        tracing_subscriber::EnvFilter::new("off"),
        Events::default(),
    );
    let _telemetry = tracing::subscriber::set_default(subscriber);
    let (fixture, binding) = BoundMount::unbound(multi_thread());
    let start = fixture
        .with_mount(|mount| mount.reserve_start_report())
        .unwrap();
    binding.bind(fixture.view_handle(), |mount| mount).unwrap();
    start();
    fixture
        .with_mount(|mount| mount.set_metadata_offset_for_test(256 * 1_048_576))
        .unwrap();
    fixture.write_path(b"f.txt", b"metadata warning", false);
    let baseline = reports.len();
    assert!(matches!(
        fixture.drive(&fixture.construct(61), 62).unwrap().outcome,
        crate::PublicationOutcome::Landed(_)
    ));
    let head = fixture.tree.seq + 1;
    let root = read_published(&fixture.tree, &fixture.tree.volume, head);
    assert_eq!(
        fixture.with_mount(|mount| mount.pinned_base_for_test()),
        Some((root.id(), head))
    );
    assert!(
        fixture
            .read(b"f.txt")
            .unwrap()
            .unwrap()
            .starts_with(b"metadata warning")
    );
    let reader = |charge| {
        fixture
            .runtime
            .block_on(crate::resolve::preamble_with_charge(
                &fixture.tree.remote,
                &root,
                charge,
            ))
    };
    assert!(reader(0).is_ok());
    // The index fetch fits. The charged index then leaves too little room
    // for the reader's next fetch reservation.
    assert!(matches!(
        reader(240 * 1_048_576 - 1),
        Err(crate::ResolveError::MetadataBudgetExceeded { .. })
    ));
    assert_eq!(
        metadata_warnings(reports, baseline),
        [format!(
            "gran mount: warning: volume \"{}\": version {head} uses about 258 MiB of metadata (257 MiB for the list of stored chunks and 1 MiB for folder and file maps). Readers have a 256 MiB metadata budget. This running mount can keep serving and publishing above that budget. Plan a new volume or several smaller ones.\n",
            fixture.tree.volume.as_str(),
        )]
    );
    fixture.write_path(b"f.txt", b"another own commit", false);
    assert!(matches!(
        fixture.drive(&fixture.construct(63), 64).unwrap().outcome,
        crate::PublicationOutcome::Landed(_)
    ));
    assert_eq!(fixture.pin_seq(), Some(head + 1));
    assert_eq!(metadata_warnings(reports, baseline).len(), 1);
}

/// Returns the metadata warnings delivered after the capture's baseline.
fn metadata_warnings(capture: &crate::local_report::Capture, baseline: usize) -> Vec<String> {
    capture
        .since(baseline)
        .into_iter()
        .filter(|line| line.contains("uses about"))
        .collect()
}

/// Reads the initial version's estimate using the reader's settled charge.
fn initial_metadata_charge(fixture: &BoundMount) -> u64 {
    let root = read_published(&fixture.tree, &fixture.tree.volume, fixture.tree.seq);
    let (pre, charged) = fixture
        .runtime
        .block_on(crate::resolve::preamble_with_charge(
            &fixture.tree.remote,
            &root,
            0,
        ))
        .unwrap();
    assert!(!pre.bins.is_empty() && !pre.entries.is_empty() && !pre.nodes.is_empty());
    let commit_bytes = fixture
        .runtime
        .block_on(
            fixture
                .tree
                .remote
                .get_meta(fixture.tree.volume.as_str(), &pre.doc.sheaf_head),
        )
        .unwrap()
        .len() as u64;
    // Each extra shard adds a 33-byte index slot and a 14-byte shard header.
    charged - commit_bytes + (4_096 - pre.shard_ids.len() as u64) * 47
}

/// Start counts the real initial view at the exact, unrounded threshold.
#[test]
fn metadata_warning_start_is_delivered_after_attachment() {
    let reports = Arc::new(crate::local_report::Capture::default());
    let _capture = reports.enter();
    for shortfall in [1, 0] {
        let (fixture, binding) = BoundMount::unbound(multi_thread());
        let offset = 192 * 1_048_576 - initial_metadata_charge(&fixture) - shortfall;
        let baseline = reports.len();
        let start = fixture
            .with_mount(|mount| {
                mount.set_metadata_offset_for_test(offset);
                mount.reserve_start_report()
            })
            .unwrap();
        let second = fixture
            .with_mount(|mount| mount.reserve_start_report())
            .unwrap();
        assert!(metadata_warnings(&reports, baseline).is_empty());
        binding.bind(fixture.view_handle(), |mount| mount).unwrap();
        start();
        assert_eq!(
            metadata_warnings(&reports, baseline).len(),
            usize::from(shortfall == 0),
            "initial view with a {shortfall}-byte shortfall"
        );
        if shortfall == 0 {
            second();
            fixture
                .with_mount(|mount| mount.reserve_start_report())
                .unwrap()();
            let warnings = metadata_warnings(&reports, baseline);
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains(&format!("version {} uses about", fixture.tree.seq)));
        }
    }
}

/// A qualifying own commit before spawn returns is delivered only on success.
#[test]
fn metadata_warning_from_an_install_waits_for_attachment() {
    let identity = "mount::tests::writable::commit_lane::view_install::binding::observer::metadata_warning_from_an_install_waits_for_attachment";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }
    let reports = crate::local_report::local_capture();
    for (succeeds, initial_qualifies) in [(false, false), (true, false), (true, true)] {
        let (fixture, binding) = BoundMount::unbound(multi_thread());
        let shortfall = u64::from(!initial_qualifies);
        let offset = 192 * 1_048_576 - initial_metadata_charge(&fixture) - shortfall;
        let baseline = reports.len();
        let start = fixture
            .with_mount(|mount| {
                mount.set_metadata_offset_for_test(offset);
                mount.reserve_start_report()
            })
            .unwrap();

        // The adapter and binding are real. This models the spawn result after
        // giving the bound engine time to complete one install.
        let spawn = || {
            binding.bind(fixture.view_handle(), |mount| mount).unwrap();
            fixture.write_path(b"f.txt", b"new contents add a stored chunk", false);
            assert!(matches!(
                fixture.drive(&fixture.construct(61), 62).unwrap().outcome,
                crate::PublicationOutcome::Landed(_)
            ));
            assert_eq!(fixture.pin_seq(), Some(fixture.tree.seq + 1));
            succeeds
                .then_some(())
                .ok_or_else(|| std::io::Error::other("spawn failed"))
        };
        let spawned = spawn();
        assert!(
            metadata_warnings(reports, baseline).is_empty(),
            "before the attachment callback"
        );
        if spawned.is_ok() {
            start();
        }
        let warnings = metadata_warnings(reports, baseline);
        assert_eq!(warnings.len(), usize::from(succeeds), "{warnings:?}");
        if succeeds {
            let reported_seq = fixture.tree.seq + shortfall;
            assert!(warnings[0].contains(&format!("version {reported_seq} uses about")));
            fixture
                .with_mount(|mount| mount.reserve_start_report())
                .unwrap()();
            assert_eq!(metadata_warnings(reports, baseline).len(), 1);
        }
    }
}

/// Closing and reopening the same store allows the new run to warn once.
#[test]
fn metadata_warning_is_fresh_after_reopening_the_same_store() {
    use granary_fuse::MountBackend as _;

    let reports = Arc::new(crate::local_report::Capture::default());
    let _capture = reports.enter();
    let paths = Paths::new();
    let tree = mounted_operation_tree();
    let cfg = input(&tree, &paths);
    let (first, state, _) = attempt(&cfg, &tree, "valid", &Events::default());
    let baseline = reports.len();
    let mut first = first.unwrap().attach();
    first.backend.set_metadata_offset_for_test(192 * 1_048_576);
    first.backend.reserve_start_report()();
    assert_eq!(metadata_warnings(&reports, baseline).len(), 1);
    first.backend.shutdown().unwrap();
    drop(first);

    let mut second = restart(&cfg, &tree, &state).unwrap().attach();
    second.backend.set_metadata_offset_for_test(192 * 1_048_576);
    second.backend.reserve_start_report()();
    assert_eq!(metadata_warnings(&reports, baseline).len(), 2);
    second.backend.shutdown().unwrap();
}

/// A sink that discards warnings and observes the lock state at submission.
struct DropFirstWarning {
    attempts: AtomicUsize,
    unlocked: AtomicBool,
    engine: Arc<CommitEngine>,
    view: ViewHandle<Mount>,
}

impl crate::LocalRecordWriter for DropFirstWarning {
    fn write_local(&self, record: &crate::LocalRecord) {
        if std::str::from_utf8(record.as_bytes())
            .unwrap()
            .contains("uses about")
        {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            self.unlocked.store(
                self.engine.admission_free_for_test() && self.view.try_observe(|_| ()).is_ok(),
                Ordering::Relaxed,
            );
        }
    }
}

/// A dropped Local record spends the one attempt, submitted outside both locks.
#[test]
fn metadata_warning_is_never_retried_after_sink_loss() {
    let identity = "mount::tests::writable::commit_lane::view_install::binding::observer::metadata_warning_is_never_retried_after_sink_loss";
    if !crate::test_child::in_test_child(identity, |_| {}) {
        return;
    }
    let (fixture, binding) = BoundMount::unbound(multi_thread());
    let sink = Arc::new(DropFirstWarning {
        attempts: AtomicUsize::new(0),
        unlocked: AtomicBool::new(false),
        engine: fixture.engine.clone(),
        view: fixture.view_handle(),
    });
    crate::install_local_reports(sink.clone()).unwrap();
    let start = fixture
        .with_mount(|mount| {
            let start = mount.reserve_start_report();
            mount.set_metadata_offset_for_test(192 * 1_048_576);
            start
        })
        .unwrap();
    binding.bind(fixture.view_handle(), |mount| mount).unwrap();
    start();
    for (index, contents) in [b"first commit".as_slice(), b"second commit"]
        .into_iter()
        .enumerate()
    {
        fixture.write_path(b"f.txt", contents, false);
        let entropy = 61 + u8::try_from(index).unwrap() * 2;
        assert!(matches!(
            fixture
                .drive(&fixture.construct(entropy), entropy + 1)
                .unwrap()
                .outcome,
            crate::PublicationOutcome::Landed(_)
        ));
        assert_eq!(fixture.pin_seq(), Some(fixture.tree.seq + index as u64 + 1));
        assert_eq!(
            sink.attempts.load(Ordering::Relaxed),
            1,
            "warning submissions"
        );
    }
    assert!(
        sink.unlocked.load(Ordering::Relaxed),
        "a lock was held during submission"
    );
}

/// Each terminal path suppresses new reservations, including the silent mismatch.
#[test]
fn metadata_warning_stops_when_the_view_ends() {
    use granary_fuse::MountBackend as _;

    let reports = Arc::new(crate::local_report::Capture::default());
    let _capture = reports.enter();
    let mut warnings = Vec::new();
    for ending in [
        "close",
        "base mismatch",
        "shutdown",
        "abandon",
        "reserved before close",
    ] {
        let fixture = BoundMount::new();
        let baseline = reports.len();
        let report = fixture
            .with_mount(|mount| {
                mount.set_metadata_offset_for_test(192 * 1_048_576);
                let early =
                    (ending == "reserved before close").then(|| mount.reserve_start_report());
                match ending {
                    "close" | "reserved before close" => mount.close_view_for_test(),
                    "base mismatch" => {
                        mount.set_pinned_base_for_test(fixture.tree.seq + 1);
                        assert_eq!(
                            mount.observe_engine_view(),
                            Err(granary_fuse::MountError::Io)
                        );
                        assert!(mount.view_pending_for_test());
                    }
                    "shutdown" => {
                        let _ = mount.shutdown();
                    }
                    "abandon" => mount.abandon(),
                    _ => unreachable!(),
                }
                early.unwrap_or_else(|| mount.reserve_start_report())
            })
            .unwrap();
        report();
        warnings.push((ending, metadata_warnings(&reports, baseline).len()));
    }
    assert_eq!(
        warnings,
        [
            ("close", 0),
            ("base mismatch", 0),
            ("shutdown", 0),
            ("abandon", 0),
            ("reserved before close", 1),
        ]
    );
}

/// The startup estimate and the rebuild both charge each stored structure node once.
#[test]
fn metadata_warning_uses_the_readers_distinct_structure_charge() {
    let mut fixture = EngineMount::new();
    publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |path| {
        nest_directories(path, 8);
        // Force an interior node at the root alongside the shared directory leaves.
        for index in 0..granary_core::manifest::DIR_LEAF_MAX_ENTRIES {
            std::fs::create_dir(path.join(format!("empty-{index:03}"))).unwrap();
        }
    });
    let root = fixture.published(fixture.tree.seq + 1);
    let (pre, charged) = fixture
        .runtime
        .block_on(crate::resolve::preamble_with_charge(
            &fixture.tree.remote,
            &root,
            0,
        ))
        .unwrap();
    assert!(pre.tree.dirs >= 510 && pre.nodes.len() < 20);
    let encoded = |id| {
        fixture
            .runtime
            .block_on(
                fixture
                    .tree
                    .remote
                    .get_meta(fixture.tree.volume.as_str(), id),
            )
            .unwrap()
            .len() as u64
    };
    let binmap = encoded(&pre.doc.binmap_index)
        + encoded(&pre.bin_table)
        + pre.shard_ids.iter().map(encoded).sum::<u64>()
        + pre.entries.len() as u64 * 128;
    let reader_structure = charged - binmap - encoded(&pre.doc.sheaf_head);
    assert!(reader_structure >= pre.nodes.len() as u64 * 512);
    let estimate = crate::resolve::MetadataSize::new(pre.bins.len(), pre.entries.len(), &pre.nodes);
    assert_eq!(estimate.structure_bytes, reader_structure);
    assert_eq!(
        estimate.binmap_bytes - binmap,
        (4_096 - pre.shard_ids.len() as u64) * 47
    );
    assert!(estimate.binmap_bytes - binmap <= 192_465);

    let previous = fixture.start_pin();
    let content = fixture.view_content();
    let (_, rebuilt) = fixture
        .runtime
        .block_on(crate::writable_start::rebuild_view(
            previous, &root, &content,
        ))
        .unwrap();
    assert_eq!(
        rebuilt.structure_bytes, reader_structure,
        "rebuilt structure"
    );
    assert_eq!(rebuilt.binmap_bytes, estimate.binmap_bytes);
}

/// A boundary while a write-capable descriptor is held defers, and once it
/// has deferred, later boundaries with the descriptor still held still
/// probe the head so an outage is seen, while reading no root or range.
#[test]
fn a_held_writer_probes_but_reads_nothing() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    let (probes, roots, ranges) = fixture.reads();
    let answers: Vec<_> = (0..3)
        .map(|_| observed(&fixture.observe(&observer, true)))
        .collect();
    let (after, after_roots, after_ranges) = fixture.reads();
    assert_eq!(
        (
            answers,
            after - probes,
            after_roots - roots,
            after_ranges - ranges
        ),
        (
            vec![
                observed(&Some(Ok(Observed::Deferred(head)))),
                observed(&Some(Ok(Observed::StillDeferred))),
                observed(&Some(Ok(Observed::StillDeferred)))
            ],
            3,
            0,
            0,
        ),
        "(each boundary's answer with the descriptor held, probes, root reads, range reads)"
    );
}

/// A deferral episode ends when an observation installs or refuses a head,
/// closes the view or finds no head left to adopt: a held writer defers
/// over a corrupt head, the head is then refused, and a later deferral over
/// a valid head is reported again.
#[test]
fn a_refusal_between_deferrals_reports_the_second_episode() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    let (base_id, doc) = root_doc(&fixture.tree, &fixture.runtime, fixture.tree.seq);
    let corrupt = publish_without(
        &fixture.tree,
        &fixture.runtime,
        fixture.tree.seq,
        doc.manifest_root,
    );
    let events = Events::default();
    let answers = tracing::subscriber::with_default(events.subscriber(), || {
        let deferred = observed(&fixture.observe(&observer, true));
        let refused = observed(&fixture.observe(&observer, false));
        let mut valid = doc.clone();
        valid.seq = corrupt + 1;
        valid.parent = Some(base_id);
        let valid = sign_and_put(&fixture.tree, &fixture.runtime, valid);
        let again = observed(&fixture.observe(&observer, true));
        (deferred, refused, (again, valid))
    });
    let valid = corrupt + 1;
    assert_eq!(
        (answers, view_outcomes(&events)),
        (
            (
                observed(&Some(Ok(Observed::Deferred(corrupt)))),
                observed(&Some(Ok(Observed::HeadRefused(corrupt)))),
                (observed(&Some(Ok(Observed::Deferred(valid)))), valid),
            ),
            vec![
                "deferred".to_owned(),
                "refused".to_owned(),
                "deferred".to_owned()
            ],
        ),
        "((deferral, refusal, (second deferral, its head)), every adopted event)"
    );
}

/// With a writer held, the observer checks the pin before probing `max_seq`.
/// A poisoned store fails that check, so the view closes and is revoked
/// without a probe, with one `op.failed{kind=view}`.
#[test]
fn a_store_that_dies_under_a_held_writer_closes_at_the_next_boundary() {
    let fixture = BoundMount::new();
    let observer = fixture.observer();
    disjoint_head(&fixture.tree, &fixture.runtime);
    let head = fixture.tree.seq + 1;
    let deferred = observed(&fixture.observe(&observer, true));
    fixture.poison();
    let sends = fixture.sends().len();
    let (probes, _, _) = fixture.reads();
    let events = Events::default();
    let closed = tracing::subscriber::with_default(events.subscriber(), || {
        observed(&fixture.observe(&observer, true))
    });
    let sent = eventually(|| fixture.sends().len() == sends + 1);
    let (after, _, _) = fixture.reads();
    assert_eq!(
        (
            deferred,
            closed,
            fixture.view_pending(),
            sent,
            view_failures(&events),
            after - probes
        ),
        (
            observed(&Some(Ok(Observed::Deferred(head)))),
            observed(&Some(Ok(Observed::Closed(None)))),
            Some(true),
            true,
            1,
            0
        ),
        "(first boundary, next boundary with the writer still held, view pending, revoked, \
         op.failed view events, probes the next boundary sent)"
    );
}

/// Starts a view with its configured workspace and binds the mount-owned observer.
/// An optional metadata offset applies to later installs after the start reservation.
fn reporting_mount(
    workspace: u64,
    view: crate::ViewMode,
    metadata_offset: Option<u64>,
) -> BoundMount {
    let paths = Paths::new();
    let tree = mounted_operation_tree();
    let cfg = WritableStart {
        construction_workspace_bytes: workspace,
        view,
        ..input(&tree, &paths)
    };
    let (ready, state, _) = attempt(&cfg, &tree, "valid", &Events::default());
    let EngineMount {
        ready,
        engine,
        runtime,
        faults,
        state,
        metrics,
        tree,
        paths,
    } = EngineMount::attached(ready.unwrap(), state, multi_thread(), tree, paths);
    let (fixture, binding) =
        BoundMount::from_engine_mount(ready, engine, runtime, faults, state, metrics, tree, paths);
    let start = fixture
        .with_mount(|mount| {
            let start = mount.reserve_start_report();
            if let Some(offset) = metadata_offset {
                mount.set_metadata_offset_for_test(offset);
            }
            start
        })
        .unwrap();
    binding.bind(fixture.view_handle(), |mount| mount).unwrap();
    start();
    fixture
}

impl BoundMount {
    /// Overrides the listed head and pauses its next numbered root read before it answers.
    fn pause_view_load(&self, head: u64) -> Arc<RangeReadPause> {
        let pause = RangeReadPause::armed();
        let mut state = self.state.lock().unwrap();
        state.next_root_pause = Some((head, pause.clone()));
        state.listed_head_override = Some(head);
        pause
    }

    /// Waits for the mount's own boundary with no adapter slot held.
    fn wait_for_view(&self) -> granary_fuse::BoundaryOutcome {
        use granary_fuse::MountBackend as _;

        let boundary = self
            .with_mount(|mount| mount.view_boundary())
            .flatten()
            .unwrap();
        boundary.wait(granary_fuse::BoundaryKind::Open, &|| false)
    }

    /// Runs one observation of the bound mount through its answer and report.
    fn observe_mounted_view(&self) -> crate::sync::Observation {
        let observation = (self.start_observation)().expect("premise: the bound observer starts");
        self.runtime.block_on(observation)
    }
}

/// Releases the numbered read even if its test panics.
struct ReleaseReadOnDrop<'a>(&'a RangeReadPause);

impl Drop for ReleaseReadOnDrop<'_> {
    /// Unblocks the read before the thread scope joins on unwind.
    fn drop(&mut self) {
        self.0.release();
    }
}

/// A failed load during the mount's own switch reports the pin already serving.
#[test]
fn live_view_reports_use_the_pin_before_own_switch_returns() {
    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_use_the_pin_before_own_switch_returns",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = reporting_mount(1_048_576, crate::ViewMode::Default, None);
    let served = fixture.tree.seq + 1;
    let head = served + 1;
    let pause = fixture.pause_view_load(head);
    let baseline = reports.len();
    let facts = fixture.metrics.mount_facts().unwrap();
    let lines = std::thread::scope(|scope| {
        let release = ReleaseReadOnDrop(&pause);
        let observation = scope.spawn(|| fixture.observe_mounted_view());
        assert!(
            pause.wait_entered(),
            "the observation reached the root read"
        );
        fixture.state.lock().unwrap().listed_head_override = None;
        fixture.write_path(b"f.txt", b"own version", false);
        let lane = fixture.construct(63);
        fixture.faults.arm(
            "fuse.view.install",
            "after_switch",
            1,
            crate::FaultAction::Block,
        );
        let mount = &fixture;
        let landing = scope.spawn(move || mount.drive(&lane, 64));
        let _resume = ResumeOnDrop(&fixture.faults);
        assert!(
            fixture
                .faults
                .wait_sync_fired("fuse.view.install", "after_switch", BOUND),
            "the landing reached after_switch"
        );
        assert_eq!(facts.served_version(), Some(served));
        let (_, root_reads, _) = fixture.reads();
        drop(release);
        let answer = observation.join().unwrap();
        assert_eq!(fixture.reads().1, root_reads + 1, "the root read resumed");
        assert!(
            matches!(
                answer,
                Ok(Err(crate::CoordinationError::Refused(
                    "ViewRootUnpublished"
                )))
            ),
            "{answer:?}"
        );
        let lines = reports.since(baseline);
        fixture.faults.resume();
        assert!(landed(&landing.join().unwrap()));
        lines
    });
    assert_eq!(
        lines,
        [format!(
            "gran mount: warning: volume \"{}\": could not load version {head} while serving version {served} because its version record was missing. The mount can try again at a later check.\n",
            fixture.tree.volume.as_str(),
        )]
    );
}

/// Refusals preserve the old view, emit their existing events, and allow a later head.
#[test]
fn live_view_reports_metadata_refusal_once_in_strict_mode() {
    use granary_fuse::BoundaryOutcome::{Installed, Served};

    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_metadata_refusal_once_in_strict_mode",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = reporting_mount(1_048_576, crate::ViewMode::Strict, None);
    let initial = fixture.tree.seq;
    let (base_id, doc) = root_doc(&fixture.tree, &fixture.runtime, initial);
    let refused = publish_without(&fixture.tree, &fixture.runtime, initial, doc.manifest_root);
    let mut valid = doc.clone();
    valid.seq = refused + 1;
    valid.parent = Some(base_id);
    let baseline = reports.len();
    let events = Events::default();
    let installed = tracing::subscriber::with_default(events.subscriber(), || {
        assert_eq!(fixture.wait_for_view(), Served);
        assert_eq!(fixture.wait_for_view(), Served);
        assert_eq!(fixture.pin_seq(), Some(initial));
        let installed = sign_and_put(&fixture.tree, &fixture.runtime, valid);
        assert_eq!(fixture.wait_for_view(), Installed);
        assert_eq!(fixture.wait_for_view(), Served);
        fixture.state.lock().unwrap().listed_head_override = Some(initial);
        assert_eq!(fixture.wait_for_view(), Served);
        installed
    });
    assert_eq!(fixture.pin_seq(), Some(installed));
    assert_eq!(
        view_event_fields(&events),
        [
            (
                "WARN".into(),
                "adopted".into(),
                "refused".into(),
                refused.to_string()
            ),
            (
                "INFO".into(),
                "adopted".into(),
                "installed".into(),
                installed.to_string()
            ),
        ]
    );
    assert_eq!(
        reports.since(baseline),
        [format!(
            "gran mount: warning: volume \"{}\": version {refused} is not taken over because its metadata is missing, damaged or invalid. This mount stays on version {initial}. It does not try version {refused} again, but takes a newer one if it can. Restore missing or damaged objects from a backup. Restoring objects alone does not make this mount take over version {refused}. If the published metadata itself is wrong, have its publisher publish a corrected newer version.\n",
            fixture.tree.volume.as_str()
        )]
    );
}

/// The first failed load is reported once per pin, across different candidate versions.
#[test]
fn live_view_reports_failed_load_again_after_foreign_and_own_switches() {
    use granary_fuse::BoundaryOutcome::{Installed, Served};

    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_failed_load_again_after_foreign_and_own_switches",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = reporting_mount(
        crate::SyncOptions::default().workspace_bytes,
        crate::ViewMode::Default,
        None,
    );
    let first = fixture.tree.seq;
    let baseline = reports.len();
    let fail = |seq| {
        fixture.state.lock().unwrap().listed_head_override = Some(seq);
        assert_eq!(fixture.wait_for_view(), Served);
        fixture.state.lock().unwrap().listed_head_override = None;
    };
    fail(first + 1);
    fail(first + 1);
    fail(first + 2);
    disjoint_head(&fixture.tree, &fixture.runtime);
    assert_eq!(fixture.wait_for_view(), Installed);
    fail(first + 2);
    fixture.write_path(b"f.txt", b"own version", false);
    let lane = fixture.construct(63);
    assert!(landed(&fixture.drive(&lane, 64)));
    assert_eq!(fixture.pin_seq(), Some(first + 2));
    assert_eq!(fixture.wait_for_view(), Served);
    fail(first + 3);
    assert_eq!(
        reports.since(baseline),
        [first, first + 1, first + 2].map(|served| format!(
            "gran mount: warning: volume \"{}\": could not load version {} while serving version {served} because its version record was missing. The mount can try again at a later check.\n",
            fixture.tree.volume.as_str(),
            served + 1,
        ))
    );
}

/// A non-integral library workspace displays the next whole MiB.
#[test]
fn live_view_reports_rounded_workspace_refusal() {
    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_rounded_workspace_refusal",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = reporting_mount(65_536, crate::ViewMode::Default, None);
    publish_head(&fixture.tree, &fixture.runtime, FILE_CONTENT, |path| {
        nest_directories(path, 8);
    });
    let served = fixture.tree.seq;
    let head = served + 1;
    let baseline = reports.len();
    assert_eq!(
        fixture.wait_for_view(),
        granary_fuse::BoundaryOutcome::Served
    );
    assert_eq!(
        fixture.wait_for_view(),
        granary_fuse::BoundaryOutcome::Served
    );
    assert_eq!(fixture.pin_seq(), Some(served));
    assert_eq!(
        reports.since(baseline),
        [format!(
            "gran mount: warning: volume \"{}\": version {head} is not taken over because its files and folders need more memory than --construction-workspace-mib 1 allows. This mount stays on version {served}. It does not try version {head} again, but takes a newer one if it can. A larger value, up to 16384, may help after a restart, if the version can also be read at startup. At startup the same limit covers only one copy of the expanded files and folders. Opening and checking the metadata can need much more memory. If memory is uncertain, publish a version with fewer files and folders, or split the volume.\n",
            fixture.tree.volume.as_str()
        )]
    );
}

/// The above-range memo suppresses repeats until a different number displaces it.
#[test]
fn live_view_reports_above_range_refusal_again_after_displacement() {
    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_above_range_refusal_again_after_displacement",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = reporting_mount(1_048_576, crate::ViewMode::Default, None);
    let first = u64::MAX - 1;
    let second = u64::MAX;
    let served = fixture.tree.seq;
    let baseline = reports.len();
    for head in [first, first, second, second, first] {
        fixture.state.lock().unwrap().listed_head_override = Some(head);
        assert_eq!(
            fixture.wait_for_view(),
            granary_fuse::BoundaryOutcome::Served
        );
    }
    fixture.state.lock().unwrap().listed_head_override = None;
    disjoint_head(&fixture.tree, &fixture.runtime);
    assert_eq!(
        fixture.wait_for_view(),
        granary_fuse::BoundaryOutcome::Installed
    );
    assert_eq!(
        reports.since(baseline),
        [first, second, first].map(|head| format!(
            "gran mount: warning: volume \"{}\": version {head} is not taken over because its version number is outside the range a writable mount can use. This mount stays on version {served}. Check that the authority is reporting the current version.\n",
            fixture.tree.volume.as_str()
        ))
    );
}

/// The existing journal path warning stands alone and leaves the load latch free.
#[test]
fn live_view_reports_journal_path_limit_only_once() {
    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_journal_path_limit_only_once",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    let fixture = reporting_mount(
        crate::SyncOptions::default().workspace_bytes,
        crate::ViewMode::Default,
        None,
    );
    let [(folders, limit), _] = past_a_journal_limit();
    let head = publish_nested_head(&fixture.tree, &fixture.runtime, &folders);
    let baseline = reports.len();
    assert_eq!(
        fixture.wait_for_view(),
        granary_fuse::BoundaryOutcome::Served
    );
    let lines = reports.since(baseline);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&limit), "{lines:?}");
    let mut state = fixture.state.lock().unwrap();
    state.listed_head_override = Some(head + 1);
    drop(state);
    assert_eq!(
        fixture.wait_for_view(),
        granary_fuse::BoundaryOutcome::Served
    );
    let lines = reports.since(baseline);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[1].contains(&format!("could not load version {}", head + 1)),
        "{lines:?}"
    );
}

/// A numbered load completing after a terminal view transition reserves no warning.
#[test]
fn live_view_reports_stop_when_a_pending_observation_outlives_the_view() {
    use granary_fuse::MountBackend as _;

    if !crate::test_child::in_test_child(
        "mount::tests::writable::commit_lane::view_install::binding::observer::live_view_reports_stop_when_a_pending_observation_outlives_the_view",
        |_| {},
    ) {
        return;
    }
    let reports = crate::local_report::local_capture();
    for ending in ["serving", "close", "base mismatch", "abandon"] {
        let fixture = reporting_mount(1_048_576, crate::ViewMode::Default, None);
        let pause = fixture.pause_view_load(fixture.tree.seq + 3);
        let baseline = reports.len();
        std::thread::scope(|scope| {
            let release = ReleaseReadOnDrop(&pause);
            let observation = scope.spawn(|| fixture.observe_mounted_view());
            assert!(
                pause.wait_entered(),
                "the observation reached the root read"
            );
            let (_, root_reads, _) = fixture.reads();
            fixture
                .with_mount(|mount| match ending {
                    "serving" => {}
                    "close" => mount.close_view_for_test(),
                    "base mismatch" => {
                        mount.set_pinned_base_for_test(fixture.tree.seq + 1);
                        assert_eq!(
                            mount.observe_engine_view(),
                            Err(granary_fuse::MountError::Io)
                        );
                    }
                    "abandon" => mount.abandon(),
                    _ => unreachable!(),
                })
                .unwrap();
            assert_eq!(
                fixture.reads().1,
                root_reads,
                "{ending}: the root read is still paused"
            );
            drop(release);
            let answer = observation.join().unwrap();
            assert_eq!(
                fixture.reads().1,
                root_reads + 1,
                "{ending}: the root read resumed"
            );
            assert!(
                matches!(
                    answer,
                    Ok(Err(crate::CoordinationError::Refused(
                        "ViewRootUnpublished"
                    )))
                ),
                "{ending}: {answer:?}"
            );
        });
        let warnings = reports.since(baseline);
        assert_eq!(
            warnings
                .iter()
                .filter(|line| line.contains("could not load version"))
                .count(),
            usize::from(ending == "serving"),
            "{ending}: {warnings:?}"
        );
        if ending == "serving" {
            assert!(warnings[0].contains("because its version record was missing"));
        }
    }
}
