// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn construction_workspace_defaults_to_one_gib() {
    assert_eq!(SyncOptions::default().workspace_bytes, 1_073_741_824);
}

#[test]
fn workspace_marker_does_not_mask_later_corrupt_metadata() {
    let source = ObjectSink(Vec::new());
    let budget = Budget::new(&source, 0, None);
    assert_eq!(
        budget.charge(1).unwrap_err().to_string(),
        "intent refused: SyncWorkspaceExhausted"
    );
    let id = GrainId::of(b"corrupt metadata");
    let errors = [
        preparation_error(
            crate::PublishError::CorruptMeta { id },
            budget.workspace_refused.load(Ordering::Acquire),
        ),
        budget.payload_error(CoordinationError::Recovery(
            crate::RecoveryError::Preparation(crate::PublishError::CorruptMeta { id }),
        )),
    ];
    for error in errors {
        assert_eq!(
            (
                failure_class(&error),
                matches!(error, CoordinationError::Recovery(crate::RecoveryError::Preparation(crate::PublishError::CorruptMeta { id: found })) if found == id)
            ),
            (crate::FailureClass::Corrupt, true),
            "{error:?}"
        );
    }
    let corrupt = preparation_error(
        crate::PublishError::Source(GrainSourceError::Corrupt(id)),
        true,
    );
    assert_eq!(
        failure_class(&corrupt),
        crate::FailureClass::Corrupt,
        "{corrupt:?}"
    );
    let source_error = budget.get(&GrainId::of(&[])).unwrap_err();
    let error = preparation_error(crate::PublishError::Source(source_error), true);
    assert_eq!(
        (error.to_string(), failure_class(&error)),
        (
            "intent refused: SyncWorkspaceExhausted".into(),
            crate::FailureClass::Refused
        )
    );
    let accounting = Budget::<ObjectSink>::refuse(refused("SyncGraphPoisoned"));
    let error = preparation_error(crate::PublishError::Remote(accounting), true);
    assert_eq!(
        failure_class(&error),
        crate::FailureClass::Unavailable,
        "{error:?}"
    );
    for error in [
        refused("SyncGraphPoisoned"),
        CoordinationError::Recovery(crate::RecoveryError::Preparation(
            crate::PublishError::CorruptMeta { id },
        )),
    ] {
        let error = preparation_error(budget.publication_error(error), true);
        assert_eq!(
            (
                failure_class(&error),
                matches!(
                    error,
                    CoordinationError::Recovery(crate::RecoveryError::Preparation(
                        crate::PublishError::BadPlan
                    ))
                )
            ),
            (crate::FailureClass::Internal, true),
            "{error:?}"
        );
    }
}

/// Both a direct overlay refusal and a recovery journal refusal have class `Refused`.
#[test]
fn a_tree_past_a_journal_path_limit_is_refused_in_a_mount_and_in_recovery() {
    let limit = OverlayError::PathLimit(crate::JournalPathLimit::ParentFolders(129));
    let recovery = crate::PublicationStoreError {
        path: "journal".into(),
        kind: crate::PublicationStoreErrorKind::PathLimit,
        reason: limit.to_string(),
    };
    for error in [
        CoordinationError::Overlay(limit),
        CoordinationError::Recovery(crate::RecoveryError::Journal(recovery)),
    ] {
        assert_eq!(failure_class(&error), crate::FailureClass::Refused);
    }
}

#[test]
fn workspace_lease_releases_once_and_refuses_ledger_overflow() {
    let ledger = Arc::new(AtomicU64::new(0));
    let lease = Arc::new(WorkspaceLease::new(&ledger, 1024).unwrap());
    let shared = lease.clone();
    drop(lease);
    assert_eq!(ledger.load(Ordering::Acquire), 1024);
    drop(shared);
    assert_eq!(ledger.load(Ordering::Acquire), 0);
    ledger.store(u64::MAX, Ordering::Release);
    let refusal = WorkspaceLease::new(&ledger, 1).err().map(|e| e.to_string());
    assert_eq!(
        (refusal.as_deref(), ledger.load(Ordering::Acquire)),
        (Some("intent refused: SyncGraphOverflow"), u64::MAX)
    );
}

#[tokio::test]
async fn malformed_bin_does_not_set_the_workspace_marker() {
    let (reply, _receiver, metrics) = reply();
    let sink = ObjectSink(vec![]);
    let budget = Budget::new(&sink, 1_073_741_824, None);
    let remote = ObjectRemote {
        remote: &sink,
        budget: &budget,
        reply: &reply,
        deadline: TokioSyncRuntime.now() + Duration::from_secs(1),
        runtime: &TokioSyncRuntime,
        faults: &crate::FaultControl::default(),
        capture: 1,
        metrics: &metrics,
        binmap_get_bytes: &AtomicU64::new(0),
        refused_get_bytes: &AtomicU64::new(0),
        grain_ids: std::collections::BTreeSet::default(),
    };
    let error = remote.put_bin(&[0; 32], vec![]).await.unwrap_err();
    assert_eq!(
        (
            error.to_string(),
            budget.workspace_refused.load(Ordering::Acquire)
        ),
        ("store: sync bin decode".to_owned(), false)
    );
}

struct ObjectSink(Vec<u8>);
impl GrainSource for ObjectSink {
    fn has(&self, _: &GrainId) -> bool {
        true
    }
    fn get(&self, _: &GrainId) -> Result<Vec<u8>, GrainSourceError> {
        Ok(self.0.clone())
    }
}
impl SyncContent for ObjectSink {
    fn payload(&self, _: GrainId) -> Result<FileGrains, CoordinationError> {
        Ok(FileGrains::Inline(vec![]))
    }
    fn read_content(&self, _: GrainId, _: u64, _: usize) -> Result<Vec<u8>, OverlayError> {
        Ok(self.0.clone())
    }
    fn put_object(&self, _: GrainId, _: &[u8]) -> Result<(), CoordinationError> {
        Ok(())
    }
    fn remember_payload(
        &self,
        _: GrainId,
        _: u64,
        _: &FileGrains,
    ) -> Result<(), CoordinationError> {
        Ok(())
    }
}
impl BinStore for ObjectSink {
    async fn put_bin(
        &self,
        _: &[u8; 32],
        _: Vec<u8>,
    ) -> Result<bool, granary_core::rootstore::RootStoreError> {
        Ok(false)
    }
    async fn put_meta(
        &self,
        _: &str,
        _: &GrainId,
        _: Vec<u8>,
    ) -> Result<bool, granary_core::rootstore::RootStoreError> {
        Ok(false)
    }
    async fn get_meta(
        &self,
        _: &str,
        _: &GrainId,
    ) -> Result<Vec<u8>, granary_core::rootstore::RootStoreError> {
        Ok(self.0.clone())
    }
    async fn get_bin_range(
        &self,
        _: &[u8; 32],
        _: u64,
        _: u32,
    ) -> Result<Vec<u8>, granary_core::rootstore::RootStoreError> {
        Ok(self.0.clone())
    }
}

/// A construction's release clears only the projected record its own
/// lane owns: another lane's, or one with no lane, survives it.
#[test]
fn a_construction_release_clears_only_its_own_projected_record() {
    let observed = [Some(7), Some(8), None].map(|owner| {
        let mut state = State {
            constructing_commit: true,
            projected: Some((owner, 0, Arc::new(reply().0))),
            ..State::default()
        };
        state.release_construction(7);
        (state.constructing_commit, state.projected.is_some())
    });
    assert_eq!(observed, [(false, false), (false, true), (false, true)]);
}

/// A construction's release clears only the supervised construction
/// record of its own lane: another lane's survives it.
#[test]
fn a_construction_release_clears_only_its_own_construction_record() {
    let observed = [7, 8].map(|serial| {
        let mut state = State {
            constructing_commit: true,
            construction: Some(Construction {
                owner: [1; 16],
                serial,
                charge: 0,
                snapshot: None,
            }),
            ..State::default()
        };
        state.release_construction(7);
        (state.constructing_commit, state.construction.is_some())
    });
    assert_eq!(observed, [(false, false), (false, true)]);
}

/// A lost task's monitor finds a construction only when both its owner
/// and its serial are the recorded ones: an owner match on another
/// lane, or a lane match under another owner, finds nothing.
#[test]
fn a_lost_construction_is_found_only_by_its_owner_and_serial() {
    let state = State {
        constructing_commit: true,
        construction: Some(Construction {
            owner: [1; 16],
            serial: 7,
            charge: 9,
            snapshot: None,
        }),
        ..State::default()
    };
    let found = [([1; 16], 7), ([1; 16], 8), ([2; 16], 7)].map(|(owner, serial)| {
        state
            .lost_construction(&owner, serial)
            .map(|(_, charge)| charge)
    });
    assert_eq!(found, [Some(9), None, None]);
}

#[tokio::test]
async fn object_put_and_get_workspace_refusals_have_refused_class() {
    let (reply, _receiver, metrics) = reply();
    let tree = granary_core::manifest::build_dir(&[]).unwrap();
    let bytes = tree
        .nodes
        .iter()
        .find(|(id, _)| *id == tree.root)
        .unwrap()
        .1
        .clone();
    let sink = ObjectSink(bytes.clone());
    let budget = Budget::new(&sink, 0, None);
    let remote = ObjectRemote {
        remote: &sink,
        budget: &budget,
        reply: &reply,
        deadline: TokioSyncRuntime.now() + Duration::from_secs(1),
        runtime: &TokioSyncRuntime,
        faults: &crate::FaultControl::default(),
        capture: 1,
        metrics: &metrics,
        binmap_get_bytes: &AtomicU64::new(0),
        refused_get_bytes: &AtomicU64::new(0),
        grain_ids: std::collections::BTreeSet::default(),
    };
    let errors = [
        remote.put_meta("v", &tree.root, bytes).await.unwrap_err(),
        remote.get_meta("v", &tree.root).await.unwrap_err(),
    ];
    assert!(budget.workspace_refused.load(Ordering::Acquire));
    for error in errors {
        // The refusal itself is only a marker; the engine reports the
        // local capacity error when its own workspace set the flag.
        assert!(matches!(
            error,
            granary_core::rootstore::RootStoreError::RefusedResponse { .. }
        ));
    }
    let refusal = || {
        crate::PublishError::Remote(granary_core::rootstore::RootStoreError::RefusedResponse {
            reason: "sync object workspace".into(),
            kind: granary_core::rootstore::RefusalKind::OverCap,
        })
    };
    assert!(matches!(
        preparation_error(refusal(), true),
        CoordinationError::Refused("SyncWorkspaceExhausted")
    ));
    assert_eq!(
        (
            failure_class(&preparation_error(refusal(), true)),
            failure_class(&CoordinationError::Overlay(OverlayError::NoSpace))
        ),
        (crate::FailureClass::Refused, crate::FailureClass::Refused),
    );
    assert!(matches!(
        preparation_error(refusal(), false),
        CoordinationError::Recovery(crate::RecoveryError::Preparation(_))
    ));
    // A remote refusal that merely echoes the workspace text is not local.
    let echoed = CoordinationError::Recovery(crate::RecoveryError::Preparation(
        crate::PublishError::Remote(granary_core::rootstore::RootStoreError::RefusedResponse {
            reason: "sync object workspace".into(),
            kind: granary_core::rootstore::RefusalKind::OverCap,
        }),
    ));
    assert_eq!(
        failure_class(&echoed),
        crate::FailureClass::Unavailable,
        "a wire refusal echoing the workspace text was classified local"
    );
}

struct Entropy;
impl granary_core::secure_random::SecureRandom for Entropy {
    fn fill(
        &mut self,
        bytes: &mut [u8],
    ) -> Result<(), granary_core::secure_random::EntropyUnavailable> {
        bytes.fill(7);
        Ok(())
    }
}

fn reply() -> (
    Reply,
    oneshot::Receiver<Result<(), CoordinationError>>,
    ClientMetrics,
) {
    let metrics = ClientMetrics::new(&mut Entropy);
    metrics.set_available(crate::MetricsGroup::Sync, true);
    let (sender, receiver) = oneshot::channel();
    (
        Reply {
            sender: Mutex::new(Some(sender)),
            cancelled: AtomicBool::new(false),
            cancellation: Notify::new(),
            metrics: metrics.clone(),
            observed: true,
        },
        receiver,
        metrics,
    )
}

#[test]
fn cancellation_and_reply_have_one_delivery_linearization_point() {
    let (reply, mut receiver, metrics) = reply();
    reply.cancel();
    reply.cancel();
    reply.deliver(Ok(()));
    assert!(
        receiver.try_recv().is_err(),
        "cancelled waiter received success"
    );
    let text = metrics.snapshot().unwrap().render_prometheus().unwrap();
    assert!(text.contains("granary_client_syncs_total{outcome=\"cancelled\"} 1\n"));
    assert!(text.contains("granary_client_syncs_total{outcome=\"ok\"} 0\n"));
    let (reply, mut receiver, metrics) = self::reply();
    reply.deliver(Ok(()));
    reply.cancel();
    assert!(receiver.try_recv().unwrap().is_ok());
    let text = metrics.snapshot().unwrap().render_prometheus().unwrap();
    assert!(text.contains("granary_client_syncs_total{outcome=\"ok\"} 1\n"));
    assert!(text.contains("granary_client_syncs_total{outcome=\"cancelled\"} 0\n"));
}

#[tokio::test(start_paused = true)]
async fn a_cancel_after_the_flag_was_read_ends_the_wait() {
    let (reply, _receiver, _metrics) = reply();
    // The notification without the flag: a poll that read the flag before
    // the cancel set it sees exactly this.
    reply.cancellation.notify_one();
    let started = TokioSyncRuntime.now();
    let result = before_send(
        &TokioSyncRuntime,
        &reply,
        started + Duration::from_secs(30),
        std::future::pending::<()>(),
    )
    .await;
    assert!(
        matches!(result, Err(CoordinationError::Refused("SyncCancelled"))),
        "{result:?}"
    );
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[test]
fn closed_receiver_is_counted_cancelled_even_before_waiter_drop() {
    let (reply, receiver, metrics) = reply();
    drop(receiver);
    reply.deliver(Ok(()));
    reply.cancel();
    let text = metrics.snapshot().unwrap().render_prometheus().unwrap();
    assert!(
        text.contains("granary_client_syncs_total{outcome=\"cancelled\"} 1\n"),
        "closed receiver was counted as acknowledged"
    );
    assert!(text.contains("granary_client_syncs_total{outcome=\"ok\"} 0\n"));
}
