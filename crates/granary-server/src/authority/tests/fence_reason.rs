// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The host's last message after a fence: a full file system and a failed
//! sync, each on a volume's log, on its intent state and on the run
//! marker, through the production adapters on a scratch directory whose
//! name holds a space.

use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use granary_core::authlog::EncodeRecordError;
use granary_net::accept::ShutdownOutcome;
use granary_sim::fakes::{Faults, Sim};

use super::intents::{Recording, recording, recording_log, scratch};
use super::{FixedClock, YieldPause, a, boot, configs, good_root, rng, secure, submission_at};
use crate::authority::{AuthorityHandle, AuthorityParts, Initialised, RecordRefusal};
use crate::host::{AuthoritySeat, HostExit, run_authority_host};
use crate::lifecycle::unfence_step;
use crate::serve::EXIT_FENCED;

/// The shutdown budget: far above what a run here takes.
const BUDGET: Duration = Duration::from_secs(20);

/// The file whose mutation fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum File {
    Log,
    Intent,
    Marker,
}

/// Make the mutations of `file`'s case, with the double's next `call`
/// failing when that file's own mutation is the next to be made.
async fn mutate(handle: AuthorityHandle, rec: Recording, file: File, call: &'static str) {
    if file == File::Intent {
        // An initialise installs the intent snapshot before the log.
        rec.fail_next(call);
    }
    let initialised = handle.initialise(&a()).await;
    if file == File::Log {
        let Ok(Initialised::Created { epoch }) = initialised else {
            panic!("the initialise before the failure: {initialised:?}");
        };
        rec.fail_next(call);
        let _fenced = handle
            .submit(submission_at(epoch, &a(), 1, &good_root(&a(), 1, None, 1)))
            .await;
    }
}

/// Run the host until `call` on `file` fences it, and assert its last
/// message: what fenced, then what to do next.
async fn names(file: File, call: &'static str, fenced: &str) {
    let parent = scratch();
    let path = parent.join("state dir");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let rec = recording(&path);
    if file == File::Marker {
        // The start's first mutation writes the marker.
        rec.fail_next(call);
    }
    let (log, intents) = recording_log(rec.clone());
    let engine = move |seat: AuthoritySeat| async move {
        let parts = AuthorityParts {
            admission: crate::Admission::chain_fixture(),
            log,
            store: Sim::new().node(0, Faults::none()),
            clock: FixedClock,
            rng: rng(1),
            secure_random: secure(1),
            pause: YieldPause,
        };
        let volumes = configs(&[a()])
            .into_iter()
            .map(|volume| volume.with_intents(intents.clone()))
            .collect();
        if let Some(driver) = seat.start(parts, volumes).await {
            let _end = driver.run().await;
        }
    };
    let serve = |handle: AuthorityHandle, mut shutdown: tokio::sync::watch::Receiver<bool>| {
        Ok::<_, std::io::Error>(async move {
            mutate(handle, rec, file, call).await;
            let _told = shutdown.wait_for(|&told| told).await;
            Ok(ShutdownOutcome::Drained)
        })
    };
    let exit = run_authority_host(
        boot(1),
        engine,
        serve,
        std::future::pending(),
        BUDGET,
        unfence_step(&path, false),
    )
    .await;
    std::fs::remove_dir_all(parent).unwrap();
    let reason = format!(
        "the publication authority {fenced}; check the state directory's file system, then reboot \
         the host and run `granary-server unfence --state-dir '{}'` before the next start",
        path.display()
    );
    assert_eq!(
        exit,
        HostExit {
            code: EXIT_FENCED,
            reason: Some(reason),
        }
    );
}

#[tokio::test]
async fn a_full_file_system_at_a_log_is_named() {
    names(
        File::Log,
        "write",
        "fenced by append on volume vol-a: log i/o failed: storage full",
    )
    .await;
}

#[tokio::test]
async fn a_failed_sync_of_a_log_is_named() {
    names(
        File::Log,
        "file-sync",
        "fenced by append on volume vol-a: a sync failed — the engine is fenced",
    )
    .await;
}

#[tokio::test]
async fn a_full_file_system_at_an_intent_store_is_named() {
    names(
        File::Intent,
        "write",
        "fenced by intent_store on volume vol-a: log i/o failed: storage full",
    )
    .await;
}

#[tokio::test]
async fn a_failed_sync_of_an_intent_store_is_named() {
    names(
        File::Intent,
        "file-sync",
        "fenced by intent_store on volume vol-a: a sync failed — the engine is fenced",
    )
    .await;
}

#[tokio::test]
async fn a_full_file_system_at_the_marker_is_named() {
    names(
        File::Marker,
        "write",
        "fenced by write_marker: log i/o failed: storage full",
    )
    .await;
}

#[tokio::test]
async fn a_failed_sync_of_the_marker_is_named() {
    names(
        File::Marker,
        "file-sync",
        "fenced by write_marker: a sync failed — the engine is fenced",
    )
    .await;
}

/// A refused record's sequence number can come from a client's candidate,
/// so the message names the rule it breaks and never the number.
#[test]
fn a_refused_record_is_named_without_the_clients_number() {
    let root_seq = 4_242_424_242;
    for (refused, rule) in [
        (
            EncodeRecordError::RootSeqOutOfRange { root_seq },
            "root_seq is out of range",
        ),
        (
            EncodeRecordError::ParentSeqMismatch {
                root_seq,
                has_base: true,
            },
            "base does not match root_seq",
        ),
    ] {
        assert_eq!(RecordRefusal::Codec(refused).to_string(), rule);
    }
}
