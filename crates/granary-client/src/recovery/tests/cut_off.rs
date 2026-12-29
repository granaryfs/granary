// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::testkit::fill;

/// A preparation that ends after its first bin leaves the saved publication as
/// it was, and the next recovery finishes it. The call is dropped, or an
/// object of the second bin is lost.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture compares both interruptions and observes the same saved record through retry"
)]
async fn a_cut_off_replacement_keeps_the_saved_publication() {
    for lost in [false, true] {
        let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
        let tree = journal.tree_of((1..=10).map(|seed| fill(seed, 8 * 1024 * 1024)));
        let last = GrainId::of(&fill(10, 8 * 1024 * 1024));
        transport
            .remote
            .lock()
            .unwrap()
            .plans
            .extend([Plan::LostReply, mismatch(2)]);
        let started = begin_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(1),
                &mut delay,
            ),
            record().scope,
            record().volume,
            tree,
            Policy::default(),
        )
        .await
        .unwrap();
        let saved = transport.durable.lock().unwrap().clone().unwrap();
        {
            let mut remote = transport.remote.lock().unwrap();
            assert_eq!(remote.bin_uploads, 2, "the tree needs two bins");
            remote.hang_bin_upload = (!lost).then_some(4);
        }
        if lost {
            journal.lost_after = Some((last, 3, transport.remote.clone()));
        }

        // The clock of the test moves only while everything waits.
        let cut_off = tokio::time::timeout(
            std::time::Duration::from_hours(1),
            resume_publication(
                parts(
                    &transport,
                    &mut journal,
                    &key,
                    &keys,
                    &mut entropy,
                    &FixedClock(2),
                    &mut delay,
                ),
                &started.handle,
                RecoveryIntent::ExplicitRecovery,
            ),
        )
        .await;
        if lost {
            let result = cut_off.unwrap().unwrap();
            assert_eq!(result.outcome, PublicationOutcome::Unresolved);
            assert_eq!(result.lost_object, Some(last));
            let message = format!(
                "object {last} is gone from the local store or damaged. This run published no version, \
                 but may have stored some data. Restore the object before the next try"
            );
            assert_eq!(result.diagnostic, Some(format!("preparation: {message}")));
            let error = result.unresolved_error();
            assert_eq!(error.to_string(), message);
            assert!(matches!(
                error,
                crate::CoordinationError::Recovery(RecoveryError::Preparation(
                    crate::PublishError::LocalObjectChanged { id }
                )) if id == last
            ));
            journal.lost_after = None;
        } else {
            assert!(cut_off.is_err(), "the second bin must hang: {cut_off:?}");
        }
        assert_eq!(
            transport.remote.lock().unwrap().bin_uploads,
            if lost { 3 } else { 4 }
        );
        let kept = transport.durable.lock().unwrap().clone().unwrap();
        assert_eq!(kept.phase, Phase::Rebase);
        assert_eq!(kept.frozen, saved.frozen);
        assert_eq!(kept.candidates.len(), 1);
        assert_eq!(kept.candidates[0].id, saved.candidates[0].id);
        assert_eq!(kept.candidates[0].root, saved.candidates[0].root);
        assert_eq!(transport.remote.lock().unwrap().sends.len(), 2);

        transport.remote.lock().unwrap().plans.push_back(Plan::Land);
        let done = resume_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(3),
                &mut delay,
            ),
            &started.handle,
            RecoveryIntent::ExplicitRecovery,
        )
        .await
        .unwrap();
        assert!(
            matches!(done.outcome, PublicationOutcome::Landed(_)),
            "{done:?}"
        );
    }
}
