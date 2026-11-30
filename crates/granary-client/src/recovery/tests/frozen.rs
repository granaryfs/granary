// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A frozen extent the remote answers with a wrong length. A short answer
//! is read again whole once: a whole second answer goes on to frame
//! validation and the node recovers; a second answer still short, or any
//! long answer, is refused as a remote integrity failure.

use super::*;

/// A lost-reply publication whose local copy of its frozen manifest root is
/// gone, so a frozen closure reads that one node from the remote; the
/// frozen intent and that root's id.
async fn frozen_root_read_from_remote() -> (
    Transport,
    Journal,
    granary_store::crypto::TrustedKeys,
    FrozenIntent,
    GrainId,
) {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let tree = journal.tree();
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::LostReply);
    begin_publication(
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
    let frozen = transport
        .durable
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .frozen
        .clone();
    let manifest = root::decode_root(&frozen.initial_root)
        .unwrap()
        .manifest_root;
    assert!(
        journal.objects.remove(&manifest).is_some(),
        "premise: the journal held the frozen manifest root"
    );
    (transport, journal, keys, frozen, manifest)
}

/// A frozen extent answered short once is read again whole, never
/// stitched: the first answer's prefix is corrupted, while the second is
/// clean. Both requests ask for the whole mapped extent, and the closure
/// recovers from the second answer after two reads, versus one clean read.
#[tokio::test]
async fn short_remote_frozen_extent_is_read_again_whole() {
    let mut observed = Vec::new();
    for short_once in [false, true] {
        let (transport, journal, keys, frozen, manifest) = frozen_root_read_from_remote().await;
        let doc = root::decode_root(&frozen.initial_root).unwrap();
        let state = crate::publish::state_from_head(
            &transport,
            &record().volume,
            doc.seq,
            &frozen.initial_root,
            &keys,
        )
        .await
        .unwrap();
        let entry = state.known[&manifest];
        {
            let mut remote = transport.remote.lock().unwrap();
            remote.range_short_once = short_once;
            remote.range_short_corrupt_once = short_once;
        }
        let closure = read_closure(
            &transport,
            &journal,
            &keys,
            &record().volume,
            manifest,
            Some(&frozen),
        )
        .await
        .unwrap();
        let remote = transport.remote.lock().unwrap();
        observed.push((
            short_once,
            remote.range_requests.len(),
            remote
                .range_requests
                .iter()
                .all(|request| *request == (entry.offset, entry.comp_len)),
            remote.range_short_once,
            remote.range_short_corrupt_once,
            closure
                .retained
                .get(&manifest)
                .map(|bytes| GrainId::of(bytes) == manifest),
        ));
    }
    assert_eq!(
        observed,
        vec![
            (false, 1, true, false, false, Some(true)),
            (true, 2, true, false, false, Some(true))
        ],
        "(short once, range reads, each the whole mapped extent, faults left, root recovered under its id)"
    );
}

/// A store failure on the whole re-read retains the store error class.
/// Neither a short-length integrity rule nor a local-state rule hides it.
#[tokio::test]
async fn short_remote_frozen_extent_reread_reports_store_error() {
    let (transport, journal, keys, frozen, manifest) = frozen_root_read_from_remote().await;
    let doc = root::decode_root(&frozen.initial_root).unwrap();
    let state = crate::publish::state_from_head(
        &transport,
        &record().volume,
        doc.seq,
        &frozen.initial_root,
        &keys,
    )
    .await
    .unwrap();
    let entry = state.known[&manifest];
    {
        let mut remote = transport.remote.lock().unwrap();
        remote.range_short_once = true;
        remote.range_error_at = Some(2);
    }

    let error = read_closure(
        &transport,
        &journal,
        &keys,
        &record().volume,
        manifest,
        Some(&frozen),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, RecoveryError::Remote(_)), "{error}");
    assert_eq!(
        error.to_string(),
        "remote: store: injected range read failure"
    );
    assert_eq!(
        transport.remote.lock().unwrap().range_requests,
        vec![(entry.offset, entry.comp_len); 2],
        "both requests cover the whole mapped extent"
    );
}

/// A frozen extent the remote answers successfully but of a length other
/// than the signed binmap maps is a remote integrity failure, not local
/// state, and the closure refuses the bytes: short twice after exactly two
/// range reads; long at once, after one, since only a short answer is read
/// again; and short then long after two, named for the answer it refused.
/// Case count 3.
#[tokio::test]
async fn wrong_length_remote_frozen_extent_has_remote_integrity_class() {
    let mut observed = Vec::new();
    for (case, short, short_once, long) in [
        ("short twice", true, false, false),
        ("long", false, false, true),
        ("short then long", false, true, true),
    ] {
        let (transport, journal, keys, frozen, manifest) = frozen_root_read_from_remote().await;
        {
            let mut r = transport.remote.lock().unwrap();
            r.range_short = short;
            r.range_short_once = short_once;
            r.range_long = long;
        }

        let error = read_closure(
            &transport,
            &journal,
            &keys,
            &record().volume,
            manifest,
            Some(&frozen),
        )
        .await
        .unwrap_err();

        observed.push((
            case,
            matches!(error, RecoveryError::RemoteIntegrity(_)),
            error.to_string(),
            transport.remote.lock().unwrap().range_reads,
        ));
    }
    assert_eq!(
        observed,
        vec![
            ("short twice", true, "short frozen extent".to_owned(), 2),
            ("long", true, "long frozen extent".to_owned(), 1),
            ("short then long", true, "long frozen extent".to_owned(), 2),
        ],
        "(case, remote integrity class, rule, range reads)"
    );
}

/// A resume that rebases a lost reply over a journal holding a recovered set
/// and meets a persistently short frozen extent returns the remote integrity
/// failure rather than an unresolved result, and persists no new candidate.
#[tokio::test]
async fn rebase_with_a_recovered_set_refuses_a_persistently_short_extent() {
    let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
    let tree = journal.tree();
    transport
        .remote
        .lock()
        .unwrap()
        .plans
        .push_back(Plan::LostReply);
    let out = begin_publication(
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
    journal.objects.clear();
    journal.recovered = Some(crate::RecoveredObjects::default());
    {
        let mut r = transport.remote.lock().unwrap();
        r.range_short = true;
        r.plans.push_back(mismatch(2));
    }
    let reads = transport.remote.lock().unwrap().range_reads;

    let done = resume_publication(
        parts(
            &transport,
            &mut journal,
            &key,
            &keys,
            &mut entropy,
            &FixedClock(2),
            &mut delay,
        ),
        &out.handle,
        RecoveryIntent::Continue,
    )
    .await;

    let durable = transport.durable.lock().unwrap().clone().unwrap();
    let (range_reads, sends) = {
        let r = transport.remote.lock().unwrap();
        (r.range_reads - reads, r.sends.len())
    };
    assert_eq!(
        (
            format!("{:?}", done.as_ref().map(|done| &done.outcome)),
            range_reads,
            matches!(durable.phase, Phase::Rebase),
            durable.candidates.len(),
            sends,
        ),
        (
            format!(
                "{:?}",
                Err::<&PublicationOutcome, _>(RecoveryError::RemoteIntegrity(
                    "short frozen extent"
                ))
            ),
            2,
            true,
            1,
            2,
        ),
        "(outcome, range reads, rebase phase, candidates, sends)"
    );
}
