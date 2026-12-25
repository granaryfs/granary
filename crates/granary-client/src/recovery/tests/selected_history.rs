// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::{clock::Clock, identity::WriterIdentity};

const WRITER: [u8; 16] = [31; 16];

pub(super) struct History {
    pub(super) seed: Transport,
    pub(super) roots: BTreeMap<u64, Vec<u8>>,
    pub(super) key: SigningKey,
}

impl History {
    /// Prepares a signed chain with real sheaves and a changed tree at the candidate.
    pub(super) async fn new(head: u64, last: u64) -> Self {
        let (seed, mut journal, key, keys, _, _) = setup();
        let volume = record().volume;
        let tree = journal.tree();
        let changed_tree = journal.put(granary_core::manifest::encode_dir_leaf(&[]).unwrap());
        let identity = WriterIdentity::from_bytes(WRITER);
        let mut state = crate::publish::RemoteState::empty();
        let mut roots = BTreeMap::new();
        for seq in 1..=last {
            let prepared = crate::publish::prepare_from_state(
                &seed,
                &journal,
                if seq <= head { tree } else { changed_tree },
                crate::HarvestStats::default(),
                &volume,
                &key,
                &identity,
                FixedClock(i64::try_from(seq).unwrap()).now(),
                Policy::default(),
                state,
                crate::publish::ReaderBudget::Unchecked,
            )
            .await
            .unwrap();
            let mut doc = root::decode_root(&prepared.root_bytes).unwrap();
            doc.writer_uuid = WRITER;
            let bytes = sign_doc(doc, &key);
            state = crate::publish::state_from_head(&seed, &volume, seq, &bytes, &keys)
                .await
                .unwrap();
            roots.insert(seq, bytes);
        }
        Self { seed, roots, key }
    }

    /// Copies the signed roots through the requested version.
    fn roots_through(&self, seq: u64) -> BTreeMap<u64, Vec<u8>> {
        self.roots
            .range(..=seq)
            .map(|(&seq, bytes)| (seq, bytes.clone()))
            .collect()
    }

    /// Runs selected publication with a fresh journal and returns its transport for inspection.
    async fn publish(
        &self,
        head: u64,
        script: impl FnOnce(&mut Remote),
    ) -> (Result<SelectedPublication, RecoveryError>, Transport) {
        let (transport, mut journal, key, keys, mut entropy, mut delay) = setup();
        let candidate = self.roots[&(head + 1)].clone();
        journal.history = Some(SavedPoint::default());
        journal.recovered = Some(crate::RecoveredObjects {
            writer: Some(WRITER),
            ..Default::default()
        });
        {
            let seed = self.seed.remote.lock().unwrap();
            let mut remote = transport.remote.lock().unwrap();
            remote.roots = self.roots_through(head);
            remote.meta.clone_from(&seed.meta);
            remote.bins.clone_from(&seed.bins);
            remote.plans.push_back(Plan::Land);
            script(&mut remote);
        }
        let record = record();
        let result = begin_selected_publication(
            parts(
                &transport,
                &mut journal,
                &key,
                &keys,
                &mut entropy,
                &FixedClock(1),
                &mut delay,
            ),
            record.scope,
            record.volume,
            WRITER,
            candidate,
        )
        .await;
        (result, transport)
    }
}

/// Publishes the exact candidate after one walk of the history, however long it is.
#[tokio::test]
async fn selected_exact_publication_reuses_verified_history() {
    for (head, expected) in [(1, (4, 11)), (256, (259, 266))] {
        let history = History::new(head, head + 1).await;
        let (result, transport) = history.publish(head, |_| {}).await;
        assert!(
            matches!(&result, Ok(SelectedPublication::Driven(done))
                if matches!(&done.outcome, PublicationOutcome::Landed(landed)
                    if landed.root == history.roots[&(head + 1)])),
            "{result:?}"
        );
        let remote = transport.remote.lock().unwrap();
        assert_eq!(remote.sends.len(), 1);
        assert_eq!(
            (remote.probes, remote.meta_reads),
            expected,
            "head {head}: (root, metadata) reads"
        );
    }
}

/// Fully verifies every changed head before refusing the exact candidate.
#[tokio::test]
async fn selected_exact_publication_verifies_changed_heads() {
    const HEAD: u64 = 3;
    let history = History::new(HEAD, HEAD + 3).await;
    let replacement = {
        let mut doc = root::decode_root(&history.roots[&HEAD]).unwrap();
        doc.writer_uuid = [32; 16];
        sign_doc(doc, &history.key)
    };
    let mut replaced = history.roots_through(HEAD);
    replaced.insert(HEAD, replacement.clone());
    let mut forked = replaced.clone();
    let mut child = root::decode_root(&history.roots[&(HEAD + 1)]).unwrap();
    child.parent = Some(GrainId::of(&replacement));
    forked.insert(HEAD + 1, sign_doc(child, &history.key));

    for (case, roots, damage, expected) in [
        ("advanced", history.roots_through(HEAD + 3), None, (8, 12)),
        ("forked", forked, None, (9, 13)),
        (
            "rolled back",
            history.roots_through(HEAD - 1),
            None,
            (6, 11),
        ),
        ("replaced", replaced.clone(), None, (7, 12)),
        ("replaced with damaged history", replaced, Some(1), (6, 8)),
    ] {
        let (result, transport) = history
            .publish(HEAD, |remote| {
                remote.roots_on_status = Some(roots);
                remote.corrupt_meta_on_status =
                    damage.map(|seq| root::decode_root(&history.roots[&seq]).unwrap().sheaf_head);
            })
            .await;
        if damage.is_some() {
            assert!(
                matches!(
                    result,
                    Err(RecoveryError::RemoteIntegrity("sheaf hash mismatch"))
                ),
                "{case}: {result:?}"
            );
        } else {
            assert!(
                matches!(
                    result,
                    Err(RecoveryError::Invalid("exact prepared parent changed"))
                ),
                "{case}: {result:?}"
            );
        }
        let remote = transport.remote.lock().unwrap();
        assert!(remote.sends.is_empty(), "{case}");
        assert!(transport.durable.lock().unwrap().is_none(), "{case}");
        assert_eq!(
            (remote.probes, remote.meta_reads),
            expected,
            "{case}: (root, metadata) reads"
        );
    }
}

/// Rejects sheaves damaged before the walk and a head sheaf damaged after it.
/// Damage below an unchanged head after the walk does not stop the publication.
#[tokio::test]
async fn selected_exact_publication_checks_sheaves() {
    const HEAD: u64 = 3;
    let history = History::new(HEAD, HEAD + 1).await;
    for (damage, on_refresh) in [
        (1, false),
        (2, false),
        (HEAD, false),
        (1, true),
        (2, true),
        (HEAD, true),
    ] {
        let id = root::decode_root(&history.roots[&damage])
            .unwrap()
            .sheaf_head;
        let (result, transport) = history
            .publish(HEAD, |remote| {
                if on_refresh {
                    remote.corrupt_meta_on_status = Some(id);
                } else {
                    remote.meta.insert(id, vec![0]);
                }
            })
            .await;
        let lands = on_refresh && damage != HEAD;
        let expected = if lands {
            matches!(&result, Ok(SelectedPublication::Driven(done))
                if matches!(done.outcome, PublicationOutcome::Landed(_)))
        } else {
            matches!(
                result,
                Err(RecoveryError::RemoteIntegrity("sheaf hash mismatch"))
            )
        };
        assert!(
            expected,
            "version {damage}, on refresh {on_refresh}: {result:?}"
        );
        let remote = transport.remote.lock().unwrap();
        assert_eq!(remote.sends.len(), usize::from(lands));
        if !lands {
            assert_eq!(remote.status_calls, usize::from(on_refresh));
            assert!(transport.durable.lock().unwrap().is_none());
        }
    }
}
