// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A whole-tree publication never replaces a version it was not started on.

use super::*;
use crate::VolumeVersion;

/// One publisher's local state for a shared remote.
struct Publisher {
    transport: Transport,
    journal: Journal,
    entropy: Entropy,
    delay: Delay,
}
impl Publisher {
    /// A publisher with its own journal, and random values that start at `seed`.
    fn new(remote: &Transport, seed: u8) -> Self {
        let transport = Transport {
            remote: remote.remote.clone(),
            ..Transport::default()
        };
        let journal = Journal::new(transport.durable.clone());
        let entropy = Entropy {
            next: seed,
            fail: false,
        };
        Self {
            transport,
            journal,
            entropy,
            delay: Delay::default(),
        }
    }
    /// Starts a whole-tree publication on `parent` with these scripted answers.
    async fn begin(
        &mut self,
        parent: Option<GrainId>,
        answers: Vec<Plan>,
    ) -> Result<PublicationResult, RecoveryError> {
        let tree = self.journal.tree();
        self.transport.remote.lock().unwrap().plans = answers.into();
        let (_, _, key, keys, ..) = setup();
        let Submission { scope, volume, .. } = record();
        begin_publication_on_parent(
            parts(
                &self.transport,
                &mut self.journal,
                &key,
                &keys,
                &mut self.entropy,
                &FixedClock(1),
                &mut self.delay,
            ),
            scope,
            volume,
            tree,
            Policy::default(),
            parent,
        )
        .await
    }
    /// Resumes successfully and returns the result fields used by these assertions.
    async fn resume(&mut self, started: &PublicationResult, intent: RecoveryIntent) -> Seen {
        seen(&self.resume_result(started, intent).await)
    }
    /// Resumes the saved whole-tree publication, which must return a result.
    async fn resume_result(
        &mut self,
        started: &PublicationResult,
        intent: RecoveryIntent,
    ) -> PublicationResult {
        self.try_resume(started, intent).await.unwrap()
    }
    /// Resumes the saved whole-tree publication.
    async fn try_resume(
        &mut self,
        started: &PublicationResult,
        intent: RecoveryIntent,
    ) -> Result<PublicationResult, RecoveryError> {
        let (_, _, key, keys, ..) = setup();
        resume_publication(
            parts(
                &self.transport,
                &mut self.journal,
                &key,
                &keys,
                &mut self.entropy,
                &FixedClock(2),
                &mut self.delay,
            ),
            &started.handle,
            intent,
        )
        .await
    }
    /// Leaves the record of an older client, which prepared the same tree again
    /// on the version that overtook it. `sent` tells whether that replacement
    /// was sent. A sent replacement can be saved before or after the lost answer.
    async fn save_old_replacement(
        &mut self,
        sent: bool,
        awaiting_answer: bool,
    ) -> PublicationResult {
        let started = self
            .begin(
                Some(version(&self.transport, 1).id),
                vec![Plan::StaleContest],
            )
            .await
            .unwrap();
        self.transport.remote.lock().unwrap().plans = vec![Plan::LostReply].into();
        let (_, _, key, keys, ..) = setup();
        let replaced = resume_as_commit(
            parts(
                &self.transport,
                &mut self.journal,
                &key,
                &keys,
                &mut self.entropy,
                &FixedClock(2),
                &mut self.delay,
            ),
            &started.handle,
            RecoveryIntent::ExplicitRecovery,
        )
        .await;
        assert_eq!(replaced.outcome, PublicationOutcome::Pending);
        let mut durable = self.transport.durable.lock().unwrap();
        let record = durable.as_mut().unwrap();
        assert_eq!(record.phase, Phase::Ready);
        assert_eq!(record.candidates.len(), 1);
        let candidate = record.candidates.first_mut().unwrap();
        assert_eq!((candidate.seq, candidate.evidence.started), (3, 1));
        if awaiting_answer {
            assert!(sent);
            record.phase = Phase::AwaitingAnswer {
                candidate: candidate.number,
                attempt: 1,
            };
        } else if !sent {
            candidate.evidence = Evidence::default();
        }
        started
    }
}

type Seen = (PublicationOutcome, Option<VolumeVersion>, Option<String>);
/// Extracts the outcome, any newer version, and the diagnostic for assertions.
fn seen(result: &PublicationResult) -> Seen {
    (
        result.outcome.clone(),
        result.overtaken_by.and_then(|overtaken| overtaken.newest),
        result.diagnostic.clone(),
    )
}
/// The stored version at `seq`.
fn version(remote: &Transport, seq: u64) -> VolumeVersion {
    let id = GrainId::of(&remote.remote.lock().unwrap().roots[&seq]);
    VolumeVersion { seq, id }
}

#[tokio::test]
async fn a_version_that_lands_before_the_start_refuses_and_saves_nothing() {
    let remote = Transport::default();
    let mut rival = Publisher::new(&remote, 1);
    rival.begin(None, vec![Plan::Land]).await.unwrap();
    let mut ours = Publisher::new(&remote, 100);
    let uploads = remote.remote.lock().unwrap().meta_uploads;
    for (parent, started) in [
        (None, false),
        (Some(GrainId::of(b"an older version")), false),
        (Some(version(&remote, 1).id), true),
    ] {
        let result = ours.begin(parent, vec![Plan::Land]).await;
        let saved = ours.transport.durable.lock().unwrap().is_some();
        if started {
            assert!(
                matches!(result.unwrap().outcome, PublicationOutcome::Landed(done) if done.seq == 2)
            );
            assert!(saved);
        } else {
            let Err(RecoveryError::ParentChanged(newest)) = result else {
                panic!("{result:?}");
            };
            assert_eq!(newest, Some(version(&remote, 1)));
            assert!(!saved);
            assert_eq!(remote.remote.lock().unwrap().meta_uploads, uploads);
        }
    }
}

/// The eighth and last send of a run learns of the other version: the run ends
/// Pending, a plain rerun asks for explicit recovery, and that refuses.
#[tokio::test]
async fn an_eighth_send_that_is_overtaken_ends_pending_then_refuses_on_recovery() {
    let remote = Transport::default();
    let mut rival = Publisher::new(&remote, 1);
    rival.begin(None, vec![Plan::Land]).await.unwrap();
    let base = version(&remote, 1);
    let mut ours = Publisher::new(&remote, 100);
    let mut answers: Vec<_> = (0..7)
        .map(|_| Plan::Reply(PublishResponse::RateLimited { retry_after: None }))
        .collect();
    // This answer names a version that takes the slot just before it.
    answers.push(Plan::StaleContest);
    let started = ours.begin(Some(base.id), answers).await.unwrap();
    assert_eq!(seen(&started), (PublicationOutcome::Pending, None, None));
    let theirs = version(&remote, 2);
    let sends = remote.remote.lock().unwrap().sends.len();
    assert_eq!(
        ours.resume(&started, RecoveryIntent::Continue).await,
        (
            PublicationOutcome::Unresolved,
            None,
            Some("loaded rebase; explicit recovery required".into())
        )
    );
    for _ in 0..2 {
        assert_eq!(
            ours.resume(&started, RecoveryIntent::ExplicitRecovery)
                .await,
            (
                PublicationOutcome::Refused,
                Some(theirs),
                Some(format!("the newest version is now seq=2 id={}", theirs.id))
            )
        );
    }
    let remote = remote.remote.lock().unwrap();
    assert_eq!((remote.sends.len(), remote.roots.len()), (sends, 2));
}

/// The authority changed its log, and the unanswered attempt lands after the
/// probe of its slot, before the check of the newest version. The run cannot
/// tell whose version that is, so it is unresolved and not refused.
#[tokio::test]
async fn an_earlier_attempt_that_lands_after_the_probe_is_found_by_recovery() {
    let remote = Transport::default();
    let mut ours = Publisher::new(&remote, 100);
    let started = ours.begin(None, vec![Plan::LostReply]).await.unwrap();
    assert_eq!(started.outcome, PublicationOutcome::Pending);
    {
        let mut remote = remote.remote.lock().unwrap();
        remote.plans = vec![mismatch(2)].into();
        remote.land_sent_at_rebase = true;
    }
    let (outcome, newest, _) = ours.resume(&started, RecoveryIntent::Continue).await;
    assert_eq!(outcome, PublicationOutcome::Unresolved);
    assert_eq!(newest, Some(version(&remote, 1)));
    let (outcome, newest, diagnostic) = ours
        .resume(&started, RecoveryIntent::ExplicitRecovery)
        .await;
    assert!(matches!(outcome, PublicationOutcome::Landed(done) if done.seq == 1));
    assert_eq!((newest, diagnostic), (None, None));
}

/// A remote on which a rival landed the first version, and a second publisher.
async fn rival_and_ours() -> (Transport, Publisher) {
    let remote = Transport::default();
    let mut rival = Publisher::new(&remote, 1);
    rival.begin(None, vec![Plan::Land]).await.unwrap();
    let ours = Publisher::new(&remote, 100);
    (remote, ours)
}
/// The root that another writer stores in the slot of `ours`.
fn foreign_root(ours: &[u8]) -> Vec<u8> {
    let mut doc = root::decode_root(ours).unwrap();
    doc.writer_uuid = [99; 16];
    sign_doc(doc, &SigningKey::from_seed(&[9; 32]).unwrap())
}

/// An older client saved the same tree on a newer version and stopped before
/// it sent it. This client does not send it.
#[tokio::test]
async fn an_unsent_replacement_of_an_older_client_is_refused() {
    let (remote, mut ours) = rival_and_ours().await;
    let started = ours.save_old_replacement(false, false).await;
    let sends = remote.remote.lock().unwrap().sends.len();
    remote.remote.lock().unwrap().plans = vec![Plan::Land].into();
    let theirs = version(&remote, 2);
    for intent in [RecoveryIntent::Continue, RecoveryIntent::ExplicitRecovery] {
        let (outcome, newest, _) = ours.resume(&started, intent).await;
        assert_eq!(
            (outcome, newest),
            (PublicationOutcome::Refused, Some(theirs))
        );
    }
    let remote = remote.remote.lock().unwrap();
    assert_eq!((remote.sends.len(), remote.roots.len()), (sends, 2));
}

/// The older client sent that replacement and got no answer. This client never
/// sends it again. It finds it if it landed, and refuses once another version
/// holds its slot.
#[tokio::test]
async fn a_sent_replacement_of_an_older_client_is_only_probed() {
    for (awaiting_answer, lands) in [(false, true), (false, false), (true, true), (true, false)] {
        let (remote, mut ours) = rival_and_ours().await;
        let started = ours.save_old_replacement(true, awaiting_answer).await;
        let sends = remote.remote.lock().unwrap().sends.len();
        remote.remote.lock().unwrap().plans = vec![Plan::Land].into();
        let theirs = version(&remote, 2);
        for intent in [RecoveryIntent::Continue, RecoveryIntent::ExplicitRecovery] {
            let (outcome, newest, _) = ours.resume(&started, intent).await;
            assert_eq!(
                (outcome, newest),
                (PublicationOutcome::Unresolved, Some(theirs))
            );
        }
        {
            let mut remote = remote.remote.lock().unwrap();
            let sent = remote.sends.last().unwrap().3.clone();
            let stored = if lands { sent } else { foreign_root(&sent) };
            remote.roots.insert(3, stored);
        }
        let (outcome, newest, _) = ours
            .resume(&started, RecoveryIntent::ExplicitRecovery)
            .await;
        if lands {
            assert!(matches!(outcome, PublicationOutcome::Landed(done) if done.seq == 3));
        } else {
            assert_eq!(
                (outcome, newest),
                (PublicationOutcome::Refused, Some(version(&remote, 3)))
            );
        }
        assert_eq!(remote.remote.lock().unwrap().sends.len(), sends);
    }
}

/// Recovery keeps an unanswered attempt and prepares another one for the same
/// slot. When another version takes that slot, neither can land, so the run
/// refuses. The unanswered attempt stays in the record.
#[tokio::test]
async fn an_unanswered_attempt_behind_another_version_is_refused_and_kept() {
    let remote = Transport::default();
    let mut ours = Publisher::new(&remote, 100);
    let started = ours.begin(None, vec![Plan::LostReply]).await.unwrap();
    remote.remote.lock().unwrap().fail_probe = true;
    // Cut the result save after the load and the probe-start save.
    ours.journal.fail_at = Some(ours.journal.cuts + 3);
    assert!(matches!(
        ours.try_resume(&started, RecoveryIntent::Continue).await,
        Err(RecoveryError::Journal(_))
    ));
    assert!(matches!(
        ours.transport
            .durable
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .phase,
        Phase::ProbeStarted(_)
    ));
    ours.journal.poisoned = false;
    ours.journal.fail_at = None;
    let sends = {
        let mut remote = remote.remote.lock().unwrap();
        remote.fail_probe = false;
        let foreign = foreign_root(&remote.sends.last().unwrap().3);
        remote.land_on_upload = Some((1, foreign));
        remote.sends.len()
    };
    for _ in 0..2 {
        let result = ours
            .resume_result(&started, RecoveryIntent::ExplicitRecovery)
            .await;
        assert_eq!(result.outcome, PublicationOutcome::Refused);
        assert_eq!(
            result.overtaken_by,
            Some(Overtaken {
                newest: Some(version(&remote, 1))
            })
        );
        assert!(!result.uncertain);
        let durable = ours.transport.durable.lock().unwrap();
        let record = durable.as_ref().unwrap();
        assert!(
            record
                .candidates
                .iter()
                .any(|c| c.role == Role::History && !c.evidence.never_decided())
        );
    }
    let remote = remote.remote.lock().unwrap();
    assert_eq!((remote.sends.len(), remote.roots.len()), (sends, 1));
}

/// An older client sent its replacement and got no answer, and another version
/// already holds that slot at the first resume.
/// A probe that finds a foreign version may ask again about the exact attempt;
/// it must not do so for this one.
#[tokio::test]
async fn a_sent_replacement_behind_another_version_is_not_sent_again() {
    use RecoveryIntent::{Continue, ExplicitRecovery};
    for (awaiting_answer, intent) in [
        (false, Continue),
        (false, ExplicitRecovery),
        (true, Continue),
        (true, ExplicitRecovery),
    ] {
        let (remote, mut ours) = rival_and_ours().await;
        let started = ours.save_old_replacement(true, awaiting_answer).await;
        let sends = {
            let mut remote = remote.remote.lock().unwrap();
            let foreign = foreign_root(&remote.sends.last().unwrap().3);
            remote.roots.insert(3, foreign);
            remote.plans = vec![Plan::Land].into();
            remote.sends.len()
        };
        let result = ours.resume_result(&started, intent).await;
        assert_eq!(
            (result.outcome, result.uncertain, result.overtaken_by),
            (
                PublicationOutcome::Refused,
                false,
                Some(Overtaken {
                    newest: Some(version(&remote, 3))
                })
            )
        );
        assert_eq!(remote.remote.lock().unwrap().sends.len(), sends);
    }
}

/// A saved record cannot take another candidate. When another version overtook
/// it, the run says so; on the unchanged version it reports the full record.
#[tokio::test]
async fn a_full_record_behind_another_version_is_refused() {
    for overtaken in [true, false] {
        let (remote, mut ours) = rival_and_ours().await;
        let base = version(&remote, 1);
        let started = ours
            .begin(Some(base.id), vec![Plan::StaleContest])
            .await
            .unwrap();
        assert_eq!(started.outcome, PublicationOutcome::Refused);
        let (_, _, key, ..) = setup();
        {
            let mut durable = ours.transport.durable.lock().unwrap();
            let record = durable.as_mut().unwrap();
            assert_eq!(record.phase, Phase::Rebase);
            let first = record.candidates.first().unwrap().clone();
            let mut number = first.number;
            while record.candidates.len() < granary_core::retained_submission::MAX_CANDIDATES {
                number += 1;
                let mut next = first.clone();
                let mut doc = root::decode_root(&next.root).unwrap();
                doc.timestamp.secs += i64::try_from(number).unwrap();
                resign_candidate(&mut next, doc, &key);
                next.number = number;
                next.role = Role::History;
                // Sent without an answer, so that the probe keeps it.
                next.evidence = Evidence {
                    started: 1,
                    ..Evidence::default()
                };
                record.candidates.push(next);
            }
        }
        if !overtaken {
            remote.remote.lock().unwrap().roots.remove(&2);
        }
        let (outcome, newest, diagnostic) = ours
            .resume(&started, RecoveryIntent::ExplicitRecovery)
            .await;
        if overtaken {
            assert_eq!(
                (outcome, newest),
                (PublicationOutcome::Refused, Some(version(&remote, 2)))
            );
        } else {
            assert_eq!(
                (outcome, newest, diagnostic),
                (
                    PublicationOutcome::Unresolved,
                    None,
                    Some("candidate capacity exhausted".into())
                )
            );
        }
        assert_eq!(remote.remote.lock().unwrap().sends.len(), 2);
    }
}

/// A saved candidate that was never sent goes out only with the manifest and on
/// the version that the publication was started with.
#[tokio::test]
async fn generic_recovery_keeps_the_frozen_manifest_before_send() {
    // Another manifest on another version is refused by the manifest guard.
    let (remote, mut ours) = rival_and_ours().await;
    let started = ours.save_old_replacement(false, false).await;
    let sends = remote.remote.lock().unwrap().sends.len();
    remote.remote.lock().unwrap().plans = vec![Plan::Land].into();
    let unchanged = ours.transport.durable.lock().unwrap().clone().unwrap();
    {
        let (_, _, key, ..) = setup();
        let mut durable = ours.transport.durable.lock().unwrap();
        let candidate = durable
            .as_mut()
            .and_then(|record| record.candidates.first_mut())
            .unwrap();
        let mut doc = root::decode_root(&candidate.root).unwrap();
        doc.manifest_root = GrainId::of(b"different retained target");
        resign_candidate(candidate, doc, &key);
        granary_core::retained_submission::validate(durable.as_ref().unwrap()).unwrap();
    }
    let error = ours
        .try_resume(&started, RecoveryIntent::Continue)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "retained publication: invalid retained submission: frozen manifest"
    );
    assert_eq!(remote.remote.lock().unwrap().sends.len(), sends);

    // The unchanged manifest passes that guard, but its version is another one.
    *ours.transport.durable.lock().unwrap() = Some(unchanged);
    let (outcome, newest, _) = ours.resume(&started, RecoveryIntent::Continue).await;
    assert_eq!(
        (outcome, newest),
        (PublicationOutcome::Refused, Some(version(&remote, 2)))
    );
    assert_eq!(remote.remote.lock().unwrap().sends.len(), sends);

    // On the version it was started on, the unchanged manifest is sent and lands.
    let (remote, mut ours) = rival_and_ours().await;
    let started = ours
        .begin(Some(version(&remote, 1).id), vec![Plan::LostReply])
        .await
        .unwrap();
    assert_eq!(started.outcome, PublicationOutcome::Pending);
    {
        let mut durable = ours.transport.durable.lock().unwrap();
        let record = durable.as_mut().unwrap();
        assert_eq!(record.phase, Phase::Ready);
        record.candidates.first_mut().unwrap().evidence = Evidence::default();
    }
    let sends = remote.remote.lock().unwrap().sends.len();
    remote.remote.lock().unwrap().plans = vec![Plan::Land].into();
    let (outcome, ..) = ours.resume(&started, RecoveryIntent::Continue).await;
    assert!(matches!(outcome, PublicationOutcome::Landed(done) if done.seq == 2));
    assert_eq!(remote.remote.lock().unwrap().sends.len(), sends + 1);
}
