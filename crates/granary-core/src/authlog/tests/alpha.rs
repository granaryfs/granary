// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Tests for size limits and crash recovery of version 2 logs, which carry
//! alpha roots.

use super::super::classify::classify_with_format;
use super::*;
use crate::root::alpha::{self, AlphaRootDoc};
use crate::root::{RootHeader, WRITER_UUID_LEN};
use crate::signature::{KeyFingerprint, SignatureSuite};

/// Each suite with the lengths of its largest root and largest record.
const SUITES: [(SignatureSuite, usize, usize); 2] = [
    (SignatureSuite::Mldsa87, 7_761, 18_750),
    (SignatureSuite::Mldsa87P384, 7_954, 19_136),
];

/// Encodes a root of `volume` with synthetic evidence of the suite's widths.
pub(super) fn alpha_root(
    suite: SignatureSuite,
    volume: &VolumeName,
    seq: u64,
    parent: Option<GrainId>,
    chunker_spec: &str,
) -> Vec<u8> {
    let parameters = suite.algorithm().parameters();
    alpha::encode_root(&AlphaRootDoc {
        header: RootHeader {
            volume: volume.clone(),
            seq,
            parent,
            writer_uuid: [0xAB; WRITER_UUID_LEN],
            epoch: u64::MAX,
            timestamp: Timestamp {
                secs: i64::MAX,
                nanos: 999_999_999,
            },
            chunker_spec: chunker_spec.to_owned(),
            manifest_root: GrainId::of(b"manifest"),
            binmap_index: GrainId::of(b"binmap"),
            sheaf_head: GrainId::of(b"sheaf"),
        },
        suite,
        fingerprint: KeyFingerprint::from_parts(suite.algorithm(), [0x88; KEY_ID_LEN]).unwrap(),
        public_key: &vec![0x99; parameters.public_key_len.unwrap()],
        signature: &vec![0xaa; parameters.signature_len.unwrap()],
    })
    .unwrap()
}

/// The envelope of [`test_envelope`] in version 2.
pub(super) fn alpha_envelope() -> Envelope {
    Envelope::with_format(test_volume(), test_epoch(), RootFormat::Alpha)
}

/// The largest decision a log with alpha roots can hold for `suite`, at
/// record sequence 1, and the envelope of its log.
fn largest_alpha_decision(suite: SignatureSuite) -> (Envelope, Record) {
    let volume = max_len_volume();
    let parent = GrainId::of(b"parent");
    let chunker_spec = "c".repeat(root::CHUNKER_SPEC_MAX);
    let candidate = alpha_root(suite, &volume, 2, Some(parent), &chunker_spec);
    let envelope = Envelope::with_format(volume, test_epoch(), RootFormat::Alpha);
    (envelope, largest_decision_of(parent, candidate, 1))
}

/// The attestation and the landed and lost outcomes that may follow `decision`.
fn rest_of_entry(decision: &Record) -> [Record; 3] {
    let RecordBody::Decision {
        identity,
        candidate,
        ..
    } = decision.body()
    else {
        panic!("not a decision: {decision:?}");
    };
    let identity = identity.clone();
    [
        RecordBody::Attestation {
            identity: identity.clone(),
            stored_id: identity.candidate_id(),
            final_root: candidate.clone(),
        },
        RecordBody::Landed {
            identity: identity.clone(),
        },
        RecordBody::Lost {
            identity,
            occupant_id: GrainId::of(b"occupant"),
        },
    ]
    .map(|body| Record::new(decision.seq(), body).unwrap())
}

/// A log of `records` and the offset where each record starts, then its length.
pub(super) fn log_of(envelope: &Envelope, records: &[Record]) -> (Vec<u8>, Vec<usize>) {
    let mut log = encode_envelope(envelope).as_bytes().to_vec();
    let mut starts = vec![log.len()];
    for record in records {
        append_pair(&mut log, envelope, record);
        starts.push(log.len());
    }
    (log, starts)
}

/// Requires that `log` holds `records` and that the bytes after
/// `committed_len` are a tail to discard.
#[track_caller]
pub(super) fn assert_recovers(
    log: &[u8],
    envelope: &Envelope,
    records: &[Record],
    committed_len: usize,
) {
    assert_eq!(
        classify_with_format(log, envelope.volume(), envelope.format()),
        Ok(Classified::Log {
            envelope: envelope.clone(),
            records: records.to_vec(),
            committed_len,
            tail_len: log.len() - committed_len,
        }),
        "log of {} bytes",
        log.len()
    );
}

/// Requires that `log` is refused as damaged committed history at `offset`.
#[track_caller]
pub(super) fn assert_refuses(log: &[u8], envelope: &Envelope, offset: usize) {
    assert_eq!(
        classify_with_format(log, envelope.volume(), envelope.format()),
        Err(LogError {
            offset,
            reason: LogErrorReason::DamagedCommittedHistory,
        }),
        "log of {} bytes",
        log.len()
    );
}

#[test]
fn largest_alpha_decision_has_the_computed_length_and_commits() {
    for (suite, root_len, record_len) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        let RecordBody::Decision { candidate, .. } = decision.body() else {
            panic!("not a decision");
        };
        assert_eq!(candidate.as_bytes().len(), root_len);
        let append = encode_append(&envelope, &decision).unwrap();
        assert_eq!(append.record().len(), record_len);

        let [attestation, landed, lost] = rest_of_entry(&decision);
        for outcome in [landed, lost] {
            let records = [decision.clone(), attestation.clone(), outcome];
            let (log, starts) = log_of(&envelope, &records);
            assert_recovers(&log, &envelope, &records, log.len());
            // No other record of the entry is longer than its decision.
            assert!(
                starts
                    .windows(2)
                    .all(|pair| pair[1] - pair[0] <= record_len + MARK_LEN)
            );
            assert_eq!(
                crate::testkit::authlog_classify_probe(&log),
                [RootFormat::Alpha]
            );
        }
    }
}

/// Requires that an append of the record at `index`, torn at a boundary
/// where recovery can take another path, leaves the records before it
/// committed and the written part as the tail.
///
/// The cuts are the ends of an empty tail, of a record's fixed fields, of the
/// largest v1 and standard records, of the record itself and of its mark.
#[track_caller]
fn assert_torn_append_recovers(envelope: &Envelope, records: &[Record], index: usize) {
    let (log, starts) = log_of(envelope, records);
    let (start, pair_len) = (starts[index], starts[index + 1] - starts[index]);
    let record_len = pair_len - MARK_LEN;
    let inside = [
        0,
        1,
        RECORD_FIXED_LEN - 1,
        RECORD_FIXED_LEN,
        4_642,
        4_643,
        18_750,
        18_751,
    ]
    .into_iter()
    .filter(|cut| *cut < record_len);
    let at_the_end = [
        record_len - 1,
        record_len,
        record_len + 1,
        pair_len - 2,
        pair_len - 1,
    ];
    for cut in inside.chain(at_the_end) {
        assert_recovers(&log[..start + cut], envelope, &records[..index], start);
    }
}

#[test]
fn a_torn_append_of_the_largest_alpha_decision_is_discarded() {
    for (suite, _, _) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        assert_torn_append_recovers(&envelope, &[decision], 0);
    }
}

#[test]
fn a_torn_append_after_the_largest_alpha_decision_is_discarded() {
    let (envelope, decision) = largest_alpha_decision(SignatureSuite::Mldsa87P384);
    let [attestation, landed, lost] = rest_of_entry(&decision);
    assert_torn_append_recovers(&envelope, &[decision.clone(), attestation.clone()], 1);
    for outcome in [landed, lost] {
        let records = [decision.clone(), attestation.clone(), outcome];
        assert_torn_append_recovers(&envelope, &records, 2);
    }
}

#[test]
fn a_damaged_mark_is_a_tail_at_the_end_and_refused_before_a_later_pair() {
    for (suite, _, _) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        let [attestation, ..] = rest_of_entry(&decision);
        let (log, starts) = log_of(&envelope, &[decision, attestation]);
        // One byte each of the magic, the signed fields and the check.
        for mark_byte in [0, MARK_MAGIC.len(), MARK_LEN - 1] {
            let mut damaged = log.clone();
            damaged[starts[1] - MARK_LEN + mark_byte] ^= 1;
            assert_recovers(&damaged[..starts[1]], &envelope, &[], starts[0]);
            assert_refuses(&damaged, &envelope, starts[0]);
        }
    }
}

/// A mark whose own check holds is evidence of a commit, so a pair whose
/// mark names another record is never discarded.
#[test]
fn a_valid_mark_for_another_record_refuses() {
    for (suite, _, _) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        let (log, starts) = log_of(&envelope, &[decision]);
        let check = decode_mark(&log[starts[1] - MARK_LEN..])
            .unwrap()
            .record_check;
        let mut other_check = check;
        other_check[0] ^= 1;
        for mark in [
            build_mark(other_epoch(), 1, TAG_DECISION, check),
            build_mark(envelope.epoch(), 2, TAG_DECISION, check),
            build_mark(envelope.epoch(), 1, TAG_RESERVED_05, check),
            build_mark(envelope.epoch(), 1, TAG_DECISION, other_check),
        ] {
            let mut damaged = log.clone();
            damaged[starts[1] - MARK_LEN..].copy_from_slice(&mark);
            assert_refuses(&damaged, &envelope, starts[0]);
        }
    }
}

/// With the marks gone, an intact first record bounds the tail by its own
/// length, and a damaged one by the largest record. Both refuse two records.
#[test]
fn two_largest_alpha_records_without_marks_refuse() {
    for (suite, _, _) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        let [attestation, ..] = rest_of_entry(&decision);
        let (mut log, starts) = log_of(&envelope, &[decision, attestation]);
        for end in &starts[1..] {
            log[end - MARK_LEN..*end].fill(0);
        }
        assert_refuses(&log, &envelope, starts[0]);
        log[starts[0]] ^= 0xFF;
        assert_refuses(&log, &envelope, starts[0]);
    }
}

#[test]
fn one_byte_more_than_an_interrupted_alpha_append_can_leave_refuses() {
    let envelope = alpha_envelope();
    let (empty, starts) = log_of(&envelope, &[]);
    for (len, admitted) in [(19_136, true), (19_137, false)] {
        let mut log = empty.clone();
        log.resize(starts[0] + len, 0x5A);
        if admitted {
            assert_recovers(&log, &envelope, &[], starts[0]);
        } else {
            assert_refuses(&log, &envelope, starts[0]);
        }
    }

    // An intact record bounds the tail by its own length. For the standard
    // suite this is less than the bound above.
    for (suite, _, record_len) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        let (mut log, starts) = log_of(&envelope, &[decision]);
        log.truncate(starts[0] + record_len);
        log.resize(starts[0] + record_len + MARK_LEN, 0x5A);
        assert_recovers(&log, &envelope, &[], starts[0]);
        log.push(0x5A);
        assert_refuses(&log, &envelope, starts[0]);
    }
}

/// Both directions refuse a decision whose candidate is not exactly one
/// alpha root with the decision's volume, sequence and parent.
#[test]
fn a_candidate_that_is_not_the_decisions_alpha_root_is_refused() {
    let envelope = alpha_envelope();
    let volume = envelope.volume();
    let parent = GrainId::of(b"parent");
    let decided_at = Timestamp { secs: 1, nanos: 0 };
    for (suite, _, _) in SUITES {
        let good = alpha_root(suite, volume, 2, Some(parent), "c");
        let one_byte_over = [good.as_slice(), &[0]].concat();
        let one_byte_short = good[..good.len() - 1].to_vec();
        for (candidate, refusal) in [
            (good, None),
            (one_byte_over, Some(EncodeRecordError::CandidateNotARoot)),
            (one_byte_short, Some(EncodeRecordError::CandidateNotARoot)),
            (
                sample_root(volume, 2, Some(parent)),
                Some(EncodeRecordError::CandidateNotARoot),
            ),
            (
                alpha_root(suite, &other_volume(), 2, Some(parent), "c"),
                Some(EncodeRecordError::CandidateVolumeMismatch),
            ),
            (
                alpha_root(suite, volume, 3, Some(parent), "c"),
                Some(EncodeRecordError::CandidateSeqMismatch),
            ),
            (
                alpha_root(suite, volume, 2, Some(GrainId::of(b"other")), "c"),
                Some(EncodeRecordError::CandidateParentMismatch),
            ),
        ] {
            let candidate_id = GrainId::of(&candidate);
            let body = manual_decision_body(
                good_identity_bytes(candidate_id),
                2,
                Some(parent),
                decided_at,
                &candidate,
            );
            let record = Record::new(
                1,
                RecordBody::Decision {
                    identity: identity_of(candidate_id),
                    root_seq: 2,
                    base: Some(parent),
                    decided_at,
                    candidate: RootBytes::new(candidate).unwrap(),
                },
            )
            .unwrap();
            assert_eq!(encode_append(&envelope, &record).err(), refusal);

            let mut log = encode_envelope(&envelope).as_bytes().to_vec();
            let committed_len = log.len();
            let (bytes, mark) = manual_record(&envelope, 1, TAG_DECISION, &body);
            log.extend_from_slice(&bytes);
            log.extend_from_slice(&mark);
            if refusal.is_none() {
                assert_recovers(&log, &envelope, &[record], log.len());
            } else {
                assert_refuses(&log, &envelope, committed_len);
            }
        }
    }
}

#[test]
fn the_active_format_refuses_alpha_decisions() {
    for (suite, _, _) in SUITES {
        let (envelope, decision) = largest_alpha_decision(suite);
        let active = Envelope::new(envelope.volume().clone(), envelope.epoch());
        assert_eq!(
            encode_append(&active, &decision),
            Err(EncodeRecordError::CandidateNotARoot)
        );
        let (log, _) = log_of(&envelope, std::slice::from_ref(&decision));
        assert_eq!(
            classify(&log, envelope.volume()),
            Err(LogError {
                offset: 0,
                reason: LogErrorReason::UnknownVersion { version: 2 },
            })
        );

        // The same decision under the active version, committed by its mark.
        let mut body = Vec::new();
        codec::encode_record_body(
            &mut body,
            decision.body(),
            envelope.volume(),
            RootFormat::Alpha,
        )
        .unwrap();
        let (record, mark) = manual_record(&active, 1, TAG_DECISION, &body);
        let mut log = encode_envelope(&active).as_bytes().to_vec();
        let offset = log.len();
        log.extend_from_slice(&record);
        log.extend_from_slice(&mark);
        assert_eq!(
            classify(&log, active.volume()),
            Err(LogError {
                offset,
                reason: LogErrorReason::DamagedCommittedHistory,
            })
        );
    }
}

/// The fuzz corpus's alpha body seeds decode and re-encode exactly under
/// the probe's volume, so the probe reaches the alpha candidate check.
#[test]
fn the_alpha_fuzz_body_seeds_decode_and_re_encode_exactly() {
    let seeds: [&[u8]; 2] = [
        include_bytes!("../../../fuzz/corpus/authlog_classify/seed-body-alpha-standard"),
        include_bytes!("../../../fuzz/corpus/authlog_classify/seed-body-alpha-hybrid"),
    ];
    for seed in seeds {
        let (&tag, body) = seed.split_first().unwrap();
        assert_eq!(tag, TAG_DECISION);
        let decoded =
            codec::decode_record_body(tag, body, &test_volume(), RootFormat::Alpha).unwrap();
        let mut re = Vec::new();
        codec::encode_record_body(&mut re, &decoded, &test_volume(), RootFormat::Alpha).unwrap();
        assert_eq!(re, body);
    }
}
