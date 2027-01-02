// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Tests that keep version 1 and version 2 logs apart.

use super::super::classify::classify_with_format;
use super::alpha::{alpha_envelope, alpha_root, assert_recovers, assert_refuses, log_of};
use super::*;
use crate::signature::SignatureSuite;
use crate::testkit::authlog_classify_probe;

/// Each format with its version, the other version and the largest record.
const VERSIONS: [(RootFormat, u16, u16, usize); 2] = [
    (RootFormat::V1, 1, 2, 4_642),
    (RootFormat::Alpha, 2, 1, 19_136),
];

/// An envelope for `volume` in `format`, a small decision for it, its
/// attestation, and its landed and lost outcomes.
pub(super) fn entry(format: RootFormat, volume: VolumeName) -> (Envelope, [Record; 4]) {
    let candidate = match format {
        RootFormat::V1 => sample_root(&volume, 1, None),
        RootFormat::Alpha => alpha_root(SignatureSuite::Mldsa87, &volume, 1, None, "c"),
    };
    let records = [
        first_decision_of(&candidate, 1),
        standard_attestation(1, &candidate),
        standard_landed(1, &candidate),
        standard_lost(1, &candidate, GrainId::of(b"occupant")),
    ];
    (Envelope::with_format(volume, test_epoch(), format), records)
}

// Fixed bytes for the records of `entry` with an alpha root.
const ENVELOPE_V2_HEX: &str = "47524e414c4f47000002004205766f6c2d610102030405060708090a0b0c0d0e0f10da755f4d7e05be2f2928abde36e46a9\
2f20bbc2386f5513dca27e00c59c56f92";
const MARK_V2_HEX: &str = "47524e434f4d49540102030405060708090a0b0c0d0e0f10000000000000000101e6588291efbca1ecec52d1ff553f5e9b2\
00763214088919a0857c9bdc15ded6adfee8aa506846d9095f22e3b9716205127926402efd00b71d96c535d22e68c22";
const LANDED_V2_HEX: &str = "0300020102030405060708090a0b0c0d0e0f1000000000000000010000002f000231310004323232320002333301c93b806\
697447f0cb48175c974af804017013ab0a08d3986f99dbfea5cd7708550482943b166fb9a3d4da59a5494cc7d9476d630a8\
6dd4bb9755398ac13affd3";
const LOST_V2_HEX: &str = "0400020102030405060708090a0b0c0d0e0f10000000000000000100000050000231310004323232320002333301c93b806\
697447f0cb48175c974af804017013ab0a08d3986f99dbfea5cd77085018de1b2afaa714a5e7097f63b8e3edf581c68c25f\
9ef8d1d2ff91337ad578049da8962c977c6ca307af979f1f65e811124838a9b1a2337ea05ae77a9439e86dfd";
/// A complete version 2 log: a decision with a standard root, its
/// attestation and its landed outcome. The fuzz probe starts from it too.
const LOG_V2: &[u8] =
    include_bytes!("../../../fuzz/corpus/authlog_classify/seed-log-alpha-standard");

/// The switch to alpha roots changes this number on purpose.
#[test]
fn new_logs_have_the_active_version() {
    let envelope = Envelope::new(test_volume(), test_epoch());
    assert_eq!((envelope.version(), VERSION), (1, 1));
}

/// A change here is a change of the format, never of the code alone.
#[test]
fn version_2_bytes_are_pinned() {
    let (envelope, [decision, attestation, landed, lost]) = entry(RootFormat::Alpha, test_volume());
    assert_eq!(envelope, alpha_envelope());
    assert_eq!(
        hex_encode(encode_envelope(&envelope).as_bytes()),
        ENVELOPE_V2_HEX
    );
    let append = encode_append(&envelope, &decision).unwrap();
    assert_eq!(hex_encode(append.mark()), MARK_V2_HEX);
    for (outcome, pinned) in [(&landed, LANDED_V2_HEX), (&lost, LOST_V2_HEX)] {
        let append = encode_append(&envelope, outcome).unwrap();
        assert_eq!(hex_encode(append.record()), pinned);
    }

    let records = [decision, attestation, landed];
    let (log, _) = log_of(&envelope, &records);
    assert!(log == LOG_V2, "the encoder does not write the fixed log");
    assert_recovers(LOG_V2, &envelope, &records, LOG_V2.len());
}

#[test]
fn each_format_refuses_the_other_version_at_the_envelope() {
    for (format, version, _, _) in VERSIONS {
        let other = match format {
            RootFormat::V1 => RootFormat::Alpha,
            RootFormat::Alpha => RootFormat::V1,
        };
        let (envelope, [decision, attestation, landed, _]) = entry(format, test_volume());
        assert_eq!(envelope.version(), version);
        let records = [decision, attestation, landed];
        let (log, starts) = log_of(&envelope, &records);
        for (len, committed) in [
            (starts[0], 0),
            (starts[3], 3),
            // Torn inside the last mark, inside the last record and inside
            // the decision.
            (starts[3] - 1, 2),
            (starts[2] + 1, 2),
            (starts[1] - MARK_LEN - 1, 0),
        ] {
            let log = &log[..len];
            assert_recovers(log, &envelope, &records[..committed], starts[committed]);
            assert_eq!(
                classify_with_format(log, envelope.volume(), other),
                Err(LogError {
                    offset: 0,
                    reason: LogErrorReason::UnknownVersion { version },
                }),
                "{len} bytes of a version {version} log"
            );
        }
    }
}

#[test]
fn neither_format_reads_an_unknown_version() {
    for (format, ..) in VERSIONS {
        let (envelope, _) = entry(format, test_volume());
        for version in [0, 3, u16::MAX] {
            let log = with_version(
                encode_envelope(&envelope).as_bytes(),
                8,
                version,
                ENVELOPE_CONTEXT,
            );
            assert_eq!(
                classify_with_format(&log, envelope.volume(), format),
                Err(LogError {
                    offset: 0,
                    reason: LogErrorReason::UnknownVersion { version },
                })
            );
        }
    }
}

/// Only the version differs, so nothing else can refuse the record. With a
/// valid mark it is damaged history, and without one it is a tail within
/// the limit of the log's own version.
#[test]
fn a_record_of_the_other_version_is_never_accepted() {
    for (format, _, other_version, largest) in VERSIONS {
        let (envelope, [decision, attestation, ..]) = entry(format, test_volume());
        let records = [decision, attestation];
        let (log, starts) = log_of(&envelope, &records);
        for (index, record) in records.iter().enumerate() {
            let start = starts[index];
            let relabelled = with_version(
                &log[start..starts[index + 1] - MARK_LEN],
                1,
                other_version,
                RECORD_CONTEXT,
            );
            let check = *relabelled.last_chunk().unwrap();
            let mark = build_mark(envelope.epoch(), record.seq(), record.body().tag(), check);

            let mut log = [&log[..start], &relabelled, &mark].concat();
            assert_refuses(&log, &envelope, start);
            log.truncate(log.len() - MARK_LEN);
            assert_recovers(&log, &envelope, &records[..index], start);
            log.resize(start + largest, 0);
            assert_recovers(&log, &envelope, &records[..index], start);
            log.push(0);
            assert_refuses(&log, &envelope, start);
        }
    }
}

/// The contexts of the marks are the same in both versions, so a committed
/// pair from a log of the other version is evidence of a commit. The landed
/// outcome fits the limit of either version, so only its mark refuses it.
#[test]
fn a_committed_pair_of_the_other_version_refuses() {
    let [v1, v2] = [RootFormat::V1, RootFormat::Alpha].map(|format| {
        let (envelope, [decision, attestation, landed, _]) = entry(format, test_volume());
        let (log, starts) = log_of(&envelope, &[decision, attestation, landed]);
        (envelope, log, starts)
    });
    for ((envelope, log, starts), (_, other_log, other_starts)) in [(&v1, &v2), (&v2, &v1)] {
        let mut mixed = [&log[..starts[0]], &other_log[other_starts[2]..]].concat();
        assert_refuses(&mixed, envelope, starts[0]);
        mixed.truncate(mixed.len() - MARK_LEN);
        assert_recovers(&mixed, envelope, &[], starts[0]);
    }
}

#[test]
fn the_probe_reads_each_version_for_any_volume() {
    for (format, ..) in VERSIONS {
        for volume in [test_volume(), other_volume()] {
            let (envelope, [decision, ..]) = entry(format, volume);
            let (log, _) = log_of(&envelope, &[decision]);
            assert_eq!(authlog_classify_probe(&log), [format]);
        }
    }
}
