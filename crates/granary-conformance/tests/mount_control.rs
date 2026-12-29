// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Canonical wire properties without generator dependencies in core.

use granary_core::{hash::GrainId, mount_control::*};
use proptest::prelude::*;

/// Builds legal legacy, read-only and writable control bodies for round-trip checks.
#[expect(
    clippy::too_many_lines,
    reason = "the full fixtures pin the wire fields together"
)]
fn messages(instance: Instance, key: MountKey, seq: u64, elapsed_ms: u64) -> Vec<Message> {
    let mut messages = vec![
        Message::Hello(Hello {
            instance,
            key,
            mode: Mode::ReadOnly,
        }),
        Message::Hello(Hello {
            instance,
            key,
            mode: Mode::Writable {
                bound_seconds: 30,
                store: b"store".to_vec(),
            },
        }),
        Message::Stop { instance, key },
        Message::Accepted(instance),
        Message::Final {
            instance,
            result: ResultKind::RuntimeFailure,
            report: None,
        },
    ];
    for reason in [
        Reject::Starting,
        Reject::IdentityMismatch,
        Reject::MalformedRequest,
        Reject::Busy,
        Reject::Closing,
        Reject::CoordinatorLost,
    ] {
        messages.push(Message::Reject(reason));
    }
    for (kind, result) in [
        (ReportKind::Committed(seq), ResultKind::Clean),
        (ReportKind::Committed(seq), ResultKind::RuntimeFailure),
        (ReportKind::Committed(seq), ResultKind::CacheCloseFailed),
        (ReportKind::Clean, ResultKind::Clean),
        (ReportKind::Bound, ResultKind::Stopped),
        (ReportKind::Signal, ResultKind::Stopped),
        (ReportKind::UnknownCut, ResultKind::Stopped),
        (
            ReportKind::Failed(FailureClass::Io),
            ResultKind::RuntimeFailure,
        ),
        (ReportKind::Internal, ResultKind::RuntimeFailure),
        (ReportKind::Fenced, ResultKind::Fenced),
    ] {
        messages.push(Message::Final {
            instance,
            result,
            report: Some(Report {
                kind,
                elapsed_ms,
                residue: None,
            }),
        });
    }
    messages.push(Message::AskStatus {
        instance,
        key,
        mark: 0x4000_0001,
    });
    let quiet = Status {
        instance,
        started: seq.cast_signed(),
        volume: "tools".to_owned(),
        server: None,
        pins: Vec::new(),
        publisher_key: None,
        version: None,
        cache: None,
        unreachable_since: None,
        read_failure: None,
        publication: None,
    };
    let full = Status {
        volume: "example.com/tools".to_owned(),
        server: Some("https://granary.example:8443".to_owned()),
        pins: vec![[1; 32], [2; 32]],
        publisher_key: Some([3; 32]),
        version: Some(seq),
        cache: Some(CacheStatus {
            path: b"/cache/\xff".to_vec(),
            limit_bytes: 20,
            used_bytes: Some(elapsed_ms),
        }),
        unreachable_since: Some(-1),
        read_failure: Some(ReadFailure {
            code: ReadFailureCode::Damaged,
            at: 11,
        }),
        ..quiet.clone()
    };
    let writable = Status {
        publication: Some(PublicationStatus {
            stalled_since: Some(elapsed_ms.cast_signed()),
            stopped: Some(match seq % 3 {
                0 => CommitStopReason::OwnershipRefused,
                1 => CommitStopReason::StoreFailed,
                _ => CommitStopReason::ViewClosed,
            }),
            last_failure: Some(CommitFailure {
                code: 13,
                at: seq.cast_signed(),
            }),
            unsettled: elapsed_ms.is_multiple_of(2),
            unpublished_files: seq,
            unpublished_bytes: elapsed_ms,
            unpublished_changes: true,
            unpublished_unknown: false,
        }),
        ..full.clone()
    };
    messages.extend([quiet, full, writable].map(|status| Message::Status(Box::new(status))));
    messages
}
/// A status with every text and list at its limit.
fn largest_status() -> Status {
    Status {
        instance: [7; 16],
        started: i64::MAX,
        volume: "v".repeat(MAX_STATUS_VOLUME),
        server: Some("s".repeat(MAX_STATUS_SERVER)),
        pins: vec![[255; 32]; MAX_STATUS_PINS],
        publisher_key: Some([255; 32]),
        version: Some(u64::MAX),
        cache: Some(CacheStatus {
            path: vec![255; MAX_STATUS_CACHE],
            limit_bytes: u64::MAX,
            used_bytes: Some(u64::MAX),
        }),
        unreachable_since: Some(i64::MIN),
        read_failure: Some(ReadFailure {
            code: ReadFailureCode::Server,
            at: i64::MAX,
        }),
        publication: None,
    }
}
fn key() -> MountKey {
    MountKey {
        namespace_dev: 1,
        namespace_ino: 2,
        mount_id: 3,
        fuse_major: 0,
        fuse_minor: 4,
    }
}
#[expect(
    clippy::unwrap_used,
    reason = "fixed hexadecimal fixture bytes (standards rule 3)"
)]
fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn mount_control_vectors() {
    let mut expected = messages([7; 16], key(), 9, 12);
    expected.extend([
        Message::Final {
            instance: [7; 16],
            result: ResultKind::Clean,
            report: None,
        },
        Message::Final {
            instance: [7; 16],
            result: ResultKind::CacheCloseFailed,
            report: None,
        },
        Message::Hello(Hello {
            instance: [7; 16],
            key: key(),
            mode: Mode::Writable {
                bound_seconds: 3600,
                store: vec![255; 4096],
            },
        }),
        Message::Final {
            instance: [7; 16],
            result: ResultKind::RuntimeFailure,
            report: Some(Report {
                kind: ReportKind::Failed(FailureClass::Internal),
                elapsed_ms: u64::MAX,
                residue: Some(Residue {
                    files: u64::MAX,
                    bytes: u64::MAX,
                    operations: u64::MAX,
                }),
            }),
        },
        Message::Final {
            instance: [7; 16],
            result: ResultKind::Clean,
            report: Some(Report {
                kind: ReportKind::Committed(u64::MAX - 1),
                elapsed_ms: u64::MAX,
                residue: None,
            }),
        },
        Message::Status(Box::new(largest_status())),
    ]);
    let mut cases = 0;
    let rows: Vec<_> = include_str!("../vectors/mount-control.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(rows.len(), expected.len());
    for (line, message) in rows.into_iter().zip(&expected) {
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 2, "vector={line}");
        let bytes = unhex(fields[0]);
        assert_eq!(
            (encode(message).unwrap(), GrainId::of(&bytes).digest_hex()),
            (bytes.clone(), fields[1].to_owned())
        );
        assert_eq!(decode(&bytes), Ok(message.clone()));
        cases += 1;
    }
    assert_eq!(cases, expected.len());
    assert_eq!(cases, 31);
}

/// In-memory validation checks the same publication invariants as decoding.
#[test]
fn publication_status_validation_matches_the_codec() {
    for publication in [
        PublicationStatus {
            unpublished_bytes: 5,
            ..PublicationStatus::default()
        },
        PublicationStatus {
            unpublished_files: 1,
            ..PublicationStatus::default()
        },
        PublicationStatus {
            unpublished_unknown: true,
            unpublished_changes: true,
            ..PublicationStatus::default()
        },
        PublicationStatus {
            last_failure: Some(CommitFailure { code: 0, at: 0 }),
            ..PublicationStatus::default()
        },
    ] {
        let status = Status {
            publication: Some(publication),
            ..largest_status()
        };
        assert!(status.validate().is_err(), "{publication:?}");
        assert!(encode(&Message::Status(Box::new(status))).is_err());
    }
}

/// Pin wire refusals and check writable modes independently of the encoder's decode.
#[test]
fn mount_control_reject_vectors() {
    let mut cases = 0;
    for line in include_str!("../vectors/mount-control-rejects.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let mut fields = line.splitn(3, ' ');
        let positive = unhex(fields.next().unwrap());
        let malformed = unhex(fields.next().unwrap());
        let reason = fields.next().unwrap();
        let value = decode(&positive).unwrap();
        assert_eq!(encode(&value).unwrap(), positive);
        assert_eq!(decode(&malformed).unwrap_err().to_string(), reason);
        cases += 1;
    }
    assert_eq!(cases, 32);
    assert_eq!(
        (MAX_BODY, MAX_STORE_PATH, VERSION, MAGIC),
        (8192, 4096, 1, *b"GRNUMCTL")
    );
    let invalid_modes = [
        Mode::Writable {
            bound_seconds: 0,
            store: b"store".to_vec(),
        },
        Mode::Writable {
            bound_seconds: 3601,
            store: b"store".to_vec(),
        },
        Mode::Writable {
            bound_seconds: 30,
            store: Vec::new(),
        },
        Mode::Writable {
            bound_seconds: 30,
            store: vec![1; 4097],
        },
        Mode::Writable {
            bound_seconds: 30,
            store: b"s\0tore".to_vec(),
        },
    ];
    let reason = "invalid mount control mode/bound/store";
    for mode in invalid_modes {
        assert_eq!(mode.validate().unwrap_err().to_string(), reason);
        assert_eq!(
            encode(&Message::Hello(Hello {
                instance: [7; 16],
                key: key(),
                mode
            }))
            .unwrap_err()
            .to_string(),
            reason
        );
    }
}

#[test]
fn mount_control_unknown_reject_vectors() {
    let mut cases = 0;
    for line in include_str!("../vectors/mount-control-rejects.txt")
        .lines()
        .filter(|line| line.ends_with("invalid mount control rejection"))
    {
        let mut fields = line.splitn(3, ' ');
        let positive = unhex(fields.next().unwrap());
        let malformed = unhex(fields.next().unwrap());
        assert_eq!(decode(&positive), Ok(Message::Reject(Reject::Starting)));
        assert_eq!(
            decode(&malformed).unwrap_err().to_string(),
            "invalid mount control rejection"
        );
        cases += 1;
    }
    assert_eq!(cases, 3, "unknown Reject reason vectors");
}

#[test]
fn mount_control_final_context_refusals() {
    let writable = Hello {
        instance: [7; 16],
        key: key(),
        mode: Mode::Writable {
            bound_seconds: 30,
            store: b"store".to_vec(),
        },
    };
    let readonly = Hello {
        mode: Mode::ReadOnly,
        ..writable.clone()
    };
    let final_message = Message::Final {
        instance: writable.instance,
        result: ResultKind::Clean,
        report: Some(Report {
            kind: ReportKind::Committed(9),
            elapsed_ms: 12,
            residue: None,
        }),
    };
    let absent = Message::Final {
        instance: writable.instance,
        result: ResultKind::RuntimeFailure,
        report: None,
    };
    let wrong_instance = Message::Final {
        instance: [8; 16],
        result: ResultKind::Clean,
        report: Some(Report {
            kind: ReportKind::Committed(9),
            elapsed_ms: 12,
            residue: None,
        }),
    };
    let mut cases = 0;
    for (hello, positive, malformed, reason) in [
        (
            &writable,
            final_message.clone(),
            wrong_instance,
            "invalid mount control instance",
        ),
        (
            &readonly,
            absent.clone(),
            final_message,
            "invalid mount control final result/report/mode",
        ),
        (
            &writable,
            absent.clone(),
            Message::Final {
                instance: writable.instance,
                result: ResultKind::Clean,
                report: None,
            },
            "invalid mount control final result/report/mode",
        ),
        (
            &readonly,
            absent,
            Message::Accepted(writable.instance),
            "invalid mount control message order",
        ),
    ] {
        assert_eq!(
            (
                hello.validate_final(&positive).map_err(|e| e.to_string()),
                hello.validate_final(&malformed).map_err(|e| e.to_string())
            ),
            (Ok(()), Err(reason.to_owned())),
            "hello={hello:?}; message={malformed:?}"
        );
        cases += 1;
    }
    assert_eq!(cases, 4);
}

#[test]
fn mount_control_encoder_refuses_invalid_shapes() {
    let mut cases = 0;
    for bad_key in [
        MountKey {
            namespace_ino: 0,
            ..key()
        },
        MountKey {
            mount_id: 0,
            ..key()
        },
    ] {
        let valid = Message::Stop {
            instance: [7; 16],
            key: key(),
        };
        assert_eq!(decode(&encode(&valid).unwrap()), Ok(valid));
        let malformed = Message::Stop {
            instance: [7; 16],
            key: bad_key,
        };
        assert_eq!(
            encode(&malformed).unwrap_err().to_string(),
            "invalid mount control mount key"
        );
        cases += 1;
    }
    for (result, kind, residue, reason) in [
        (
            ResultKind::Clean,
            ReportKind::Committed(0),
            None,
            "invalid mount control sequence",
        ),
        (
            ResultKind::Clean,
            ReportKind::Committed(u64::MAX),
            None,
            "invalid mount control sequence",
        ),
        (
            ResultKind::Clean,
            ReportKind::Committed(9),
            Some(Residue {
                files: 1,
                bytes: 2,
                operations: 3,
            }),
            "invalid mount control released residue",
        ),
        (
            ResultKind::Stopped,
            ReportKind::Committed(9),
            None,
            "invalid mount control final result/report/mode",
        ),
        (
            ResultKind::Clean,
            ReportKind::Failed(FailureClass::Io),
            None,
            "invalid mount control final result/report/mode",
        ),
    ] {
        let valid = Message::Final {
            instance: [7; 16],
            result: ResultKind::Clean,
            report: Some(Report {
                kind: ReportKind::Committed(9),
                elapsed_ms: 12,
                residue: None,
            }),
        };
        assert_eq!(decode(&encode(&valid).unwrap()), Ok(valid));
        let malformed = Message::Final {
            instance: [7; 16],
            result,
            report: Some(Report {
                kind,
                elapsed_ms: 12,
                residue,
            }),
        };
        assert_eq!(encode(&malformed).unwrap_err().to_string(), reason);
        cases += 1;
    }
    assert_eq!(cases, 7);
}

/// Makes one field of a status invalid.
type Change = fn(&mut Status);

/// Every status fits into one body, and each limit counts on its own.
#[test]
fn mount_control_status_limits() {
    let largest = largest_status();
    let bytes = encode(&Message::Status(Box::new(largest.clone()))).unwrap();
    assert_eq!(bytes.len(), 7_095);
    assert!(bytes.len() <= MAX_BODY);

    let extended = Message::Status(Box::new(Status {
        publication: Some(PublicationStatus {
            stalled_since: Some(i64::MIN),
            stopped: Some(CommitStopReason::ViewClosed),
            last_failure: Some(CommitFailure {
                code: 116,
                at: i64::MAX,
            }),
            unsettled: true,
            unpublished_files: u64::MAX,
            unpublished_bytes: u64::MAX,
            unpublished_changes: true,
            unpublished_unknown: false,
        }),
        ..largest.clone()
    }));
    let bytes = encode(&extended).unwrap();
    assert_eq!(bytes.len(), 7_133);
    assert!(bytes.len() <= MAX_BODY);
    assert_eq!(decode(&bytes), Ok(extended));

    let cache = |path: Vec<u8>| {
        Some(CacheStatus {
            path,
            limit_bytes: 1,
            used_bytes: None,
        })
    };
    let refused: [(&str, Change); 6] = [
        ("empty volume", |status| status.volume.clear()),
        ("long volume", |status| status.volume.push('v')),
        ("control character", |status| status.volume = "a\nb".into()),
        ("empty server", |status| status.server = Some(String::new())),
        ("long server", |status| {
            status.server = Some("s".repeat(MAX_STATUS_SERVER + 1));
        }),
        ("pins", |status| status.pins.push([0; 32])),
    ];
    let mut cases: Vec<(&str, Status)> = refused
        .into_iter()
        .map(|(name, change)| {
            let mut status = largest.clone();
            change(&mut status);
            (name, status)
        })
        .collect();
    for (name, path) in [
        ("empty path", Vec::new()),
        ("long path", vec![1; MAX_STATUS_CACHE + 1]),
        ("NUL in path", b"/a\0".to_vec()),
    ] {
        let status = Status {
            cache: cache(path),
            ..largest.clone()
        };
        cases.push((name, status));
    }
    assert_eq!(cases.len(), 9);
    for (name, status) in cases {
        assert_eq!(
            encode(&Message::Status(Box::new(status)))
                .unwrap_err()
                .to_string(),
            "invalid mount control status text or list",
            "{name}"
        );
    }
}

/// Each reason for a failed read has its own number, and comes back as itself.
#[test]
fn mount_control_read_failures() {
    let codes = [
        ReadFailureCode::Unreachable,
        ReadFailureCode::WrongPin,
        ReadFailureCode::Denied,
        ReadFailureCode::Missing,
        ReadFailureCode::Damaged,
        ReadFailureCode::Server,
        ReadFailureCode::Busy,
    ];
    let mut bodies = Vec::new();
    for (code, number) in codes.into_iter().zip(1_u8..) {
        let mut status = largest_status();
        status.read_failure = Some(ReadFailure { code, at: 5 });
        let message = Message::Status(Box::new(status));
        let bytes = encode(&message).unwrap();
        // The number comes before the time, which is last.
        assert_eq!(bytes[bytes.len() - 9], number, "{code:?}");
        assert_eq!(decode(&bytes), Ok(message));
        assert_eq!(ReadFailureCode::from_number(code.number()), Some(code));
        bodies.push(bytes);
    }
    let count = bodies.len();
    bodies.sort();
    bodies.dedup();
    assert_eq!((bodies.len(), count), (7, 7));
    for unknown in [0, 8, 255] {
        assert_eq!(ReadFailureCode::from_number(unknown), None);
    }
}

#[test]
fn mount_control_rejects_and_properties() {
    let values = messages([7; 16], key(), 9, 12);
    let mut cases = 0;
    for value in &values {
        let valid = encode(value).unwrap();
        assert_eq!(decode(&valid), Ok(value.clone()));
        let end = if matches!(
            value,
            Message::Hello(Hello {
                mode: Mode::Writable { .. },
                ..
            })
        ) {
            60
        } else {
            valid.len()
        };
        for cut in 0..end {
            assert!(
                decode(&valid[..cut]).is_err(),
                "truncation {cut}: {value:?}"
            );
            cases += 1;
        }
        if !matches!(
            value,
            Message::Hello(Hello {
                mode: Mode::Writable { .. },
                ..
            })
        ) {
            let mut tail = valid.clone();
            tail.push(0);
            let reason = if matches!(value, Message::Hello(_)) {
                "invalid mount control mode/bound/store"
            } else {
                "1 trailing bytes after object body"
            };
            assert_eq!(decode(&tail).unwrap_err().to_string(), reason);
        }
    }
    assert_eq!(frame_length(11_u32.to_be_bytes()), Ok(11));
    assert_eq!(frame_length(8192_u32.to_be_bytes()), Ok(8192));
    for length in [0, 10, 8193, u32::MAX] {
        assert_eq!(
            frame_length(length.to_be_bytes()).unwrap_err().to_string(),
            "invalid mount control body length (must be 11..=8192)"
        );
        cases += 1;
    }
    for (offset, byte, reason) in [
        (0, 0, "bad mount control magic"),
        (9, 2, "unknown mount control version 2"),
        (10, 9, "invalid mount control kind"),
    ] {
        let mut malformed = encode(&values[2]).unwrap();
        malformed[offset] = byte;
        assert_eq!(decode(&malformed).unwrap_err().to_string(), reason);
        cases += 1;
    }
    let hello = Hello {
        instance: [7; 16],
        key: key(),
        mode: Mode::Writable {
            bound_seconds: 30,
            store: b"store".to_vec(),
        },
    };
    for result in [
        ResultKind::Clean,
        ResultKind::RuntimeFailure,
        ResultKind::CacheCloseFailed,
    ] {
        assert!(
            hello
                .validate_final(&Message::Final {
                    instance: hello.instance,
                    result,
                    report: Some(Report {
                        kind: ReportKind::Committed(9),
                        elapsed_ms: 12,
                        residue: None
                    })
                })
                .is_ok()
        );
    }
    assert!(cases > 400, "nonempty reject corpus: {cases}");
}

proptest! {
    #[test]
    fn mount_control_unknown_reject_reason(tag in any::<u8>()) {
        let mut bytes = encode(&Message::Reject(Reject::Starting)).unwrap();
        *bytes.last_mut().unwrap() = tag;
        if (1..=6).contains(&tag) {
            prop_assert!(decode(&bytes).is_ok(), "registered Reject reason {tag}");
        } else {
            prop_assert_eq!(decode(&bytes).unwrap_err().to_string(), "invalid mount control rejection");
        }
    }
    #[test]
    fn mount_control_round_trips(instance in any::<[u8;16]>(),namespace_dev in any::<u64>(),namespace_ino in 1..=u64::MAX,mount_id in 1..=u32::MAX,fuse_major in any::<u32>(),fuse_minor in any::<u32>(),seq in 1..u64::MAX,elapsed_ms in any::<u64>()) {
        let key=MountKey{namespace_dev,namespace_ino,mount_id,fuse_major,fuse_minor};
        let mut cases=0;
        for value in messages(instance,key,seq,elapsed_ms) {
            let bytes=encode(&value).unwrap();
            prop_assert_eq!(decode(&bytes),Ok(value));
            prop_assert_eq!(encode(&decode(&bytes).unwrap()).unwrap(),bytes);
            cases+=1;
        }
        prop_assert_eq!(cases,25);
    }
    #[test]
    fn mount_control_raw_paths_and_residue(instance in any::<[u8;16]>(),bound_seconds in 1..=3600_u32,store in prop::collection::vec(1..=255_u8,1..=4096),elapsed_ms in any::<u64>(),files in any::<u64>(),bytes in any::<u64>(),operations in any::<u64>()) {
        let hello=Message::Hello(Hello{instance,key:key(),mode:Mode::Writable{bound_seconds,store}});
        let final_message=Message::Final{instance,result:ResultKind::RuntimeFailure,report:Some(Report{kind:ReportKind::Failed(FailureClass::Internal),elapsed_ms,residue:Some(Residue{files,bytes,operations})})};
        let mut cases=0;
        for value in [hello,final_message] {
            let bytes=encode(&value).unwrap();
            prop_assert_eq!(decode(&bytes),Ok(value));
            prop_assert_eq!(encode(&decode(&bytes).unwrap()).unwrap(),bytes);
            cases+=1;
        }
        prop_assert_eq!(cases,2);
    }
    #[test]
    fn mount_control_decoder_does_not_panic(bytes in prop::collection::vec(any::<u8>(),0..8300)) {
        if let Ok(value)=decode(&bytes) {prop_assert_eq!(encode(&value).unwrap(),bytes);}
    }
}
