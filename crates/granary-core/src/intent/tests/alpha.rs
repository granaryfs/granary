// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Registrations and readbacks that carry alpha roots.

use super::*;
use crate::intent::alpha::{decode_readback, decode_register, encode_readback, encode_register};
use crate::root::alpha::{AlphaRootDoc, decode_root, encode_root, tests::alpha_vector};

/// The suite tags with the length of each suite's largest frame.
const SUITES: [(u8, usize); 2] = [(1, 7_761), (2, 7_954)];
/// The signed bytes of a [`root_for`] root for [`VOLUME`].
const PREFIX_LEN: usize = 204;
/// The signed bytes of a [`maximal_root`].
const MAXIMAL_PREFIX_LEN: usize = 542;

/// An alpha root for `volume` in the suite tagged `suite`; `seed` makes
/// distinct bytes. The evidence is synthetic.
pub(super) fn root_for(volume: &str, suite: u8, seed: u8) -> Vec<u8> {
    edited_root(suite, |doc| {
        doc.header.volume = vol(volume);
        doc.header.writer_uuid = [seed; WRITER_UUID_LEN];
    })
}

/// A root for `volume` with every variable field at its cap.
fn maximal_root(volume: &str, suite: u8, seed: u8) -> Vec<u8> {
    edited_root(suite, |doc| {
        doc.header.volume = vol(volume);
        doc.header.writer_uuid = [seed; WRITER_UUID_LEN];
        doc.header.seq = 2;
        doc.header.parent = Some(id(seed));
        doc.header.chunker_spec = "c".repeat(root::CHUNKER_SPEC_MAX);
    })
}

/// The fixed vector of a suite, encoded again after `edit`.
fn edited_root(suite: u8, edit: impl FnOnce(&mut AlphaRootDoc<'_>)) -> Vec<u8> {
    let vector = alpha_vector(suite);
    let mut doc = decode_root(&vector).unwrap().doc;
    edit(&mut doc);
    encode_root(&doc).unwrap()
}

fn rows_of(roots: &[Vec<u8>]) -> Vec<ReadbackRow<'_>> {
    roots
        .iter()
        .zip(1u8..)
        .map(|(root, n)| ReadbackRow {
            writer: writer(n),
            epoch: u64::from(n),
            generation: 100 + u64::from(n),
            root,
        })
        .collect()
}

/// A one-row readback around any root bytes.
fn readback_around(root: &[u8]) -> Vec<u8> {
    with_header(
        1,
        &[raw_row(3, 1, u32::try_from(root.len()).unwrap(), root)],
    )
}

/// A registration around any root bytes.
fn register_around(root: &[u8]) -> Vec<u8> {
    [&envelope(REGISTER_MAGIC, 1, 0xA1, 1), root].concat()
}

/// The signature step is handed the record and the exact signed bytes of the
/// received body, and a refusal by it refuses the registration.
#[test]
fn a_registration_hands_over_the_received_record_and_its_signed_bytes() {
    for (suite, _) in SUITES {
        let root = root_for(VOLUME, suite, 7);
        let body = encode_register(&writer(1), 4, &inst(I), 9, &root).unwrap();
        assert_eq!(body[ENVELOPE_LEN..], root);

        let mut calls = 0;
        let got = decode_register(&body, &vol(VOLUME), |received| {
            calls += 1;
            assert!(std::ptr::eq(
                received.signed_prefix,
                std::ptr::from_ref(&body[ENVELOPE_LEN..ENVELOPE_LEN + PREFIX_LEN])
            ));
            assert_eq!(received.doc, decode_root(&root).unwrap().doc);
            assert_eq!(received.id(), GrainId::of(&root));
            true
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(
            got,
            Registration {
                writer: writer(1),
                epoch: 4,
                instance: inst(I),
                generation: 9,
                root: &root,
            }
        );
        assert_eq!(got.root_id(), GrainId::of(&root));
        assert_eq!(
            decode_register(&body, &vol(VOLUME), |_| false),
            Err(Error::RootBadSignature)
        );
        assert_eq!(
            decode_register(&body, &vol(OTHER_VOLUME), |_| {
                panic!("a signature was checked before the volume")
            }),
            Err(Error::RootWrongVolume)
        );
    }
}

/// Sixteen rows at the largest frame of either suite read back whole, and a
/// seventeenth is refused by both directions.
#[test]
fn sixteen_rows_of_the_largest_roots_read_back() {
    let volume = "v".repeat(root::VOLUME_NAME_MAX);
    for (suite, frame_max) in SUITES {
        let roots: Vec<Vec<u8>> = (1..=17).map(|n| maximal_root(&volume, suite, n)).collect();
        assert!(roots.iter().all(|root| root.len() == frame_max));
        let rows = rows_of(&roots[..16]);
        let body = encode_readback(16, &rows).unwrap();
        assert_eq!(body.len(), 20 + 16 * (36 + frame_max));

        let mut seen = Vec::new();
        let got = decode_readback(&body, &vol(&volume), |received| {
            seen.push((received.id(), received.signed_prefix.to_vec()));
            true
        })
        .unwrap();
        assert_eq!(got.cursor, 16);
        assert_eq!(got.rows, rows);
        let expected: Vec<_> = rows
            .iter()
            .map(|row| (row.root_id(), row.root[..MAXIMAL_PREFIX_LEN].to_vec()))
            .collect();
        assert_eq!(seen, expected);

        assert_eq!(
            encode_readback(17, &rows_of(&roots)),
            Err(Error::CountOverCeiling)
        );
        let mut over = body;
        over[18..20].copy_from_slice(&17u16.to_be_bytes());
        over.extend_from_slice(&raw_row(
            17,
            1,
            u32::try_from(frame_max).unwrap(),
            &roots[16],
        ));
        assert_eq!(
            decode_readback(&over, &vol(&volume), |_| true),
            Err(Error::CountOverCeiling)
        );
    }
}

/// A bad last row, a surplus byte or a missing row refuses the whole readback
/// before any signature is checked, and the first refused signature ends the
/// checks.
#[test]
fn a_readback_checks_every_record_before_any_signature() {
    let mut roots: Vec<Vec<u8>> = (1..=16).map(|n| root_for(VOLUME, 1 + n % 2, n)).collect();
    let body = encode_readback(16, &rows_of(&roots)).unwrap();
    let mut calls = 0;
    let got = decode_readback(&body, &vol(VOLUME), |received| {
        calls += 1;
        received.doc.header.writer_uuid[0] != 5
    });
    assert_eq!(got, Err(Error::RootBadSignature));
    assert_eq!(calls, 5);

    let trailing = [body.as_slice(), &[0]].concat();
    let mut short = encode_readback(16, &rows_of(&roots[..15])).unwrap();
    short[18..20].copy_from_slice(&16u16.to_be_bytes());
    for (body, want) in [
        (trailing, Error::TrailingBytes),
        (short, Error::CountMismatch),
    ] {
        let got = decode_readback(&body, &vol(VOLUME), |_| {
            panic!("a signature was checked before the body")
        });
        assert_eq!(got, Err(want));
    }

    for (last, want) in [
        (root_for(OTHER_VOLUME, 1, 16), Error::RootWrongVolume),
        (super::root(16), Error::RootLegacyFormat),
        (
            root_for(VOLUME, 1, 16)[..1000].to_vec(),
            Error::RootInvalid(DecodeError::Truncated),
        ),
    ] {
        roots[15] = last;
        let rows: Vec<Vec<u8>> = rows_of(&roots)
            .iter()
            .map(|row| {
                let len = u32::try_from(row.root.len()).unwrap();
                raw_row(row.writer[0], row.generation, len, row.root)
            })
            .collect();
        let body = with_header(16, &rows);
        let got = decode_readback(&body, &vol(VOLUME), |_| {
            panic!("a signature was checked before the body")
        });
        assert_eq!(got, Err(want));
    }
}

/// Both bodies, in both directions, refuse each malformed record by name. Empty and over-long
/// roots are refused before the record decoder runs.
#[test]
fn malformed_records_are_refused_by_name() {
    let invalid = |what| Error::RootInvalid(DecodeError::Invalid { what });
    for (suite, _) in SUITES {
        let good = root_for(VOLUME, suite, 1);
        let replaced = |at: usize, bytes: &[u8]| {
            let mut root = good.clone();
            root[at..at + bytes.len()].copy_from_slice(bytes);
            root
        };
        let selector = PREFIX_LEN - KEY_ID_LEN - 2;
        let mut cases = vec![
            (Vec::new(), Error::RootEmpty),
            (vec![0; ROOT_CAP + 1], Error::RootTooLong),
            (
                b"not a root".to_vec(),
                Error::RootInvalid(DecodeError::BadMagic),
            ),
            (super::root(1), Error::RootLegacyFormat),
            (
                replaced(9, &[2]),
                Error::RootInvalid(DecodeError::UnknownVersion { version: 2 }),
            ),
            (
                [good.as_slice(), &[0]].concat(),
                Error::RootInvalid(DecodeError::TrailingBytes { remaining: 1 }),
            ),
            (
                // The other suite's tag with this suite's algorithm.
                replaced(selector, &[3 - suite]),
                invalid("alpha root suite and algorithm"),
            ),
            (
                // Ed25519 as the algorithm.
                replaced(selector + 1, &[1]),
                invalid("alpha root suite and algorithm"),
            ),
            (
                replaced(selector + 2, &[0; KEY_ID_LEN]),
                invalid("alpha root publisher fingerprint"),
            ),
            (
                replaced(11 + VOLUME.len(), &[0; 8]),
                invalid("root seq zero"),
            ),
        ];
        // Inside the envelope, the header, the selector, the key and the
        // signature, and one byte short of the whole record.
        for end in [
            9,
            60,
            PREFIX_LEN - 1,
            PREFIX_LEN,
            2_000,
            4_000,
            good.len() - 1,
        ] {
            cases.push((
                good[..end].to_vec(),
                Error::RootInvalid(DecodeError::Truncated),
            ));
        }
        for (root, want) in cases {
            let len = root.len();
            let register = register_around(&root);
            // The registration's own bound refuses an over-long root.
            let register_want = if want == Error::RootTooLong {
                Error::OverBound
            } else {
                want.clone()
            };
            assert_eq!(
                decode_register(&register, &vol(VOLUME), |_| true),
                Err(register_want),
                "suite {suite}, {len} bytes"
            );
            assert_eq!(
                decode_readback(&readback_around(&root), &vol(VOLUME), |_| true),
                Err(want.clone()),
                "suite {suite}, {len} bytes"
            );
            assert_eq!(
                encode_register(&writer(1), 1, &inst(I), 1, &root),
                Err(want.clone()),
                "suite {suite}, {len} bytes"
            );
            assert_eq!(
                encode_readback(1, &rows_of(&[root])),
                Err(want),
                "suite {suite}, {len} bytes"
            );
        }
    }
}

/// The functions that clients and servers call refuse alpha roots.
#[test]
fn the_active_functions_refuse_alpha_roots() {
    let want = Error::RootInvalid(DecodeError::UnknownVersion { version: 4 });
    for (suite, _) in SUITES {
        let root = root_for(VOLUME, suite, 1);
        let register = register_around(&root);
        assert!(decode_register(&register, &vol(VOLUME), |_| true).is_ok());
        assert_eq!(
            crate::intent::decode_register(&register, &vol(VOLUME), accept),
            Err(want.clone())
        );
        let readback = readback_around(&root);
        assert!(decode_readback(&readback, &vol(VOLUME), |_| true).is_ok());
        assert_eq!(
            crate::intent::decode_readback(&readback, &vol(VOLUME), accept),
            Err(want.clone())
        );
        assert_eq!(
            crate::intent::encode_register(&writer(1), 1, &inst(I), 1, &root),
            Err(want.clone())
        );
        assert_eq!(
            crate::intent::encode_readback(1, &rows_of(&[root])),
            Err(want.clone())
        );
    }
}
