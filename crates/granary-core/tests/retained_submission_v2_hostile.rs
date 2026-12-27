// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
//! Retained-submission compatibility and malformed records built from the golden vectors.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "vector helpers below sit outside #[test] fns (test code, standards rule 3)"
)]

use granary_core::retained_submission::{self as r, CHECK_CONTEXT, Error};

/// Reads the committed binary vectors in name order.
fn vectors() -> Vec<(String, Vec<u8>)> {
    let dir = format!(
        "{}/tests/vectors/retained-submission",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "bin"))
        .map(|p| {
            (
                p.file_stem().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(&p).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

fn repair(bytes: &mut [u8]) {
    let len = u32::try_from(bytes.len()).unwrap();
    bytes[10..14].copy_from_slice(&len.to_be_bytes());
    let end = bytes.len() - 32;
    let check = blake3::derive_key(CHECK_CONTEXT, &bytes[..end]);
    bytes[end..].copy_from_slice(&check);
}

/// Splice the body (everything before the check) and repair length and check.
fn edit(bytes: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut body = bytes[..bytes.len() - 32].to_vec();
    f(&mut body);
    body.extend_from_slice(&[0; 32]);
    repair(&mut body);
    body
}

/// Format 1 supplies neither exemptions nor source evidence and writes as format 2.
#[test]
fn retained_v2_v1_reads_back_with_zero_exemptions_and_upgrades() {
    let mut seen = 0;
    for (name, bytes) in vectors()
        .into_iter()
        .filter(|(name, _)| !name.starts_with("v2-") && !name.starts_with("v3-"))
    {
        assert_eq!(&bytes[8..10], &[0, 1], "{name}: not a v1 vector");
        let value = r::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(value.unavailable_exemptions, 0, "{name}");
        assert_eq!(value.frozen.source_directory, None, "{name}");
        let upgraded = r::encode(&value).unwrap();
        assert_eq!(&upgraded[8..10], &[0, 2], "{name}");
        assert_eq!(upgraded.len(), bytes.len() + 2, "{name}");
        assert_eq!(r::decode(&upgraded).unwrap(), value, "{name}");
        seen += 1;
    }
    assert!(seen >= 16, "v1 vectors seen: {seen}");
}

/// All three wire layouts enforce their own fields, limits and exact length.
#[test]
fn retained_v2_v2_hostile_bytes_refuse() {
    let mut seen = [0; 3];
    for (name, bytes) in vectors() {
        let version = if name.starts_with("v3-") {
            3_u16
        } else if name.starts_with("v2-") {
            2
        } else {
            1
        };
        assert_eq!(&bytes[8..10], &version.to_be_bytes(), "{name}");
        let field = bytes.len() - 34..bytes.len() - 32;
        // Unsupported versions, with a valid check.
        for unknown in [0_u16, 4, 0x0102, 0x0200, 0xffff] {
            let hostile = edit(&bytes, |b| b[8..10].copy_from_slice(&unknown.to_be_bytes()));
            assert_eq!(
                r::decode(&hostile),
                Err(Error::Version(unknown)),
                "{name} v{unknown}"
            );
        }
        // Trailing bytes, in every version.
        for extra in [1_usize, 2, 3, 34] {
            let hostile = edit(&bytes, |b| b.extend(std::iter::repeat_n(0, extra)));
            assert!(
                r::decode(&hostile).is_err(),
                "{name}: {extra} trailing bytes accepted"
            );
        }
        // Truncation at every length without a repaired check, and of the tail with one.
        for len in 0..bytes.len() {
            assert!(
                r::decode(&bytes[..len]).is_err(),
                "{name}: prefix {len} accepted"
            );
        }
        for cut in [1_usize, 2, 3] {
            let hostile = edit(&bytes, |b| b.truncate(b.len() - cut));
            assert!(
                r::decode(&hostile).is_err(),
                "{name}: tail cut {cut} accepted"
            );
        }
        if version >= 2 {
            let honest = r::decode(&bytes).unwrap();
            assert_eq!(
                honest.frozen.source_directory.is_some(),
                version == 3,
                "{name}"
            );
            assert_eq!(r::encode(&honest).unwrap(), bytes, "{name}");
            for count in [1025_u16, 1026, 2048, 0x8000, 0xffff] {
                let hostile = edit(&bytes, |b| {
                    let at = b.len() - 2;
                    b[at..].copy_from_slice(&count.to_be_bytes());
                });
                assert!(
                    r::decode(&hostile).is_err(),
                    "{name}: count {count} accepted"
                );
            }
            // The count changed without the check must not decode.
            let mut unchecked = bytes.clone();
            unchecked[field.clone()].copy_from_slice(&7_u16.to_be_bytes());
            if honest.unavailable_exemptions != 7 {
                assert_eq!(r::decode(&unchecked), Err(Error::BadCheck), "{name}");
            }
            // A payload with a count cannot be read as format 1.
            let relabelled = edit(&bytes, |b| b[8..10].copy_from_slice(&[0, 1]));
            assert!(
                r::decode(&relabelled).is_err(),
                "{name}: body with count accepted as format 1"
            );
            // The count is mandatory even when it is zero.
            let stripped = edit(&bytes, |b| b.truncate(b.len() - 2));
            assert!(
                r::decode(&stripped).is_err(),
                "{name}: body without its count accepted"
            );
            if version == 3 {
                let relabelled = edit(&bytes, |b| b[8..10].copy_from_slice(&[0, 2]));
                assert!(
                    r::decode(&relabelled).is_err(),
                    "{name}: format 2 accepted source evidence"
                );
            }
        } else {
            // A v1 payload relabelled v2 has no field to read.
            let relabelled = edit(&bytes, |b| b[8..10].copy_from_slice(&[0, 2]));
            assert!(
                r::decode(&relabelled).is_err(),
                "{name}: v1 body accepted as v2"
            );
            // v1 carrying a count.
            for count in [0_u16, 1, 64] {
                let hostile = edit(&bytes, |b| b.extend_from_slice(&count.to_be_bytes()));
                assert!(
                    r::decode(&hostile).is_err(),
                    "{name}: v1 with count {count} accepted"
                );
            }
        }
        seen[usize::from(version - 1)] += 1;
    }
    let [v1, v2, v3] = seen;
    assert!(
        v1 >= 16 && v2 >= 18 && v3 >= 1,
        "vectors by format: {seen:?}"
    );
}
