// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use granary_core::binfmt::BIN_MAX_BYTES;
use proptest::prelude::*;

use super::{BinRangeError, parse_bin_range};

fn parsed(lines: &[&str]) -> Result<(u64, u32), BinRangeError> {
    parse_bin_range(lines).map(|extent| (extent.offset(), extent.byte_count()))
}

#[test]
fn an_accepted_range_maps_to_its_offset_and_byte_count() {
    let last_offset = BIN_MAX_BYTES - 1;
    for (line, expected) in [
        ("bytes=0-0", (0, 1)),
        ("bytes=100-199", (100, 100)),
        ("BYTES=0001-0002", (1, 2)),
        ("bytes=000-", (0, u32::MAX)),
        ("bytes=0-4294967293", (0, u32::MAX - 1)),
        ("bytes=0-4294967295", (0, u32::MAX)),
        ("bytes=0-18446744073709551615", (0, u32::MAX)),
        ("bytes=7-18446744073709551616", (7, u32::MAX)),
        (&format!("bytes={last_offset}-"), (last_offset, u32::MAX)),
    ] {
        assert_eq!(parsed(&[line]), Ok(expected), "{line}");
    }
}

#[test]
fn a_well_formed_start_at_or_beyond_the_ceiling_is_beyond_the_bin() {
    for line in [
        &format!("bytes={BIN_MAX_BYTES}-"),
        &format!("bytes={BIN_MAX_BYTES}-{BIN_MAX_BYTES}"),
        "bytes=18446744073709551615-18446744073709551615",
        "bytes=18446744073709551616-",
        "bytes=18446744073709551616-00018446744073709551616",
    ] {
        assert_eq!(
            parsed(&[line]),
            Err(BinRangeError::OffsetBeyondBin),
            "{line}"
        );
    }
}

#[test]
fn a_malformed_field_is_refused_before_the_ceiling() {
    for line in [
        "",
        "bytes",
        "bytes=",
        "bytes=-",
        "bytes=-1",
        "bytes=1",
        "items=0-1",
        "bytes =0-1",
        "bytes= 0-1",
        "bytes=0-1 ",
        "bytes=+0-1",
        "bytes=0-+1",
        "bytes=0--1",
        "bytes=0-1,2-3",
        "bytes=0-1,",
        "bytes=0x1-0x2",
        "bytes=\u{0661}-\u{0662}",
        "bytes=2-1",
        "bytes=0100-099",
        "bytes=18446744073709551616-1",
        "bytes=18446744073709551617-18446744073709551616",
        "bytes=18446744073709551616-x",
    ] {
        assert_eq!(parsed(&[line]), Err(BinRangeError::Malformed), "{line:?}");
    }
}

#[test]
fn anything_but_one_field_is_malformed() {
    for lines in [
        &[][..],
        &["bytes=0-1", "bytes=0-1"],
        &["bytes=0-1", ""],
        &["bytes=18446744073709551616-", "bytes=0-1"],
    ] {
        assert_eq!(parsed(lines), Err(BinRangeError::Malformed), "{lines:?}");
    }
}

/// Values around the bin ceiling and the `u32` and `u64` limits, and any
/// `u128` between them.
fn position() -> impl Strategy<Value = u128> {
    let near = |limit: u128| limit - 2..=limit + 2;
    prop_oneof![
        0..=8_u128,
        near(BIN_MAX_BYTES.into()),
        near(u32::MAX.into()),
        near(u64::MAX.into()),
        any::<u128>(),
    ]
}

proptest! {
    /// A `u128` holds every generated position, so plain arithmetic gives the
    /// expected answer where the parser cannot use a `u64`.
    #[test]
    fn numerals_wider_than_a_u64_match_u128_arithmetic(
        start in position(),
        end in proptest::option::of(position()),
        start_zeros in 0..4_usize,
        end_zeros in 0..4_usize,
    ) {
        let last = end.map_or_else(String::new, |end| format!("{}{end}", "0".repeat(end_zeros)));
        let line = format!("bytes={}{start}-{last}", "0".repeat(start_zeros));
        let expected = if end.is_some_and(|end| end < start) {
            Err(BinRangeError::Malformed)
        } else if start >= u128::from(BIN_MAX_BYTES) {
            Err(BinRangeError::OffsetBeyondBin)
        } else {
            let width = end.map_or(u128::MAX, |end| (end - start).saturating_add(1));
            Ok((
                u64::try_from(start).unwrap(),
                u32::try_from(width).unwrap_or(u32::MAX),
            ))
        };
        prop_assert_eq!(parsed(&[&line]), expected, "{}", line);
    }

    #[test]
    fn any_field_is_refused_or_names_bytes_inside_the_ceiling(
        line in "(bytes=)?[-+0-9, x\u{0661}]{0,48}",
    ) {
        if let Ok((offset, byte_count)) = parsed(&[&line]) {
            prop_assert!(offset < BIN_MAX_BYTES);
            prop_assert!(byte_count > 0);
        }
    }
}
