// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Independently framed vectors shared by the codec, profile store and CLI.
const CASES: &str = include_str!("../../tests/fixtures/connection_card_cases.txt");

pub(super) fn fixture_cases() -> impl Iterator<Item = (&'static str, &'static str, Vec<u8>)> {
    CASES.lines().map(|line| {
        let mut columns = line.split('\t');
        let (Some(name), Some(class), Some(hex), None) = (
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
        ) else {
            panic!("expected three columns in card fixture");
        };
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty(), "odd hex length for {name}");
        let raw = pairs
            .iter()
            .map(|pair| {
                let digits =
                    std::str::from_utf8(pair).unwrap_or_else(|error| panic!("{name}: {error}"));
                u8::from_str_radix(digits, 16).unwrap_or_else(|error| panic!("{name}: {error}"))
            })
            .collect();
        (name, class, raw)
    })
}

/// Decode one named connection-card vector.
///
/// # Panics
/// Panics for an unknown name or a malformed fixture row.
#[must_use]
pub fn fixture(name: &str) -> Vec<u8> {
    fixture_cases()
        .find_map(|(case_name, _, bytes)| (case_name == name).then_some(bytes))
        .unwrap_or_else(|| panic!("missing card fixture {name}"))
}
