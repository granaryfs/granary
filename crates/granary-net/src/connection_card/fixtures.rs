// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Independently framed vectors shared by the codec, profile store and CLI.
use granary_core::organization::OrganizationName;

use super::ConnectionCard;

/// The Bech32m characters, in the order of their 5-bit values.
///
/// The codec has its own copy. This one stays apart, so that a test can find
/// an error in either.
pub const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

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

/// Build an organization name for a fixture.
///
/// # Panics
/// Panics if the name is invalid.
#[must_use]
pub fn organization(name: &str) -> OrganizationName {
    OrganizationName::from_bytes(name.as_bytes()).unwrap_or_else(|error| panic!("{error}"))
}

/// Give a fixture card a different publisher key by flipping the point's sign bit.
#[must_use]
pub fn other_key(mut card: ConnectionCard) -> ConnectionCard {
    card.publisher_key[31] ^= 0x80;
    card
}

/// Appends the SHA-256 trailer that a card with the prefix `hrp` carries to `body`.
pub(super) fn payload(hrp: &str, body: &[u8]) -> Vec<u8> {
    let mut domain = b"granary.connection-card\0".to_vec();
    domain.extend_from_slice(hrp.as_bytes());
    domain.push(0);
    domain.extend_from_slice(body);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &domain);
    [body, digest.as_ref()].concat()
}

/// Splits `payload` into 5-bit symbols, independently of the codec's streaming
/// accumulator.
pub(super) fn symbols(payload: &[u8]) -> Vec<u8> {
    let bits: Vec<_> = payload
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1))
        .collect();
    bits.chunks(5)
        .map(|group| group.iter().fold(0, |sum, bit| (sum << 1) | bit) << (5 - group.len()))
        .collect()
}

/// Frames `symbols` as Bech32m text with the prefix `hrp`, independently of the
/// codec's checksum.
pub(super) fn frame(hrp: &str, symbols: &[u8]) -> String {
    let generators = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let expanded = hrp
        .bytes()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|byte| byte & 31));
    let sum = expanded
        .chain(symbols.iter().copied())
        .chain([0; 6])
        .fold(1u32, |state, symbol| {
            let high = state >> 25;
            generators.iter().enumerate().fold(
                ((state & 0x1ff_ffff) << 5) ^ u32::from(symbol),
                |sum, (bit, generator)| {
                    if high & (1 << bit) == 0 {
                        sum
                    } else {
                        sum ^ generator
                    }
                },
            )
        })
        ^ 0x2bc8_30a3;
    let character = |symbol: u32| {
        let byte = ALPHABET.get(symbol as usize);
        char::from(*byte.unwrap_or_else(|| panic!("invalid Bech32m symbol {symbol}")))
    };
    let chars: String = symbols
        .iter()
        .map(|&symbol| character(u32::from(symbol)))
        .collect();
    let check: String = (0..6)
        .rev()
        .map(|i| character((sum >> (5 * i)) & 31))
        .collect();
    format!("{hrp}1{chars}{check}")
}

/// Builds the card text for any TLV `body`, with both checksums valid.
///
/// The body can hold fields that [`encode`](super::encode) does not emit. The
/// text holds `hrp` as it is given, and a card is only valid with a lowercase
/// one.
#[must_use]
pub fn card_with_body(hrp: &str, body: &[u8]) -> String {
    frame(hrp, &symbols(&payload(hrp, body)))
}
