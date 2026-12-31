// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use granary_core::encoding::parse_hex_into;
use proptest::prelude::*;

use super::super::CardError as Common;
use super::super::fixtures::{ALPHABET, card_with_body, fixture, frame, organization, symbols};
use super::{CardError, ConnectionCard, EndpointBudget, decode, encode, endpoint_budget};
use granary_core::signature::{
    KeyFingerprint, ParseKeyFingerprintError, SignatureAlgorithm, UnknownSignatureAlgorithm,
};

const HRP: &str = "grancard-v2";
const VECTORS: &str = include_str!("../../../tests/fixtures/connection_card_v2.txt");

/// Read each literal vector as its name, complete payload and encoded line.
fn vectors() -> impl Iterator<Item = (&'static str, Vec<u8>, &'static str)> {
    VECTORS.lines().map(|row| {
        let (name, row) = row.split_once('\t').unwrap();
        let (hex, text) = row.split_once('\t').unwrap();
        let mut bytes = vec![0; hex.len() / 2];
        parse_hex_into(hex, &mut bytes).unwrap();
        (name, bytes, text)
    })
}

/// Return the smallest vector's TLV body and complete encoded line.
fn smallest() -> (Vec<u8>, &'static str) {
    let (_, mut payload, text) = vectors().next().unwrap();
    payload.truncate(payload.len() - 32);
    (payload, text)
}

/// Build a fingerprint whose digest repeats the supplied byte.
fn fingerprint(octet: u8, id: u8) -> KeyFingerprint {
    KeyFingerprint::from_parts(SignatureAlgorithm::try_from(octet).unwrap(), [id; 32]).unwrap()
}

fn endpoint(len: usize) -> String {
    if len == 9 {
        return "https://a".to_owned();
    }
    format!("https://a/{}", "x".repeat(len - 10))
}

/// Build the expected settings for a vector with repeated label and ID bytes.
fn card(fingerprints: u8, pins: u8, label: usize, endpoint_len: usize) -> ConnectionCard {
    ConnectionCard {
        suggested_profile: super::super::ProfileName::parse(&vec![b'p'; label]).unwrap(),
        instance_id: [0x24; 16],
        endpoint: endpoint(endpoint_len),
        pins: (1..=pins).map(|n| [n; 32]).collect(),
        volume: granary_core::root::VolumeName::from_bytes(&vec![b'v'; label]).unwrap(),
        publisher_fingerprints: (1..=fingerprints)
            .map(|n| fingerprint(if n == 1 { 3 } else { 5 }, n))
            .collect(),
        organization: None,
    }
}

#[test]
fn v2_wire_vectors_pin_bytes_and_text() {
    let cases = [
        ("smallest", 1, 1, 1, 9, 512, 145, None),
        ("organization", 2, 1, 1, 9, 512, 184, Some("a.b".to_owned())),
        ("one-one", 1, 1, 63, 512, 512, 772, None),
        ("eight-one", 8, 1, 63, 512, 512, 1003, None),
        ("one-eight", 1, 8, 63, 512, 512, 996, None),
        ("eight-eight", 8, 8, 63, 309, 309, 1024, None),
        ("eight-eight-oversize", 8, 8, 63, 512, 309, 1227, None),
        ("short-labels", 8, 8, 1, 433, 433, 1024, None),
        (
            "max-organization",
            8,
            8,
            63,
            53,
            53,
            1024,
            Some(format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61))),
        ),
    ];
    assert_eq!(vectors().count(), cases.len());
    for ((name, payload, text), (expected_name, nf, np, label, len, available, size, org)) in
        vectors().zip(cases)
    {
        assert_eq!(name, expected_name);
        assert_eq!(payload.len(), size, "{name}");
        assert_eq!(frame(HRP, &symbols(&payload)), text, "{name}");
        let mut card = card(nf, np, label, len);
        card.organization = org.as_deref().map(organization);
        if name == "organization" {
            card.publisher_fingerprints[0] = fingerprint(3, 255);
        }
        assert_eq!(
            endpoint_budget(&card),
            Ok(EndpointBudget {
                available,
                remaining: available.checked_sub(len)
            }),
            "{name}"
        );
        if name == "eight-eight-oversize" {
            assert_eq!(
                encode(&card),
                Err(CardError::EndpointOverBudget { available: 309 })
            );
            assert_eq!(
                decode(text.as_bytes()),
                Err(CardError::Common(Common::RawTooLong))
            );
        } else {
            let decoded = decode(text.as_bytes()).unwrap();
            assert_eq!(decoded.card(), &card, "{name}");
            assert_eq!(decoded.canonical_text(), text);
            card.pins.reverse();
            card.publisher_fingerprints.reverse();
            assert_eq!(encode(&card).unwrap(), text, "{name}");
            card.endpoint.push('x');
            if len == available {
                let expected = if len == 512 {
                    CardError::Common(Common::Malformed("invalid card endpoint length"))
                } else {
                    CardError::EndpointOverBudget { available }
                };
                assert_eq!(encode(&card), Err(expected), "{name}");
            }
        }
    }
}

/// Replace a value in the smallest vector using its literal header offsets.
fn with_value(header: usize, old_len: usize, value: &[u8]) -> Vec<u8> {
    let (mut body, _) = smallest();
    body.splice(
        header + 1..header + 3 + old_len,
        u16::try_from(value.len())
            .unwrap()
            .to_be_bytes()
            .into_iter()
            .chain(value.iter().copied()),
    );
    body
}

fn decode_body(body: &[u8]) -> Result<super::DecodedCard, CardError> {
    decode(card_with_body(HRP, body).as_bytes())
}

#[track_caller]
fn refuses_body(body: &[u8], error: Common) {
    assert_eq!(decode_body(body), Err(CardError::Common(error)));
}

#[test]
fn v2_refuses_invalid_profiles_and_instances() {
    let long = [b'a'; 64];
    for name in [&b""[..], &long, b"-x", b"x-", b"X", b"a_b"] {
        refuses_body(
            &with_value(1, 1, name),
            Common::Malformed("invalid suggested profile name"),
        );
    }
    for instance in [&[1; 15][..], &[1; 17]] {
        refuses_body(
            &with_value(5, 16, instance),
            Common::Malformed("invalid instance ID length"),
        );
    }
    let error = Common::Malformed("card instance ID is all zero");
    refuses_body(&with_value(5, 16, &[0; 16]), error);
    let mut invalid = card(1, 1, 1, 9);
    invalid.instance_id = [0; 16];
    assert_eq!(encode(&invalid), Err(CardError::Common(error)));
}

#[test]
fn v2_refuses_invalid_endpoints_on_both_paths() {
    let long = endpoint(513);
    let mut card = card(1, 1, 1, 9);
    for (endpoint, reason) in [
        ("", "invalid card endpoint length"),
        (long.as_str(), "invalid card endpoint length"),
        ("https://ä", "card endpoint must be ASCII"),
        ("http://a", "must be an absolute https:// URL"),
        ("https://u@a", "endpoint userinfo is not permitted"),
        ("https://a/#x", "a base URL may not carry a fragment"),
        ("https://a/?x", "a base URL may not carry a query"),
        ("https://a/", "must not end in '/'"),
        ("https://a xyz", "invalid endpoint URL"),
        ("https://:81", "must name a host"),
        (
            "https://a:0",
            "the port must be one to five digits naming a number from 1 to 65535",
        ),
        (
            "https://a:8443[::1]",
            "brackets are allowed only around an IPv6 host, before an optional port",
        ),
        (
            "https://[localhost]",
            "a bracketed host must be an IPv6 address",
        ),
    ] {
        let error = Common::Malformed(reason);
        refuses_body(&with_value(24, 9, endpoint.as_bytes()), error);
        card.endpoint = endpoint.to_owned();
        assert_eq!(encode(&card), Err(CardError::Common(error)));
    }
    refuses_body(
        &with_value(24, 9, b"https://\xff"),
        Common::Malformed("card endpoint must be ASCII"),
    );
}

#[test]
fn v2_refuses_invalid_volume_organization_and_list_framing() {
    let long = [b'a'; 64];
    for (offset, len, value, error) in [
        (
            36,
            33,
            &b""[..],
            Common::Malformed("card is missing the server pin count"),
        ),
        (36, 33, b"\0", Common::InvalidPinCount),
        (36, 33, b"\x09", Common::InvalidPinCount),
        (
            36,
            33,
            b"\x01",
            Common::Malformed("card server pin count and length disagree"),
        ),
        (72, 1, b"", Common::Malformed("invalid card volume name")),
        (72, 1, &long, Common::Malformed("invalid card volume name")),
        (72, 1, b"X", Common::Malformed("invalid card volume name")),
        (
            76,
            34,
            b"",
            Common::Malformed("card is missing the publisher fingerprint count"),
        ),
        (
            76,
            34,
            b"\0",
            Common::Malformed("invalid publisher fingerprint count"),
        ),
        (
            76,
            34,
            b"\x09",
            Common::Malformed("invalid publisher fingerprint count"),
        ),
        (
            76,
            34,
            b"\x01",
            Common::Malformed("card publisher fingerprint count and length disagree"),
        ),
    ] {
        refuses_body(&with_value(offset, len, value), error);
    }
    let mut nine_pins = vec![9];
    let mut nine_fingerprints = vec![9];
    for n in 1..=9 {
        nine_pins.extend_from_slice(&[n; 32]);
        nine_fingerprints.push(3);
        nine_fingerprints.extend_from_slice(&[n; 32]);
    }
    refuses_body(&with_value(36, 33, &nine_pins), Common::InvalidPinCount);
    refuses_body(
        &with_value(76, 34, &nine_fingerprints),
        Common::Malformed("invalid publisher fingerprint count"),
    );
    let (body, _) = smallest();
    let long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(62));
    for invalid in [
        long.as_bytes(),
        b"a".as_slice(),
        b"ab",
        b"",
        b"a.1",
        b"a.1b",
        b"a.",
        b"a.B",
        b"a.-b",
        b"a..b",
    ] {
        let mut body = body.clone();
        body[0] = 7;
        body.extend_from_slice(&[0x0b, 0, u8::try_from(invalid.len()).unwrap()]);
        body.extend_from_slice(invalid);
        refuses_body(&body, Common::Malformed("invalid card organization name"));
    }
}

#[test]
fn v2_rejects_every_unassigned_or_reserved_algorithm() {
    for octet in 0..=255u8 {
        let first = [vec![2, octet], vec![1; 32], vec![5], vec![2; 32]].concat();
        let result = decode_body(&with_value(76, 34, &first));
        match octet {
            1 => assert_eq!(
                result,
                Err(CardError::InvalidFingerprint(
                    ParseKeyFingerprintError::Ed25519
                ))
            ),
            2 => assert_eq!(
                result,
                Err(CardError::InvalidFingerprint(
                    ParseKeyFingerprintError::ReservedAlgorithm(SignatureAlgorithm::Mldsa65)
                ))
            ),
            3..=5 => assert_eq!(
                result.unwrap().card().publisher_fingerprints,
                [fingerprint(octet, 1), fingerprint(5, 2)]
            ),
            6 => assert_eq!(
                result,
                Err(CardError::InvalidFingerprint(
                    ParseKeyFingerprintError::ReservedAlgorithm(
                        SignatureAlgorithm::Rfc10073Mldsa87P384
                    )
                ))
            ),
            _ => assert_eq!(
                result,
                Err(CardError::UnknownAlgorithm(UnknownSignatureAlgorithm(
                    octet
                )))
            ),
        }
    }
    let zero = [vec![2, 3], vec![0; 32], vec![5], vec![2; 32]].concat();
    assert_eq!(
        decode_body(&with_value(76, 34, &zero)),
        Err(CardError::InvalidFingerprint(
            ParseKeyFingerprintError::ZeroDigest
        ))
    );
}

/// Check encoder refusals for invalid sets and decoder refusals for noncanonical wire order.
#[test]
fn v2_refuses_noncanonical_sets_and_encoder_does_not_drop_entries() {
    let mut invalid = card(1, 1, 1, 9);
    for (pins, error) in [
        (vec![], Common::InvalidPinCount),
        ((1..=9).map(|n| [n; 32]).collect(), Common::InvalidPinCount),
        (vec![[0; 32]], Common::ZeroPin),
        (vec![[1; 32]; 2], Common::UnorderedPins),
    ] {
        invalid.pins = pins;
        assert_eq!(encode(&invalid), Err(CardError::Common(error)));
    }
    invalid.pins = vec![[1; 32]];
    for (fingerprints, reason) in [
        (vec![], "invalid publisher fingerprint count"),
        (
            (1..=9).map(|n| fingerprint(3, n)).collect(),
            "invalid publisher fingerprint count",
        ),
        (
            vec![fingerprint(3, 1); 2],
            "card publisher fingerprints must increase strictly",
        ),
    ] {
        invalid.publisher_fingerprints = fingerprints;
        assert_eq!(
            encode(&invalid),
            Err(CardError::Common(Common::Malformed(reason)))
        );
    }
    for (a, b) in [(0, 1), (1, 1), (2, 1)] {
        let pins = [vec![2], vec![a; 32], vec![b; 32]].concat();
        refuses_body(
            &with_value(36, 33, &pins),
            if a == 0 {
                Common::ZeroPin
            } else {
                Common::UnorderedPins
            },
        );
    }
    for ((a, a_digest), (b, b_digest)) in [((3, 2), (3, 1)), ((3, 1), (3, 1)), ((5, 1), (3, 1))] {
        let fingerprints = [vec![2, a], vec![a_digest; 32], vec![b], vec![b_digest; 32]].concat();
        refuses_body(
            &with_value(76, 34, &fingerprints),
            Common::Malformed("card publisher fingerprints must increase strictly"),
        );
    }
}

#[test]
fn v2_checks_all_tag_octets_and_does_not_fall_back() {
    let (body, text) = smallest();
    let expected = decode(text.as_bytes()).unwrap();
    for tag in 0..=255u8 {
        let id = tag & 0x7f;
        let mut mutated = body.clone();
        // Insert before a valid field where the ID permits it and keep the
        // rest of the original value intact.
        match id {
            1..=6 => mutated[[1, 5, 24, 36, 72, 76][usize::from(id) - 1]] = tag,
            0 => {
                mutated[0] = 7;
                mutated.splice(1..1, [tag, 0, 0]);
            }
            _ => {
                mutated[0] = 7;
                mutated.extend_from_slice(&[tag, 0, 3, b'a', b'.', b'b']);
                if id < 11 {
                    mutated[0] = 8;
                    mutated.extend_from_slice(b"\x0b\0\x03a.b");
                }
            }
        }
        let line = card_with_body(HRP, &mutated);
        let result = decode(line.as_bytes());
        let error = match tag {
            0 | 0x80 => Common::Malformed("card contains reserved field ID 0"),
            1..=6 | 0x8b => Common::Malformed("card field has the wrong critical bit"),
            8..=10 | 0x88..=0x8a => Common::Malformed("card contains a reserved field ID"),
            0x81..=0x86 => {
                assert_eq!(result, Ok(expected.clone()));
                continue;
            }
            0x87..=0xff => Common::UnsupportedCriticalField(tag),
            0x0b => {
                assert_eq!(
                    result.unwrap().card().organization,
                    Some(organization("a.b"))
                );
                continue;
            }
            _ => {
                let other = result.unwrap();
                assert_eq!(other.canonical_text(), line);
                let mut expected = expected.card().clone();
                if id < 11 {
                    expected.organization = Some(organization("a.b"));
                }
                assert_eq!(other.card(), &expected);
                continue;
            }
        };
        assert_eq!(result, Err(CardError::Common(error)), "tag {tag:#04x}");
    }
    assert_eq!(
        super::super::decode(text.as_bytes()),
        Err(Common::UnsupportedVersion(2))
    );
    let v1 = fixture("demo-v1");
    let wrong = decode(&v1).unwrap_err();
    assert_eq!(wrong, CardError::Common(Common::UnsupportedVersion(1)));
    assert_eq!(wrong.to_string(), "unsupported card version 1");
    for hrp in [
        "not-a-card",
        "grancard-v",
        "grancard-v0",
        "grancard-v02",
        "grancard-v2000",
        "grancard-vx",
    ] {
        let wrong_hrp = card_with_body(hrp, &body);
        assert_eq!(
            decode(wrong_hrp.as_bytes()),
            Err(CardError::Common(Common::Malformed(
                "invalid card human-readable prefix"
            )))
        );
    }
}

/// Check that the decoder consumes exactly the counted TLVs in strict ID order.
#[test]
fn v2_refuses_unconsumed_or_incomplete_tlvs() {
    let (body, _) = smallest();
    refuses_body(&[], Common::Malformed("card is missing the field count"));
    refuses_body(&[0], Common::Malformed("card field count is zero"));
    let mut changed = body.clone();
    changed[0] = 7;
    refuses_body(&changed, Common::Malformed("truncated card field header"));
    changed[0] = 5;
    refuses_body(
        &changed,
        Common::Malformed("card contains unconsumed body bytes"),
    );
    for (lo, hi, error) in [
        (
            1,
            5,
            Common::Malformed("card is missing the suggested profile"),
        ),
        (5, 24, Common::Malformed("card is missing the instance ID")),
        (24, 36, Common::Malformed("card is missing the endpoint")),
        (36, 72, Common::Malformed("card is missing the server pins")),
        (72, 76, Common::Malformed("card is missing the volume")),
        (
            76,
            113,
            Common::Malformed("card is missing publisher fingerprints"),
        ),
    ] {
        changed = body.clone();
        changed[0] = 5;
        changed.drain(lo..hi);
        refuses_body(&changed, error);
    }
    // Tag 0x05 repeats the volume ID with the critical bit clear.
    for tag in [0x05, 0x84, 0x85] {
        changed = body.clone();
        changed[76] = tag;
        refuses_body(
            &changed,
            Common::Malformed("card field IDs must increase strictly"),
        );
    }
    for byte in 0..=255 {
        changed = body.clone();
        changed.push(byte);
        refuses_body(
            &changed,
            Common::Malformed("card contains unconsumed body bytes"),
        );
        for (offset, len, description) in [
            (36, 33, "card server pin count and length disagree"),
            (
                76,
                34,
                "card publisher fingerprint count and length disagree",
            ),
        ] {
            let mut value = body[offset + 3..offset + 3 + len].to_vec();
            value.push(byte);
            refuses_body(
                &with_value(offset, len, &value),
                Common::Malformed(description),
            );
        }
    }
    for cut in 1..body.len() {
        let error = if [
            1, 2, 3, 5, 6, 7, 24, 25, 26, 36, 37, 38, 72, 73, 74, 76, 77, 78,
        ]
        .contains(&cut)
        {
            "truncated card field header"
        } else {
            "truncated card field value"
        };
        refuses_body(&body[..cut], Common::Malformed(error));
    }
}

#[test]
fn v2_checks_framing_case_both_checksums_and_limits() {
    let (_, text) = smallest();
    let decoded = decode(text.as_bytes()).unwrap();
    for edge in b" \t\n\x0b\x0c\r" {
        let upper = text.to_ascii_uppercase();
        let raw = [&[*edge], upper.as_bytes(), &[*edge]].concat();
        assert_eq!(decode(&raw), Ok(decoded.clone()));
        let raw = [&text.as_bytes()[..12], &[*edge], &text.as_bytes()[12..]].concat();
        assert_eq!(
            decode(&raw),
            Err(CardError::Common(Common::InvalidAsciiLine))
        );
    }
    let mixed = format!("G{}", &text[1..]);
    assert_eq!(
        decode(mixed.as_bytes()),
        Err(CardError::Common(Common::MixedCase))
    );
    for (name, payload, text) in vectors().filter(|(name, _, _)| *name != "eight-eight-oversize") {
        for cut in 0..text.len() {
            let error = match cut {
                0..=11 => Common::Malformed("card is missing the bech32m separator"),
                12..=17 => Common::Malformed("card has incomplete bech32m framing"),
                _ => Common::Bech32mChecksum,
            };
            assert_eq!(
                decode(&text.as_bytes()[..cut]),
                Err(CardError::Common(error)),
                "{name} cut at {cut}"
            );
        }
        for index in text.len() - 6..text.len() {
            let mut changed = text.as_bytes().to_vec();
            for &symbol in ALPHABET
                .iter()
                .filter(|&&symbol| symbol != text.as_bytes()[index])
            {
                changed[index] = symbol;
                assert_eq!(
                    decode(&changed),
                    Err(CardError::Common(Common::Bech32mChecksum))
                );
            }
        }
        for index in payload.len() - 32..payload.len() {
            let mut changed = payload.clone();
            changed[index] ^= 1;
            assert_eq!(
                decode(frame(HRP, &symbols(&changed)).as_bytes()),
                Err(CardError::Common(Common::Sha256Checksum))
            );
        }
        if payload.len() % 5 != 0 {
            let mut groups = symbols(&payload);
            *groups.last_mut().unwrap() |= 1;
            assert_eq!(
                decode(frame(HRP, &groups).as_bytes()),
                Err(CardError::Common(Common::InvalidPadding))
            );
        }
    }
}

#[test]
fn v2_rejects_every_binary_fixture_cut() {
    for (name, payload, _) in vectors() {
        for cut in 0..payload.len() {
            let text = frame(HRP, &symbols(&payload[..cut]));
            let error = match cut {
                0..=31 => Common::Malformed("card is too short"),
                32..=1024 => Common::Sha256Checksum,
                1025..=1104 => Common::TextTooLong,
                _ => Common::RawTooLong,
            };
            assert_eq!(
                decode(text.as_bytes()),
                Err(CardError::Common(error)),
                "{name} cut at {cut}"
            );
        }
    }
}

#[test]
fn v2_framing_caps_and_invalid_symbols() {
    let (_, text) = smallest();
    let mut invalid = text.as_bytes().to_vec();
    invalid[12] = b'b';
    assert_eq!(
        decode(&invalid),
        Err(CardError::Common(Common::Malformed(
            "invalid card bech32m character"
        )))
    );
    let short = frame(HRP, &symbols(&[0; 31]));
    assert_eq!(
        decode(short.as_bytes()),
        Err(CardError::Common(Common::Malformed("card is too short")))
    );
    let (_, maximal, text) = vectors()
        .find(|(name, _, _)| *name == "eight-eight")
        .unwrap();
    assert_eq!(text.len(), 1657);
    assert_eq!(maximal.len(), 1024);
    let mut raw = text.as_bytes().to_vec();
    raw.resize(1785, b' ');
    assert_eq!(decode(&raw), decode(text.as_bytes()));
    raw.push(b' ');
    assert_eq!(decode(&raw), Err(CardError::Common(Common::RawTooLong)));
    assert_eq!(
        decode(format!("{text}q").as_bytes()),
        Err(CardError::Common(Common::TextTooLong))
    );
    let mut oversized = maximal;
    oversized.push(0);
    assert_eq!(
        super::super::decode_payload(&symbols(&oversized)),
        Err(Common::DecodedTooLong)
    );
    assert_eq!(
        super::super::frame_body(HRP, oversized[..993].to_vec()),
        Err(Common::DecodedTooLong)
    );
}

proptest! {
    #[test]
    fn v2_generated_cards_round_trip(
        count in 1u8..=8,
        pins in 1u8..=8,
        label in 1usize..=63,
        // Both full sets, maximum labels and example.com leave 295 endpoint bytes.
        len in 11usize..=295,
        reversed: bool,
        org: bool,
    ) {
        let mut expected = card(count, pins, label, len);
        if org {
            expected.organization = Some(organization("example.com"));
        }
        let mut proposed = expected.clone();
        if reversed {
            proposed.pins.reverse();
            proposed.publisher_fingerprints.reverse();
        }
        let text = encode(&proposed).unwrap();
        let decoded = decode(text.as_bytes()).unwrap();
        prop_assert_eq!(decoded.card(), &expected);
        prop_assert_eq!(decoded.canonical_text(), text);
    }
}
