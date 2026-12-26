// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{
    CARD_RAW_MAX, CARD_TEXT_MAX, CardError, ConnectionCard, ProfileName, ascii_lowercase_line,
    checked_symbols, decode, decode_payload, encode, frame_bech32m, split_bech32m,
};
use crate::config::parse_signing_key;
use granary_core::root::VolumeName;

const HRP: &str = "grancard-v1";
use super::fixtures::{fixture, fixture_cases, organization, other_key};
const KEY_TEXT: &str = "ed25519:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const PINS: [u8; 33] = {
    let mut pins = [0x11; 33];
    pins[0] = 1;
    pins
};

fn demo_fields(key: &[u8; 32]) -> [(u8, &[u8]); 6] {
    [
        (0x81, b"demo"),
        (0x82, &[0x24; 16]),
        (0x83, b"https://[::1]:8443/gran"),
        (0x84, &PINS),
        (0x85, b"example"),
        (0x86, key),
    ]
}

fn body(fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(fields.len()).unwrap()];
    for (tag, value) in fields {
        bytes.push(*tag);
        bytes.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}

fn payload(hrp: &str, body: &[u8]) -> Vec<u8> {
    let mut domain = b"granary.connection-card\0".to_vec();
    domain.extend_from_slice(hrp.as_bytes());
    domain.push(0);
    domain.extend_from_slice(body);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &domain);
    [body, digest.as_ref()].concat()
}

// Build bit groups and checks independently of the codec's streaming accumulators.
fn symbols(payload: &[u8]) -> Vec<u8> {
    let bits: Vec<_> = payload
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1))
        .collect();
    bits.chunks(5)
        .map(|group| group.iter().fold(0, |sum, bit| (sum << 1) | bit) << (5 - group.len()))
        .collect()
}

fn frame(hrp: &str, symbols: &[u8]) -> String {
    let alphabet = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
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
    let chars: String = symbols
        .iter()
        .map(|&v| char::from(alphabet[usize::from(v)]))
        .collect();
    let check: String = (0..6)
        .rev()
        .map(|i| char::from(alphabet[((sum >> (5 * i)) & 31) as usize]))
        .collect();
    format!("{hrp}1{chars}{check}")
}

fn card_with_body(hrp: &str, body: &[u8]) -> String {
    frame(hrp, &symbols(&payload(hrp, body)))
}

fn decode_fields(fields: &[(u8, &[u8])]) -> Result<super::DecodedCard, CardError> {
    decode(card_with_body(HRP, &body(fields)).as_bytes())
}

/// Match decoder errors to the fixture's broader result classes.
fn error_class(error: CardError) -> &'static str {
    match error {
        CardError::Malformed(_)
        | CardError::InvalidPinCount
        | CardError::ZeroPin
        | CardError::UnorderedPins => "malformed",
        CardError::Bech32mChecksum => "bech32m-checksum",
        CardError::Sha256Checksum => "sha256-checksum",
        CardError::UnsupportedVersion(_) => "unsupported-version",
        CardError::UnsupportedCriticalField(_) => "unsupported-critical-field",
        CardError::MissingPublisherKey => "missing-publisher-key",
        CardError::MixedCase => "mixed-case",
        CardError::InvalidAsciiLine => "invalid-ascii-line",
        other => panic!("unexpected fixture result: {other}"),
    }
}

#[test]
fn connection_card_v1_vector() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let settings = ConnectionCard {
        suggested_profile: ProfileName::parse(b"demo").unwrap(),
        instance_id: [0x24; 16],
        endpoint: "https://[::1]:8443/gran".to_owned(),
        pins: vec![[0x11; 32]],
        volume: VolumeName::from_bytes(b"example").unwrap(),
        publisher_key: key,
        organization: None,
    };
    let with_organization = ConnectionCard {
        organization: Some(organization("example.com")),
        ..settings.clone()
    };
    let golden = fixture("demo-v1");
    assert_eq!(encode(&settings).unwrap().as_bytes(), golden);
    assert_eq!(
        card_with_body(HRP, &body(&demo_fields(&key))).as_bytes(),
        golden
    );
    assert_eq!(
        encode(&with_organization).unwrap().as_bytes(),
        fixture("organization-v1")
    );
    for (name, class, raw) in fixture_cases() {
        match decode(&raw) {
            Ok(decoded) => {
                assert_eq!(class, "ok", "{name}");
                let expected = if name == "organization-v1" {
                    &with_organization
                } else {
                    &settings
                };
                assert_eq!(decoded.card(), expected, "{name}");
                let canonical = match name {
                    "expiry-v1-uppercase" => fixture("expiry-v1"),
                    "ascii-surrounding" => golden.clone(),
                    _ => raw.to_ascii_lowercase(),
                };
                assert_eq!(decoded.canonical_text().as_bytes(), canonical, "{name}");
                assert_eq!(decode(&canonical), Ok(decoded), "{name}");
            }
            Err(error) => assert_eq!(error_class(error), class, "{name}"),
        }
    }
}

#[test]
fn connection_card_displays_fixed_refusal_reasons() {
    for (name, reason) in [
        (
            "embedded-whitespace",
            "card must be one unbroken ASCII line",
        ),
        ("mixed-case", "card mixes uppercase and lowercase"),
        ("unsupported-version", "unsupported card version"),
        (
            "unsupported-critical-field",
            "card contains an unsupported critical field",
        ),
        ("unassigned-0b-extension", "invalid card organization name"),
    ] {
        assert_eq!(decode(&fixture(name)).unwrap_err().to_string(), reason);
    }
}

#[test]
fn connection_card_bech32m_vectors() {
    // BIP-350, generic Bech32m vectors (standard 90-character limit).
    let good: &[&[u8]] = &[
        b"A1LQFN3A",
        b"a1lqfn3a",
        b"an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
        b"abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        b"11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
        b"split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
        b"?1v759aa",
    ];
    let bad: &[&[u8]] = &[
        b"\x201xj0phk",
        b"\x7f1g6xzxy",
        b"\x801vctc34",
        b"an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
        b"qyrz8wqd2c9m",
        b"1qyrz8wqd2c9m",
        b"y1b0jsk6g",
        b"lt1igcx5c0",
        b"in1muywd",
        b"mm1crxm3i",
        b"au1s5cgom",
        b"M1VUXWEZ",
        b"16plkw9",
        b"1p2gdwpf",
    ];
    let check = |raw: &[u8]| {
        assert!(!raw.is_empty());
        if raw.len() > 90 {
            return Err(CardError::TextTooLong);
        }
        let lower = ascii_lowercase_line(raw)?;
        let (hrp, data) = split_bech32m(&lower)?;
        checked_symbols(hrp, data)
    };
    for &raw in good {
        assert!(check(raw).is_ok(), "{raw:?}");
    }
    for &raw in bad {
        assert!(check(raw).is_err(), "{raw:?}");
    }
    assert_eq!(frame_bech32m("a", &[]).unwrap(), "a1lqfn3a");
}

/// Refuse malformed field values, including each invalid pin set.
#[test]
fn connection_card_refuses_invalid_field_values() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let fields = demo_fields(&key);
    let decode_value = |slot: usize, value: &[u8]| {
        let mut malformed = fields;
        malformed[slot].1 = value;
        decode_fields(&malformed)
    };
    let check_value = |slot: usize, value: &[u8]| {
        assert!(
            matches!(decode_value(slot, value), Err(CardError::Malformed(_))),
            "{value:?}"
        );
    };
    for bad in [
        b"".as_slice(),
        b"-demo",
        b"demo-",
        b"Demo",
        b"de.mo",
        b"de\xffmo",
        &[b'a'; 64],
    ] {
        assert!(ProfileName::parse(bad).is_err());
        check_value(0, bad);
        check_value(4, bad);
    }
    check_value(1, &[0; 16]);
    check_value(1, &[0x24; 15]);
    for bad in [
        b"".as_slice(),
        b"http://h",
        b"https://u@h",
        b"https://h/q?1",
        b"https://h#x",
        b"https://h/",
        b"https://:443",
        b"https://h:0",
        b"https://h:65536",
        b"https://h:+443",
        b"https://h:443[::1]",
        b"https://[localhost]",
        b"https://h/\xc3\xa9",
    ] {
        check_value(2, bad);
    }
    let long_endpoint = format!("https://h/{}", "p".repeat(503));
    assert_eq!(long_endpoint.len(), 513);
    assert_eq!(
        crate::endpoint::check_base(&long_endpoint),
        Ok(long_endpoint.as_str())
    );
    assert_eq!(
        decode_value(2, long_endpoint.as_bytes()),
        Err(CardError::Malformed("invalid card endpoint length"))
    );
    for bad in [b"".as_slice(), &[1; 32], &[1; 34], &[2; 33]] {
        check_value(3, bad);
    }
    for (value, error) in [
        (vec![0], CardError::InvalidPinCount),
        ([&[1], &[0; 32][..]].concat(), CardError::ZeroPin),
        (
            [&[2], &[0x22; 32][..], &[0x11; 32][..]].concat(),
            CardError::UnorderedPins,
        ),
        ([&[2], &[0x11; 64][..]].concat(), CardError::UnorderedPins),
    ] {
        assert_eq!(decode_value(3, &value), Err(error));
    }
    let mut nine_pins = vec![9];
    for byte in 1..=9 {
        nine_pins.extend([byte; 32]);
    }
    assert_eq!(decode_value(3, &nine_pins), Err(CardError::InvalidPinCount));
    check_value(5, &[0; 32]);
    check_value(5, &[0x22; 31]);
    check_value(5, &[0x22; 33]);
    let mut y_at_limit = [0xff; 32];
    y_at_limit[0] = 0xed;
    for last in [0x7f, 0xff] {
        y_at_limit[31] = last;
        check_value(5, &y_at_limit);
    }
}

#[test]
fn connection_card_encoder_sorts_and_validates_pins() {
    let decoded = decode(&fixture("demo-v1")).unwrap();
    let mut settings = other_key(decoded.card().clone());
    assert_eq!(
        decode(encode(&settings).unwrap().as_bytes())
            .unwrap()
            .card(),
        &settings
    );
    settings.pins = vec![[0x22; 32], [0x11; 32]];
    let sorted_text = encode(&settings).unwrap();
    assert_eq!(
        decode(sorted_text.as_bytes()).unwrap().card().pins,
        [[0x11; 32], [0x22; 32]]
    );
    settings.pins.push([0x22; 32]);
    assert!(encode(&settings).is_err());
    settings.pins = vec![];
    assert!(encode(&settings).is_err());
    settings.pins = vec![[0; 32]];
    assert!(encode(&settings).is_err());
}

#[test]
fn connection_card_refusals() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let fields = demo_fields(&key);
    for slot in 0..fields.len() {
        let mut retagged = fields;
        retagged[slot].0 ^= 0x80;
        let error = decode_fields(&retagged).unwrap_err();
        let reason = "card field has the wrong critical bit";
        assert_eq!(error, CardError::Malformed(reason));
        assert_eq!(error.to_string(), reason);
    }
    let mut reordered = fields;
    reordered.swap(1, 2);
    assert!(matches!(
        decode_fields(&reordered),
        Err(CardError::Malformed(_))
    ));
    let mut repeated = fields;
    repeated[1].0 = 0x01;
    assert_eq!(
        decode_fields(&repeated),
        Err(CardError::Malformed(
            "card field IDs must increase strictly"
        ))
    );
    let mut truncated_header = body(&fields);
    truncated_header[0] += 1;
    let mut truncated_value = body(&fields);
    truncated_value.pop();
    for broken in [truncated_header, truncated_value] {
        assert!(matches!(
            decode(card_with_body(HRP, &broken).as_bytes()),
            Err(CardError::Malformed(_))
        ));
    }

    for hrp in [
        "grancard-v0",
        "grancard-v01",
        "grancard-v1000",
        "grancard-vx",
        "other-v1",
    ] {
        assert!(matches!(
            decode(card_with_body(hrp, &body(&fields)).as_bytes()),
            Err(CardError::Malformed(_))
        ));
    }
    for (version, hrp) in [(2, "grancard-v2"), (999, "grancard-v999")] {
        assert_eq!(
            decode(card_with_body(hrp, &body(&fields)).as_bytes()),
            Err(CardError::UnsupportedVersion(version))
        );
    }
    assert_eq!(
        decode(frame("grancard-v2", &symbols(&payload(HRP, &body(&fields)))).as_bytes()),
        Err(CardError::Sha256Checksum),
    );
    let mut unknown = fields.to_vec();
    unknown.push((0x8c, b""));
    assert_eq!(
        decode_fields(&unknown),
        Err(CardError::UnsupportedCriticalField(0x8c))
    );
}

#[test]
fn connection_card_refuses_noncanonical_or_unconsumed_bytes() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let fields = demo_fields(&key);
    let mut complete = body(&fields);
    let good_symbols = symbols(&payload(HRP, &complete));
    let mut nonzero_pad = good_symbols.clone();
    assert_eq!(nonzero_pad.last().unwrap() & 1, 0);
    *nonzero_pad.last_mut().unwrap() |= 1;
    let mut surplus_group = good_symbols;
    surplus_group.push(0);

    // A one-byte extension adds four bytes, leaving no pad bits before the extra symbol.
    let mut aligned_fields = fields.to_vec();
    aligned_fields.push((0x0c, b"x"));
    let aligned_payload = payload(HRP, &body(&aligned_fields));
    assert_eq!(aligned_payload.len() % 5, 0);
    let mut five_surplus_bits = symbols(&aligned_payload);
    five_surplus_bits.push(0);
    for invalid in [nonzero_pad, surplus_group, five_surplus_bits] {
        assert_eq!(
            decode(frame(HRP, &invalid).as_bytes()),
            Err(CardError::InvalidPadding)
        );
    }

    complete.extend([0x0b, 0, 0]);
    let unconsumed = CardError::Malformed("card contains unconsumed body bytes");
    assert_eq!(
        decode(card_with_body(HRP, &complete).as_bytes()),
        Err(unconsumed)
    );
    let five = &fields[..5];
    assert_eq!(decode_fields(five), Err(CardError::MissingPublisherKey));
    let mut five_plus_tlv = body(five);
    five_plus_tlv.extend([0x86, 0, 32]);
    five_plus_tlv.extend(key);
    assert_eq!(
        decode(card_with_body(HRP, &five_plus_tlv).as_bytes()),
        Err(unconsumed)
    );
    assert_eq!(
        decode(card_with_body(HRP, &[0, 0, 0, 0]).as_bytes()),
        Err(CardError::Malformed("card field count is zero")),
    );
    assert_eq!(
        decode_fields(&[(0x85, b"example")]),
        Err(CardError::Malformed(
            "card is missing the suggested profile"
        )),
    );
    let mut malformed = five.to_vec();
    malformed[0].1 = b"Bad";
    assert_eq!(
        decode_fields(&malformed),
        Err(CardError::MissingPublisherKey)
    );
}

#[test]
fn connection_card_extension_and_limits() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let endpoint = format!("https://h/{}", "p".repeat(502));
    assert_eq!(endpoint.len(), 512);
    let mut pins = vec![8];
    for byte in 1..=8 {
        pins.extend([byte; 32]);
    }
    let fields: &[(u8, &[u8])] = &[
        (0x81, &[b'a'; 63]),
        (0x82, &[0x24; 16]),
        (0x83, endpoint.as_bytes()),
        (0x84, &pins),
        (0x85, &[b'z'; 63]),
        (0x86, &key),
        (0x0c, &[0xfe; 27]),
    ];
    let at_limit = body(fields);
    assert_eq!(payload(HRP, &at_limit).len(), 1024);
    let text = card_with_body(HRP, &at_limit);
    assert_eq!(text.len(), CARD_TEXT_MAX);
    assert_eq!(CARD_TEXT_MAX, 1657);
    let decoded = decode(text.as_bytes()).unwrap();
    assert_eq!(decoded.canonical_text(), text);
    let typed = encode(decoded.card()).unwrap();
    assert_eq!(decode(typed.as_bytes()).unwrap().card(), decoded.card());

    let mut raw = text.as_bytes().to_vec();
    raw.resize(CARD_RAW_MAX, b' ');
    assert_eq!(CARD_RAW_MAX, 1785);
    assert_eq!(decode(&raw), Ok(decoded));
    raw.push(b' ');
    assert_eq!(decode(&raw), Err(CardError::RawTooLong));
    let oversized_text = format!("{text}q");
    assert_eq!(
        decode(oversized_text.as_bytes()),
        Err(CardError::TextTooLong)
    );

    // A v1 HRP and 1,025 decoded bytes cannot both fit under the text cap.
    // Exercise the converter's decoded cap directly as well as that outer refusal.
    let mut long_fields = fields.to_vec();
    long_fields.last_mut().unwrap().1 = &[0xfe; 28];
    let oversized_payload = payload(HRP, &body(&long_fields));
    assert_eq!(oversized_payload.len(), 1025);
    let oversized_symbols = symbols(&oversized_payload);
    assert_eq!(
        decode_payload(&oversized_symbols),
        Err(CardError::DecodedTooLong)
    );
    assert_eq!(
        decode(frame(HRP, &oversized_symbols).as_bytes()),
        Err(CardError::TextTooLong)
    );

    let demo = fixture("demo-v1");
    for edge in b" \t\n\x0b\x0c\r" {
        assert_eq!(
            decode(&[&[*edge], demo.as_slice(), &[*edge]].concat()),
            decode(&demo)
        );
        let inside = [&demo[..20], &[*edge], &demo[20..]].concat();
        assert_eq!(decode(&inside), Err(CardError::InvalidAsciiLine));
    }
    for edge in ["\u{a0}", "\u{2003}", "\u{0085}"] {
        assert_eq!(
            decode(&[edge.as_bytes(), demo.as_slice()].concat()),
            Err(CardError::InvalidAsciiLine)
        );
        assert_eq!(
            decode(&[demo.as_slice(), edge.as_bytes()].concat()),
            Err(CardError::InvalidAsciiLine)
        );
    }
}

#[test]
fn connection_card_rotation_reservations() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let fields = demo_fields(&key);
    let demo = decode(&fixture("demo-v1")).unwrap();
    for advisory in [1u64.to_be_bytes().as_slice(), &[]] {
        let mut extended = fields.to_vec();
        extended.push((0x07, advisory));
        let text = card_with_body(HRP, &body(&extended));
        let decoded = decode(text.as_bytes()).unwrap();
        assert_eq!(decoded.card(), demo.card());
        assert_eq!(decoded.canonical_text(), text);
        assert_eq!(decode(text.to_ascii_uppercase().as_bytes()), Ok(decoded));
    }
    for tag in [0x88, 0x89, 0x8a] {
        let mut extended = fields.to_vec();
        extended.push((tag, b""));
        assert_eq!(
            decode_fields(&extended),
            Err(CardError::UnsupportedCriticalField(tag))
        );
    }
    for tag in [0x87, 0x08, 0x09, 0x0a] {
        let mut extended = fields.to_vec();
        extended.push((tag, b""));
        assert!(matches!(
            decode_fields(&extended),
            Err(CardError::Malformed(_))
        ));
    }
    let text = encode(demo.card()).unwrap();
    let (hrp, data) = split_bech32m(&text).unwrap();
    let emitted = decode_payload(&checked_symbols(hrp, data).unwrap()).unwrap();
    assert_eq!(&emitted[..emitted.len() - 32], body(&fields));
}

#[test]
fn connection_card_refuses_reserved_field_id_zero() {
    let reason = "card contains reserved field ID 0";
    let expected = Err(CardError::Malformed(reason));
    for tag in [0x00, 0x80] {
        let first_field = decode_fields(&[(tag, b"")]);
        assert_eq!(first_field, expected);
        assert_eq!(first_field.unwrap_err().to_string(), reason);
        assert_eq!(decode_fields(&[(0x0c, b""), (tag, b"")]), expected);
    }
}

#[test]
fn connection_card_refuses_short_payload() {
    let short = [0; 35];
    let text = frame(HRP, &symbols(&short));
    let error = decode(text.as_bytes()).unwrap_err();
    assert_eq!(error, CardError::Malformed("card is too short"));
    assert_eq!(error.to_string(), "card is too short");

    let at_minimum = body(&[(0x0c, b"")]);
    assert_eq!(payload(HRP, &at_minimum).len(), 36);
    assert_eq!(
        decode(card_with_body(HRP, &at_minimum).as_bytes()),
        Err(CardError::Malformed(
            "card is missing the suggested profile"
        )),
    );
}

#[test]
fn connection_card_refuses_invalid_organization() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let too_long = format!("{}comm", "a.".repeat(125));
    assert_eq!(too_long.len(), 254);
    for bad in ["", "example", "Example.com", &too_long] {
        let mut fields = demo_fields(&key).to_vec();
        fields.push((0x0b, bad.as_bytes()));
        assert_eq!(
            decode_fields(&fields),
            Err(CardError::Malformed("invalid card organization name")),
            "{bad:?}"
        );
    }

    // The required settings are reported first.
    let mut fields = demo_fields(&key).to_vec();
    fields[0].1 = b"Demo";
    fields.push((0x0b, b"example"));
    assert_eq!(
        decode_fields(&fields),
        Err(CardError::Malformed("invalid suggested profile name"))
    );
}

#[test]
fn connection_card_organization_follows_the_field_rules() {
    let key = parse_signing_key(KEY_TEXT).unwrap();
    let mut critical = demo_fields(&key).to_vec();
    critical.push((0x8b, b"example.com"));
    assert_eq!(
        decode_fields(&critical),
        Err(CardError::Malformed(
            "card field has the wrong critical bit"
        ))
    );

    let mut fields = demo_fields(&key).to_vec();
    fields.push((0x0b, b"example.com"));
    let mut repeated = fields.clone();
    repeated.push((0x0b, b"example.com"));
    assert_eq!(
        decode_fields(&repeated),
        Err(CardError::Malformed(
            "card field IDs must increase strictly"
        ))
    );

    fields.push((0x0c, b"later"));
    let text = card_with_body(HRP, &body(&fields));
    let decoded = decode(text.as_bytes()).unwrap();
    assert_eq!(
        decoded.card().organization,
        Some(organization("example.com"))
    );
    assert_eq!(decoded.canonical_text(), text);
}

#[test]
fn connection_card_refuses_an_organization_without_room() {
    let label = "a".repeat(63);
    let mut settings = decode(&fixture("demo-v1")).unwrap().card().clone();
    settings.suggested_profile = ProfileName::parse(label.as_bytes()).unwrap();
    settings.volume = VolumeName::new(label).unwrap();
    settings.endpoint = format!("https://h/{}", "p".repeat(502));
    settings.pins = (1..=8).map(|byte| [byte; 32]).collect();

    settings.organization = Some(organization(&format!("{}.com", "a".repeat(23))));
    let text = encode(&settings).unwrap();
    assert_eq!(text.len(), CARD_TEXT_MAX);
    assert_eq!(decode(text.as_bytes()).unwrap().card(), &settings);

    settings.organization = Some(organization(&format!("{}.com", "a".repeat(24))));
    assert_eq!(
        encode(&settings),
        Err(CardError::Malformed(
            "card has no room for the organization"
        ))
    );
}
