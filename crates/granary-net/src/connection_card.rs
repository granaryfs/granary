// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Public connection cards use Bech32m (BIP-350) around a bounded TLV body
//! and SHA-256 trailer. The checksums detect corruption. A trusted delivery
//! channel supplies provenance for the unsigned endpoint and keys.

use std::cmp::Ordering;
use std::fmt;

use aws_lc_rs::{digest, signature};
use granary_core::organization::OrganizationName;
use granary_core::root::VolumeName;

use crate::config::SIGNING_KEY_LEN;
use crate::endpoint::{self, EndpointError};
use crate::pin::{self, PIN_LEN, SpkiPin};

pub mod v2;

const HRP: &str = "grancard-v1";
const VERSION_PREFIX: &str = "grancard-v";
const SHA256_DOMAIN: &[u8] = b"granary.connection-card\0";
const SHA256_LEN: usize = 32;
const PAYLOAD_MIN: usize = 1 + 3 + SHA256_LEN;
const PAYLOAD_MAX: usize = 1024;
const ENDPOINT_MAX: usize = 512;
const CHECK_SYMBOLS: usize = 6;
const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];
const BECH32M_RESIDUE: u32 = 0x2bc8_30a3;

/// Wire versions supported by the card decoder.
#[derive(Clone, Copy)]
enum CardVersion {
    V1 = 1,
    V2 = 2,
}

/// Maximum bytes in the encoded line after trimming.
pub const CARD_TEXT_MAX: usize = HRP.len() + 1 + (PAYLOAD_MAX * 8).div_ceil(5) + CHECK_SYMBOLS;

/// Maximum bytes in a raw card source, including surrounding whitespace.
pub const CARD_RAW_MAX: usize = CARD_TEXT_MAX + 128;

/// A validated lowercase DNS label used as the suggested or local profile name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProfileName(VolumeName);

impl ProfileName {
    /// Parse a 1–63 byte lowercase DNS label.
    ///
    /// # Errors
    /// Returns a malformed-card error for bytes outside that grammar.
    pub fn parse(raw: &[u8]) -> Result<Self, CardError> {
        VolumeName::from_bytes(raw)
            .map(Self)
            .map_err(|_| CardError::Malformed("invalid suggested profile name"))
    }

    /// The profile name as supplied.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The six required v1 settings and the optional organization. [`encode`]
/// validates the endpoint, instance ID, pins and publisher key before writing
/// a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCard {
    /// Suggested name for the saved profile.
    pub suggested_profile: ProfileName,
    /// Opaque nonzero deployment identifier.
    pub instance_id: [u8; 16],
    /// Absolute HTTPS base, including any path prefix or explicit port.
    pub endpoint: String,
    /// Server SPKI digests. Decoded cards carry them in ascending byte order.
    pub pins: Vec<SpkiPin>,
    /// Volume to which the publisher trust applies.
    pub volume: VolumeName,
    /// Raw Ed25519 publisher public key.
    pub publisher_key: [u8; SIGNING_KEY_LEN],
    /// Organization the volume belongs to, if the card names one.
    pub organization: Option<OrganizationName>,
}

/// A card whose framing, checksums and settings passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCard {
    card: ConnectionCard,
    canonical_text: String,
}

impl DecodedCard {
    /// The validated settings.
    #[must_use]
    pub fn card(&self) -> &ConnectionCard {
        &self.card
    }

    /// The complete lowercase line, including opaque noncritical extensions.
    #[must_use]
    pub fn canonical_text(&self) -> &str {
        &self.canonical_text
    }
}

/// Why a connection card was refused. Reasons contain no input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardError {
    /// The raw source exceeded [`CARD_RAW_MAX`].
    RawTooLong,
    /// The trimmed line exceeded [`CARD_TEXT_MAX`].
    TextTooLong,
    /// Bit conversion would exceed the decoded payload cap.
    DecodedTooLong,
    /// The line contains bytes outside printable ASCII.
    InvalidAsciiLine,
    /// The line contains both uppercase and lowercase ASCII letters.
    MixedCase,
    /// The Bech32m checksum does not match.
    Bech32mChecksum,
    /// Bit conversion left a surplus group or nonzero padding.
    InvalidPadding,
    /// The additional SHA-256 checksum does not match.
    Sha256Checksum,
    /// A checksummed card names an unsupported version.
    UnsupportedVersion(u16),
    /// The reader does not support this critical tag.
    UnsupportedCriticalField(u8),
    /// The TLV body contains no publisher key.
    MissingPublisherKey,
    /// The card needs at least one pin and at most the supported number.
    InvalidPinCount,
    /// A server pin is all zero.
    ZeroPin,
    /// The pins are not strictly increasing in wire order.
    UnorderedPins,
    /// The framing, TLV body or a field value violated a card format rule.
    Malformed(&'static str),
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::RawTooLong => f.write_str("raw card exceeds the byte limit"),
            Self::TextTooLong => f.write_str("card text exceeds the byte limit"),
            Self::DecodedTooLong => f.write_str("decoded card exceeds the byte limit"),
            Self::InvalidAsciiLine => f.write_str("card must be one unbroken ASCII line"),
            Self::MixedCase => f.write_str("card mixes uppercase and lowercase"),
            Self::Bech32mChecksum => f.write_str("card bech32m checksum mismatch"),
            Self::InvalidPadding => f.write_str("card has noncanonical bit padding"),
            Self::Sha256Checksum => f.write_str("card sha-256 checksum mismatch"),
            Self::UnsupportedVersion(_) => f.write_str("unsupported card version"),
            Self::UnsupportedCriticalField(_) => {
                f.write_str("card contains an unsupported critical field")
            }
            Self::MissingPublisherKey => f.write_str("card is missing the publisher key"),
            Self::InvalidPinCount => f.write_str("invalid server pin count"),
            Self::ZeroPin => f.write_str("card contains an all-zero server pin"),
            Self::UnorderedPins => f.write_str("card server pins must increase strictly"),
            Self::Malformed(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for CardError {}

/// Decode one bounded, single-case ASCII connection card.
///
/// Both checksums use the lowercase on-card HRP. The returned line excludes
/// surrounding ASCII whitespace and preserves all accepted extension bytes.
///
/// # Errors
/// Returns [`CardError`] for excess length, framing, checksum, version or field
/// errors.
pub fn decode(raw: &[u8]) -> Result<DecodedCard, CardError> {
    let (canonical_text, body) = decode_envelope(raw, CardVersion::V1, PAYLOAD_MIN)?;
    let card = decode_body(&body)?;
    Ok(DecodedCard {
        card,
        canonical_text,
    })
}

/// Check the shared envelope and return the normalized line and TLV body.
fn decode_envelope(
    raw: &[u8],
    expected_version: CardVersion,
    payload_min: usize,
) -> Result<(String, Vec<u8>), CardError> {
    if raw.len() > CARD_RAW_MAX {
        return Err(CardError::RawTooLong);
    }
    let text = trim_card_whitespace(raw);
    if text.len() > CARD_TEXT_MAX {
        return Err(CardError::TextTooLong);
    }
    let canonical_text = ascii_lowercase_line(text)?;
    let (hrp, data) = split_bech32m(&canonical_text)?;
    let version = parse_version(hrp)?;
    let mut payload = decode_payload(&checked_symbols(hrp, data)?)?;
    if payload.len() < payload_min {
        return Err(CardError::Malformed("card is too short"));
    }
    let Some((body, trailer)) = payload.split_at_checked(payload.len().saturating_sub(SHA256_LEN))
    else {
        return Err(CardError::Malformed("card is too short"));
    };
    if body_digest(hrp, body).as_ref() != trailer {
        return Err(CardError::Sha256Checksum);
    }
    if version != expected_version as u16 {
        return Err(CardError::UnsupportedVersion(version));
    }
    payload.truncate(body.len());
    Ok((canonical_text, payload))
}

/// Encode the settings as a lowercase, unsigned v1 card.
///
/// The encoder sorts the pins by their raw bytes and writes the organization
/// only if it is set.
///
/// # Errors
/// Returns [`CardError`] for an invalid instance, endpoint, pin set or
/// publisher key, or if the organization does not fit beside the other
/// settings.
pub fn encode(card: &ConnectionCard) -> Result<String, CardError> {
    encode_with_sorted_pins(card).map(|(text, _)| text)
}

/// Encode a card and return its pins in the order written to the card.
///
/// # Errors
/// Returns the same errors as [`encode`].
pub fn encode_with_sorted_pins(card: &ConnectionCard) -> Result<(String, Vec<SpkiPin>), CardError> {
    check_instance_id(&card.instance_id)?;
    check_endpoint(card.endpoint.as_bytes())?;
    let pins = sorted_pins(&card.pins)?;
    check_publisher_key(&card.publisher_key)?;

    let pin_field = encode_counted(&pins, CardError::InvalidPinCount)?;
    let body = encode_fields(
        [
            card.suggested_profile.as_str().as_bytes(),
            &card.instance_id,
            card.endpoint.as_bytes(),
            &pin_field,
            card.volume.as_str().as_bytes(),
            &card.publisher_key,
        ],
        card.organization.as_ref(),
    )?;
    if card.organization.is_some() && body.len() > PAYLOAD_MAX - SHA256_LEN {
        return Err(CardError::Malformed(
            "card has no room for the organization",
        ));
    }
    frame_body(HRP, body).map(|text| (text, pins))
}

/// Emit the six common tags and the optional organization in field-ID order.
fn encode_fields(
    [profile, instance, endpoint, pins, volume, publisher]: [&[u8]; 6],
    organization: Option<&OrganizationName>,
) -> Result<Vec<u8>, CardError> {
    let mut fields = vec![
        (0x81, profile),
        (0x82, instance),
        (0x83, endpoint),
        (0x84, pins),
        (0x85, volume),
        (0x86, publisher),
    ];
    if let Some(organization) = organization {
        fields.push((0x0b, organization.as_str().as_bytes()));
    }
    let mut body =
        vec![u8::try_from(fields.len()).map_err(|_| CardError::Malformed("too many card fields"))?];
    for (tag, value) in fields {
        let len = u16::try_from(value.len())
            .map_err(|_| CardError::Malformed("card field value is too long"))?;
        body.push(tag);
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(value);
    }
    Ok(body)
}

fn is_card_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn trim_card_whitespace(mut raw: &[u8]) -> &[u8] {
    while let Some((&byte, rest)) = raw.split_first()
        && is_card_whitespace(byte)
    {
        raw = rest;
    }
    while let Some((&byte, rest)) = raw.split_last()
        && is_card_whitespace(byte)
    {
        raw = rest;
    }
    raw
}

fn ascii_lowercase_line(raw: &[u8]) -> Result<String, CardError> {
    if !raw.iter().all(u8::is_ascii_graphic) {
        return Err(CardError::InvalidAsciiLine);
    }
    if raw.iter().any(u8::is_ascii_lowercase) && raw.iter().any(u8::is_ascii_uppercase) {
        return Err(CardError::MixedCase);
    }
    std::str::from_utf8(raw)
        .map(str::to_ascii_lowercase)
        .map_err(|_| CardError::InvalidAsciiLine)
}

fn split_bech32m(text: &str) -> Result<(&str, &[u8]), CardError> {
    let (hrp, data) = text.rsplit_once('1').ok_or(CardError::Malformed(
        "card is missing the bech32m separator",
    ))?;
    if hrp.is_empty() || data.len() < CHECK_SYMBOLS {
        return Err(CardError::Malformed("card has incomplete bech32m framing"));
    }
    Ok((hrp, data.as_bytes()))
}

fn parse_version(hrp: &str) -> Result<u16, CardError> {
    let bad_hrp = CardError::Malformed("invalid card human-readable prefix");
    let version = hrp.strip_prefix(VERSION_PREFIX).ok_or(bad_hrp)?;
    match version.as_bytes() {
        [b'1'..=b'9', rest @ ..] if rest.len() <= 2 && rest.iter().all(u8::is_ascii_digit) => {
            version.parse().map_err(|_| bad_hrp)
        }
        _ => Err(bad_hrp),
    }
}

fn polymod_step(state: u32, symbol: u8) -> u32 {
    let top = state >> 25;
    let next = ((state & 0x01ff_ffff) << 5) ^ u32::from(symbol);
    GENERATORS
        .iter()
        .enumerate()
        .fold(next, |sum, (bit, &generator)| {
            if top & (1 << bit) == 0 {
                sum
            } else {
                sum ^ generator
            }
        })
}

fn hrp_polymod(hrp: &str) -> u32 {
    hrp.bytes()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(hrp.bytes().map(|byte| byte & 31))
        .fold(1, polymod_step)
}

fn checked_symbols(hrp: &str, data: &[u8]) -> Result<Vec<u8>, CardError> {
    let mut state = hrp_polymod(hrp);
    let mut symbols = Vec::with_capacity(data.len());
    for byte in data {
        let symbol = ALPHABET
            .iter()
            .zip(0u8..32)
            .find_map(|(ch, value)| (ch == byte).then_some(value))
            .ok_or(CardError::Malformed("invalid card bech32m character"))?;
        state = polymod_step(state, symbol);
        symbols.push(symbol);
    }
    if state != BECH32M_RESIDUE {
        return Err(CardError::Bech32mChecksum);
    }
    symbols.truncate(symbols.len().saturating_sub(CHECK_SYMBOLS));
    Ok(symbols)
}

fn decode_payload(symbols: &[u8]) -> Result<Vec<u8>, CardError> {
    let len = symbols.len().saturating_mul(5) / 8;
    if len > PAYLOAD_MAX {
        return Err(CardError::DecodedTooLong);
    }
    let mut payload = Vec::with_capacity(len);
    let mut pending = 0u16;
    let mut bits = 0u32;
    for &symbol in symbols {
        // Only the lowest 12 bits can be pending: up to seven before adding five.
        pending = (pending << 5) | u16::from(symbol);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let [byte, _] = (pending >> bits).to_le_bytes();
            payload.push(byte);
        }
    }
    if bits >= 5 || pending & ((1 << bits) - 1) != 0 {
        return Err(CardError::InvalidPadding);
    }
    Ok(payload)
}

fn body_digest(hrp: &str, body: &[u8]) -> digest::Digest {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(SHA256_DOMAIN);
    context.update(hrp.as_bytes());
    context.update(b"\0");
    context.update(body);
    context.finish()
}

/// Append the versioned trailer and encode the complete Bech32m line.
fn frame_body(hrp: &str, mut body: Vec<u8>) -> Result<String, CardError> {
    if body.len() > PAYLOAD_MAX - SHA256_LEN {
        return Err(CardError::DecodedTooLong);
    }
    let trailer = body_digest(hrp, &body);
    body.extend_from_slice(trailer.as_ref());
    frame_bech32m(hrp, &encode_symbols(&body))
}

fn encode_symbols(payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(payload.len().saturating_mul(8).div_ceil(5));
    let mut pending = 0u16;
    let mut bits = 0u32;
    for &byte in payload {
        // At most four bits are pending when the next byte arrives.
        pending = (pending << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let [symbol, _] = ((pending >> bits) & 31).to_le_bytes();
            data.push(symbol);
        }
    }
    if bits != 0 {
        let [symbol, _] = ((pending << (5 - bits)) & 31).to_le_bytes();
        data.push(symbol);
    }
    data
}

fn frame_bech32m(hrp: &str, symbols: &[u8]) -> Result<String, CardError> {
    let state = symbols
        .iter()
        .copied()
        .chain([0; CHECK_SYMBOLS])
        .fold(hrp_polymod(hrp), polymod_step)
        ^ BECH32M_RESIDUE;
    let check = (0..CHECK_SYMBOLS).rev().map(|shift| {
        let [symbol, ..] = ((state >> (5 * shift)) & 31).to_le_bytes();
        symbol
    });
    let len = hrp
        .len()
        .saturating_add(1)
        .saturating_add(symbols.len())
        .saturating_add(CHECK_SYMBOLS);
    let mut text = String::with_capacity(len);
    text.push_str(hrp);
    text.push('1');
    for symbol in symbols.iter().copied().chain(check) {
        let &byte = ALPHABET
            .get(usize::from(symbol))
            .ok_or(CardError::Malformed("invalid card bech32m symbol"))?;
        text.push(char::from(byte));
    }
    Ok(text)
}

/// Decode a v1 body, checking its publisher key before its organization.
fn decode_body(body: &[u8]) -> Result<ConnectionCard, CardError> {
    let fields = decode_fields(body, CardVersion::V1, CardError::MissingPublisherKey)?;
    let publisher_key = fields
        .publisher
        .try_into()
        .map_err(|_| CardError::Malformed("invalid publisher key length"))?;
    check_publisher_key(&publisher_key)?;
    Ok(ConnectionCard {
        suggested_profile: fields.suggested_profile,
        instance_id: fields.instance_id,
        endpoint: fields.endpoint,
        pins: fields.pins,
        volume: fields.volume,
        publisher_key,
        organization: decode_organization(fields.organization)?,
    })
}

struct CardFields<'a> {
    suggested_profile: ProfileName,
    instance_id: [u8; 16],
    endpoint: String,
    pins: Vec<SpkiPin>,
    volume: VolumeName,
    publisher: &'a [u8],
    organization: Option<&'a [u8]>,
}

/// Walk the TLVs and decode the fields that precede the version-specific publisher.
fn decode_fields(
    body: &[u8],
    version: CardVersion,
    missing_publisher: CardError,
) -> Result<CardFields<'_>, CardError> {
    let Some((&count, mut rest)) = body.split_first() else {
        return Err(CardError::Malformed("card is missing the field count"));
    };
    if count == 0 {
        return Err(CardError::Malformed("card field count is zero"));
    }
    let mut previous_id = 0;
    let mut required = [None; 6];
    let mut organization = None;
    for _ in 0..count {
        let Some((&[tag, high, low], value_start)) = rest.split_first_chunk::<3>() else {
            return Err(CardError::Malformed("truncated card field header"));
        };
        let id = tag & 0x7f;
        if id == 0 {
            return Err(CardError::Malformed("card contains reserved field ID 0"));
        }
        let len = usize::from(u16::from_be_bytes([high, low]));
        let Some((value, next)) = value_start.split_at_checked(len) else {
            return Err(CardError::Malformed("truncated card field value"));
        };
        if id <= previous_id {
            return Err(CardError::Malformed(
                "card field IDs must increase strictly",
            ));
        }
        previous_id = id;
        rest = next;
        match (version, tag) {
            (_, 0x81..=0x86) => {
                let slot = required
                    .get_mut(usize::from(id).saturating_sub(1))
                    .ok_or(CardError::Malformed("invalid required card field ID"))?;
                *slot = Some(value);
            }
            (CardVersion::V2, 0x08..=0x0a | 0x88..=0x8a) => {
                return Err(CardError::Malformed("card contains a reserved field ID"));
            }
            (_, 0x01..=0x06 | 0x8b) | (CardVersion::V1, 0x87 | 0x08..=0x0a) => {
                return Err(CardError::Malformed(
                    "card field has the wrong critical bit",
                ));
            }
            (_, 0x80..=0xff) => return Err(CardError::UnsupportedCriticalField(tag)),
            (_, 0x0b) => organization = Some(value),
            (CardVersion::V1 | CardVersion::V2, _) => {}
        }
    }
    if !rest.is_empty() {
        return Err(CardError::Malformed("card contains unconsumed body bytes"));
    }
    let [profile, instance, endpoint, pins, volume, key] = required;
    let profile = profile.ok_or(CardError::Malformed(
        "card is missing the suggested profile",
    ))?;
    let instance = instance.ok_or(CardError::Malformed("card is missing the instance ID"))?;
    let endpoint = endpoint.ok_or(CardError::Malformed("card is missing the endpoint"))?;
    let pins = pins.ok_or(CardError::Malformed("card is missing the server pins"))?;
    let volume = volume.ok_or(CardError::Malformed("card is missing the volume"))?;
    let publisher = key.ok_or(missing_publisher)?;

    let suggested_profile = ProfileName::parse(profile)?;
    let instance_id = instance
        .try_into()
        .map_err(|_| CardError::Malformed("invalid instance ID length"))?;
    check_instance_id(&instance_id)?;
    let endpoint = check_endpoint(endpoint)?.to_owned();
    let pins = decode_pins(pins)?;
    let volume = VolumeName::from_bytes(volume)
        .map_err(|_| CardError::Malformed("invalid card volume name"))?;
    Ok(CardFields {
        suggested_profile,
        instance_id,
        endpoint,
        pins,
        volume,
        publisher,
        organization,
    })
}

/// Decode an optional organization after the publisher field is validated.
fn decode_organization(raw: Option<&[u8]>) -> Result<Option<OrganizationName>, CardError> {
    raw.map(OrganizationName::from_bytes)
        .transpose()
        .map_err(|_| CardError::Malformed("invalid card organization name"))
}

/// Check that a deployment identifier is not all zero.
///
/// # Errors
/// [`CardError::Malformed`] if it is.
pub fn check_instance_id(instance_id: &[u8; 16]) -> Result<(), CardError> {
    if *instance_id == [0; 16] {
        return Err(CardError::Malformed("card instance ID is all zero"));
    }
    Ok(())
}

/// Check a card's endpoint and return it as text.
///
/// # Errors
/// [`CardError::Malformed`] unless it is an ASCII `https` base of at most 512
/// bytes that [`endpoint::check_base`] accepts.
pub fn check_endpoint(raw: &[u8]) -> Result<&str, CardError> {
    if raw.is_empty() || raw.len() > ENDPOINT_MAX {
        return Err(CardError::Malformed("invalid card endpoint length"));
    }
    let text = std::str::from_utf8(raw)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or(CardError::Malformed("card endpoint must be ASCII"))?;
    endpoint::check_base(text).map_err(|error| match error {
        EndpointError::Userinfo => CardError::Malformed("endpoint userinfo is not permitted"),
        EndpointError::BadBase(reason) => CardError::Malformed(reason),
    })
}

/// Check that the card has a nonempty pin set within the supported limit.
fn check_pin_count(count: usize) -> Result<(), CardError> {
    if count == 0 {
        return Err(CardError::InvalidPinCount);
    }
    pin::check_pin_count(count).map_err(|_| CardError::InvalidPinCount)
}

/// Validate a pin set and return a copy in wire order.
fn sorted_pins(pins: &[SpkiPin]) -> Result<Vec<SpkiPin>, CardError> {
    check_pin_count(pins.len())?;
    let mut pins = pins.to_vec();
    pins.sort_unstable();
    check_pins(&pins)?;
    Ok(pins)
}

/// Write the one-byte count and fixed-width entries of a validated list.
fn encode_counted<const N: usize>(
    entries: &[[u8; N]],
    count_error: CardError,
) -> Result<Vec<u8>, CardError> {
    let mut field = vec![u8::try_from(entries.len()).map_err(|_| count_error)?];
    field.extend_from_slice(entries.as_flattened());
    Ok(field)
}

/// Read a counted list and require the count to describe its entire value.
fn decode_counted<'a, const N: usize>(
    raw: &'a [u8],
    check_count: fn(usize) -> Result<(), CardError>,
    missing_count: &'static str,
    wrong_length: &'static str,
) -> Result<&'a [[u8; N]], CardError> {
    let (&count, raw_entries) = raw
        .split_first()
        .ok_or(CardError::Malformed(missing_count))?;
    let count = usize::from(count);
    check_count(count)?;
    let (entries, remainder) = raw_entries.as_chunks::<N>();
    if entries.len() != count || !remainder.is_empty() {
        return Err(CardError::Malformed(wrong_length));
    }
    Ok(entries)
}

fn decode_pins(raw: &[u8]) -> Result<Vec<SpkiPin>, CardError> {
    let pins = decode_counted::<PIN_LEN>(
        raw,
        check_pin_count,
        "card is missing the server pin count",
        "card server pin count and length disagree",
    )?;
    check_pins(pins)?;
    Ok(pins.to_vec())
}

/// Check that pins are nonzero, unique and in wire order.
fn check_pins(pins: &[SpkiPin]) -> Result<(), CardError> {
    pin::check_pin_digests(pins).map_err(|_| CardError::ZeroPin)?;
    if pins.iter().zip(pins.iter().skip(1)).any(|(a, b)| a >= b) {
        return Err(CardError::UnorderedPins);
    }
    Ok(())
}

/// Check that the publisher key bytes are nonzero, encode a canonical
/// Ed25519 y coordinate and are accepted by the Ed25519 key parser.
///
/// # Errors
/// [`CardError::Malformed`] naming the violated rule.
pub fn check_publisher_key(key: &[u8; SIGNING_KEY_LEN]) -> Result<(), CardError> {
    if *key == [0; SIGNING_KEY_LEN] {
        return Err(CardError::Malformed("card publisher key is all zero"));
    }
    // The high bit encodes the sign of x. Compare the remaining y bytes
    // with the field modulus (2^255 - 19), most significant byte first.
    let modulus = [0x7f].into_iter().chain([0xff; 30]).chain([0xed]);
    let y = key
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &byte)| if i == 0 { byte & 0x7f } else { byte });
    if y.cmp(modulus) != Ordering::Less {
        return Err(CardError::Malformed("noncanonical Ed25519 publisher key"));
    }
    signature::ParsedPublicKey::new(&signature::ED25519, key)
        .map_err(|_| CardError::Malformed("invalid Ed25519 publisher key"))?;
    Ok(())
}

/// Exercise both public decoders and reframe bounded fuzz bytes as TLV bodies
/// so mutations reach the field walk beyond both checksums.
///
/// # Panics
/// Panics if a framed body cannot be rendered or a canonical-form or
/// round-trip assertion fails.
#[doc(hidden)]
pub fn connection_card_decode_probe(raw: &[u8]) {
    probe_version(
        raw,
        HRP,
        |raw| decode(raw).map(|d| (d.card, d.canonical_text)),
        encode,
    );
    probe_version(
        raw,
        v2::HRP,
        |raw| v2::decode(raw).map(|d| (d.card, d.canonical_text)),
        v2::encode,
    );
}

/// Exercise direct inputs and reframed bodies for one version.
fn probe_version<C: fmt::Debug + PartialEq, E: fmt::Debug + PartialEq>(
    raw: &[u8],
    hrp: &str,
    decode: impl Fn(&[u8]) -> Result<(C, String), E>,
    encode: impl Fn(&C) -> Result<String, E>,
) {
    let probe_decode = |raw: &[u8]| -> Result<_, E> {
        let (card, text) = decode(raw)?;
        let normalized = trim_card_whitespace(raw).to_ascii_lowercase();
        assert_eq!(normalized.as_slice(), text.as_bytes());
        assert_eq!(
            decode(text.as_bytes())
                .as_ref()
                .map(|(card, text)| (card, text)),
            Ok((&card, &text))
        );
        let reencoded = encode(&card).and_then(|text| decode(text.as_bytes()));
        assert_eq!(reencoded.as_ref().map(|(card, _)| card), Ok(&card));
        Ok((card, text))
    };
    let _ = probe_decode(raw);
    let body = raw.iter().copied().take(PAYLOAD_MAX - SHA256_LEN).collect();
    let Ok(lower) = frame_body(hrp, body) else {
        panic!("bounded fuzz body could not be framed");
    };
    let upper = lower.to_ascii_uppercase();
    assert_eq!(
        probe_decode(lower.as_bytes()),
        probe_decode(upper.as_bytes())
    );
}

#[cfg(any(test, feature = "connection-card-fixtures"))]
pub mod fixtures;

#[cfg(test)]
mod tests;
