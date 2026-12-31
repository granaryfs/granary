// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Codec for the unsigned grancard-v2 connection card.
//!
//! Get cards through a trusted channel because the checksums verify only byte integrity.

use std::fmt;

use granary_core::hash::DIGEST_LEN;
use granary_core::signature::{
    KeyFingerprint, ParseKeyFingerprintError, SignatureAlgorithm, UnknownSignatureAlgorithm,
};

use super::{
    CardError as Common, CardVersion, ENDPOINT_MAX, PAYLOAD_MAX, ProfileName, SHA256_LEN,
    check_endpoint, check_instance_id, check_pin_count, decode_counted, decode_envelope,
    decode_fields, decode_organization, encode_counted, encode_fields, frame_body, sorted_pins,
};
use crate::pin::{PIN_LEN, SpkiPin};
use granary_core::{organization::OrganizationName, root::VolumeName};

pub(super) const HRP: &str = "grancard-v2";
const FINGERPRINT_LEN: usize = 1 + DIGEST_LEN;
const FINGERPRINT_MAX: usize = 8;

/// Settings carried by a v2 connection card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCard {
    /// Suggested name for the saved profile.
    pub suggested_profile: ProfileName,
    /// Opaque nonzero deployment identifier.
    pub instance_id: [u8; 16],
    /// Absolute HTTPS base, including any path prefix or explicit port.
    pub endpoint: String,
    /// TLS server SPKI digests.
    pub pins: Vec<SpkiPin>,
    /// Volume to which the publisher trust applies.
    pub volume: VolumeName,
    /// Publisher signing-key fingerprints.
    pub publisher_fingerprints: Vec<KeyFingerprint>,
    /// Organization the volume belongs to, if supplied.
    pub organization: Option<OrganizationName>,
}

/// A card whose framing, checksums and settings passed v2 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCard {
    pub(super) card: ConnectionCard,
    pub(super) canonical_text: String,
}

impl DecodedCard {
    /// The validated settings, with pins and fingerprints in wire order.
    #[must_use]
    pub fn card(&self) -> &ConnectionCard {
        &self.card
    }

    /// The lowercase line, including opaque noncritical extensions.
    #[must_use]
    pub fn canonical_text(&self) -> &str {
        &self.canonical_text
    }
}

/// Why a v2 card was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardError {
    /// A card framing or field rule was violated.
    Common(Common),
    /// The selected fields leave fewer bytes than the endpoint needs.
    EndpointOverBudget {
        /// Maximum endpoint length for these fields.
        available: usize,
    },
    /// A fingerprint carries an unassigned algorithm byte.
    UnknownAlgorithm(UnknownSignatureAlgorithm),
    /// A fingerprint uses an ineligible algorithm or a zero key ID.
    InvalidFingerprint(ParseKeyFingerprintError),
}

impl From<Common> for CardError {
    fn from(error: Common) -> Self {
        Self::Common(error)
    }
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Common(Common::UnsupportedVersion(version)) => {
                write!(f, "unsupported card version {version}")
            }
            Self::Common(error) => error.fmt(f),
            Self::EndpointOverBudget { available } => {
                write!(f, "card endpoint exceeds the available {available} bytes")
            }
            Self::UnknownAlgorithm(error) => error.fmt(f),
            Self::InvalidFingerprint(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CardError {}

/// The endpoint capacity after accounting for the other selected fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointBudget {
    /// The maximum number of endpoint bytes, capped at 512.
    pub available: usize,
    /// The bytes left after the endpoint, or `None` if it exceeds capacity.
    pub remaining: Option<usize>,
}

/// Report the endpoint capacity and remaining bytes for these settings.
///
/// # Errors
/// Returns a count error if the pin or fingerprint count is outside 1–8.
pub fn endpoint_budget(card: &ConnectionCard) -> Result<EndpointBudget, CardError> {
    check_pin_count(card.pins.len())?;
    check_fingerprint_count(card.publisher_fingerprints.len())?;
    // Field count, six headers, instance ID, both list counts and trailer.
    let fixed = 1 + 6 * 3 + 16 + 2 + SHA256_LEN;
    let organization = card
        .organization
        .as_ref()
        .map_or(0, |name| 3 + name.as_str().len());
    let used = fixed
        + card.suggested_profile.as_str().len()
        + card.volume.as_str().len()
        + PIN_LEN * card.pins.len()
        + FINGERPRINT_LEN * card.publisher_fingerprints.len()
        + organization;
    let available = PAYLOAD_MAX.saturating_sub(used).min(ENDPOINT_MAX);
    Ok(EndpointBudget {
        available,
        remaining: available.checked_sub(card.endpoint.len()),
    })
}

/// Encode a lowercase v2 card with pins and fingerprints in ascending wire order.
///
/// # Errors
/// Returns a field error for invalid settings or a budget error if the fields
/// and endpoint together exceed the payload cap.
pub fn encode(card: &ConnectionCard) -> Result<String, CardError> {
    check_instance_id(&card.instance_id)?;
    check_endpoint(card.endpoint.as_bytes())?;
    let budget = endpoint_budget(card)?;
    if budget.remaining.is_none() {
        return Err(CardError::EndpointOverBudget {
            available: budget.available,
        });
    }
    let pins = encode_counted(&sorted_pins(&card.pins)?, Common::InvalidPinCount)?;
    let mut entries: Vec<_> = card
        .publisher_fingerprints
        .iter()
        .map(|fingerprint| {
            let mut bytes = [0; FINGERPRINT_LEN];
            let [octet, digest @ ..] = &mut bytes;
            *octet = fingerprint.algorithm() as u8;
            *digest = *fingerprint.digest();
            bytes
        })
        .collect();
    entries.sort_unstable();
    check_fingerprint_order(&entries)?;
    let fingerprints = encode_counted(
        &entries,
        Common::Malformed("invalid publisher fingerprint count"),
    )?;
    let body = encode_fields(
        [
            card.suggested_profile.as_str().as_bytes(),
            &card.instance_id,
            card.endpoint.as_bytes(),
            &pins,
            card.volume.as_str().as_bytes(),
            &fingerprints,
        ],
        card.organization.as_ref(),
    )?;
    Ok(frame_body(HRP, body)?)
}

/// Decode a bounded v2 card and retain the normalized line.
///
/// # Errors
/// Returns a framing, version, checksum or field error.
pub fn decode(raw: &[u8]) -> Result<DecodedCard, CardError> {
    let (canonical_text, body) = decode_envelope(raw, CardVersion::V2, SHA256_LEN)?;
    let fields = decode_fields(
        &body,
        CardVersion::V2,
        Common::Malformed("card is missing publisher fingerprints"),
    )?;
    Ok(DecodedCard {
        card: ConnectionCard {
            suggested_profile: fields.suggested_profile,
            instance_id: fields.instance_id,
            endpoint: fields.endpoint,
            pins: fields.pins,
            volume: fields.volume,
            publisher_fingerprints: decode_fingerprints(fields.publisher)?,
            organization: decode_organization(fields.organization)?,
        },
        canonical_text,
    })
}

fn check_fingerprint_count(count: usize) -> Result<(), Common> {
    if !(1..=FINGERPRINT_MAX).contains(&count) {
        return Err(Common::Malformed("invalid publisher fingerprint count"));
    }
    Ok(())
}

/// Check the order of complete algorithm-and-ID wire entries.
fn check_fingerprint_order(entries: &[[u8; FINGERPRINT_LEN]]) -> Result<(), Common> {
    if !entries.is_sorted_by(|a, b| a < b) {
        return Err(Common::Malformed(
            "card publisher fingerprints must increase strictly",
        ));
    }
    Ok(())
}

fn decode_fingerprints(raw: &[u8]) -> Result<Vec<KeyFingerprint>, CardError> {
    let entries = decode_counted::<FINGERPRINT_LEN>(
        raw,
        check_fingerprint_count,
        "card is missing the publisher fingerprint count",
        "card publisher fingerprint count and length disagree",
    )?;
    let mut fingerprints = Vec::with_capacity(entries.len());
    for &[octet, digest @ ..] in entries {
        let algorithm = SignatureAlgorithm::try_from(octet).map_err(CardError::UnknownAlgorithm)?;
        fingerprints.push(
            KeyFingerprint::from_parts(algorithm, digest).map_err(CardError::InvalidFingerprint)?,
        );
    }
    check_fingerprint_order(entries)?;
    Ok(fingerprints)
}

#[cfg(test)]
mod tests;
