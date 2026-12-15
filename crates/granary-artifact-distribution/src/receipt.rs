// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

/// An operator-attested binding between a native release and a verified `GranaryFS` view.
#[derive(Debug, Deserialize)]
pub struct Receipt {
    version: u32,
    required: Vec<String>,
    audience: Option<String>,
    pub id: String,
    pub scope: String,
    pub adapter: String,
    adapter_version: String,
    pub origin: String,
    pub volume: String,
    pub sequence: u64,
    pub publisher: String,
    pub root: String,
    evidence: String,
    expires_at: u64,
}

impl Receipt {
    /// Read a pilot receipt as of the supplied Unix timestamp.
    ///
    /// # Errors
    /// Returns an error for oversized, malformed, expired or unsupported receipts.
    pub fn parse(bytes: &[u8], now: u64) -> io::Result<Self> {
        crate::catalog::check_data_size(bytes.len())?;
        let receipt: Self = serde_json::from_slice(bytes)?;
        let supported = match (receipt.required.as_slice(), receipt.audience.as_deref()) {
            ([], None) => true,
            ([rule], Some(audience)) => rule == "audience" && identifier(audience),
            _ => false,
        };
        if receipt.version != 1 || !supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported receipt version or required rule",
            ));
        }
        if ![&receipt.id, &receipt.scope, &receipt.adapter]
            .into_iter()
            .all(|value| identifier(value))
            || ![
                &receipt.adapter_version,
                &receipt.origin,
                &receipt.volume,
                &receipt.publisher,
            ]
            .into_iter()
            .all(|value| {
                !value.is_empty()
                    && value.len() <= 256
                    && value.bytes().all(|byte| byte.is_ascii_graphic())
            })
            || receipt.sequence == 0
            || ![&receipt.root, &receipt.evidence]
                .into_iter()
                .all(|value| value.strip_prefix("blake3:").is_some_and(digest_hex))
            || now >= receipt.expires_at
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or expired receipt",
            ));
        }
        Ok(receipt)
    }

    /// Required audience, when the receipt declares that rule.
    #[must_use]
    pub fn audience(&self) -> Option<&str> {
        self.audience.as_deref()
    }

    /// Check for two signed roots claimed at one publication coordinate.
    ///
    /// # Errors
    /// Returns an error if stored bytes cannot be decoded. Expiry and reader
    /// capabilities do not affect the coordinate reservation.
    pub fn check_coordinate(&self, stored: &[u8]) -> io::Result<()> {
        let other: Self = serde_json::from_slice(stored)?;
        if self.origin == other.origin
            && self.volume == other.volume
            && self.sequence == other.sequence
            && self.publisher == other.publisher
            && self.root != other.root
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "publication coordinates already bind a different root",
            ));
        }
        Ok(())
    }
}

/// A portable identifier safe to use as one catalog or route component.
#[must_use]
pub fn identifier(value: &str) -> bool {
    value.len() <= 64
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Test for a canonical lowercase 256-bit digest.
#[must_use]
pub fn digest_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The current whole-second Unix timestamp.
///
/// # Errors
/// Returns an error if the system clock precedes the Unix epoch.
#[expect(
    clippy::disallowed_methods,
    reason = "wall-clock boundary; receipt validation takes an explicit timestamp"
)]
pub fn unix_time() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(io::Error::other)
}
