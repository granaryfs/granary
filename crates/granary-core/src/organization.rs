// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Organization names: lowercase domain names that tell apart volumes with
//! the same [`VolumeName`].

use std::fmt;

use crate::root::{VOLUME_NAME_MAX, VolumeName, VolumeNameError};

/// Longest organization name in bytes, the longest DNS name in text form
/// without a final dot (RFC 1035 §2.3.4).
///
/// This is the limit of the format. A mount path may allow less.
pub const ORGANIZATION_NAME_MAX: usize = 253;

/// A validated organization name, such as `example.com`.
///
/// It has at least two labels separated by dots. Each label follows the
/// [`VolumeName`] rules, and the last one starts with a letter, so an IPv4
/// address is refused. Construction refuses other bytes and never corrects
/// them. An international name is written in its `xn--` form, which is not
/// decoded or checked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrganizationName(String);

/// Why bytes are not an [`OrganizationName`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizationNameError {
    /// The whole name exceeds [`ORGANIZATION_NAME_MAX`].
    TooLong {
        /// Length of the refused name in bytes.
        len: usize,
    },
    /// A label breaks this [`VolumeName`] rule.
    Label(VolumeNameError),
    /// The name has only one label.
    SingleLabel,
    /// The last label starts with a digit.
    NumericLastLabel,
}

impl fmt::Display for OrganizationNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { len } => {
                write!(
                    f,
                    "organization name is {len} bytes (max {ORGANIZATION_NAME_MAX})"
                )
            }
            Self::Label(VolumeNameError::Empty) => {
                f.write_str("organization name has an empty label")
            }
            Self::Label(VolumeNameError::TooLong { len }) => {
                write!(
                    f,
                    "organization name has a label of {len} bytes (max {VOLUME_NAME_MAX})"
                )
            }
            Self::Label(VolumeNameError::BadByte { byte }) => {
                write!(
                    f,
                    "organization name byte 0x{byte:02x} (allowed: [a-z0-9.-])"
                )
            }
            Self::Label(VolumeNameError::LeadingDash) => {
                f.write_str("organization name has a label that starts with '-'")
            }
            Self::Label(VolumeNameError::TrailingDash) => {
                f.write_str("organization name has a label that ends with '-'")
            }
            Self::SingleLabel => {
                f.write_str("organization name needs at least two labels, such as example.com")
            }
            Self::NumericLastLabel => {
                f.write_str("last label of the organization name must start with a letter")
            }
        }
    }
}

impl std::error::Error for OrganizationNameError {}

impl OrganizationName {
    /// Validate raw bytes as an organization name.
    ///
    /// # Errors
    /// The [`OrganizationNameError`] naming the violated rule.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, OrganizationNameError> {
        if raw.len() > ORGANIZATION_NAME_MAX {
            return Err(OrganizationNameError::TooLong { len: raw.len() });
        }
        let mut label_count = 0usize;
        let mut last_starts_with_letter = false;
        for raw_label in raw.split(|&byte| byte == b'.') {
            let label = VolumeName::from_bytes(raw_label).map_err(OrganizationNameError::Label)?;
            label_count = label_count.saturating_add(1);
            last_starts_with_letter = label
                .as_str()
                .starts_with(|first: char| first.is_ascii_lowercase());
        }
        if label_count < 2 {
            return Err(OrganizationNameError::SingleLabel);
        }
        if !last_starts_with_letter {
            return Err(OrganizationNameError::NumericLastLabel);
        }
        // Every accepted byte is ASCII, so this is exact.
        Ok(Self(raw.iter().copied().map(char::from).collect()))
    }

    /// The name as supplied.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OrganizationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests;
