// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded TOML settings for a configured volume's writer.

use std::fmt;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use granary_net::config::{SIGNING_KEY_LEN, parse_signing_key};
use granary_net::connection_card::check_publisher_key;
use granary_net::settings::parse_size_bytes;
use granary_net::settings::{Located, Settings, SettingsError, SettingsErrorKind, SettingsTable};

use crate::MIN_OVERLAY_CAP_BYTES;
use crate::publication_config::CredentialContext;

/// Maximum size of a writer settings file, including comments and whitespace.
pub const WRITER_SETTINGS_MAX: usize = 65_536;

/// Accepted construction workspace sizes in MiB.
pub const CONSTRUCTION_WORKSPACE_MIB: RangeInclusive<u32> =
    1024..=crate::MAX_CONSTRUCTION_WORKSPACE_MIB;

const MIB: u64 = 1 << 20;

/// Why a size limit was refused, without the supplied value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeLimitError {
    /// The value does not fit the unsigned decimal input type.
    Number,
    /// The number lies outside the supported range for the setting.
    Range,
}

impl fmt::Display for SizeLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Number => "expected an unsigned decimal integer",
            Self::Range => "size is outside the supported range",
        })
    }
}

impl std::error::Error for SizeLimitError {}

/// Parse a construction workspace size in MiB and return it in bytes.
///
/// # Errors
/// The number is invalid or outside [`CONSTRUCTION_WORKSPACE_MIB`].
pub fn parse_construction_workspace(value: &str) -> Result<u64, SizeLimitError> {
    let mib = value.parse::<u32>().map_err(|_| SizeLimitError::Number)?;
    // Even the largest u32 fits after conversion to bytes in u64.
    check_construction_workspace(u64::from(mib) * MIB)
}

/// Parse an overlay cap in bytes, enforcing the minimum usable cap.
///
/// # Errors
/// The number is invalid or below [`MIN_OVERLAY_CAP_BYTES`].
pub fn parse_overlay_cap(value: &str) -> Result<u64, SizeLimitError> {
    let cap = value.parse::<u64>().map_err(|_| SizeLimitError::Number)?;
    check_overlay_cap(cap)
}

/// Checks the workspace bounds in bytes and requires whole MiB for CLI retries.
fn check_construction_workspace(bytes: u64) -> Result<u64, SizeLimitError> {
    let mib = bytes / MIB;
    let range = u64::from(*CONSTRUCTION_WORKSPACE_MIB.start())
        ..=u64::from(*CONSTRUCTION_WORKSPACE_MIB.end());
    if !range.contains(&mib) || !bytes.is_multiple_of(MIB) {
        return Err(SizeLimitError::Range);
    }
    Ok(bytes)
}

/// Checks the minimum usable overlay cap in bytes.
fn check_overlay_cap(cap: u64) -> Result<u64, SizeLimitError> {
    if cap < MIN_OVERLAY_CAP_BYTES {
        return Err(SizeLimitError::Range);
    }
    Ok(cap)
}

/// Validated writer settings. Paths have been parsed without opening them.
pub struct WriterSettings {
    /// Local credential context of the writer.
    pub credential_context: CredentialContext,
    /// Path to the publisher's signing seed.
    pub key_seed: PathBuf,
    /// Path to the client certificate.
    pub client_cert: PathBuf,
    /// Path to the client private key.
    pub client_key: PathBuf,
    /// Optional store directory.
    pub store_dir: Option<PathBuf>,
    /// Optional writable mount cache directory.
    pub cache_dir: Option<PathBuf>,
    /// Optional overlay cap in bytes.
    pub overlay_cap_bytes: Option<u64>,
    /// Optional construction workspace size in bytes.
    pub construction_workspace_bytes: Option<u64>,
    /// Added publisher keys, in file order.
    pub publisher_keys: Vec<[u8; SIGNING_KEY_LEN]>,
}

impl fmt::Debug for WriterSettings {
    /// Writes the type name without visiting any settings values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterSettings").finish_non_exhaustive()
    }
}

impl WriterSettings {
    /// Parses and validates a bounded TOML document named by the caller.
    ///
    /// # Errors
    /// Reports reader refusals first. Next it refuses the first top-level
    /// unknown name or table in source order of the positions that the reader
    /// gives. Then it checks for missing or invalid settings in the order of
    /// the struct's fields.
    pub fn parse(bytes: &[u8], file: &str) -> Result<Self, SettingsError> {
        use SettingsErrorKind::{
            ExpectedString, ExpectedStrings, InvalidValue, Missing, UnknownName,
        };

        const KNOWN: &[&str] = &[
            "credential-context",
            "key-seed",
            "client-cert",
            "client-key",
            "store-dir",
            "cache-dir",
            "overlay-cap",
            "construction-workspace",
            "publisher-keys",
        ];
        let settings = Settings::parse(bytes, WRITER_SETTINGS_MAX, file)?;
        let table = settings.root();
        let refused = table
            .keys()
            .filter_map(|key| {
                let kind = match key.value {
                    name if !KNOWN.contains(&name) => UnknownName,
                    name if !table.is_table(name) => return None,
                    "publisher-keys" => ExpectedStrings,
                    _ => ExpectedString,
                };
                Some((key, kind))
            })
            .min_by_key(|(key, _)| (key.position.line, key.position.column));
        if let Some((key, kind)) = refused {
            return Err(table.setting_error(key.value, Some(key.position), kind));
        }

        let required = |name| {
            table
                .get_string(name)?
                .ok_or_else(|| table.setting_error(name, None, Missing))
        };
        let context = required("credential-context")?;
        let credential_context = CredentialContext::new(context.value).map_err(|_| {
            table.setting_error(
                "credential-context",
                Some(context.position),
                InvalidValue("expected 1–255 ASCII letters, digits, '.', '_' or '-'"),
            )
        })?;
        Ok(Self {
            credential_context,
            key_seed: parse_path(table, "key-seed", &required("key-seed")?)?,
            client_cert: parse_path(table, "client-cert", &required("client-cert")?)?,
            client_key: parse_path(table, "client-key", &required("client-key")?)?,
            store_dir: table
                .get_string("store-dir")?
                .map(|value| parse_path(table, "store-dir", &value))
                .transpose()?,
            cache_dir: table
                .get_string("cache-dir")?
                .map(|value| parse_path(table, "cache-dir", &value))
                .transpose()?,
            overlay_cap_bytes: get_size(
                table,
                "overlay-cap",
                check_overlay_cap,
                "size must be at least 44938292 bytes",
            )?,
            construction_workspace_bytes: get_size(
                table,
                "construction-workspace",
                check_construction_workspace,
                "size must be a whole number of MiB from 1 GiB through 16 GiB",
            )?,
            publisher_keys: get_publisher_keys(table)?,
        })
    }
}

/// Validates an absolute path and its decoded characters without opening it.
fn parse_path(
    table: SettingsTable<'_>,
    name: &str,
    value: &Located<&str>,
) -> Result<PathBuf, SettingsError> {
    let path = Path::new(value.value);
    if !path.is_absolute()
        || value
            .value
            .contains(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(table.setting_error(
            name,
            Some(value.position),
            SettingsErrorKind::InvalidValue("expected an absolute path without control characters"),
        ));
    }
    Ok(path.to_path_buf())
}

/// Reads a quoted size and checks the limits of that setting.
fn get_size(
    table: SettingsTable<'_>,
    name: &'static str,
    check: fn(u64) -> Result<u64, SizeLimitError>,
    range_reason: &'static str,
) -> Result<Option<u64>, SettingsError> {
    table
        .get_string(name)?
        .map(|value| {
            let error = |kind| table.setting_error(name, Some(value.position), kind);
            let bytes = parse_size_bytes(value.value)
                .map_err(|err| error(SettingsErrorKind::InvalidSize(err)))?;
            check(bytes).map_err(|_| error(SettingsErrorKind::InvalidValue(range_reason)))
        })
        .transpose()
}

/// Reads publisher keys in array order and validates each key.
fn get_publisher_keys(
    table: SettingsTable<'_>,
) -> Result<Vec<[u8; SIGNING_KEY_LEN]>, SettingsError> {
    const NAME: &str = "publisher-keys";
    let Some(keys) = table.get_strings(NAME)? else {
        return Ok(Vec::new());
    };
    keys.value
        .into_iter()
        .map(|value| {
            let invalid = |reason| {
                table.setting_error(
                    NAME,
                    Some(value.position),
                    SettingsErrorKind::InvalidValue(reason),
                )
            };
            let key = parse_signing_key(value.value)
                .map_err(|_| invalid("expected ed25519: and 64 lowercase hexadecimal digits"))?;
            check_publisher_key(&key).map_err(|_| invalid("invalid publisher key"))?;
            Ok(key)
        })
        .collect()
}

#[cfg(test)]
mod tests;
