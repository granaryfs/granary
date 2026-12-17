// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Parse one `nix path-info --json --json-format 2` answer.
//!
//! The accepted shape is the one the qualified client printed, recorded in
//! `tests/fixtures/nix/`:
//!
//! ```text
//! {"info": {"<basename>": {..record..} | null, ...},
//!  "storeDir": "/nix/store", "version": 2}
//! ```
//!
//! A `null` record is how the client reports a path that is not valid in
//! the store, and it does so with exit status 0. The parser keeps it as
//! [`Entry::Invalid`] so the planner can refuse the closure as incomplete;
//! the exit status alone proves nothing.
//!
//! Every key is checked against the schema. An unknown key, a missing
//! required key, an invalid NAR hash or content address, or a second store
//! directory is invalid command output. A content address may be the
//! `{"hash", "method"}` object the qualified client prints or the string
//! narinfo uses; both are kept in the string form, so the two compare equal. Duplicate records are NOT resolved
//! here: they are returned in input order and the planner decides whether
//! they match or conflict.

use core::fmt;

use super::hash::ContentAddress;
use super::store_path::{STORE_DIR, StoreBasename, StorePathError};
use crate::json::{Json, ParseError};

/// The `--json-format` version this parser accepts.
pub const PATH_INFO_FORMAT: u64 = 2;

/// Largest answer the parser reads. The observed closure of `hello` is under
/// 5 KiB; a large application closure is a few MiB.
pub const MAX_ANSWER_BYTES: usize = 64 << 20;

/// Largest number of records in one answer.
pub const MAX_ENTRIES: usize = 100_000;

/// Mandatory record keys.
const REQUIRED: [&str; 5] = ["narHash", "narSize", "references", "storeDir", "version"];

/// Optional record keys. The parser retains `ca` and ignores the other values.
const OPTIONAL: [&str; 5] = [
    "ca",
    "deriver",
    "registrationTime",
    "signatures",
    "ultimate",
];

/// A NAR hash in SRI form, `sha256-` followed by 44 base64 characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarHash(String);

impl NarHash {
    /// Validate an SRI SHA-256 string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let b64 = text.strip_prefix("sha256-")?;
        let (body, tail) = b64.as_bytes().split_at_checked(42)?;
        // A 32-byte input leaves two unused low bits in its last sextet.
        let ok = body
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
            && matches!(tail, [last, b'='] if b"AEIMQUYcgkosw048".contains(last));
        ok.then(|| Self(text.to_owned()))
    }

    /// The SRI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The parts of one store object's metadata that identify its bytes and
/// its closure edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    /// Basename, also the relative staging name.
    pub name: StoreBasename,
    /// Hash of the object's canonical NAR serialisation.
    pub nar_hash: NarHash,
    /// Length of that NAR in bytes.
    pub nar_size: u64,
    /// The content address reported by the store, if present.
    pub content_address: Option<ContentAddress>,
    /// Referenced objects, sorted and without repeats. A self-reference is
    /// kept: it is part of the recorded metadata.
    pub references: Vec<StoreBasename>,
}

/// One record of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A valid object.
    Valid(ObjectInfo),
    /// The client reported the path as not valid (`null`).
    Invalid(StoreBasename),
}

impl Entry {
    /// The basename the record is for.
    #[must_use]
    pub fn name(&self) -> &StoreBasename {
        match self {
            Self::Valid(info) => &info.name,
            Self::Invalid(name) => name,
        }
    }
}

/// Why an answer is not a format-2 path-info document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathInfoError {
    /// Longer than [`MAX_ANSWER_BYTES`].
    TooLarge {
        /// Bytes received.
        len: usize,
    },
    /// More than [`MAX_ENTRIES`] records.
    TooManyEntries,
    /// Not UTF-8.
    NotUtf8,
    /// Not JSON.
    Json(ParseError),
    /// The document or record version is not [`PATH_INFO_FORMAT`].
    UnsupportedVersion {
        /// The record it was found in, if not the top level.
        at: Option<String>,
    },
    /// A store directory other than [`STORE_DIR`].
    StoreDir {
        /// The record it was found in, if not the top level.
        at: Option<String>,
    },
    /// A key or record that does not fit the schema.
    Schema {
        /// The record it was found in, if not the top level.
        at: Option<String>,
        /// What was wrong.
        why: String,
    },
    /// A record key or reference that is not a store object basename.
    BadName {
        /// The offending text, cut to 300 characters.
        text: String,
        /// Why.
        source: StorePathError,
    },
}

impl fmt::Display for PathInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = |a: &Option<String>| a.as_ref().map(|s| format!(" in {s}")).unwrap_or_default();
        match self {
            Self::TooLarge { len } => {
                write!(
                    f,
                    "path-info answer is {len} bytes (max {MAX_ANSWER_BYTES})"
                )
            }
            Self::TooManyEntries => {
                write!(f, "path-info answer has more than {MAX_ENTRIES} records")
            }
            Self::NotUtf8 => write!(f, "path-info answer is not utf-8"),
            Self::Json(e) => write!(f, "path-info answer: {e}"),
            Self::UnsupportedVersion { at: a } => {
                write!(f, "path-info version is not {PATH_INFO_FORMAT}{}", at(a))
            }
            Self::StoreDir { at: a } => write!(f, "store directory is not {STORE_DIR}{}", at(a)),
            Self::Schema { at: a, why } => write!(f, "path-info schema{}: {why}", at(a)),
            Self::BadName { text, source } => write!(f, "{text:?}: {source}"),
        }
    }
}

impl core::error::Error for PathInfoError {}

/// Parse one answer.
///
/// # Errors
/// [`PathInfoError`] for anything that is not exactly a format-2 document
/// over [`STORE_DIR`].
pub fn parse(stdout: &[u8]) -> Result<Vec<Entry>, PathInfoError> {
    if stdout.len() > MAX_ANSWER_BYTES {
        return Err(PathInfoError::TooLarge { len: stdout.len() });
    }
    let text = core::str::from_utf8(stdout).map_err(|_| PathInfoError::NotUtf8)?;
    let doc = Json::parse(text).map_err(PathInfoError::Json)?;
    let Json::Obj(fields) = &doc else {
        return Err(schema(None, "top level is not an object"));
    };
    check_keys(None, fields, &["info", "storeDir", "version"], &[])?;
    check_version_and_store(None, &doc)?;
    let Some(Json::Obj(records)) = doc.get("info") else {
        return Err(schema(None, "\"info\" is not an object"));
    };
    if records.len() > MAX_ENTRIES {
        return Err(PathInfoError::TooManyEntries);
    }
    records
        .iter()
        .map(|(key, value)| {
            let name = basename(key)?;
            match value {
                Json::Null => Ok(Entry::Invalid(name)),
                Json::Obj(_) => record(name, value).map(Entry::Valid),
                _ => Err(schema(Some(key), "record is neither an object nor null")),
            }
        })
        .collect()
}

fn record(name: StoreBasename, value: &Json) -> Result<ObjectInfo, PathInfoError> {
    let at = name.as_str().to_owned();
    let Json::Obj(fields) = value else {
        return Err(schema(Some(&at), "record is not an object"));
    };
    check_keys(Some(&at), fields, &REQUIRED, &OPTIONAL)?;
    check_version_and_store(Some(&at), value)?;
    let nar_hash = match value.get("narHash") {
        Some(Json::Str(s)) => NarHash::parse(s),
        _ => None,
    }
    .ok_or_else(|| schema(Some(&at), "narHash is not a sha256 SRI string"))?;
    let Some(Json::UInt(nar_size)) = value.get("narSize") else {
        return Err(schema(Some(&at), "narSize is not an unsigned integer"));
    };
    let invalid_ca = || schema(Some(&at), "ca is not a Nix content address");
    let content_address = match unique_field(Some(&at), fields, "ca")? {
        None | Some(Json::Null) => None,
        Some(Json::Str(text)) => Some(ContentAddress::parse(text).ok_or_else(invalid_ca)?),
        Some(Json::Obj(ca)) => Some(content_address_object(&at, ca)?),
        Some(_) => return Err(invalid_ca()),
    };
    let Some(refs) = value.get("references").and_then(Json::items) else {
        return Err(schema(Some(&at), "references is not an array"));
    };
    let mut references = Vec::with_capacity(refs.len());
    for r in refs {
        let Json::Str(s) = r else {
            return Err(schema(Some(&at), "a reference is not a string"));
        };
        references.push(basename(s)?);
    }
    references.sort();
    let listed = references.len();
    references.dedup();
    if references.len() != listed {
        return Err(schema(Some(&at), "a reference is listed twice"));
    }
    Ok(ObjectInfo {
        name,
        nar_hash,
        nar_size: *nar_size,
        content_address,
        references,
    })
}

/// The `{"hash", "method"}` object `--json-format 2` prints for `ca`,
/// normalised so it equals the string form of the same address.
fn content_address_object(
    at: &str,
    fields: &[(String, Json)],
) -> Result<ContentAddress, PathInfoError> {
    let ca_at = format!("{at} ca");
    check_keys(Some(&ca_at), fields, &["hash", "method"], &[])?;
    let text = |key| match unique_field(Some(&ca_at), fields, key)? {
        Some(Json::Str(s)) => Ok(s.as_str()),
        _ => Err(schema(Some(&ca_at), &format!("{key} is not a string"))),
    };
    ContentAddress::from_method_and_hash(text("method")?, text("hash")?)
        .map_err(|error| schema(Some(at), &error.to_string()))
}

fn check_keys(
    at: Option<&str>,
    fields: &[(String, Json)],
    required: &[&str],
    optional: &[&str],
) -> Result<(), PathInfoError> {
    for (key, _) in fields {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            let (prefix, rest) = key.split_at(key.floor_char_boundary(64));
            let suffix = if rest.is_empty() { "" } else { " (truncated)" };
            return Err(schema(at, &format!("unknown key {prefix:?}{suffix}")));
        }
    }
    for want in required {
        if unique_field(at, fields, want)?.is_none() {
            return Err(schema(at, &format!("missing key {want:?}")));
        }
    }
    Ok(())
}

fn unique_field<'a>(
    at: Option<&str>,
    fields: &'a [(String, Json)],
    want: &str,
) -> Result<Option<&'a Json>, PathInfoError> {
    let mut values = fields.iter().filter(|(key, _)| key == want);
    let found = values.next().map(|(_, value)| value);
    if values.next().is_some() {
        return Err(schema(at, &format!("key {want:?} appears twice")));
    }
    Ok(found)
}

fn check_version_and_store(at: Option<&str>, value: &Json) -> Result<(), PathInfoError> {
    if value.get("version") != Some(&Json::UInt(PATH_INFO_FORMAT)) {
        return Err(PathInfoError::UnsupportedVersion {
            at: at.map(str::to_owned),
        });
    }
    if value.get("storeDir") != Some(&Json::s(STORE_DIR)) {
        return Err(PathInfoError::StoreDir {
            at: at.map(str::to_owned),
        });
    }
    Ok(())
}

fn basename(text: &str) -> Result<StoreBasename, PathInfoError> {
    StoreBasename::parse(text).map_err(|source| PathInfoError::BadName {
        text: text.chars().take(300).collect(),
        source,
    })
}

fn schema(at: Option<&str>, why: &str) -> PathInfoError {
    PathInfoError::Schema {
        at: at.map(str::to_owned),
        why: why.to_owned(),
    }
}

#[cfg(test)]
mod tests;
