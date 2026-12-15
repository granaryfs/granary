// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Store object basenames: `<32-char nix32 hash>-<name>` under one store
//! directory. The basename is also the object's relative staging name, so it
//! must pass the `GranaryFS` name validator unchanged — it is never rewritten.

use core::fmt;

use granary_core::manifest::{Name, NameError};

/// The only store directory the planner accepts.
pub const STORE_DIR: &str = "/nix/store";

/// Length of the hash part of a basename.
pub const HASH_LEN: usize = 32;

/// Nix's own upper bound on the name part of a store path.
pub const NAME_PART_MAX: usize = 211;

/// The nix32 alphabet (`e`, `o`, `t`, `u` are absent).
pub const NIX32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// A validated store object basename, e.g.
/// `dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3`.
///
/// Ordering is memcmp of the bytes, the same order `GranaryFS` manifests use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreBasename(String);

/// Why a string is not a store object basename or path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorePathError {
    /// A full path that is not directly under [`STORE_DIR`].
    NotInStore,
    /// The basename does not have the `<hash>-<name>` shape.
    Shape(&'static str),
    /// The basename is a valid Nix name but not a valid `GranaryFS` entry name.
    Name(NameError),
}

impl fmt::Display for StorePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInStore => write!(f, "not a path directly under {STORE_DIR}"),
            Self::Shape(why) => write!(f, "not a store object basename: {why}"),
            Self::Name(e) => write!(f, "not representable as an entry name: {e}"),
        }
    }
}

impl core::error::Error for StorePathError {}

impl StoreBasename {
    /// Validate a basename.
    ///
    /// # Errors
    /// [`StorePathError::Shape`] when the hash part is not 32 nix32
    /// characters, the separator is missing, or the name part is empty, too
    /// long or uses a character Nix does not allow;
    /// [`StorePathError::Name`] when `GranaryFS`'s name rules refuse it.
    pub fn parse(basename: &str) -> Result<Self, StorePathError> {
        let bytes = basename.as_bytes();
        let (hash, rest) = bytes
            .split_at_checked(HASH_LEN)
            .ok_or(StorePathError::Shape("shorter than the hash part"))?;
        if !hash.iter().all(|b| NIX32.contains(b)) {
            return Err(StorePathError::Shape("hash part is not nix32"));
        }
        let name = rest
            .strip_prefix(b"-")
            .ok_or(StorePathError::Shape("no '-' after the hash part"))?;
        if name.is_empty() {
            return Err(StorePathError::Shape("empty name part"));
        }
        if matches!(name.split(|b| *b == b'-').next(), Some(b"." | b"..")) {
            return Err(StorePathError::Shape(
                "name starts with a dot path component",
            ));
        }
        if name.len() > NAME_PART_MAX {
            return Err(StorePathError::Shape("name part longer than 211 bytes"));
        }
        if !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(b))
        {
            return Err(StorePathError::Shape(
                "name part has a character Nix refuses",
            ));
        }
        // The shape rules above already exclude every name GranaryFS refuses
        // (a basename starts with a nix32 character and is at most 244
        // bytes), so this cannot fail today. It stays so that "the staging
        // name is a valid entry name" is enforced by the validator itself,
        // not by that argument.
        Name::new(bytes.to_vec()).map_err(StorePathError::Name)?;
        Ok(Self(basename.to_owned()))
    }

    /// Validate a full store path directly under [`STORE_DIR`].
    ///
    /// # Errors
    /// [`StorePathError::NotInStore`] for any other path, then as
    /// [`StoreBasename::parse`].
    pub fn from_store_path(path: &str) -> Result<Self, StorePathError> {
        let rest = path
            .strip_prefix(STORE_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .ok_or(StorePathError::NotInStore)?;
        if rest.contains('/') {
            return Err(StorePathError::NotInStore);
        }
        Self::parse(rest)
    }

    /// The basename, which is also the relative staging name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The full store path.
    #[must_use]
    pub fn store_path(&self) -> String {
        format!("{STORE_DIR}/{}", self.0)
    }
}

impl fmt::Display for StoreBasename {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests;
