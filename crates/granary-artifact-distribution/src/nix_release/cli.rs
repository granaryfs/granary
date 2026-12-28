// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Argument handling shared by the Nix publisher and checker executables.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;

use super::narinfo::TrustedPublicKey;
use super::store_path::StoreBasename;

/// The options one executable accepts besides the repeatable `--root` and
/// `--trusted-public-key`, which both executables require.
#[derive(Debug, Clone, Copy)]
pub struct AcceptedOptions {
    /// Options with a value, each given at most once.
    pub single: &'static [&'static str],
    /// Options with a UTF-8 value that may be repeated.
    pub repeated: &'static [&'static str],
    /// Options without a value, each given at most once.
    pub switches: &'static [&'static str],
    /// The refusal of any other option.
    pub unknown: &'static str,
}

/// The parsed command line of the Nix publisher or checker.
#[derive(Debug)]
pub struct ReleaseOptions {
    /// Every `--root`, in order. Never empty.
    pub roots: Vec<StoreBasename>,
    /// Every `--trusted-public-key`, in order, accepted by
    /// [`TrustedPublicKey::validate_set`]. Never empty.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
    /// Every option as it was given, in order, with its value if it takes one.
    pub given: Vec<(&'static str, Option<OsString>)>,
    single: BTreeMap<&'static str, OsString>,
    repeated: BTreeMap<&'static str, Vec<String>>,
    switches: BTreeSet<&'static str>,
}

impl ReleaseOptions {
    /// Parses `raw`, the arguments after the executable's name.
    ///
    /// # Errors
    /// An option is unknown, duplicated or lacks its value, a root, key or
    /// repeated value is malformed, or no root or no key is given.
    pub fn parse(raw: Vec<OsString>, accepted: &AcceptedOptions) -> Result<Self, String> {
        let mut args = raw.into_iter();
        let mut roots = Vec::new();
        let mut trusted_public_keys = Vec::new();
        let mut single = BTreeMap::new();
        let mut repeated: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut switches = BTreeSet::new();
        let mut given = Vec::new();
        while let Some(flag) = args.next() {
            let named = |names: &[&'static str]| names.iter().copied().find(|name| flag == *name);
            if let Some(name) = named(accepted.switches) {
                if !switches.insert(name) {
                    return Err(format!("duplicate {name}"));
                }
                given.push((name, None));
                continue;
            }
            let name = named(&["--root", "--trusted-public-key"])
                .or_else(|| named(accepted.single))
                .or_else(|| named(accepted.repeated))
                .ok_or(accepted.unknown)?;
            let value = args
                .next()
                .filter(|arg| !arg.is_empty() && !arg.as_encoded_bytes().starts_with(b"--"))
                .ok_or_else(|| format!("{name} needs a value"))?;
            given.push((name, Some(value.clone())));
            match name {
                "--trusted-public-key" => trusted_public_keys.push(
                    into_text(name, value)?
                        .parse()
                        .map_err(|e| format!("{name}: {e}"))?,
                ),
                "--root" => roots.push(
                    StoreBasename::from_store_path(&into_text(name, value)?)
                        .map_err(|e| format!("{name}: {e}"))?,
                ),
                _ if accepted.repeated.contains(&name) => {
                    repeated
                        .entry(name)
                        .or_default()
                        .push(into_text(name, value)?);
                }
                _ => {
                    if single.insert(name, value).is_some() {
                        return Err(format!("duplicate {name}"));
                    }
                }
            }
        }
        if roots.is_empty() || trusted_public_keys.is_empty() {
            return Err("at least one --root and --trusted-public-key are required".into());
        }
        TrustedPublicKey::validate_set(&trusted_public_keys)?;
        Ok(Self {
            roots,
            trusted_public_keys,
            given,
            single,
            repeated,
            switches,
        })
    }

    /// Removes the value of the single option `name`, if it was given.
    pub fn take(&mut self, name: &str) -> Option<OsString> {
        self.single.remove(name)
    }

    /// Removes the value of the single option `name`.
    ///
    /// # Errors
    /// The option was not given.
    pub fn take_required(&mut self, name: &str) -> Result<OsString, String> {
        self.take(name).ok_or_else(|| format!("{name} is required"))
    }

    /// Removes every value of the repeatable option `name`, in order.
    pub fn take_repeated(&mut self, name: &str) -> Vec<String> {
        self.repeated.remove(name).unwrap_or_default()
    }

    /// Whether the option without a value `name` was given.
    #[must_use]
    pub fn has_switch(&self, name: &str) -> bool {
        self.switches.contains(name)
    }
}

/// Converts the value of `flag` to UTF-8 text.
///
/// # Errors
/// The value is not valid UTF-8.
pub fn into_text(flag: &str, value: OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{flag} needs a UTF-8 value"))
}

#[cfg(test)]
mod tests;
