// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{Receipt, identifier};

/// Upper bound on the size of a catalog, policy, configuration or view record file.
pub const DATA_LIMIT: u64 = 64 * 1024;

/// An atomic operator selection snapshot. Revision zero denotes absence.
#[derive(Debug, Deserialize, Serialize)]
pub struct Selector {
    pub revision: u64,
    pub id: String,
}

/// Read-only view of a trusted, locally administered catalog.
#[derive(Debug)]
pub struct Catalog {
    root: PathBuf,
}

impl Catalog {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Check that the serving identity can list and traverse the receipts directory.
    ///
    /// # Errors
    /// Returns an error when the receipts directory cannot be read or traversed.
    pub fn check_readable(&self) -> io::Result<()> {
        let receipts = self.root.join("receipts");
        std::fs::read_dir(&receipts)?.next().transpose()?;
        std::fs::metadata(receipts.join("."))?;
        Ok(())
    }

    /// Load an unexpired receipt from its immutable catalog name.
    ///
    /// # Errors
    /// Returns an error if the file is missing or its contents are invalid.
    pub fn receipt(&self, id: &str, now: u64) -> io::Result<Receipt> {
        let receipt = Receipt::parse(&read_bounded(&self.receipt_path(id)?)?, now)?;
        if receipt.id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "receipt ID mismatch",
            ));
        }
        Ok(receipt)
    }

    /// # Errors
    /// Returns an error if the receipt ID is not canonical.
    pub fn receipt_path(&self, id: &str) -> io::Result<PathBuf> {
        if !identifier(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid receipt ID",
            ));
        }
        Ok(self.root.join("receipts").join(format!("{id}.json")))
    }

    /// # Errors
    /// Returns an error if the scope or selector name is not canonical.
    pub fn selector_path(&self, scope: &str, adapter: &str, name: &str) -> io::Result<PathBuf> {
        if ![scope, adapter, name].into_iter().all(identifier) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid selector name",
            ));
        }
        Ok(self
            .root
            .join("selectors")
            .join(format!("{scope}.{adapter}.{name}.json")))
    }

    /// Load the current selector, if present.
    ///
    /// # Errors
    /// Returns an error for malformed selectors or failed file access.
    pub fn selector(&self, scope: &str, adapter: &str, name: &str) -> io::Result<Option<Selector>> {
        let selector: Option<Selector> =
            read_optional_json(&self.selector_path(scope, adapter, name)?)?;
        if selector
            .as_ref()
            .is_some_and(|selector| selector.revision == 0 || !identifier(&selector.id))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid selector",
            ));
        }
        Ok(selector)
    }
}

/// Reads `source` to its end or to one byte past `limit`.
///
/// A result longer than `limit` means that `source` exceeds it, which the
/// caller refuses with its own diagnostic.
///
/// # Errors
/// Returns an error if reading fails.
pub fn read_one_past(source: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Read one bounded file from a trusted local directory.
///
/// # Errors
/// Returns an error on an I/O failure or if the file exceeds the limit.
pub fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    read_bounded_file(File::open(path)?)
}

/// Reads one bounded JSON file, or returns `None` if it does not exist.
///
/// # Errors
/// Returns an error on any other I/O failure, if the file exceeds the limit
/// or if its contents do not match `T`.
pub fn read_optional_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match read_bounded(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn read_bounded_file(file: File) -> io::Result<Vec<u8>> {
    let bytes = read_one_past(file, DATA_LIMIT)?;
    check_data_size(bytes.len())?;
    Ok(bytes)
}

pub(crate) fn check_data_size(len: usize) -> io::Result<()> {
    if len as u64 > DATA_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "catalog file exceeds size limit",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
