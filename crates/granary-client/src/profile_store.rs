// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Versioned local snapshots of validated public connection settings.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use granary_core::organization::OrganizationName;
use granary_net::connection_card::{CARD_TEXT_MAX, CardError, DecodedCard, ProfileName, decode};
use granary_net::pin::SpkiPin;

use crate::fsguard::profile::ProfileDirectory;
#[cfg(test)]
use crate::fsguard::profile::SaveFault;

const HEADER: &[u8] = b"granary-profile-v1\n";
const RECORD_MAX: usize = HEADER.len() + CARD_TEXT_MAX + 1;

/// The selected store location. Paths are absolute and use native path bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileLocation {
    /// An XDG config base, containing `granary/profiles`.
    XdgConfig(PathBuf),
    /// An existing HOME, containing `.config/granary/profiles`.
    Home(PathBuf),
    /// The final owner-only profiles directory, under an existing parent.
    Override(PathBuf),
}

impl ProfileLocation {
    pub(crate) fn base(&self) -> &Path {
        match self {
            Self::XdgConfig(path) | Self::Home(path) | Self::Override(path) => path,
        }
    }
}

/// An owner-only store for public connection cards, indexed by local name.
#[derive(Debug)]
pub struct ProfileStore {
    location: ProfileLocation,
    euid: u32,
    #[cfg(test)]
    save_fault: Option<SaveFault>,
}

/// Independent overlaps with other checked profiles, ordered by profile name.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProfileMatches {
    /// Each shared pin paired with the profile that contains it.
    pub pin_matches: Vec<(ProfileName, SpkiPin)>,
    /// The profiles that share the publisher key.
    pub publisher_matches: Vec<ProfileName>,
    /// The candidate filenames that could not be loaded as profiles, sorted by filename.
    pub skipped: Vec<OsString>,
}

/// A refusal or I/O failure in the selected profile store.
#[derive(Debug)]
pub enum ProfileStoreError {
    /// A selected directory or lock failed custody checks or could not be opened.
    UnsafeLocation {
        /// The affected path.
        path: PathBuf,
        /// Why the entry was refused.
        reason: String,
    },
    /// The target profile failed custody checks or could not be opened.
    UnsafeTarget {
        /// The affected path under the checked store.
        path: PathBuf,
        /// Why the entry was refused.
        reason: String,
    },
    /// The saved record's framing or card is invalid.
    InvalidRecord {
        /// The affected path under the checked store.
        path: PathBuf,
        /// A fixed reason that contains no card text.
        reason: String,
    },
    /// The saved card is missing its publisher key.
    MissingPublisherKey {
        /// The affected path under the checked store.
        path: PathBuf,
    },
    /// Another import holds the selected store's lock.
    LockBusy,
    /// Replacements exhausted the read retries, or the prior record changed
    /// before publication.
    Conflict {
        /// The affected path under the checked store.
        path: PathBuf,
    },
    /// I/O failed before publication could be confirmed. If an interrupted
    /// rename could not be verified, the next save rechecks the target
    /// under the import lock before replacing it.
    PreRenameIo {
        /// The affected path.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The new record was renamed into place, but directory sync failed.
    PostRenameSync {
        /// The published profile path.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
}

impl fmt::Display for ProfileStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeLocation { path, reason }
            | Self::UnsafeTarget { path, reason }
            | Self::InvalidRecord { path, reason } => write!(f, "{}: {reason}", path.display()),
            Self::MissingPublisherKey { path } => {
                write!(f, "{}: card is missing the publisher key", path.display())
            }
            Self::LockBusy => f.write_str("another import of this profile store is in progress"),
            Self::Conflict { path } => {
                write!(
                    f,
                    "{}: profile changed, retry the operation",
                    path.display()
                )
            }
            Self::PreRenameIo { path, source } => write!(f, "{}: {source}", path.display()),
            Self::PostRenameSync { path, source } => write!(
                f,
                "{}: directory sync failed after publishing the complete profile: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ProfileStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PreRenameIo { source, .. } | Self::PostRenameSync { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl ProfileStore {
    /// Select a store and effective UID for subsequent custody checks.
    #[must_use]
    pub fn new(location: ProfileLocation, euid: u32) -> Self {
        Self {
            location,
            euid,
            #[cfg(test)]
            save_fault: None,
        }
    }

    /// Load one checked snapshot, with `None` for an absent profile or store.
    ///
    /// # Errors
    /// The selected location or file could not be checked, the record is invalid,
    /// or repeated replacements exhausted the snapshot retries.
    pub fn load(&self, name: &ProfileName) -> Result<Option<DecodedCard>, ProfileStoreError> {
        let Some(directory) = ProfileDirectory::open(&self.location, self.euid, false)? else {
            return Ok(None);
        };
        load_record(&directory, &format!("{name}.card"))
    }

    /// List saved profiles usable for this organization, sorted by name.
    ///
    /// Check up to `entry_limit` directory entries. The boolean reports
    /// whether there were further entries. Unreadable records are skipped.
    ///
    /// # Errors
    /// The profile directory could not be opened safely or listed.
    pub fn list(
        &self,
        organization: &OrganizationName,
        entry_limit: usize,
    ) -> Result<(Vec<ProfileName>, bool), ProfileStoreError> {
        let Some(directory) = ProfileDirectory::open(&self.location, self.euid, false)? else {
            return Ok((Vec::new(), false));
        };
        let entries = directory.names_bounded(entry_limit)?;
        let capped = entries.len() > entry_limit;
        let mut names = Vec::new();
        for filename in entries
            .iter()
            .take(entry_limit)
            .filter_map(|leaf| leaf.to_str())
        {
            let Some(name) = filename.strip_suffix(".card") else {
                continue;
            };
            let Ok(name) = ProfileName::parse(name.as_bytes()) else {
                continue;
            };
            if let Ok(Some(loaded)) = load_record(&directory, filename)
                && loaded
                    .card()
                    .organization
                    .as_ref()
                    .is_none_or(|org| org == organization)
            {
                names.push(name);
            }
        }
        names.sort_unstable();
        Ok((names, capped))
    }

    /// Publish a complete card after comparing the checked record under the
    /// import lock with `expected`. Pass `None` to require an absent target.
    ///
    /// # Errors
    /// Custody, record validation, lock contention, snapshot conflict or I/O
    /// can refuse the save. A post-rename sync error means the new record is
    /// already visible and its durability could not be confirmed.
    pub fn save(
        &self,
        name: &ProfileName,
        card: &DecodedCard,
        expected: Option<&DecodedCard>,
    ) -> Result<(), ProfileStoreError> {
        let directory =
            ProfileDirectory::open(&self.location, self.euid, true)?.ok_or_else(|| {
                ProfileStoreError::PreRenameIo {
                    path: self.location.base().to_owned(),
                    source: io::Error::new(
                        io::ErrorKind::NotFound,
                        "the profile directory disappeared",
                    ),
                }
            })?;
        let _lock = directory.try_lock()?;
        let leaf = format!("{name}.card");
        let prior = load_record(&directory, &leaf)?;
        if prior.as_ref().map(DecodedCard::canonical_text)
            != expected.map(DecodedCard::canonical_text)
        {
            return Err(ProfileStoreError::Conflict {
                path: directory.path().join(leaf),
            });
        }
        let bytes = [HEADER, card.canonical_text().as_bytes(), b"\n"].concat();
        directory.publish(
            &leaf,
            &bytes,
            #[cfg(test)]
            self.save_fault,
        )
    }

    /// Compare pins and publisher keys against other profiles in this store.
    ///
    /// # Errors
    /// The selected directory could not be checked or listed. Individual
    /// unavailable profiles are returned as skipped filenames.
    pub fn matches(
        &self,
        except: &ProfileName,
        card: &DecodedCard,
    ) -> Result<ProfileMatches, ProfileStoreError> {
        let mut matches = ProfileMatches::default();
        let Some(directory) = ProfileDirectory::open(&self.location, self.euid, false)? else {
            return Ok(matches);
        };
        let proposed = card.card();
        for leaf in directory.names()? {
            let Some(stem) = leaf.as_encoded_bytes().strip_suffix(b".card") else {
                continue;
            };
            let (Ok(name), Some(filename)) = (ProfileName::parse(stem), leaf.to_str()) else {
                matches.skipped.push(leaf);
                continue;
            };
            if name == *except {
                continue;
            }
            let Ok(Some(loaded)) = load_record(&directory, filename) else {
                matches.skipped.push(leaf);
                continue;
            };
            for pin in &loaded.card().pins {
                if proposed.pins.binary_search(pin).is_ok() {
                    matches.pin_matches.push((name.clone(), *pin));
                }
            }
            if loaded.card().publisher_key == proposed.publisher_key {
                matches.publisher_matches.push(name);
            }
        }
        matches.pin_matches.sort_by(|a, b| a.0.cmp(&b.0));
        matches.publisher_matches.sort_unstable();
        matches.skipped.sort_unstable();
        Ok(matches)
    }
}

fn load_record(
    directory: &ProfileDirectory,
    leaf: &str,
) -> Result<Option<DecodedCard>, ProfileStoreError> {
    directory
        .read(
            leaf,
            RECORD_MAX,
            #[cfg(test)]
            || {},
        )?
        .map(|bytes| decode_record(&directory.path().join(leaf), &bytes))
        .transpose()
}

fn decode_record(path: &Path, bytes: &[u8]) -> Result<DecodedCard, ProfileStoreError> {
    let invalid = |reason: &str| ProfileStoreError::InvalidRecord {
        path: path.to_owned(),
        reason: reason.to_owned(),
    };
    if bytes.len() > RECORD_MAX {
        return Err(invalid("profile record exceeds the byte limit"));
    }
    let line = bytes
        .strip_prefix(HEADER)
        .and_then(|rest| rest.strip_suffix(b"\n"))
        .ok_or_else(|| invalid("profile record needs the v1 header and final LF"))?;
    let card = decode(line).map_err(|error| match error {
        CardError::MissingPublisherKey => ProfileStoreError::MissingPublisherKey {
            path: path.to_owned(),
        },
        _ => invalid(&error.to_string()),
    })?;
    if card.canonical_text().as_bytes() != line {
        return Err(invalid(
            "profile record must contain the canonical card line",
        ));
    }
    Ok(card)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::{alias, record};
