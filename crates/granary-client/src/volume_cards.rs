// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Volumes configured by the administrator, one connection card per volume in
//! `/etc/granary/volumes/<organization>/<volume>.card`.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use granary_core::organization::{OrganizationName, OrganizationNameError};
use granary_core::root::{VolumeName, VolumeNameError};
use granary_net::connection_card::{CARD_RAW_MAX, CardError, DecodedCard, decode};

use crate::fsguard::at::EntryKind;
use crate::fsguard::volume_cards::CardDirectory;
use crate::local_report::escaped_path;

/// Longest [`ConfiguredVolume::to_systemd_instance`] in bytes.
///
/// With it, a service `gran-mount@<instance>.service` has at most 245 bytes.
/// systemd also makes directories named after a unit, and the longest suffix
/// is `.requires`, which gives 254 of the 255 bytes that Linux allows for a
/// file name.
const SYSTEMD_INSTANCE_MAX: usize = 226;
const _: () = assert!(
    "gran-mount@".len() + SYSTEMD_INSTANCE_MAX + ".service".len() + ".requires".len() <= 255
);

/// The name of a configured volume, written `<organization>/<volume>`.
///
/// This is the name in the path of the card. The card names its volume and
/// organization too, and [`VolumeCards::load`] compares them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConfiguredVolume {
    organization: OrganizationName,
    volume: VolumeName,
}

/// Why a name is not a [`ConfiguredVolume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfiguredVolumeError {
    /// There is no `/` between an organization and a volume.
    MissingSeparator,
    /// The part before the first `/` is not an organization name.
    Organization(OrganizationNameError),
    /// The part after the first `/` is not a volume name.
    Volume(VolumeNameError),
    /// Both names together are too long for a systemd unit.
    TooLong {
        /// Length of the systemd instance name in bytes.
        len: usize,
    },
}

impl fmt::Display for ConfiguredVolumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSeparator => {
                f.write_str("expected <organization>/<volume>, such as example.com/tools")
            }
            Self::Organization(error) => write!(f, "{error}"),
            Self::Volume(error) => write!(f, "{error}"),
            Self::TooLong { len } => write!(
                f,
                "organization and volume need {len} bytes in a systemd unit name \
                 (max {SYSTEMD_INSTANCE_MAX}, each '-' in a name counts as 4)"
            ),
        }
    }
}

impl std::error::Error for ConfiguredVolumeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Organization(error) => Some(error),
            Self::Volume(error) => Some(error),
            Self::MissingSeparator | Self::TooLong { .. } => None,
        }
    }
}

impl ConfiguredVolume {
    /// Combine both names if they fit in a systemd unit name.
    ///
    /// # Errors
    /// [`ConfiguredVolumeError::TooLong`] if they do not fit.
    pub fn new(
        organization: OrganizationName,
        volume: VolumeName,
    ) -> Result<Self, ConfiguredVolumeError> {
        let name = Self {
            organization,
            volume,
        };
        let len = name.to_systemd_instance().len();
        if len > SYSTEMD_INSTANCE_MAX {
            return Err(ConfiguredVolumeError::TooLong { len });
        }
        Ok(name)
    }

    /// Parse `<organization>/<volume>`, without correcting anything.
    ///
    /// # Errors
    /// The [`ConfiguredVolumeError`] naming the violated rule.
    pub fn parse(raw: &[u8]) -> Result<Self, ConfiguredVolumeError> {
        let mut parts = raw.splitn(2, |&byte| byte == b'/');
        let (Some(organization), Some(volume)) = (parts.next(), parts.next()) else {
            return Err(ConfiguredVolumeError::MissingSeparator);
        };
        Self::new(
            OrganizationName::from_bytes(organization)
                .map_err(ConfiguredVolumeError::Organization)?,
            VolumeName::from_bytes(volume).map_err(ConfiguredVolumeError::Volume)?,
        )
    }

    /// The organization, which is the name of the card's directory.
    #[must_use]
    pub fn organization(&self) -> &OrganizationName {
        &self.organization
    }

    /// The volume, which is the name of the card's file without `.card`.
    #[must_use]
    pub fn volume(&self) -> &VolumeName {
        &self.volume
    }

    /// The instance name for a systemd template unit, equal to the output of
    /// `systemd-escape` for this name.
    #[must_use]
    pub fn to_systemd_instance(&self) -> String {
        // systemd writes `/` as `-` and escapes every byte outside
        // `[a-zA-Z0-9:_.]`, and also a leading `.`. Both names hold only
        // `[a-z0-9.-]` and start with a letter or digit, so `-` is the only
        // byte to escape.
        let escape = |name: &str| name.replace('-', r"\x2d");
        format!(
            "{}-{}",
            escape(self.organization.as_str()),
            escape(self.volume.as_str())
        )
    }
}

impl fmt::Display for ConfiguredVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.organization, self.volume.as_str())
    }
}

/// Why a card, or a directory on the way to it, was refused. Messages name
/// the path and never contain text from a card.
#[derive(Debug)]
pub enum VolumeCardError {
    /// The card or a directory above it does not exist.
    Missing {
        /// The first missing path.
        path: PathBuf,
    },
    /// The entry has the wrong type, owner or permissions.
    Unsafe {
        /// The refused path.
        path: PathBuf,
        /// Which rule it breaks.
        reason: String,
    },
    /// The entry could not be opened, listed or read.
    Unreadable {
        /// The affected path.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The names in the path are not a [`ConfiguredVolume`].
    InvalidName {
        /// The refused path.
        path: PathBuf,
        /// The violated rule.
        source: ConfiguredVolumeError,
    },
    /// The file does not hold exactly one valid card.
    InvalidCard {
        /// The refused path.
        path: PathBuf,
        /// Why the card was refused.
        source: CardError,
    },
    /// The card is for another volume than its file name says.
    WrongVolume {
        /// The refused path.
        path: PathBuf,
    },
    /// The card names no organization.
    MissingOrganization {
        /// The refused path.
        path: PathBuf,
    },
    /// The card is for another organization than its directory says.
    WrongOrganization {
        /// The refused path.
        path: PathBuf,
    },
    /// Cards of other organizations have the same publisher key.
    SharedKey {
        /// The card that was asked for.
        path: PathBuf,
        /// The cards of other organizations with that key, sorted.
        others: Vec<PathBuf>,
        /// Unusable directories and cards encountered during the comparison.
        skipped: Vec<Self>,
    },
}

impl fmt::Display for VolumeCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let escape = |path: &Path| {
            let mut out = String::new();
            escaped_path(&mut out, path);
            out
        };
        match self {
            Self::Missing { path } => write!(f, "{}: not found", escape(path)),
            Self::Unsafe { path, reason } => {
                write!(f, "{}: {}", escape(path), escape(Path::new(reason)))
            }
            Self::Unreadable { path, source } => write!(f, "{}: {source}", escape(path)),
            Self::InvalidName { path, source } => write!(f, "{}: {source}", escape(path)),
            Self::InvalidCard { path, source } => write!(f, "{}: {source}", escape(path)),
            Self::WrongVolume { path } => write!(
                f,
                "{}: the card is for another volume than its file name",
                escape(path)
            ),
            Self::MissingOrganization { path } => write!(
                f,
                "{}: the card names no organization, get a card that names the \
                 organization of its directory",
                escape(path)
            ),
            Self::WrongOrganization { path } => write!(
                f,
                "{}: the card is for another organization than its directory",
                escape(path)
            ),
            Self::SharedKey { path, others, .. } => {
                write!(
                    f,
                    "{}: another organization uses the same publisher key:",
                    escape(path)
                )?;
                for (index, other) in others.iter().enumerate() {
                    let separator = if index == 0 { " " } else { ", " };
                    write!(f, "{separator}{}", escape(other))?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for VolumeCardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable { source, .. } => Some(source),
            Self::InvalidName { source, .. } => Some(source),
            Self::InvalidCard { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// A card that passed every check, and what the search of the other
/// organizations had to leave out.
#[derive(Debug)]
pub struct LoadedVolumeCard {
    /// The card of the configured volume.
    pub card: DecodedCard,
    /// The file that holds the card.
    pub path: PathBuf,
    /// Directories and cards of other organizations that were refused, sorted
    /// by path. Their publisher keys were not compared.
    pub skipped: Vec<VolumeCardError>,
}

/// The cards of all configured volumes of a machine.
///
/// `granary`, `volumes`, the directory of an organization and the card must
/// belong to one owner and give group and others no write access. None of them
/// may be a symbolic link, and on macOS none may carry a granting (`ALLOW`)
/// extended ACL entry, even one that only grants reading. A card may be a hard
/// link.
#[derive(Debug)]
pub struct VolumeCards {
    // Holds `granary/volumes`. Tests use their own directory and user.
    base: PathBuf,
    owner: u32,
}

impl VolumeCards {
    /// The cards in `/etc/granary/volumes`, which belong to root.
    #[must_use]
    pub fn system() -> Self {
        Self::new(PathBuf::from("/etc"), 0)
    }

    /// Selects the parent of `granary/volumes` and its required owner.
    #[doc(hidden)]
    #[must_use]
    pub fn new(base: PathBuf, owner: u32) -> Self {
        Self { base, owner }
    }

    /// Load the card of `name` and compare its publisher key with the valid
    /// cards of every other organization.
    ///
    /// The signed root names a volume and no organization, so the key is what
    /// tells apart two volumes with the same name. On a case-insensitive
    /// filesystem, the organization directory name must match in case, while
    /// `<volume>.card` is opened without listing its directory and may match
    /// another case.
    ///
    /// On success, refused directories and cards of other organizations are
    /// returned in [`LoadedVolumeCard::skipped`].
    ///
    /// # Errors
    /// The card or a directory above it was refused, `volumes` could not be
    /// listed, or another organization uses the publisher key.
    pub fn load(&self, name: &ConfiguredVolume) -> Result<LoadedVolumeCard, VolumeCardError> {
        let volumes = CardDirectory::open_volumes(&self.base, self.owner)?;
        let organization = OsStr::new(name.organization.as_str());
        // Require an exact-case directory entry even on case-insensitive filesystems.
        let entries = volumes.names()?;
        if !entries
            .iter()
            .any(|entry| entry.as_os_str() == organization)
        {
            return Err(VolumeCardError::Missing {
                path: volumes.path_of(organization),
            });
        }
        let directory = volumes.open_searched(organization)?;
        let leaf = card_file_name(&name.volume);
        let leaf = OsStr::new(&leaf);
        let card = load_card(&directory, leaf, name)?;

        let mut others = Vec::new();
        let mut skipped = Vec::new();
        for entry in entries {
            if entry.as_os_str() == organization {
                continue;
            }
            match load_organization(&volumes, &entry, CardDirectory::names) {
                Ok(cards) => {
                    for result in cards {
                        match result {
                            Ok((path, _, other)) => {
                                if other.card().publisher_key == card.card().publisher_key {
                                    others.push(path);
                                }
                            }
                            Err(error) => skipped.push(error),
                        }
                    }
                }
                Err(error) => skipped.push(error),
            }
        }
        if others.is_empty() {
            Ok(LoadedVolumeCard {
                card,
                path: directory.path_of(leaf),
                skipped,
            })
        } else {
            Err(VolumeCardError::SharedKey {
                path: directory.path_of(leaf),
                others,
                skipped,
            })
        }
    }

    /// List usable configured volumes of this organization, sorted by name.
    ///
    /// Skip refused entries. If more than `entry_limit` entries must be
    /// examined, return an empty list and a true boolean because the
    /// cross-organization publisher key comparison is incomplete.
    ///
    /// # Errors
    /// The volumes directory could not be opened safely or listed.
    pub fn list(
        &self,
        organization: &OrganizationName,
        entry_limit: usize,
    ) -> Result<(Vec<ConfiguredVolume>, bool), VolumeCardError> {
        let volumes = CardDirectory::open_volumes(&self.base, self.owner)?;
        let entries = volumes.names_bounded(entry_limit)?;
        let Some(mut remaining) = entry_limit.checked_sub(entries.len()) else {
            return Ok((Vec::new(), true));
        };
        let mut others = BTreeSet::new();
        let mut candidates = Vec::new();
        for entry in entries {
            let mut capped = false;
            let cards = load_organization(&volumes, &entry, |directory| {
                let mut entries = directory.names_bounded(remaining)?;
                if let Some(left) = remaining.checked_sub(entries.len()) {
                    remaining = left;
                } else {
                    capped = true;
                    entries.clear();
                }
                Ok(entries)
            });
            if capped {
                return Ok((Vec::new(), true));
            }
            for (path, name, card) in cards.unwrap_or_default().into_iter().flatten() {
                let key = card.card().publisher_key;
                if name.organization() != organization {
                    others.insert(key);
                } else if path.extension() == Some(OsStr::new("card")) {
                    candidates.push((name, key));
                }
            }
        }
        let mut names: Vec<_> = candidates
            .into_iter()
            .filter_map(|(name, key)| (!others.contains(&key)).then_some(name))
            .collect();
        names.sort_unstable();
        Ok((names, false))
    }
}

type CardResult = Result<(PathBuf, ConfiguredVolume, DecodedCard), VolumeCardError>;

/// Load every `.card` entry of the organization directory `entry`, each with
/// its path or its refusal. An entry of `volumes` that is neither a directory
/// nor a symbolic link holds no cards and gives an empty list.
///
/// The suffix matches in any ASCII case, because a case-insensitive lookup
/// opens such a file. A case-sensitive lookup would miss it, so its shared key
/// can refuse a volume there without need. A name that is not a valid volume
/// name, such as one with an uppercase letter, is refused and its key is not
/// compared.
fn load_organization(
    volumes: &CardDirectory,
    entry: &OsStr,
    names: impl FnOnce(&CardDirectory) -> Result<Vec<OsString>, VolumeCardError>,
) -> Result<Vec<CardResult>, VolumeCardError> {
    if matches!(volumes.kind(entry)?, EntryKind::Regular | EntryKind::Other) {
        return Ok(Vec::new());
    }
    let organization = OrganizationName::from_bytes(entry.as_encoded_bytes()).map_err(|error| {
        VolumeCardError::InvalidName {
            path: volumes.path_of(entry),
            source: ConfiguredVolumeError::Organization(error),
        }
    })?;
    let directory = volumes.open_listed(entry)?;
    let mut cards = Vec::new();
    for leaf in names(&directory)? {
        let Some((stem, suffix)) = leaf.as_encoded_bytes().split_last_chunk::<5>() else {
            continue;
        };
        if !suffix.eq_ignore_ascii_case(b".card") {
            continue;
        }
        let path = directory.path_of(&leaf);
        let result = VolumeName::from_bytes(stem)
            .map_err(ConfiguredVolumeError::Volume)
            .and_then(|volume| ConfiguredVolume::new(organization.clone(), volume))
            .map_err(|source| VolumeCardError::InvalidName {
                path: path.clone(),
                source,
            })
            .and_then(|name| load_card(&directory, &leaf, &name).map(|card| (path, name, card)));
        cards.push(result);
    }
    Ok(cards)
}

fn card_file_name(volume: &VolumeName) -> String {
    format!("{}.card", volume.as_str())
}

/// Read `leaf` and check that the card names the given volume and organization.
fn load_card(
    directory: &CardDirectory,
    leaf: &OsStr,
    name: &ConfiguredVolume,
) -> Result<DecodedCard, VolumeCardError> {
    let bytes = directory.read(leaf, CARD_RAW_MAX)?;
    let path = directory.path_of(leaf);
    let decoded = match decode(&bytes) {
        Ok(decoded) => decoded,
        Err(source) => return Err(VolumeCardError::InvalidCard { path, source }),
    };
    if decoded.card().volume != name.volume {
        return Err(VolumeCardError::WrongVolume { path });
    }
    match &decoded.card().organization {
        None => Err(VolumeCardError::MissingOrganization { path }),
        Some(organization) if *organization != name.organization => {
            Err(VolumeCardError::WrongOrganization { path })
        }
        Some(_) => Ok(decoded),
    }
}

#[cfg(test)]
mod tests;
