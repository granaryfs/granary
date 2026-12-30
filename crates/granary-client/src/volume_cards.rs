// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Named volume cards and writer settings under the system and user configuration directories.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::ops::ControlFlow::{self, Break, Continue};
use std::path::{Path, PathBuf};

use granary_core::organization::{OrganizationName, OrganizationNameError};
use granary_core::root::{VolumeName, VolumeNameError};
use granary_core::terminal_text::one_line;
use granary_net::config::SIGNING_KEY_LEN;
use granary_net::connection_card::{CARD_RAW_MAX, CardError, DecodedCard, decode};
use granary_net::settings::SettingsError;

use crate::fsguard::at::EntryKind;
use crate::fsguard::volume_cards::CardDirectory;
use crate::local_report::escaped_path;
use crate::writer_settings::{WRITER_SETTINGS_MAX, WriterSettings};

/// Longest [`ConfiguredVolume::to_systemd_instance`] in bytes.
///
/// With it, a service `gran-mount@<instance>.service` has at most 245 bytes.
/// systemd also makes directories named after a unit, and the longest suffix
/// is `.requires`, which gives 254 of the 255 bytes that Linux allows for a
/// file name. `gran-boot@<instance>.service` is one byte shorter.
pub(crate) const SYSTEMD_INSTANCE_MAX: usize = 226;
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
    /// A systemd instance name is not what `systemd-escape` prints for a
    /// configured volume.
    Instance,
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
            Self::Instance => f.write_str(
                "not a systemd instance name of a volume. Use what `systemd-escape \
                 <organization>/<volume>` prints",
            ),
        }
    }
}

impl std::error::Error for ConfiguredVolumeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Organization(error) => Some(error),
            Self::Volume(error) => Some(error),
            Self::MissingSeparator | Self::TooLong { .. } | Self::Instance => None,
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

    /// Parse the instance name of a systemd template unit, `%i` in the unit.
    /// It is accepted only as [`Self::to_systemd_instance`] writes it.
    ///
    /// # Errors
    /// [`ConfiguredVolumeError::Instance`] for every other escape, and
    /// otherwise the error of [`Self::parse`].
    pub fn from_systemd_instance(raw: &[u8]) -> Result<Self, ConfiguredVolumeError> {
        let instance = std::str::from_utf8(raw).map_err(|_| ConfiguredVolumeError::Instance)?;
        // Undoes `-` for `/` first, so that an unescaped `-` stays one.
        let name = instance.replace('-', "/").replace(r"\x2d", "-");
        if name.contains('\\') {
            return Err(ConfiguredVolumeError::Instance);
        }
        let name = Self::parse(name.as_bytes())?;
        if name.to_systemd_instance() == instance {
            Ok(name)
        } else {
            Err(ConfiguredVolumeError::Instance)
        }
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
    /// The card is missing from a checked personal volumes tree.
    UserMissing {
        /// The first missing path in that tree.
        path: PathBuf,
        /// Where the card belongs in that tree.
        card: PathBuf,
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
    /// An entry's file suffix has the wrong case.
    InvalidSuffix {
        /// The refused path.
        path: PathBuf,
        /// The required lowercase suffix.
        expected: &'static str,
    },
    /// The file does not hold exactly one valid card.
    InvalidCard {
        /// The refused path.
        path: PathBuf,
        /// Why the card was refused.
        source: CardError,
    },
    /// The file does not hold valid writer settings.
    InvalidWriterSettings {
        /// The refused path.
        path: PathBuf,
        /// The violated settings rule.
        source: SettingsError,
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
    /// Both configuration locations contain the selected file.
    Duplicate {
        /// The system entry.
        path: PathBuf,
        /// The user entry.
        other: PathBuf,
    },
    /// Other organizations use a publisher key of the requested volume.
    SharedKey {
        /// The card that was asked for.
        path: PathBuf,
        /// The selected writer settings file if one of its added keys is shared.
        settings: Option<PathBuf>,
        /// Files of other organizations with a shared key, sorted.
        others: Vec<PathBuf>,
        /// Unusable entries encountered during the comparison.
        skipped: Vec<Self>,
    },
}

impl VolumeCardError {
    /// The path that was refused, including directories above a configuration file.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Missing { path }
            | Self::UserMissing { path, .. }
            | Self::Unsafe { path, .. }
            | Self::Unreadable { path, .. }
            | Self::InvalidName { path, .. }
            | Self::InvalidSuffix { path, .. }
            | Self::InvalidWriterSettings { path, .. }
            | Self::InvalidCard { path, .. }
            | Self::WrongVolume { path }
            | Self::MissingOrganization { path }
            | Self::WrongOrganization { path }
            | Self::Duplicate { path, .. }
            | Self::SharedKey { path, .. } => path,
        }
    }
}

impl fmt::Display for VolumeCardError {
    /// Format the refusal with escaped paths and no card contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let escape = |path: &Path| {
            let mut out = String::new();
            escaped_path(&mut out, path);
            out
        };
        match self {
            Self::Missing { path } | Self::UserMissing { path, .. } => {
                write!(f, "{}: not found", escape(path))
            }
            Self::Unsafe { path, reason } => {
                // Custody can include a shell-quoted remedy in the reason.
                write!(f, "{}: {}", escape(path), one_line(reason))
            }
            Self::Unreadable { path, source } => write!(f, "{}: {source}", escape(path)),
            Self::InvalidName { path, source } => write!(f, "{}: {source}", escape(path)),
            Self::InvalidSuffix { path, expected } => {
                write!(f, "{}: the file name must end in {expected}", escape(path))
            }
            Self::InvalidWriterSettings { source, .. } => source.fmt(f),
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
            Self::Duplicate { path, other } => write!(
                f,
                "{}, {}: the same name is configured in both places",
                escape(path),
                escape(other)
            ),
            Self::SharedKey {
                path,
                settings,
                others,
                ..
            } => {
                write!(f, "{}", escape(path))?;
                if let Some(settings) = settings {
                    write!(f, ", {}", escape(settings))?;
                }
                f.write_str(": another organization uses the same publisher key:")?;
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
            Self::InvalidWriterSettings { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The requested volume card and warnings from key comparison.
#[derive(Debug)]
pub struct LoadedVolumeCard {
    /// The card of the configured volume.
    pub card: DecodedCard,
    /// The file that holds the card.
    pub path: PathBuf,
    /// Validated settings if this volume has a writer settings file.
    pub writer_settings: Option<WriterSettings>,
    /// Warnings about entries from other organizations, sorted by path.
    /// A file with a name warning may still contribute keys.
    pub skipped: Vec<VolumeCardError>,
}

/// The outcome of checking the machine's card and writer settings trees.
#[derive(Debug, Default)]
pub struct VolumeCardsCheck {
    /// The volumes directory, used in the empty-scan diagnostic.
    pub path: PathBuf,
    /// Cards that could be read and validated, including cards with shared keys.
    pub card_count: usize,
    /// Writer settings files that could be read and validated.
    pub writer_settings_count: usize,
    /// Entries that could not be listed, read or validated.
    pub refused: Vec<VolumeCardError>,
    /// Paths of entries outside the two file layouts, in traversal order.
    pub ignored: Vec<PathBuf>,
    /// Publisher keys shared across organizations, sorted by key.
    pub shared_keys: Vec<SharedVolumeCardKey>,
}

/// The files refused because their publisher key is used in multiple organizations.
#[derive(Debug)]
pub struct SharedVolumeCardKey {
    /// The public key shared by these files.
    pub publisher_key: [u8; SIGNING_KEY_LEN],
    /// Every file using the key, sorted by path.
    pub paths: Vec<PathBuf>,
}

const WRITERS_DIR: &str = "granary/writers";

/// The canonical path of a card under this configuration base.
fn card_path(base: &Path, name: &ConfiguredVolume) -> PathBuf {
    base.join("granary/volumes")
        .join(name.organization.as_str())
        .join(card_file_name(&name.volume))
}

/// The system cards and writer settings, with an optional user location for named lookups.
///
/// `granary`, `volumes`, the directory of an organization and the card must
/// belong to one owner and give group and others no write access. None of them
/// may be a symbolic link, and on macOS none may carry a granting (`ALLOW`)
/// extended ACL entry, even one that only grants reading. A card may be a hard
/// link. The same custody rules apply to `writers` and the entries below it.
#[derive(Debug)]
pub struct VolumeCards {
    base: PathBuf,
    owner: u32,
    user: Option<(PathBuf, u32)>,
}

impl VolumeCards {
    /// The system cards and writer settings under `/etc/granary`, owned by root.
    #[must_use]
    pub fn system() -> Self {
        Self::new(PathBuf::from("/etc"), 0)
    }

    /// Selects the parent of `granary` and its required owner.
    #[doc(hidden)]
    #[must_use]
    pub fn new(base: PathBuf, owner: u32) -> Self {
        Self {
            base,
            owner,
            user: None,
        }
    }

    /// Include the user's configuration base and required owner in named lookups.
    ///
    /// The caller decides whether its process credentials allow a user location.
    /// A user `granary` path equal to or below the system `granary` path keeps
    /// only the system location. This comparison uses path components without
    /// resolving symbolic links.
    #[must_use]
    pub fn with_user(mut self, base: PathBuf, owner: u32) -> Self {
        self.user =
            (!base.join("granary").starts_with(self.base.join("granary"))).then_some((base, owner));
        self
    }

    /// The system path of the card of `name`, whether it exists or not.
    #[must_use]
    pub fn path_of(&self, name: &ConfiguredVolume) -> PathBuf {
        card_path(&self.base, name)
    }

    /// The system writer settings directory, whether it exists or not.
    #[must_use]
    pub fn writers_path(&self) -> PathBuf {
        self.base.join(WRITERS_DIR)
    }

    /// Whether the path is in either location's writer settings tree.
    #[must_use]
    pub fn is_writer_settings_path(&self, path: &Path) -> bool {
        self.locations()
            .any(|(base, _)| path.starts_with(base.join(WRITERS_DIR)))
    }

    /// Whether a named lookup refused the user's configuration base or its `granary` tree.
    #[must_use]
    pub fn is_user_config_refusal(&self, error: &VolumeCardError) -> bool {
        self.user.as_ref().is_some_and(|(base, _)| {
            error.path().strip_prefix(base).is_ok_and(|relative| {
                relative.as_os_str().is_empty() || relative.starts_with("granary")
            })
        })
    }

    /// Iterate candidate locations in system, user order.
    fn locations(&self) -> impl Iterator<Item = (&Path, u32)> {
        std::iter::once((self.base.as_path(), self.owner)).chain(
            self.user
                .iter()
                .map(|(base, owner)| (base.as_path(), *owner)),
        )
    }

    /// Load the card and optional writer settings of `name` and compare their
    /// publisher keys with both trees of every other organization.
    ///
    /// The signed root names a volume and no organization, so the key is what
    /// tells apart two volumes with the same name. On a case-insensitive
    /// filesystem, organization directory names must match in case. The
    /// selected file is opened without listing its directory. In other
    /// organizations, the comparison reads files by their listed names,
    /// including ASCII case variants of the suffix, regardless of their stems.
    ///
    /// On success, warnings about other organizations are returned in
    /// [`LoadedVolumeCard::skipped`].
    ///
    /// # Errors
    /// The selected card, settings file or a directory above either was
    /// refused, both locations contain the same selected file, a comparison
    /// tree could not be listed, or another organization uses a selected key.
    pub fn load(&self, name: &ConfiguredVolume) -> Result<LoadedVolumeCard, VolumeCardError> {
        let mut granaries = Vec::new();
        let mut volumes = Vec::new();
        let mut selected_card = None;
        let mut user_present = false;
        let mut missing = VolumeCardError::Missing {
            path: self.path_of(name),
        };
        let organization = OsStr::new(name.organization.as_str());
        let leaf = card_file_name(&name.volume);
        let leaf = OsStr::new(&leaf);
        for (index, (base, owner)) in self.locations().enumerate() {
            let file = (|| {
                let granary = CardDirectory::open_granary(base, owner)?;
                user_present |= index != 0;
                let tree = granary.open_volumes();
                granaries.push(granary);
                let tree = tree?;
                let entries = tree.names()?;
                // Require exact spelling even on case-insensitive filesystems.
                let directory = if entries.iter().any(|entry| entry == organization) {
                    tree.open_searched(organization)
                } else {
                    Err(VolumeCardError::Missing {
                        path: tree.path_of(organization),
                    })
                };
                volumes.push((tree, entries));
                Ok(directory.and_then(|directory| {
                    let file = load_card(
                        &directory,
                        leaf,
                        &name.organization,
                        Some(&name.volume),
                        None,
                    );
                    match file {
                        Err(error @ VolumeCardError::Missing { .. }) => Err(error),
                        file => select_file(
                            &mut selected_card,
                            file.map(|card| (directory.path_of(leaf), card)),
                            &directory,
                            leaf,
                        ),
                    }
                }))
            })();
            match file {
                Ok(Err(VolumeCardError::Missing { path })) if index != 0 => {
                    missing = VolumeCardError::UserMissing {
                        path,
                        card: card_path(base, name),
                    };
                }
                Err(error @ VolumeCardError::Missing { .. }) if index == 0 => missing = error,
                Ok(Err(error @ VolumeCardError::Missing { .. })) => missing = error,
                Err(VolumeCardError::Missing { .. }) | Ok(Ok(())) => {}
                Err(error) | Ok(Err(error)) => return Err(error),
            }
        }
        let selected_card = selected_card.transpose()?;
        if selected_card.is_none() && !user_present {
            return Err(missing);
        }
        let mut writers = Vec::new();
        let mut selected_settings = None;
        let settings_leaf = WRITERS.file_name(&name.volume);
        let settings_leaf = OsStr::new(&settings_leaf);
        for granary in &granaries {
            if let Some(tree) = granary.open_writers()? {
                let entries = tree.names()?;
                if let Some(directory) = selected_writer_directory(&tree, &entries, organization)?
                    && let Some(result) =
                        load_selected_writer_settings(&directory, settings_leaf).transpose()
                {
                    select_file(&mut selected_settings, result, &directory, settings_leaf)?;
                }
                writers.push((tree, entries));
            }
        }
        let selected_settings = selected_settings.transpose()?;
        let (path, card) = selected_card.ok_or(missing)?;

        let skipped = check_selected_keys(
            name,
            &path,
            card.card().publisher_key,
            selected_settings.as_ref(),
            &volumes,
            &writers,
        )?;
        Ok(LoadedVolumeCard {
            card,
            path,
            writer_settings: selected_settings.map(|(_, settings)| settings),
            skipped,
        })
    }

    /// Check the system's card and writer settings trees, reporting refusals and
    /// ignored entries encountered. The user's own trees are not read. File
    /// names must use their lowercase suffix.
    ///
    /// Each directory is listed once through an open descriptor. A listing is
    /// not a snapshot: entries added during the check may be missed, and an
    /// entry that disappears before it is needed is reported as missing.
    /// Replacing a directory name cannot redirect lookups through a directory
    /// descriptor already opened. Later opens check the entry they acquire.
    ///
    /// # Errors
    /// The common configuration directory could not be opened, or the volumes
    /// tree could not be opened and the optional writers tree is absent.
    /// Refusals in either tree are otherwise returned in the report.
    pub fn check(&self) -> Result<VolumeCardsCheck, VolumeCardError> {
        let granary = CardDirectory::open_granary(&self.base, self.owner)?;
        let volumes = granary.open_volumes();
        let writers = granary.open_writers();
        let mut checked = VolumeCardsCheck {
            path: granary.path_of(OsStr::new("volumes")),
            ..VolumeCardsCheck::default()
        };
        let volumes = match volumes {
            Ok(volumes) => Some(volumes),
            Err(error) if matches!(writers, Ok(None)) => return Err(error),
            Err(VolumeCardError::Missing { .. }) => None,
            Err(error) => {
                checked.refused.push(error);
                None
            }
        };
        let mut publishers = BTreeMap::new();
        if let Some(volumes) = &volumes {
            checked.card_count = check_tree(volumes, &CARDS, &mut checked, &mut publishers);
        }
        match writers {
            Ok(Some(writers)) => {
                checked.writer_settings_count =
                    check_tree(&writers, &WRITERS, &mut checked, &mut publishers);
            }
            Ok(None) => {}
            Err(error) => checked.refused.push(error),
        }
        checked.shared_keys = publishers
            .into_iter()
            .filter_map(|(publisher_key, files)| {
                files
                    .into_shared_paths(None)
                    .map(|paths| SharedVolumeCardKey {
                        publisher_key,
                        paths,
                    })
            })
            .collect();
        Ok(checked)
    }

    /// List usable configured volumes of this organization, sorted by name.
    ///
    /// Each suggestion must open by its canonical name and pass the
    /// cross-organization key comparison. The budget counts listed entries
    /// and direct lookups in this organization. If it runs out, return an
    /// empty list and a true boolean.
    ///
    /// # Errors
    /// A comparison tree could not be opened safely or listed, or this
    /// organization's writer directory could not be opened safely.
    pub fn list(
        &self,
        organization: &OrganizationName,
        entry_limit: usize,
    ) -> Result<(Vec<ConfiguredVolume>, bool), VolumeCardError> {
        let mut remaining = entry_limit;
        let selected = OsStr::new(organization.as_str());
        let mut candidates = BTreeMap::<_, Vec<_>>::new();
        let mut others = ComparisonKeys::default();
        let mut selected_volumes = Vec::new();
        let mut selected_writers = Vec::new();
        let user = self
            .user
            .as_ref()
            .map(|(base, owner)| CardDirectory::open_granary(base, *owner))
            .transpose();
        let user = match user {
            Err(VolumeCardError::Missing { .. }) => None,
            found => found?,
        };
        let user_present = user.is_some();
        let system = CardDirectory::open_granary(&self.base, self.owner);
        for (index, granary) in std::iter::once(system).chain(user.map(Ok)).enumerate() {
            let granary = match granary {
                Ok(directory) => directory,
                Err(VolumeCardError::Missing { .. }) if user_present => continue,
                Err(error) => return Err(error),
            };
            match granary.open_volumes() {
                Ok(volumes) => {
                    let Some(entries) = names_within_budget(&volumes, &mut remaining)? else {
                        return Ok((Vec::new(), true));
                    };
                    let has_selected = entries.iter().any(|entry| entry == selected);
                    if has_selected {
                        let Continue(local) =
                            card_candidates(&volumes, organization, !user_present, &mut remaining)
                        else {
                            return Ok((Vec::new(), true));
                        };
                        for (name, key) in local {
                            if key.is_none() && !user_present {
                                continue;
                            }
                            let canonical = candidates.entry(name).or_default();
                            if let Some(key) = key {
                                canonical.push((index, key));
                            }
                        }
                    }
                    if !others.scan(&volumes, &entries, selected, &CARDS, &mut remaining) {
                        return Ok((Vec::new(), true));
                    }
                    if has_selected {
                        selected_volumes.push((index, volumes));
                    }
                }
                Err(VolumeCardError::Missing { .. }) if user_present => {}
                Err(error) => return Err(error),
            }
            if let Some(writers) = granary.open_writers()? {
                let Some(entries) = names_within_budget(&writers, &mut remaining)? else {
                    return Ok((Vec::new(), true));
                };
                selected_writers.extend(selected_writer_directory(&writers, &entries, selected)?);
                if !others.scan(&writers, &entries, selected, &WRITERS, &mut remaining) {
                    return Ok((Vec::new(), true));
                }
            }
        }
        let mut names = Vec::new();
        for (name, canonical) in candidates {
            let canonical = match canonical.as_slice() {
                [] => None,
                [found] => Some(*found),
                _ => continue,
            };
            if canonical.is_some_and(|(_, key)| others.0.contains(&key)) {
                continue;
            }
            let Continue(usable) = source_is_usable(
                &name,
                canonical,
                &selected_volumes,
                &selected_writers,
                &others,
                &mut remaining,
            ) else {
                return Ok((Vec::new(), true));
            };
            if usable {
                names.push(name);
            }
        }
        Ok((names, false))
    }
}

/// A checked tree and its listed organization names.
type ListedTree = (CardDirectory, Vec<OsString>);

/// Return comparison warnings or refuse a selected key used by another organization.
fn check_selected_keys(
    name: &ConfiguredVolume,
    path: &Path,
    publisher_key: [u8; SIGNING_KEY_LEN],
    selected_settings: Option<&(PathBuf, WriterSettings)>,
    volumes: &[ListedTree],
    writers: &[ListedTree],
) -> Result<Vec<VolumeCardError>, VolumeCardError> {
    let organization = OsStr::new(name.organization.as_str());
    let mut publishers = BTreeMap::<_, PublisherCards>::new();
    publishers
        .entry(publisher_key)
        .or_default()
        .insert(name.organization.clone(), path.to_owned());
    if let Some((path, settings)) = selected_settings {
        for &key in &settings.publisher_keys {
            publishers
                .entry(key)
                .or_default()
                .insert(name.organization.clone(), path.clone());
        }
    }
    let mut report = VolumeCardsCheck::default();
    for (tree, entries) in volumes {
        scan_tree(
            tree,
            entries,
            Some(organization),
            &CARDS,
            &mut report,
            &mut publishers,
        );
    }
    for (tree, entries) in writers {
        scan_tree(
            tree,
            entries,
            Some(organization),
            &WRITERS,
            &mut report,
            &mut publishers,
        );
    }
    let mut skipped = report.refused;
    skipped.sort_by(|left, right| left.path().cmp(right.path()));
    let mut settings = None;
    let mut others = BTreeSet::new();
    for (key, files) in publishers {
        if let Some(paths) = files.into_shared_paths(Some(name.organization())) {
            others.extend(paths);
            if let Some((path, writer)) = selected_settings
                && writer.publisher_keys.contains(&key)
            {
                settings = Some(path.clone());
            }
        }
    }
    if !others.is_empty() {
        return Err(VolumeCardError::SharedKey {
            path: path.to_owned(),
            settings,
            others: others.into_iter().collect(),
            skipped,
        });
    }
    Ok(skipped)
}

/// A selected configuration file or the refusal to read it.
type SelectedFile<T> = Result<(PathBuf, T), VolumeCardError>;

/// Retain the first known file, even if decoding failed. Use a descriptor-relative
/// probe after an ambiguous read failure and preserve directory refusals.
fn select_file<T>(
    selected: &mut Option<SelectedFile<T>>,
    file: SelectedFile<T>,
    directory: &CardDirectory,
    leaf: &OsStr,
) -> Result<(), VolumeCardError> {
    let file = match file {
        Err(error @ VolumeCardError::Unreadable { .. })
            if !matches!(directory.kind(leaf), Ok(EntryKind::Regular)) =>
        {
            return Err(error);
        }
        Err(error @ VolumeCardError::Unsafe { .. })
            if matches!(directory.kind(leaf), Ok(EntryKind::Directory)) =>
        {
            return Err(error);
        }
        file => file,
    };
    if let Some(first) = selected {
        let path_of = |entry: &SelectedFile<T>| {
            entry
                .as_ref()
                .map_or_else(|error| error.path().to_owned(), |(path, _)| path.clone())
        };
        return Err(VolumeCardError::Duplicate {
            path: path_of(first),
            other: path_of(&file),
        });
    }
    *selected = Some(file);
    Ok(())
}

/// Gather source names and their canonical keys. In a system-only listing,
/// resolve aliases here so their lookups are charged before the writers scan.
fn card_candidates(
    volumes: &CardDirectory,
    organization: &OrganizationName,
    system_only: bool,
    remaining: &mut usize,
) -> ControlFlow<(), BTreeMap<ConfiguredVolume, Option<[u8; SIGNING_KEY_LEN]>>> {
    let files = load_bounded_organization(
        volumes,
        OsStr::new(organization.as_str()),
        &CARDS,
        remaining,
        std::convert::identity,
    )?;
    let mut candidates = BTreeMap::new();
    if let Some(files) = files {
        for (leaf, card) in files.listed {
            let Ok(name) = ConfiguredVolume::new(organization.clone(), card.card().volume.clone())
            else {
                continue;
            };
            if leaf == OsStr::new(&card_file_name(&name.volume)) {
                candidates.insert(name, Some(card.card().publisher_key));
            } else {
                candidates.entry(name).or_insert(None);
            }
        }
        if system_only {
            for (name, key) in &mut candidates {
                if key.is_none() {
                    let Some(left) = remaining.checked_sub(1) else {
                        return Break(());
                    };
                    *remaining = left;
                    let leaf = card_file_name(&name.volume);
                    *key = load_card(
                        &files.directory,
                        OsStr::new(&leaf),
                        organization,
                        Some(&name.volume),
                        None,
                    )
                    .ok()
                    .map(|card| card.card().publisher_key);
                }
            }
        }
    }
    Continue(candidates)
}

/// Require one usable canonical card with no other organization using its keys or added keys.
fn source_is_usable(
    name: &ConfiguredVolume,
    canonical: Option<(usize, [u8; SIGNING_KEY_LEN])>,
    volumes: &[(usize, CardDirectory)],
    writers: &[CardDirectory],
    others: &ComparisonKeys,
    remaining: &mut usize,
) -> ControlFlow<(), bool> {
    let card_leaf = card_file_name(&name.volume);
    let card_leaf = OsStr::new(&card_leaf);
    let mut key = canonical.map(|(_, key)| key);
    for (index, directory) in volumes {
        if canonical.is_some_and(|(origin, _)| origin == *index) {
            continue;
        }
        let Some(left) = remaining.checked_sub(1) else {
            return Break(());
        };
        *remaining = left;
        let Ok(directory) = directory.open_searched(OsStr::new(name.organization.as_str())) else {
            return Continue(false);
        };
        if key.is_some() {
            if !matches!(
                directory.kind(card_leaf),
                Err(VolumeCardError::Missing { .. })
            ) {
                return Continue(false);
            }
        } else {
            match load_card(
                &directory,
                card_leaf,
                &name.organization,
                Some(&name.volume),
                None,
            ) {
                Ok(card) => key = Some(card.card().publisher_key),
                Err(VolumeCardError::Missing { .. }) => {}
                Err(_) => return Continue(false),
            }
        }
    }
    if key.is_none_or(|key| others.0.contains(&key)) {
        return Continue(false);
    }
    let settings_leaf = WRITERS.file_name(&name.volume);
    let settings_leaf = OsStr::new(&settings_leaf);
    let mut found = false;
    for directory in writers {
        let Some(left) = remaining.checked_sub(1) else {
            return Break(());
        };
        *remaining = left;
        match load_selected_writer_settings(directory, settings_leaf) {
            Ok(None) => {}
            Ok(Some((_, settings)))
                if !found
                    && !settings
                        .publisher_keys
                        .iter()
                        .any(|key| others.0.contains(key)) =>
            {
                found = true;
            }
            _ => return Continue(false),
        }
    }
    Continue(true)
}

/// The organizations whose valid files name one particular publisher key.
#[derive(Default)]
struct PublisherCards {
    by_organization: BTreeMap<OrganizationName, BTreeSet<PathBuf>>,
}

impl PublisherCards {
    /// Record the file under its organization once for this key.
    fn insert(&mut self, organization: OrganizationName, path: PathBuf) {
        self.by_organization
            .entry(organization)
            .or_default()
            .insert(path);
    }

    /// Return sorted paths if more than one organization uses the key.
    /// A named check shows only the files of the other organizations.
    fn into_shared_paths(mut self, except: Option<&OrganizationName>) -> Option<Vec<PathBuf>> {
        if self.by_organization.len() < 2 {
            return None;
        }
        if let Some(organization) = except {
            self.by_organization.remove(organization);
        }
        let mut paths: Vec<_> = self.by_organization.into_values().flatten().collect();
        paths.sort_unstable();
        Some(paths)
    }
}

/// An open organization directory and the values retained from its listed files.
struct OrganizationFiles<T> {
    directory: CardDirectory,
    organization: OrganizationName,
    listed: Vec<(OsString, T)>,
}

/// Other organizations' keys used to filter source suggestions.
#[derive(Default)]
struct ComparisonKeys(BTreeSet<[u8; SIGNING_KEY_LEN]>);

impl ComparisonKeys {
    /// Collect keys from other organizations, returning false if the budget is exhausted.
    fn scan<T>(
        &mut self,
        root: &CardDirectory,
        entries: &[OsString],
        selected: &OsStr,
        tree: &CardTree<T>,
        remaining: &mut usize,
    ) -> bool {
        for entry in entries.iter().filter(|entry| entry.as_os_str() != selected) {
            match load_bounded_organization(root, entry, tree, remaining, tree.keys) {
                Continue(Some(files)) => {
                    for (_, keys) in files.listed {
                        self.0.extend(keys);
                    }
                }
                Continue(None) => {}
                Break(()) => return false,
            }
        }
        true
    }
}

/// Loads one listed configuration file and can collect comparison warnings.
type LoadConfigurationFile<T> = fn(
    &CardDirectory,
    &OsStr,
    &OrganizationName,
    Option<&VolumeName>,
    Option<&mut Vec<VolumeCardError>>,
) -> Result<T, VolumeCardError>;

/// Names, decoding rules and comparison keys for one configuration tree.
struct CardTree<T> {
    suffix: &'static str,
    require_organization_directory: bool,
    load: LoadConfigurationFile<T>,
    keys: fn(T) -> Vec<[u8; SIGNING_KEY_LEN]>,
}

impl<T> CardTree<T> {
    /// The canonical configuration file name for this volume in this tree.
    fn file_name(&self, volume: &VolumeName) -> String {
        format!("{}{}", volume.as_str(), self.suffix)
    }
}

const CARDS: CardTree<DecodedCard> = CardTree {
    suffix: ".card",
    require_organization_directory: false,
    load: load_card,
    keys: |card| vec![card.card().publisher_key],
};

const WRITERS: CardTree<WriterSettings> = CardTree {
    suffix: ".toml",
    require_organization_directory: true,
    load: |directory, leaf, _, _, _| load_writer_settings(directory, leaf),
    keys: |settings| settings.publisher_keys,
};

const CARD_SUFFIX_LEN: usize = CARDS.suffix.len();
const _: () = assert!(WRITERS.suffix.len() == CARD_SUFFIX_LEN);

/// Load and project each listed file, recording name and read errors.
///
/// Key comparison includes safely decoded files with name warnings.
/// An all-card check requires canonical names.
fn load_organization<T, U>(
    root: &CardDirectory,
    entry: &OsStr,
    tree: &CardTree<T>,
    strict_names: bool,
    names: impl FnOnce(&CardDirectory, &mut VolumeCardsCheck) -> Result<Vec<OsString>, VolumeCardError>,
    checked: &mut VolumeCardsCheck,
    mut project: impl FnMut(T) -> U,
) -> Result<Option<OrganizationFiles<U>>, VolumeCardError> {
    let kind = root.kind(entry)?;
    let organization = OrganizationName::from_bytes(entry.as_encoded_bytes());
    if matches!(kind, EntryKind::Regular | EntryKind::Other)
        && (!tree.require_organization_directory || organization.is_err())
    {
        if strict_names {
            checked.ignored.push(root.path_of(entry));
        }
        return Ok(None);
    }
    let organization = organization.map_err(|error| VolumeCardError::InvalidName {
        path: root.path_of(entry),
        source: ConfiguredVolumeError::Organization(error),
    })?;
    let directory = root.open_listed(entry)?;
    let entries = names(&directory, checked)?;
    let mut listed = Vec::new();
    for leaf in entries {
        let Some((stem, found_suffix)) = leaf
            .as_encoded_bytes()
            .split_last_chunk::<CARD_SUFFIX_LEN>()
            .filter(|(_, found)| found.eq_ignore_ascii_case(tree.suffix.as_bytes()))
        else {
            if strict_names {
                checked.ignored.push(directory.path_of(&leaf));
            }
            continue;
        };
        if strict_names && found_suffix != tree.suffix.as_bytes() {
            checked.refused.push(VolumeCardError::InvalidSuffix {
                path: directory.path_of(&leaf),
                expected: tree.suffix,
            });
            continue;
        }
        let name = VolumeName::from_bytes(stem)
            .map_err(ConfiguredVolumeError::Volume)
            .and_then(|volume| ConfiguredVolume::new(organization.clone(), volume));
        let name = match name {
            Ok(name) => Some(name),
            Err(source) => {
                checked.refused.push(VolumeCardError::InvalidName {
                    path: directory.path_of(&leaf),
                    source,
                });
                if strict_names {
                    continue;
                }
                None
            }
        };
        let volume = name.as_ref().map(|name| &name.volume);
        let warnings = (!strict_names).then_some(&mut checked.refused);
        match (tree.load)(&directory, &leaf, &organization, volume, warnings) {
            Ok(file) => listed.push((leaf, project(file))),
            Err(error) => checked.refused.push(error),
        }
    }
    Ok(Some(OrganizationFiles {
        directory,
        organization,
        listed,
    }))
}

/// The canonical leaf in the volumes tree.
fn card_file_name(volume: &VolumeName) -> String {
    CARDS.file_name(volume)
}

/// Read a guarded card and check its organization and any specified volume.
/// Named comparisons collect volume mismatches as warnings for cards that name an organization.
fn load_card(
    directory: &CardDirectory,
    leaf: &OsStr,
    organization: &OrganizationName,
    volume: Option<&VolumeName>,
    warnings: Option<&mut Vec<VolumeCardError>>,
) -> Result<DecodedCard, VolumeCardError> {
    let bytes = directory.read(leaf, CARD_RAW_MAX, "a volume card")?;
    let path = directory.path_of(leaf);
    let decoded = match decode(&bytes) {
        Ok(decoded) => decoded,
        Err(source) => return Err(VolumeCardError::InvalidCard { path, source }),
    };
    if volume.is_some_and(|volume| decoded.card().volume != *volume) {
        let Some(warnings) = warnings else {
            return Err(VolumeCardError::WrongVolume { path });
        };
        if decoded.card().organization.is_some() {
            warnings.push(VolumeCardError::WrongVolume { path: path.clone() });
        }
    }
    match &decoded.card().organization {
        None => Err(VolumeCardError::MissingOrganization { path }),
        Some(found) if found != organization => Err(VolumeCardError::WrongOrganization { path }),
        Some(_) => Ok(decoded),
    }
}

/// List an entire tree for an all-card check, retaining any listing error.
fn check_tree<T>(
    tree: &CardDirectory,
    layout: &CardTree<T>,
    checked: &mut VolumeCardsCheck,
    publishers: &mut BTreeMap<[u8; SIGNING_KEY_LEN], PublisherCards>,
) -> usize {
    let (entries, listing_error) = tree.names_with_error();
    checked.refused.extend(listing_error);
    scan_tree(tree, &entries, None, layout, checked, publishers)
}

/// Scan for publisher keys. A named check skips its own organization and
/// compares only the selected keys. An all-card check reports partial
/// listings and ignored entries and indexes every key.
fn scan_tree<T>(
    tree: &CardDirectory,
    entries: &[OsString],
    selected: Option<&OsStr>,
    layout: &CardTree<T>,
    checked: &mut VolumeCardsCheck,
    publishers: &mut BTreeMap<[u8; SIGNING_KEY_LEN], PublisherCards>,
) -> usize {
    let mut count = 0usize;
    for entry in entries {
        if selected == Some(entry.as_os_str()) {
            continue;
        }
        let loaded = load_organization(
            tree,
            entry,
            layout,
            selected.is_none(),
            |directory, checked| {
                if selected.is_some() {
                    return directory.names();
                }
                let (names, error) = directory.names_with_error();
                checked.refused.extend(error);
                Ok(names)
            },
            checked,
            layout.keys,
        );
        match loaded {
            Ok(Some(files)) => {
                count = count.saturating_add(files.listed.len());
                for (leaf, keys) in files.listed {
                    for key in keys {
                        let sites = if selected.is_some() {
                            publishers.get_mut(&key)
                        } else {
                            Some(publishers.entry(key).or_default())
                        };
                        if let Some(sites) = sites {
                            sites
                                .insert(files.organization.clone(), files.directory.path_of(&leaf));
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(error) => checked.refused.push(error),
        }
    }
    count
}

/// List a directory only if all its entries fit in the remaining scan budget.
fn names_within_budget(
    directory: &CardDirectory,
    remaining: &mut usize,
) -> Result<Option<Vec<OsString>>, VolumeCardError> {
    let entries = directory.names_bounded(*remaining)?;
    let Some(left) = remaining.checked_sub(entries.len()) else {
        return Ok(None);
    };
    *remaining = left;
    Ok(Some(entries))
}

/// Load and project an organization's files within budget, omitting refused entries.
fn load_bounded_organization<T, U>(
    directory: &CardDirectory,
    entry: &OsStr,
    layout: &CardTree<T>,
    remaining: &mut usize,
    project: impl FnMut(T) -> U,
) -> ControlFlow<(), Option<OrganizationFiles<U>>> {
    let mut capped = false;
    let files = load_organization(
        directory,
        entry,
        layout,
        false,
        |directory, _| {
            let entries = names_within_budget(directory, remaining)?;
            capped = entries.is_none();
            Ok(entries.unwrap_or_default())
        },
        &mut VolumeCardsCheck::default(),
        project,
    );
    if capped {
        Break(())
    } else {
        Continue(files.ok().flatten())
    }
}

/// Open this organization's exact-case writer directory when it is present.
fn selected_writer_directory(
    writers: &CardDirectory,
    entries: &[OsString],
    organization: &OsStr,
) -> Result<Option<CardDirectory>, VolumeCardError> {
    if entries
        .iter()
        .any(|entry| entry.as_os_str() == organization)
    {
        writers.open_searched(organization).map(Some)
    } else {
        Ok(None)
    }
}

/// Load the optional settings file at `leaf` in the checked writer directory.
fn load_selected_writer_settings(
    directory: &CardDirectory,
    leaf: &OsStr,
) -> Result<Option<(PathBuf, WriterSettings)>, VolumeCardError> {
    match load_writer_settings(directory, leaf) {
        Ok(settings) => Ok(Some((directory.path_of(leaf), settings))),
        Err(VolumeCardError::Missing { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read and validate one bounded settings file without opening its paths.
fn load_writer_settings(
    directory: &CardDirectory,
    leaf: &OsStr,
) -> Result<WriterSettings, VolumeCardError> {
    let bytes = directory.read(leaf, WRITER_SETTINGS_MAX, "a writer settings file")?;
    let path = directory.path_of(leaf);
    let mut file = String::new();
    escaped_path(&mut file, &path);
    WriterSettings::parse(&bytes, &file)
        .map_err(|source| VolumeCardError::InvalidWriterSettings { path, source })
}

#[cfg(test)]
mod tests;
