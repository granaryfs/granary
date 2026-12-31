// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Preparing directories for a configured volume and checking them at boot.
//!
//! `gran prepare-mount` makes the mountpoint and the cache, and
//! `gran mount --systemd-instance` uses them. Both read and check the volume's
//! card and its writer settings file if present. Both compare the mountpoint with
//! the mount table before they touch it. A mount that is already there can be
//! dead, and opening its path could then wait without end.
//! A manual root mount also uses the preparation lock when its default
//! mountpoint is missing.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use granary_client::{ConfiguredVolume, VolumeCards};

use crate::admission::{ProcessCredentials, process_credentials, set_id_refusal};

#[cfg(target_os = "linux")]
use super::{MountPreflightError, control, mount_table};

pub(crate) const HELP: &str = "\
gran prepare-mount [--systemd-instance] [--] <organization>/<volume>\n\
\x20        Make the directories that a mount at boot needs. This is for root.\n\
\x20        The volume needs its card in /etc/granary/volumes. No server is contacted.\n\
\x20        The directories are the empty mountpoint /gran/<organization>/<volume> and the\n\
\x20        cache /var/cache/granary/<organization>/<volume>. /gran and /var/cache/granary\n\
\x20        must be there already. They and the directories above them must belong to root,\n\
\x20        and no other user may write to them.\n\
\x20        A directory that exists is checked and never changed. It must belong to root,\n\
\x20        and no other user may write to it. Every user must be able to go through /gran\n\
\x20        and /gran/<organization>. The mountpoint must be empty. No other user may have\n\
\x20        access to the mountpoint or to the cache of the volume.\n\
\x20        If something is mounted at the mountpoint, nothing is changed. After an error, the\n\
\x20        finished directories stay, and the next call goes on from there.\n\
\x20        With --systemd-instance, the name is what systemd-escape prints for\n\
\x20        <organization>/<volume>, as in the name of the service.\n\
\x20        Linux only. Exit status is 0 if everything is ready, 2 for wrong use and 1 for\n\
\x20        everything else.";
const HELP_COMMAND: &str = "gran prepare-mount --help";

/// The switch that both commands share.
pub(super) const SYSTEMD_INSTANCE: &str = "--systemd-instance";

/// How long to wait for directory preparation. systemd allows a start 90 seconds.
#[cfg(target_os = "linux")]
const LOCK_BOUND: std::time::Duration = std::time::Duration::from_mins(1);

/// The base directories on this machine.
#[derive(Debug, Clone)]
pub(super) struct Places {
    /// Every directory from here to `mounts` and `caches` is checked.
    #[cfg(target_os = "linux")]
    root: PathBuf,
    pub(super) mounts: PathBuf,
    pub(super) caches: PathBuf,
    #[cfg(target_os = "linux")]
    run: PathBuf,
}

impl Places {
    pub(super) fn system() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            root: PathBuf::from("/"),
            mounts: PathBuf::from("/gran"),
            caches: PathBuf::from("/var/cache/granary"),
            #[cfg(target_os = "linux")]
            run: PathBuf::from("/run"),
        }
    }

    #[cfg(target_os = "linux")]
    fn folders(&self) -> granary_client::BootFolders {
        granary_client::BootFolders::new(
            self.root.clone(),
            self.mounts.clone(),
            self.caches.clone(),
            0,
        )
    }

    /// The same places below one test directory.
    #[cfg(all(test, target_os = "linux", not(feature = "conformance-breakage")))]
    pub(super) fn below(base: &std::path::Path) -> Self {
        Self {
            root: base.to_owned(),
            mounts: base.join("gran"),
            caches: base.join("caches"),
            run: base.join("run"),
        }
    }
}

/// The directories for mounts at boot on this machine.
#[cfg(target_os = "linux")]
pub(crate) fn system_folders() -> granary_client::BootFolders {
    Places::system().folders()
}

/// The directories of one volume, for the looks before its attachment.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct BootVolume {
    name: ConfiguredVolume,
    mountpoint: PathBuf,
    folders: granary_client::BootFolders,
}

#[cfg(target_os = "linux")]
impl BootVolume {
    pub(super) fn new(places: &Places, name: &ConfiguredVolume) -> Self {
        Self {
            name: name.clone(),
            mountpoint: places.mounts.join(name.to_string()),
            folders: places.folders(),
        }
    }

    /// Look at the mount table, and only then at the directories.
    pub(super) fn check(&self) -> Result<(), MountPreflightError> {
        self.refuse_if_mounted()?;
        self.check_folders()
    }

    /// The directories refuse a symbolic link in every part of the path below
    /// the base, so the path is compared as it is.
    fn refuse_if_mounted(&self) -> Result<(), MountPreflightError> {
        mount_table::refuse_if_mounted_at(&self.mountpoint, &self.mountpoint)
    }

    pub(super) fn check_folders(&self) -> Result<(), MountPreflightError> {
        self.folders
            .check(&self.name)
            .map_err(MountPreflightError::BootFolder)
    }

    pub(super) fn mountpoint(&self) -> &std::path::Path {
        &self.mountpoint
    }

    /// Checks the mount table and directory chain before manual mountpoint preparation.
    pub(super) fn check_mountpoint(&self) -> Result<bool, MountPreflightError> {
        self.refuse_if_mounted()?;
        self.folders
            .check_mountpoint(&self.name)
            .map_err(MountPreflightError::BootFolder)
    }

    /// Creates the missing mountpoint directories under the same lock as `prepare-mount`.
    pub(super) fn prepare_mountpoint(&self, places: &Places) -> Result<(), PrepareError> {
        let _lock = self.preparation_lock(&places.run, LOCK_BOUND)?;
        self.folders
            .prepare_mountpoint(&self.name)
            .map_err(MountPreflightError::BootFolder)?;
        Ok(())
    }

    /// Create the missing directories, one process at a time. A mount at the
    /// mountpoint is refused before the wait for the lock and again under it.
    pub(super) fn prepare(
        &self,
        run: &std::path::Path,
        timeout: std::time::Duration,
    ) -> Result<(), PrepareError> {
        let _lock = self.preparation_lock(run, timeout)?;
        self.folders
            .prepare(&self.name)
            .map_err(MountPreflightError::BootFolder)?;
        Ok(())
    }

    /// Acquires the preparation lock with the mount table checked before and after waiting.
    fn preparation_lock(
        &self,
        run: &std::path::Path,
        timeout: std::time::Duration,
    ) -> Result<std::fs::File, PrepareError> {
        self.refuse_if_mounted()?;
        let lock = control::lock_preparation(run, 0, timeout)
            .map_err(PrepareError::Lock)?
            .ok_or(PrepareError::Busy(timeout))?;
        // Another start of this volume can have mounted it meanwhile.
        self.refuse_if_mounted()?;
        Ok(lock)
    }
}

/// Why the directories are not ready.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) enum PrepareError {
    Refused(MountPreflightError),
    Lock(std::io::Error),
    Busy(std::time::Duration),
}

#[cfg(target_os = "linux")]
impl From<MountPreflightError> for PrepareError {
    fn from(error: MountPreflightError) -> Self {
        Self::Refused(error)
    }
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for PrepareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(error) => error.fmt(f),
            Self::Lock(error) => write!(f, "the lock in /run/granary-prepare: {error}"),
            Self::Busy(timeout) => write!(
                f,
                "another gran prepare-mount or gran mount was still at work after {} seconds. Run the command \
                 again",
                timeout.as_secs()
            ),
        }
    }
}

/// Without a mount table there is no mount at boot.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub(super) struct BootVolume;

#[cfg(not(target_os = "linux"))]
impl BootVolume {
    pub(super) fn new(_places: &Places, _name: &ConfiguredVolume) -> Self {
        Self
    }

    #[expect(
        clippy::unused_self,
        reason = "keeps the caller the same on every platform"
    )]
    pub(super) fn check(&self) -> Result<(), super::MountPreflightError> {
        Err(super::MountPreflightError::MountCheckUnsupported {
            os: std::env::consts::OS,
        })
    }
}

/// Runs `gran prepare-mount` for this machine.
pub(crate) fn invoke(args: &[OsString]) -> ExitCode {
    run(
        args,
        &process_credentials(),
        &VolumeCards::system(),
        &Places::system(),
        &crate::terminal::write_line,
    )
}

pub(super) fn run(
    args: &[OsString],
    credentials: &ProcessCredentials,
    cards: &VolumeCards,
    places: &Places,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> ExitCode {
    let name = match parse(args) {
        Ok(name) => name,
        Err(error) => {
            return crate::usage(format_args!("gran prepare-mount: {error}"), HELP_COMMAND);
        }
    };
    match prepare_volume(&name, credentials, cards, places, report) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(format_args!("gran prepare-mount: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[OsString]) -> Result<ConfiguredVolume, String> {
    let mut instance = false;
    let mut name = None;
    let mut operands = false;
    for arg in args {
        let option = !operands && arg.as_encoded_bytes().starts_with(b"-");
        if option && arg == "--" {
            operands = true;
        } else if option && arg == SYSTEMD_INSTANCE {
            instance = true;
        } else if option {
            return Err("unknown option".to_owned());
        } else if name.replace(arg).is_some() {
            return Err("expected only one volume".to_owned());
        }
    }
    let name = name.ok_or("expected a volume")?.as_encoded_bytes();
    if instance {
        ConfiguredVolume::from_systemd_instance(name)
    } else {
        ConfiguredVolume::parse(name)
    }
    .map_err(|error| error.to_string())
}

/// Prepares the volume as root, and only with a card that a mount would accept.
/// Where there are no mounts at boot, this ends with that refusal.
fn prepare_volume(
    name: &ConfiguredVolume,
    credentials: &ProcessCredentials,
    cards: &VolumeCards,
    places: &Places,
    report: &dyn Fn(std::fmt::Arguments<'_>),
) -> Result<(), String> {
    if let Some(refusal) = set_id_refusal(credentials) {
        return Err(refusal.clone());
    }
    if credentials.euid != 0 {
        return Err("run this command as root".to_owned());
    }
    crate::command::card::load_configured(cards, name, "gran prepare-mount", report)
        .map_err(|error| crate::command::card::refused_card(cards, name, &error))?;
    let volume = BootVolume::new(places, name);
    #[cfg(target_os = "linux")]
    {
        granary_client::use_private_umask();
        volume
            .prepare(&places.run, LOCK_BOUND)
            .map_err(|error| error.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    volume.check().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests;
