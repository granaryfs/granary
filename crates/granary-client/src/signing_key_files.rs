// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Filesystem custody for versioned signing keys and their public fingerprints.

use std::io::{self, Write as _};
use std::path::Path;

use granary_core::signature::SignatureSuite;
use granary_net::secure_random::OsSecureRandom;
use granary_store::crypto::{signer::Signer, signing_key_file};

use crate::fsguard::{
    CreateRegularError, CreateRegularMode, create_regular_no_replace, entry_present,
    open_regular_read,
};
use crate::{FileIdentity, SigningSeedPaths, open_private_key, signing_seed_paths};

const PUBLIC_ONLY: &str = "public fingerprint file exists but the private signing key is missing, so keep the files and create a new pair at another path";

/// A checked signer and the identity of the private file from which it was loaded.
#[derive(Debug)]
pub struct LoadedSigner {
    /// The signer bound to the fingerprint in the public sidecar.
    pub signer: Signer,
    /// The private descriptor's identity, for excluding it from a harvest.
    pub key_identity: FileIdentity,
}

/// Creates and syncs a private signing key and its public fingerprint file.
/// The private file is installed first. Existing entries are refused.
///
/// # Errors
/// Unsafe custody, existing entries, entropy or key generation, or a
/// filesystem failure. A failure after installation can leave either a
/// private file alone or both files in place.
pub fn create_signing_key(
    path: &Path,
    euid: u32,
    suite: SignatureSuite,
) -> Result<LoadedSigner, String> {
    create_with(&signing_seed_paths(path, euid)?, suite, || {})
}

/// Loads a signing key from a checked private file and requires its public sidecar.
///
/// # Errors
/// Either file is missing, cannot be safely opened, or fails format or
/// fingerprint validation.
pub fn load_signing_key(path: &Path, euid: u32) -> Result<LoadedSigner, String> {
    load_from_paths(&signing_seed_paths(path, euid)?)
}

/// Reads both files through guarded descriptors and captures the checked private identity.
fn load_from_paths(paths: &SigningSeedPaths) -> Result<LoadedSigner, String> {
    if !path_present(paths.seed())? {
        let reason = if path_present(paths.public())? {
            PUBLIC_ONLY
        } else {
            "both signing key files are missing"
        };
        return Err(pair_error(paths, reason));
    }
    let private = open_private_key(paths.seed(), paths.euid(), "signing key")?;
    let key_identity =
        FileIdentity::from_file(&private).map_err(|error| pair_error(paths, error))?;
    let signer = signing_key_file::load(private, || {
        open_regular_read(paths.public()).map_err(public_key_sidecar_open_error)
    })
    .map_err(|error| pair_error(paths, error))?;
    Ok(LoadedSigner {
        signer,
        key_identity,
    })
}

/// Installs the private file before the public file, with a seam at the durable private boundary.
fn create_with(
    paths: &SigningSeedPaths,
    suite: SignatureSuite,
    before_public: impl FnOnce(),
) -> Result<LoadedSigner, String> {
    match (path_present(paths.seed())?, path_present(paths.public())?) {
        (true, true) => return Err(pair_error(paths, "both signing key files already exist")),
        (true, false) => return Err(pair_error(paths, signing_key_file::PRIVATE_ONLY)),
        (false, true) => return Err(pair_error(paths, PUBLIC_ONLY)),
        (false, false) => {}
    }

    let mut fingerprint = None;
    let installed = create_regular_no_replace(paths.seed(), CreateRegularMode::Private, |file| {
        fingerprint = Some(signing_key_file::write_new(
            suite,
            &mut OsSecureRandom::new(),
            file,
        )?);
        Ok(())
    })
    .map_err(|error| match error {
        CreateRegularError::DirectorySync(..) => {
            pair_error(paths, format!("private signing key was installed: {error}"))
        }
        _ => pair_error(paths, error),
    })?;
    if !installed {
        return Err(pair_error(
            paths,
            "private signing key appeared during creation",
        ));
    }
    let fingerprint = fingerprint
        .ok_or_else(|| pair_error(paths, "private signing key installed without a fingerprint"))?;
    before_public();
    let installed =
        create_regular_no_replace(paths.public(), CreateRegularMode::Public, |mut file| {
            write!(file, "{fingerprint}")
        })
        .map_err(|error| match error {
            CreateRegularError::DirectorySync(..) => pair_error(
                paths,
                format!("both signing key files were installed: {error}"),
            ),
            _ => pair_error(
                paths,
                format!(
                    "private signing key was installed but its public fingerprint was not: {error}"
                ),
            ),
        })?;
    if !installed {
        return Err(pair_error(
            paths,
            "private signing key was installed but the public fingerprint file appeared during creation",
        ));
    }
    load_from_paths(paths).map_err(|error| {
        format!(
            "both signing key files were installed but loading failed ({error}), so keep both files and check their permissions and fingerprint before loading again"
        )
    })
}

/// Checks for an entry and names the path on stat failure.
fn path_present(path: &Path) -> Result<bool, String> {
    entry_present(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// Describes a sidecar open failure for the pair diagnostic, which supplies the paths.
fn public_key_sidecar_open_error(error: io::Error) -> io::Error {
    let kind = error.kind();
    if kind == io::ErrorKind::NotFound {
        return error;
    }
    let reason = match error.raw_os_error() {
        Some(libc::ELOOP) => "public key sidecar is a symlink".to_owned(),
        // The guarded opener puts its path in the nonregular descriptor refusal.
        None if kind == io::ErrorKind::InvalidData => {
            "public key sidecar is not a regular file".to_owned()
        }
        _ => format!("cannot open public key sidecar: {error}"),
    };
    io::Error::new(kind, reason)
}

/// Identifies the two paths involved in a pair refusal.
fn pair_error(paths: &SigningSeedPaths, reason: impl std::fmt::Display) -> String {
    format!(
        "{} and {}: {reason}",
        paths.seed().display(),
        paths.public().display()
    )
}

#[cfg(test)]
mod tests;
