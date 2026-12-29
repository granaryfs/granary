// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Private-key custody: creating, validating and loading the Ed25519
//! signing seed and the public sidecar derived from it. Load-only custody
//! never creates or repairs key files. Only a fresh publication may do so.
//!
//! **Failure domain.** Incorrect creation, validation or persistence of
//! signing-seed files can expose or substitute signing authority, or lose
//! the key required to publish further revisions of a volume.
//!
//! This module holds private-key custody and nothing else. Per-publish
//! writer identity and the wall clock (in the crate root) and the
//! process-credential items (in `admission`) are separate invariants with
//! separate remedies, and live outside it.
//!
//!
//! The publication module consumes `LoadedSigningKey` and its `key` and
//! `seed_identity` fields as well as the loading functions.
//!
//! The credential snapshot and set-ID policy stay in `admission`. Only
//! `ProcessCredentials::euid` is needed here for seed custody. The public
//! key announcement uses `publication_report::hex`.
//!
//! `admission` owns execution admission and the identity snapshot for every
//! command that acquires credentials: `cmd_mount` and `cmd_umount` in
//! `attach.rs`, publication dispatch in `publication.rs`, and `cmd_harvest`,
//! `cmd_cat`, `cmd_verify` and `cmd_thresh` in the crate root. Publication
//! dispatch refuses on `set_id_refusal`. Only fresh publications call
//! `load_or_create_key_with_identity`. This module receives the
//! resulting `ProcessCredentials` value rather than acquiring it; only the
//! already-acquired `euid` crosses this module boundary, for the seed-file
//! owner and mode checks described above. The consumers are named by item,
//! never by a `main.rs:N` coordinate: four tracked files carry that
//! basename, so `check-citations.py` scores such a coordinate UNDECIDABLE
//! and no gate would see it go stale. Search for the item names to find
//! them.
//!
//! Loading an existing seed opens it through `granary_client::open_private_key`,
//! the custody check this binary shares with the TLS client credential: the
//! sole-link no-follow open, then the owner, the mode and (on macOS) the ACL
//! judged on that one descriptor. The macOS extended-ACL FFI lives beside it
//! in `granary_client`, the single audited boundary for that inspection, and
//! the shared seed loader calls its path form for the seed's ancestors.
//! Seed validation and the ancestor walk live in `granary_client::signing_input`.
//! The CLI decides when to create a seed or repair its public sidecar.

use std::path::{Path, PathBuf};

#[cfg(test)]
use granary_client::open_directory;
#[cfg(test)]
use granary_client::refuse_granting_acl_at_path;
use granary_client::{CreateRegularError, CreateRegularMode, LoadedSigningKey};
#[cfg(test)]
use granary_store::crypto::SEED_LEN;
use granary_store::crypto::SigningKey;

use crate::admission::ProcessCredentials;

// The seed fixture is re-exported for the publication execution-admission test.
// It checks its scratch directory through the shared seed-ancestor policy.
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::SeedScratchDir;
#[cfg(test)]
pub(super) use tests::mkfifo;
// The ACL classifiers are `granary_client`'s; the custody tests drive them
// under this name.
#[cfg(all(test, target_vendor = "apple"))]
use granary_client::private_key_acl as seed_acl;

pub(crate) fn public_key_path(seed: &Path) -> PathBuf {
    let mut name = seed.as_os_str().to_owned();
    name.push(".pub");
    PathBuf::from(name)
}

/// Stage with the requested mode under the umask. True means we installed the
/// file and synced its directory. False means another entry already held the name.
fn create_new_file(
    path: &Path,
    bytes: &[u8],
    mode: CreateRegularMode,
) -> Result<bool, CreateRegularError> {
    use std::io::Write as _;
    #[cfg(test)]
    if let Some(error) = tests::CREATE_ERROR.take() {
        return Err(error);
    }
    granary_client::create_regular_no_replace(path, mode, |mut file| {
        file.write_all(bytes)?;
        #[cfg(test)]
        tests::before_sync(file)?;
        Ok(())
    })
}

/// Name the failed operation and distinguish an installed file from a failed install.
fn key_creation_error(path: &Path, error: &CreateRegularError) -> String {
    let path = path.display();
    match error {
        CreateRegularError::Unsupported(e) => format!(
            "{path}: the file system cannot install a new key safely ({e}). Create the key on a local file system and copy it to {path} with mode 0600, or choose another path"
        ),
        CreateRegularError::DirectorySync(..) => {
            format!("{path}: {error}. The key file is installed and a retry will load it")
        }
        _ => format!("{path}: {error}"),
    }
}

type SeedPaths = granary_client::SigningSeedPaths;

/// Load without creating or repairing either key file, as for mount admission.
#[cfg(test)]
pub(crate) fn load_signing_key_only(
    path: &Path,
    credentials: &ProcessCredentials,
) -> Result<LoadedSigningKey, String> {
    granary_client::load_existing_signing_key(path, credentials.euid)
}

#[cfg(test)]
fn validate_seed_ancestor(
    ancestor: &Path,
    metadata: &std::fs::Metadata,
    credentials: &ProcessCredentials,
) -> Result<(), String> {
    granary_client::validate_signing_seed_ancestor(ancestor, metadata, credentials.euid)
}
/// Resolve the seed and sidecar under the caller's checked ancestors.
pub(crate) fn canonical_seed_paths(
    path: &Path,
    credentials: &ProcessCredentials,
) -> Result<SeedPaths, String> {
    granary_client::signing_seed_paths(path, credentials.euid)
}

#[cfg(test)]
fn load_or_create_key(path: &Path, credentials: &ProcessCredentials) -> Result<SigningKey, String> {
    load_or_create_key_with_identity(path, credentials, false).map(|loaded| loaded.key)
}

/// Load the durable publishing key, creating a seed only for a fresh publication.
pub(crate) fn load_or_create_key_with_identity(
    path: &Path,
    credentials: &ProcessCredentials,
    json: bool,
) -> Result<LoadedSigningKey, String> {
    let paths = canonical_seed_paths(path, credentials)?;
    // A direct publish stores a signed root and has no key rotation. Losing
    // the only seed can permanently prevent another direct publish, so sync
    // before exposing the seed and load the winner through both barriers.
    let created = match paths.seed().symlink_metadata() {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (_, seed) = SigningKey::generate().map_err(|e| e.to_string())?;
            create_new_file(paths.seed(), &seed, CreateRegularMode::Private)
                .map_err(|e| key_creation_error(paths.seed(), &e))?
        }
        Err(e) => return Err(format!("{}: {e}", paths.seed().display())),
    };
    let mut loaded = paths.load_for_publish()?;
    if loaded.public_sidecar_absent {
        match create_new_file(
            paths.public(),
            loaded.key.public_key(),
            CreateRegularMode::Public,
        ) {
            Ok(true) => {
                loaded.public_sidecar_absent = false;
                if !created {
                    eprintln!(
                        "gran publish: warning: {} was missing; regenerated it from the seed at {}",
                        paths.public().display(),
                        paths.seed().display()
                    );
                }
            }
            Ok(false) => {
                // Accept a competing repair only after validating its binding.
                let winner = paths.load_for_publish()?;
                if winner.public_sidecar_absent || winner.seed_identity != loaded.seed_identity {
                    return Err(format!(
                        "{}: key files changed while creating the public sidecar",
                        path.display()
                    ));
                }
                loaded = winner;
            }
            Err(CreateRegularError::Unsupported(e)) => {
                // An operator can supply just the seed on a file system without exclusive rename.
                if created {
                    return Err(format!(
                        "creating public sidecar {}: the file system cannot install it safely: {e}",
                        paths.public().display()
                    ));
                }
                eprintln!(
                    "gran publish: warning: creating public sidecar {} skipped because the file system cannot install it safely: {e}",
                    paths.public().display()
                );
            }
            Err(e) => {
                return Err(format!(
                    "creating public sidecar: {}",
                    key_creation_error(paths.public(), &e)
                ));
            }
        }
    }
    if created {
        let hex = crate::publication_report::hex(loaded.key.public_key());
        let message = format!(
            "generated publishing key: ed25519:{hex}\n  seed  {} (0600 — this is the private key)\n  pub   {}\n",
            paths.seed().display(),
            paths.public().display()
        );
        if json {
            std::io::Write::write_all(&mut std::io::stderr(), message.as_bytes())
        } else {
            std::io::Write::write_all(&mut std::io::stdout(), message.as_bytes())
        }
        .map_err(|e| {
            format!("publishing key generated; key announcement could not be written: {e}")
        })?;
    }
    Ok(loaded)
}
