// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use granary_artifact_distribution::{Catalog, Receipt, Selector, read_bounded, unix_time};

pub(super) fn register(directory: &Path, source: &Path) -> io::Result<String> {
    let bytes = read_bounded(source)?;
    let catalog = Catalog::new(directory.to_owned());
    let _guard = lock(directory)?;
    let receipt = Receipt::parse(&bytes, unix_time()?)?;
    let target = catalog.receipt_path(&receipt.id)?;
    match target.symlink_metadata() {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "receipt ID already registered",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    for entry in fs::read_dir(directory.join("receipts"))? {
        let entry = entry?;
        let file = entry.path();
        if file
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            receipt.check_coordinate(&read_bounded(&file)?)?;
        }
    }
    persist(&target, &bytes)?;
    Ok(receipt.id)
}

pub(super) fn select(
    directory: &Path,
    scope: &str,
    adapter: &str,
    name: &str,
    expected: u64,
    id: &str,
) -> io::Result<Selector> {
    let catalog = Catalog::new(directory.to_owned());
    let _guard = lock(directory)?;
    let actual = catalog
        .selector(scope, adapter, name)?
        .map_or(0, |selected| selected.revision);
    if actual != expected {
        return Err(io::Error::other(format!(
            "selector revision is {actual}, expected {expected}"
        )));
    }
    let receipt = catalog.receipt(id, unix_time()?)?;
    if receipt.scope != scope || receipt.adapter != adapter {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "receipt scope or adapter mismatch",
        ));
    }
    let selected = Selector {
        revision: actual
            .checked_add(1)
            .ok_or_else(|| io::Error::other("selector revision exhausted"))?,
        id: receipt.id,
    };
    persist(
        &catalog.selector_path(scope, adapter, name)?,
        &serde_json::to_vec(&selected)?,
    )?;
    Ok(selected)
}

fn open_existing_lock(path: &Path, writable: bool) -> io::Result<File> {
    OpenOptions::new()
        .write(writable)
        .read(!writable)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
}

fn lock(directory: &Path) -> io::Result<File> {
    let path = directory.join(".write-lock");
    let writable = match open_existing_lock(&path, true) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    open_existing_lock(&path, true)
                }
                result => result,
            }
        }
        result => result,
    };
    // A creator's umask can leave the lock read-only.
    let (mut file, read_only) = match writable {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            (open_existing_lock(&path, false)?, true)
        }
        result => (result?, false),
    };
    let stat = file.metadata()?;
    if !stat.is_file() || stat.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "catalog lock must be a regular file with exactly one link",
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    // Linux NFS requires a writable descriptor for an exclusive flock.
    if read_only {
        let reopened = open_existing_lock(&path, true)?;
        let current = reopened.metadata()?;
        if (current.dev(), current.ino()) != (stat.dev(), stat.ino()) {
            return Err(io::Error::other("catalog lock changed while reopening"));
        }
        file = reopened;
    }
    file.lock()?;
    Ok(file)
}

fn persist(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("missing catalog directory"))?;
    // The global operator lock also protects this temporary filename.
    let pending = parent.join(".pending");
    match fs::remove_file(&pending) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)?;
    file.write_all(bytes)?;
    // The operator's umask must not remove the gateway group's read access.
    file.set_permissions(fs::Permissions::from_mode(0o640))?;
    file.sync_all()?;
    fs::rename(pending, target)?;
    File::open(parent)?.sync_all()
}
