// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Linux service-manager location for the trusted managed view records.
pub const MANAGED_VIEWS: &str = "/run/granary-artifact-views";

/// The exact signed root and invocation committed by the privileged supervisor.
#[derive(Debug, Deserialize, Serialize)]
pub struct ManagedView {
    pub invocation: String,
    pub root: String,
}

/// systemd's per-start identity is an ASCII hexadecimal 128-bit value.
#[must_use]
pub fn invocation_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Resolve an authorized release to one supervisor-owned, single-use serving path.
///
/// # Errors
/// Returns an error for an unavailable view, malformed identity, or mismatched root.
pub fn managed_path(id: &str, root: &str) -> io::Result<PathBuf> {
    if !crate::identifier(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid release ID",
        ));
    }
    let slot = PathBuf::from(MANAGED_VIEWS).join(id);
    let state: ManagedView = serde_json::from_slice(&read_publication(id)?)?;
    if state.root != root || !invocation_id(&state.invocation) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed release differs from its receipt",
        ));
    }
    Ok(slot.join("published").join(state.invocation))
}

#[cfg(target_os = "linux")]
fn read_publication(id: &str) -> io::Result<Vec<u8>> {
    use std::fs::File;
    use std::os::unix::fs::MetadataExt as _;

    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;

    const DIRECTORY: OFlag = OFlag::O_DIRECTORY
        .union(OFlag::O_NOFOLLOW)
        .union(OFlag::O_CLOEXEC);
    fn check_directory(directory: File) -> io::Result<File> {
        let stat = directory.metadata()?;
        if stat.uid() != 0 || stat.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted managed view directory",
            ));
        }
        Ok(directory)
    }
    let run = check_directory(
        open("/run", DIRECTORY, Mode::empty())
            .map(File::from)
            .map_err(io::Error::other)?,
    )?;
    let mut dir = run;
    for name in ["granary-artifact-views", id] {
        dir = check_directory(
            openat(&dir, name, DIRECTORY, Mode::empty())
                .map(File::from)
                .map_err(io::Error::other)?,
        )?;
    }
    check_directory(
        openat(&dir, "published", DIRECTORY, Mode::empty())
            .map(File::from)
            .map_err(io::Error::other)?,
    )?;
    let file = File::from(
        openat(
            &dir,
            "ready.json",
            OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::other)?,
    );
    let stat = file.metadata()?;
    if !stat.is_file() || stat.uid() != 0 || stat.mode() & 0o022 != 0 || stat.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted managed view readiness record",
        ));
    }
    crate::catalog::read_bounded_file(file)
}

#[cfg(not(target_os = "linux"))]
fn read_publication(_id: &str) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "managed views require Linux",
    ))
}
