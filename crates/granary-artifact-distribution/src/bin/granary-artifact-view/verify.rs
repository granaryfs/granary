// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::path::{Path, PathBuf};

/// Returns the receipt's volume as `gran mount`'s volume operand. Refuses a
/// value starting with `-`, which gran would parse as an option before it
/// validates the volume name.
pub(super) fn mount_volume(volume: &str) -> io::Result<&str> {
    if volume.is_empty() || volume.starts_with('-') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "receipt volume is not a gran volume name",
        ));
    }
    Ok(volume)
}

pub(super) fn probe_path(root: &Path, relative: &str) -> io::Result<PathBuf> {
    if !relative.split('/').all(|component| {
        !matches!(component, "" | "." | "..")
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-+=~".contains(&byte))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relative probe path",
        ));
    }
    Ok(root.join(relative))
}
