// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(super) struct Mount {
    pub(super) id: u64,
    pub(super) device: String,
}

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

pub(super) fn check_report(
    line: &str,
    volume: &str,
    sequence: u64,
    root: &str,
) -> io::Result<bool> {
    let Some(record) = line.strip_prefix("gran mount: pinned ") else {
        return Ok(false);
    };
    let mut fields = record.split_ascii_whitespace();
    let rendered_volume = fields
        .next()
        .and_then(|field| field.strip_prefix("volume="));
    let rendered_sequence = fields.next().and_then(|field| field.strip_prefix("seq="));
    let rendered_root = fields.next().and_then(|field| field.strip_prefix("root="));
    if rendered_volume != Some(volume)
        || rendered_sequence.and_then(|value| value.parse().ok()) != Some(sequence)
        || rendered_root != Some(root)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mount reported a different volume, sequence, or signed root",
        ));
    }
    Ok(true)
}

pub(super) fn mount_at(table: &str, path: &Path) -> io::Result<Option<Mount>> {
    let mut mounted = None;
    for line in table.lines() {
        let mut fields = line.split_ascii_whitespace();
        let id = fields.next();
        let _parent = fields.next();
        let device = fields.next();
        let filesystem_root = fields.next();
        // The service constructs its mount paths from a restricted instance
        // identifier, so their mountinfo fields need no whitespace decoding.
        if fields.next().map(Path::new) != Some(path) {
            continue;
        }
        let mut filesystem = fields.skip_while(|field| *field != "-").skip(1);
        if filesystem_root != Some("/")
            || filesystem.next() != Some("fuse")
            || filesystem.next() != Some("gran")
            || mounted.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected one Granary FUSE mount at the managed path",
            ));
        }
        let Some((id, device)) = id.and_then(|value| value.parse().ok()).zip(device) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid mount identity",
            ));
        };
        mounted = Some(Mount {
            id,
            device: device.to_owned(),
        });
    }
    Ok(mounted)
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
