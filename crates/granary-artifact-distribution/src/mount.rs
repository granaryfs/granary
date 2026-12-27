// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;

/// Identity of a `GranaryFS` FUSE mount in Linux mountinfo.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Mount {
    /// Kernel mount ID.
    pub id: u64,
    /// Kernel major:minor device number.
    pub device: String,
}

/// Match a verified mount's pinned report to the expected release coordinates.
///
/// Unrelated report lines return `Ok(false)`. A matching pinned line returns
/// `Ok(true)`. Pass a manifest root to require that field as well.
///
/// # Errors
/// A pinned line names different coordinates or omits a required field.
pub fn check_report(
    line: &str,
    volume: &str,
    sequence: u64,
    root: &str,
    manifest_root: Option<&str>,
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
    if let Some(expected) = manifest_root
        && fields
            .next()
            .and_then(|field| field.strip_prefix("manifest-root="))
            != Some(expected)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mount reported a different manifest root",
        ));
    }
    Ok(true)
}

/// The rows of a Linux mountinfo table.
///
/// The kernel lists at least the root mount and ends every row with a newline.
/// Any other table is incomplete, so it cannot show that a mount is absent.
///
/// This crate does not use `granary_fuse::mountinfo_rows_at`: its rows hold
/// neither the filesystem root nor the exact filesystem type, and it cannot
/// look for a mount ID.
#[cfg(any(target_os = "linux", test))]
fn mount_rows(table: &[u8]) -> io::Result<impl Iterator<Item = &[u8]>> {
    match table.strip_suffix(b"\n") {
        Some(rows) if !rows.is_empty() => Ok(rows.split(|byte| *byte == b'\n')),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty or incomplete mount table",
        )),
    }
}

/// Find one `GranaryFS` FUSE mount at the exact path in a Linux mountinfo table.
///
/// # Errors
/// The table is empty or its last row is cut off. The path is mounted by
/// another filesystem, has stacked mounts, or has a malformed mount identity.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn mount_at(table: &[u8], path: &Path) -> io::Result<Option<Mount>> {
    let mut escaped = Vec::new();
    for &byte in path.as_os_str().as_encoded_bytes() {
        match byte {
            b' ' => escaped.extend_from_slice(br"\040"),
            b'\t' => escaped.extend_from_slice(br"\011"),
            b'\n' => escaped.extend_from_slice(br"\012"),
            b'\\' => escaped.extend_from_slice(br"\134"),
            _ => escaped.push(byte),
        }
    }
    let mut mounted = None;
    for line in mount_rows(table)? {
        let mut fields = line
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty());
        let id = fields.next();
        let _parent = fields.next();
        let device = fields.next();
        let filesystem_root = fields.next();
        if fields.next() != Some(escaped.as_slice()) {
            continue;
        }
        let mut filesystem = fields.skip_while(|field| *field != b"-").skip(1);
        if filesystem_root != Some(b"/")
            || !matches!(filesystem.next(), Some(b"fuse" | b"fuse.gran"))
            || filesystem.next() != Some(b"gran")
            || mounted.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected one GranaryFS FUSE mount at the managed path",
            ));
        }
        let Some((id, device)) = id
            .and_then(|value| str::from_utf8(value).ok())
            .and_then(|value| value.parse().ok())
            .zip(device.and_then(|value| str::from_utf8(value).ok()))
        else {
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

/// Inspect this process's Linux mountinfo for a `GranaryFS` FUSE mount.
///
/// # Errors
/// The mount table cannot be read or is incomplete, or the mount at the path is
/// invalid.
#[cfg(target_os = "linux")]
pub fn mounted(path: &Path) -> io::Result<Option<Mount>> {
    mount_at(&std::fs::read("/proc/self/mountinfo")?, path)
}

/// Lazily detach a `GranaryFS` FUSE mount if it matches the caller's ownership check.
///
/// # Errors
/// Mount inspection failed, the mount was replaced, or the detach failed.
#[cfg(target_os = "linux")]
pub fn detach_mount(path: &Path, owns: impl FnOnce(&Mount) -> bool) -> io::Result<()> {
    use nix::mount::{MntFlags, umount2};

    if let Some(mount) = mounted(path)? {
        if !owns(&mount) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to detach a replaced mount",
            ));
        }
        umount2(path, MntFlags::MNT_DETACH).map_err(io::Error::other)?;
    }
    Ok(())
}

/// Check whether a mount ID is still visible in Linux mountinfo.
///
/// # Errors
/// The mount table cannot be read or is incomplete.
#[cfg(all(target_os = "linux", feature = "nix-release"))]
pub(crate) fn mount_id_present(id: u64) -> io::Result<bool> {
    lists_mount_id(&std::fs::read("/proc/self/mountinfo")?, id)
}

/// Whether a row of a Linux mountinfo table has this mount ID.
///
/// # Errors
/// The table is empty or its last row is cut off.
#[cfg(any(all(target_os = "linux", feature = "nix-release"), test))]
fn lists_mount_id(table: &[u8], id: u64) -> io::Result<bool> {
    let id = id.to_string();
    Ok(mount_rows(table)?
        .any(|line| line.split(|byte| *byte == b' ').next() == Some(id.as_bytes())))
}

/// Ask a foreground gran mount to unmount via SIGTERM and reap the child.
///
/// # Errors
/// The signal could not be sent or the process could not be waited for.
#[cfg(target_os = "linux")]
pub async fn stop_mount(child: &mut tokio::process::Child) -> io::Result<std::process::ExitStatus> {
    use nix::{
        errno::Errno,
        sys::signal::{Signal, kill},
        unistd::Pid,
    };

    if let Some(pid) = child.id() {
        match kill(
            Pid::from_raw(i32::try_from(pid).map_err(io::Error::other)?),
            Signal::SIGTERM,
        ) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(error) => return Err(io::Error::other(error)),
        }
    }
    child.wait().await
}

#[cfg(test)]
mod tests;
