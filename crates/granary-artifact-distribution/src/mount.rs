// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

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
/// This crate does not use `granary_fuse::mountinfo_rows_at`: its rows do not hold
/// the filesystem root.
fn mount_rows(table: &[u8]) -> io::Result<impl Iterator<Item = &[u8]>> {
    match table.strip_suffix(b"\n") {
        Some(rows) if !rows.is_empty() => Ok(rows.split(|byte| *byte == b'\n')),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty or incomplete mount table",
        )),
    }
}

/// The newest mount at `path` or below it in a Linux mountinfo table.
///
/// # Errors
/// The table is empty or its last row is cut off.
pub fn mounted_below(table: &[u8], path: &Path) -> io::Result<Option<PathBuf>> {
    let escaped = escape(path);
    let mount = mount_rows(table)?
        .filter_map(|line| {
            line.split(|byte| *byte == b' ')
                .filter(|field| !field.is_empty())
                .nth(4)
        })
        .filter(|point| {
            point
                .strip_prefix(escaped.as_slice())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
        })
        .last();
    Ok(mount.map(unescape))
}

/// Read a path that mountinfo wrote.
fn unescape(escaped: &[u8]) -> PathBuf {
    let mut path = Vec::new();
    let mut rest = escaped;
    while let [byte, tail @ ..] = rest {
        if let [
            b'\\',
            a @ b'0'..=b'3',
            b @ b'0'..=b'7',
            c @ b'0'..=b'7',
            tail @ ..,
        ] = rest
        {
            path.push((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'));
            rest = tail;
        } else {
            path.push(*byte);
            rest = tail;
        }
    }
    OsString::from_vec(path).into()
}

/// Write a path as mountinfo does.
fn escape(path: &Path) -> Vec<u8> {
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
    escaped
}

/// Find one `GranaryFS` FUSE mount at the exact path in a Linux mountinfo table.
///
/// # Errors
/// The table is empty or its last row is cut off. The path is mounted by
/// another filesystem, has stacked mounts, or has a malformed mount identity.
pub fn mount_at(table: &[u8], path: &Path) -> io::Result<Option<Mount>> {
    let escaped = escape(path);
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
