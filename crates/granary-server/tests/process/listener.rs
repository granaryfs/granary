// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Listener ownership read from Linux `/proc`, so a foreign process on the
//! same port cannot pass for the spawned child.

/// Whether `pid` holds a descriptor for a listening IPv4 TCP socket on `port`,
/// or on any port when `port` is `None`.
pub(super) fn owns_listener(pid: u32, port: Option<u16>) -> std::io::Result<bool> {
    owns_listener_in(std::path::Path::new("/proc"), pid, port)
}

pub(super) fn owns_listener_in(
    proc: &std::path::Path,
    pid: u32,
    port: Option<u16>,
) -> std::io::Result<bool> {
    let sockets = std::fs::read_to_string(proc.join("net/tcp"))?;
    let inodes: Vec<_> = sockets
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let (_, encoded_port) = fields.get(1)?.rsplit_once(':')?;
            (fields.get(3) == Some(&"0A")
                && port.is_none_or(|port| u16::from_str_radix(encoded_port, 16).ok() == Some(port)))
            .then(|| fields.get(9).copied())
            .flatten()
        })
        .collect();
    for file in std::fs::read_dir(proc.join(format!("{pid}/fd")))? {
        let link = match std::fs::read_link(file?.path()) {
            Ok(link) => link,
            // A descriptor can close between enumeration and readlink.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if inodes
            .iter()
            .any(|inode| link.as_os_str() == std::ffi::OsStr::new(&format!("socket:[{inode}]")))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
