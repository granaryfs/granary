// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Server metrics preflight for the dedicated loopback listener.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::path::Path;
use std::{fs::File, io};

use granary_net::metrics_listener::{Configuration, ConfigurationError, Endpoint, read_bounded};

use crate::protected_dir::{
    DirOps, NixOps, ProtectedDir, ProtectionError, is_link_refusal, judge_file,
};

#[cfg(test)]
mod tests;

const LISTEN: &str = "GRANARY_METRICS_LISTEN";
const DIRECTORY: &str = "GRANARY_METRICS_CREDENTIALS_DIR";
const DEFAULT_ADDR: &str = "127.0.0.1:9843";
/// Explains how to disable the exporter on the next server start.
pub const DISABLE_GUIDANCE: &str = "set GRANARY_METRICS_LISTEN=off in the service environment or run GRANARY_METRICS_LISTEN=off granary-server";

/// Resolves the enabled endpoint, checks for data overlap and loads its credentials.
///
/// # Errors
/// A startup refusal with the failing setting or path and an inspection command or a setting to change.
pub fn from_env(
    data_listen: &str,
    tls_key: &Path,
) -> Result<Option<(Endpoint, Configuration, Vec<SocketAddr>)>, String> {
    parse(&|name| std::env::var_os(name), data_listen, tls_key)
}

/// Checks the configured endpoint and credentials using the supplied settings.
fn parse(
    get: &dyn Fn(&str) -> Option<OsString>,
    data_listen: &str,
    tls_key: &Path,
) -> Result<Option<(Endpoint, Configuration, Vec<SocketAddr>)>, String> {
    let setting = get(LISTEN);
    let Some(value) = setting.as_deref() else {
        return Ok(None);
    };
    let endpoint: Endpoint = match value.to_str() {
        Some("" | "off") => return Ok(None),
        Some("on") => DEFAULT_ADDR.parse(),
        Some(value) => value.parse(),
        None => Err(ConfigurationError::Address),
    }
    .map_err(|_| {
        format!("{LISTEN} is invalid and requires on, off, 127.0.0.1:PORT, or [::1]:PORT; set {LISTEN}=on in the service environment or run {LISTEN}=on granary-server")
    })?;
    let addr = endpoint.socket_addr();
    let data_addrs: Vec<_> = data_listen.to_socket_addrs().map_err(|error| format!(
        "GRANARY_LISTEN={data_listen:?} could not be resolved ({error}); check GRANARY_LISTEN for the server and start it again"
    ))?.collect();
    if data_addrs.is_empty() {
        return Err(format!(
            "GRANARY_LISTEN={data_listen:?} resolved to no addresses; check GRANARY_LISTEN for the server and start it again"
        ));
    }
    if data_addrs.iter().any(|&data| overlaps(addr, data)) {
        return Err(format!(
            "{LISTEN} at {addr} overlaps GRANARY_LISTEN={data_listen:?}; {DISABLE_GUIDANCE}"
        ));
    }

    let path = get(DIRECTORY).map_or_else(|| tls_key.with_file_name("metrics"), Into::into);
    if path.as_os_str().is_empty() {
        return Err(format!(
            "{DIRECTORY} is empty; remove {DIRECTORY} from the service environment or run env -u {DIRECTORY} granary-server"
        ));
    }
    let path = std::path::absolute(&path).map_err(|error| {
        credential_error(&path, format_args!("cannot be resolved ({error})"), None)
    })?;
    let dir = ProtectedDir::for_server(&NixOps, &path, false)
        .map_err(|error| directory_error(&path, error))?;
    let token = read_credential(&dir, &path, "token", true, 65)?;
    let cert = read_credential(&dir, &path, "tls.crt", false, 65_536)?;
    let key = read_credential(&dir, &path, "tls.key", true, 65_536)?;
    let config = Configuration::for_server(endpoint, &token, &cert, &key)
        .map_err(|error| configuration_error(&path, addr.ip(), error))?;
    Ok(Some((endpoint, config, data_addrs)))
}

/// Reports the refused component of the protected-directory walk.
#[expect(
    clippy::unnecessary_debug_formatting,
    reason = "escape control characters and non-Unicode bytes in the configured path"
)]
fn directory_error(path: &Path, error: ProtectionError) -> String {
    match error {
        ProtectionError::Missing { component } => credential_error(
            &component,
            format_args!("is missing and {path:?} must contain token, tls.crt, and tls.key"),
            None,
        ),
        ProtectionError::Rule { component, rule } => credential_error(
            &component,
            format_args!("failed the directory protection check ({rule})"),
            Some((&component, "-ld")),
        ),
        ProtectionError::LinkOrNotDirectory { component } => credential_error(
            &component,
            "is a symbolic link or is not a directory",
            Some((&component, "-ld")),
        ),
        ProtectionError::Io { component, source } => credential_error(
            &component,
            format_args!("cannot be opened or inspected ({source})"),
            None,
        ),
        ProtectionError::NotAbsolute { .. } => credential_error(path, "is not absolute", None),
        ProtectionError::DotComponent { .. } => {
            credential_error(path, "contains a `.` or `..` component", None)
        }
        ProtectionError::NoComponent => {
            credential_error(path, "cannot be the root directory", None)
        }
    }
}

/// Reports listener validation errors with the offending credential path or address.
fn configuration_error(path: &Path, ip: IpAddr, error: ConfigurationError) -> String {
    use ConfigurationError::{Address, Certificate, IpSan, Key, KeyMismatch, Tls, Token};
    let (name, reason) = match error {
        Address => return format!("the metrics address {ip} is invalid; {DISABLE_GUIDANCE}"),
        Tls => {
            return credential_error(
                path,
                "contains an unusable TLS configuration in tls.crt and tls.key",
                Some((path, "-la")),
            );
        }
        Token => ("token", "must contain 64 lowercase hexadecimal digits"),
        Certificate => ("tls.crt", "contains an invalid TLS certificate chain"),
        Key => ("tls.key", "contains an invalid TLS private key"),
        KeyMismatch => ("tls.key", "does not match the certificate in tls.crt"),
        IpSan => {
            let cert = path.join("tls.crt");
            return credential_error(
                &cert,
                format_args!("lacks an IP SAN for {ip}"),
                Some((&cert, "-ld")),
            );
        }
    };
    let file = path.join(name);
    credential_error(&file, reason, Some((&file, "-ld")))
}

/// Checks overlap conservatively for IPv6 wildcard sockets that can accept IPv4.
fn overlaps(metrics: SocketAddr, data: SocketAddr) -> bool {
    let ip = data.ip().to_canonical();
    data.port() == metrics.port()
        && (ip == metrics.ip() || (ip.is_unspecified() && (ip.is_ipv6() || metrics.is_ipv4())))
}

/// Reads one credential from the checked descriptor, with the private-file rule for secrets.
fn read_credential(
    dir: &ProtectedDir,
    path: &Path,
    name: &str,
    private: bool,
    cap: u64,
) -> Result<Vec<u8>, String> {
    let path = path.join(name);
    let file = NixOps
        .open_read_at(&dir.dir, name)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => credential_error(
                &path,
                "is missing",
                path.parent().map(|parent| (parent, "-la")),
            ),
            _ if is_link_refusal(&error) => {
                credential_error(&path, "is a symbolic link", Some((&path, "-ld")))
            }
            _ => credential_error(
                &path,
                format_args!("is not readable ({error})"),
                Some((&path, "-ld")),
            ),
        })?;
    read_open_credential(file, dir.owner(), &path, private, cap)
}

/// Checks the same open descriptor that the bounded reader will consume.
fn read_open_credential(
    file: File,
    owner: u32,
    path: &Path,
    private: bool,
    cap: u64,
) -> Result<Vec<u8>, String> {
    let failure = |reason| credential_error(path, reason, Some((path, "-ld")));
    let stat = NixOps.fstat(&file).map_err(|error| {
        credential_error(
            path,
            format_args!("cannot be inspected ({error})"),
            Some((path, "-ld")),
        )
    })?;
    judge_file(&stat, owner).map_err(|error| {
        credential_error(
            path,
            format_args!("failed the file protection check ({error})"),
            Some((path, "-ld")),
        )
    })?;
    if private {
        if stat.perms() & 0o077 != 0 {
            return Err(failure("has permissions that grant group or other access"));
        }
        match stat.nlink {
            0 => {
                return Err(credential_error(
                    path,
                    "was unlinked during startup",
                    path.parent().map(|parent| (parent, "-la")),
                ));
            }
            1 => {}
            _ => return Err(failure("has more than one hard link")),
        }
    }
    read_bounded(file, cap).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            failure("is too large")
        } else {
            credential_error(
                path,
                format_args!("is not readable ({error})"),
                Some((path, "-ld")),
            )
        }
    })
}

/// Reports a credential refusal with a metadata inspection command or disable guidance.
#[expect(
    clippy::unnecessary_debug_formatting,
    reason = "escape arbitrary path bytes in startup diagnostics"
)]
fn credential_error(
    path: &Path,
    reason: impl std::fmt::Display,
    inspect: Option<(&Path, &str)>,
) -> String {
    let next = inspect
        .and_then(|(path, flags)| path.to_str().map(|value| (value, flags)))
        .filter(|(value, _)| !value.chars().any(char::is_control))
        .map_or_else(
            || DISABLE_GUIDANCE.to_owned(),
            |(value, flags)| format!("run ls {flags} -- '{}'", value.replace('\'', "'\\''")),
        );
    format!(
        "metrics credential path {:?} {reason}; {next}",
        path.as_os_str()
    )
}
