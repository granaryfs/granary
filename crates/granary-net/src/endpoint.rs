// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Endpoint grammar shared by the HTTP store and public connection cards.

use std::fmt;

use hyper::Uri;

/// Why an endpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointError {
    /// The authority contains userinfo.
    Userinfo,
    /// A fixed reason the endpoint cannot be used as a base.
    BadBase(&'static str),
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Userinfo => f.write_str("endpoint userinfo is not permitted"),
            Self::BadBase(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for EndpointError {}

/// Validate an absolute HTTPS base and return the original text.
///
/// The HTTP store appends its request paths to this base as written, including
/// any path prefix and explicit port.
///
/// # Errors
/// Returns [`EndpointError`] if the base violates the shared endpoint grammar.
pub fn check_base(base: &str) -> Result<&str, EndpointError> {
    if base.contains('#') {
        // A fragment truncates the target at the URI parser, so
        // `{base}#x` + `/bin/…` would address `{base}` (§4.3).
        return Err(EndpointError::BadBase(
            "a base URL may not carry a fragment",
        ));
    }
    check_endpoint_userinfo(base)?;
    let uri: Uri = base
        .parse()
        .map_err(|_| EndpointError::BadBase("invalid endpoint URL"))?;
    if uri.scheme_str() != Some("https") {
        // The pin is only consulted on a TLS connection. An `http://`
        // base is not "unpinned", it is unauthenticated.
        return Err(EndpointError::BadBase("must be an absolute https:// URL"));
    }
    let Some(authority) = uri.authority() else {
        return Err(EndpointError::BadBase("must name a host"));
    };
    // The URI parser keeps an authority whose port is out of range or not
    // a number and then reports no port at all, so the connector would
    // dial the default HTTPS port instead of the one written; a zero port
    // it passes on, and the connector would dial port 0. It also keeps
    // stray or non-IPv6 brackets and an empty host. An empty port
    // (`https://h:`) is the default port and stays accepted. Like every
    // refusal here, the port refusal renders none of the rejected URL's
    // bytes.
    let (host, port) = split_authority(authority.as_str()).map_err(|refusal| match refusal {
        AuthorityRefusal::StrayBracket => EndpointError::BadBase(
            "brackets are allowed only around an IPv6 host, before an optional port",
        ),
        AuthorityRefusal::NotIpv6 => {
            EndpointError::BadBase("a bracketed host must be an IPv6 address")
        }
    })?;
    if host.is_empty() {
        return Err(EndpointError::BadBase("must name a host"));
    }
    if let Some(port) = port
        && !port.is_empty()
        && !(port.len() <= 5
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port != 0))
    {
        return Err(EndpointError::BadBase(
            "the port must be one to five digits naming a number from 1 to 65535",
        ));
    }
    if uri.query().is_some() {
        return Err(EndpointError::BadBase("a base URL may not carry a query"));
    }
    if base.ends_with('/') {
        // `{base}/` + `/bin/…` is `//bin/…`, whose empty segment fails
        // §4.3's grammar at every server — a 404 on every request.
        return Err(EndpointError::BadBase("must not end in '/'"));
    }
    Ok(base)
}

/// The base that `endpoint` names, for showing it to a person: without a user
/// name, a password, a query and a slash at the end. `None` if what is left is
/// not a base that [`check_base`] accepts, or if a secret could still be in it.
///
/// That is the case for every `@` behind the host, also in a base that
/// [`check_base`] accepts: `https://alice:443/secret@example.com` names the host
/// `alice`, but it can be a user name and a password that holds a `/`.
#[must_use]
pub fn base_without_secrets(endpoint: &str) -> Option<String> {
    let (scheme, rest) = endpoint.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    // A password with one of these three characters ends the authority too
    // early, and its last part is then somewhere behind it.
    if rest.contains('@') {
        return None;
    }
    if check_base(endpoint).is_ok() {
        return Some(endpoint.to_owned());
    }
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let path = rest.split(['?', '#']).next()?.trim_end_matches('/');
    let base = format!("{scheme}://{host}{path}");
    check_base(&base).is_ok().then_some(base)
}

/// Split an authority into its host and the text after its port
/// separator (`None` when it has none). Brackets are allowed only around a
/// leading IPv6 address followed by nothing or by `:` and a port: the URI
/// parser accepts stray brackets (`h:8443[::1]`, `[::1]x:1`) and any text
/// inside them (`[localhost]`), and the connector then dials a host or
/// port other than the written ones. The port after a bracketed host is
/// not checked for brackets here: the parser already rejects one there
/// (`[::1]:8[`), and [`check_base`]'s port check would refuse it.
fn split_authority(authority: &str) -> Result<(&str, Option<&str>), AuthorityRefusal> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or(AuthorityRefusal::StrayBracket)?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(AuthorityRefusal::NotIpv6);
        }
        if after.is_empty() {
            return Ok((host, None));
        }
        let port = after
            .strip_prefix(':')
            .ok_or(AuthorityRefusal::StrayBracket)?;
        return Ok((host, Some(port)));
    }
    if authority.contains(['[', ']']) {
        return Err(AuthorityRefusal::StrayBracket);
    }
    Ok(match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    })
}

/// Why an authority's host and port cannot be taken as written.
enum AuthorityRefusal {
    /// A bracket outside the one place an authority may carry them.
    StrayBracket,
    /// Brackets around something other than an IPv6 address.
    NotIpv6,
}

/// Reject userinfo without narrowing a route's own endpoint accept set.
///
/// # Errors
/// Returns [`EndpointError::Userinfo`] if the authority contains userinfo.
pub fn check_endpoint_userinfo(endpoint: &str) -> Result<(), EndpointError> {
    if endpoint.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@'))
    }) {
        return Err(EndpointError::Userinfo);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
