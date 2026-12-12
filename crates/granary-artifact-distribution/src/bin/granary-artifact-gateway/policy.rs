// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::io;
use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use granary_artifact_distribution::{Catalog, digest_hex, read_bounded, unix_time};
use hyper::StatusCode;
use serde::Deserialize;

#[derive(Debug)]
pub(super) struct Policy {
    pub catalog: Catalog,
    pub credentials: PathBuf,
}

#[derive(Deserialize)]
struct Credential {
    digest: String,
    scopes: Vec<String>,
    #[serde(default)]
    audiences: Vec<String>,
}

impl Policy {
    pub(super) fn admit(
        &self,
        id: &str,
        root: &str,
        method: &str,
        uri: &str,
        authorization: &str,
        tls_edge: bool,
    ) -> StatusCode {
        if !matches!(method, "GET" | "HEAD") {
            return StatusCode::METHOD_NOT_ALLOWED;
        }
        if !artifact_path(id, uri) {
            return StatusCode::BAD_REQUEST;
        }
        let Some(token) = authorization_digest(authorization, tls_edge) else {
            return StatusCode::FORBIDDEN;
        };

        let Ok(now) = unix_time() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let Ok(receipt) = self.catalog.receipt(id, now) else {
            return StatusCode::FORBIDDEN;
        };
        if receipt.root != root {
            return StatusCode::FORBIDDEN;
        }
        let Ok(credentials) = self.load_credentials() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        if credentials.iter().any(|credential| {
            blake3::Hash::from_hex(&credential.digest).is_ok_and(|digest| digest == token)
                && credential.scopes.contains(&receipt.scope)
                && receipt.audience().is_none_or(|audience| {
                    credential.audiences.iter().any(|grant| grant == audience)
                })
        }) {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::FORBIDDEN
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn check_ready(&self) -> io::Result<()> {
        self.catalog.check_readable()?;
        self.load_credentials().map(|_| ())
    }

    fn load_credentials(&self) -> io::Result<Vec<Credential>> {
        let credentials: Vec<Credential> =
            serde_json::from_slice(&read_bounded(&self.credentials)?)?;
        if credentials.iter().any(|entry| !digest_hex(&entry.digest)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid credential digest",
            ));
        }
        Ok(credentials)
    }
}

fn authorization_digest(authorization: &str, tls_edge: bool) -> Option<blake3::Hash> {
    // Native package clients use HTTP Basic over the configured TLS edge.
    // The fixed username identifies the scheme. Only the token carries grants.
    const LOGIN: &[u8] = b"granary:";
    const MAX_ENCODED: usize = (LOGIN.len() + 256).div_ceil(3) * 4;
    let (scheme, value) = authorization.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return token_digest(value.as_bytes());
    }
    if !tls_edge || !scheme.eq_ignore_ascii_case("basic") || value.len() > MAX_ENCODED {
        return None;
    }
    let decoded = STANDARD.decode(value).ok()?;
    token_digest(decoded.strip_prefix(LOGIN)?)
}

fn token_digest(value: &[u8]) -> Option<blake3::Hash> {
    ((32..=256).contains(&value.len()) && value.iter().all(u8::is_ascii_hexdigit))
        .then(|| blake3::hash(value))
}

fn artifact_path(id: &str, uri: &str) -> bool {
    let Some(path) = uri
        .strip_prefix("/releases/")
        .and_then(|value| value.strip_prefix(id))
        .and_then(|value| value.strip_prefix('/'))
    else {
        return false;
    };
    path.split('/').all(|segment| {
        !matches!(segment, "" | "." | "..")
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-+=~".contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use super::authorization_digest;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn native_credentials_and_bearer_tokens_share_the_same_grant() {
        let token = "f".repeat(64);
        let expected = Some(blake3::hash(token.as_bytes()));
        assert_eq!(
            authorization_digest(&format!("Bearer {token}"), true),
            expected
        );
        let basic = STANDARD.encode(format!("granary:{token}"));
        assert_eq!(
            authorization_digest(&format!("basic {basic}"), true),
            expected
        );

        assert_eq!(authorization_digest(&format!("Basic {basic}"), false), None);

        for wrong in [
            format!("Basic {}", STANDARD.encode(format!("other:{token}"))),
            format!(
                "Basic {}",
                STANDARD.encode(format!("granary:{token}:suffix"))
            ),
            format!("Basic {}", STANDARD.encode("granary:short")),
            "Basic not-base64".to_owned(),
            format!(
                "Basic {}",
                STANDARD.encode(format!("granary:{}", "a".repeat(257)))
            ),
        ] {
            assert_eq!(authorization_digest(&wrong, true), None);
        }
    }
}
