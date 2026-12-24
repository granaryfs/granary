// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use granary_artifact_distribution::Catalog;
use hyper::StatusCode;
use hyper::header::{AUTHORIZATION, HeaderMap, HeaderValue};

use super::admission;
use super::policy::Policy;

/// Checks path admission for forwarded GET and HEAD requests.
#[test]
fn forwarded_uri_must_name_a_relative_path_under_its_release() {
    // The malformed token ends every accepted path at FORBIDDEN, before the
    // catalog or the credentials are read.
    let policy = Policy {
        catalog: Catalog::new(PathBuf::new()),
        credentials: PathBuf::new(),
    };
    let admit = |uri| {
        ["GET", "HEAD"].map(|method| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer short"));
            for (name, value) in [
                ("x-granary-release", "release-a"),
                ("x-granary-root", "unused"),
                ("x-forwarded-method", method),
                ("x-forwarded-uri", uri),
            ] {
                headers.insert(name, HeaderValue::from_static(value));
            }
            let (status, root) = admission(&headers, &policy, false);
            assert!(root.is_none());
            status
        })
    };

    for (uri, status) in [
        ("/releases/release-a/InRelease", StatusCode::FORBIDDEN),
        (
            "/releases/release-a/dists/stable/a._-+=~b",
            StatusCode::FORBIDDEN,
        ),
        (
            "/releases/release-a/pool/foo_1.2+deb12u1_amd64.deb",
            StatusCode::FORBIDDEN,
        ),
        (
            "/releases/release-a/pool/foo_1.2~rc1_amd64.deb",
            StatusCode::FORBIDDEN,
        ),
        ("/releases/release-a", StatusCode::BAD_REQUEST),
        ("/releases/release-a/", StatusCode::BAD_REQUEST),
        ("/releases/release-b/InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a//InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a/../InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a/dists/", StatusCode::BAD_REQUEST),
        ("/releases/%72elease-a/InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%2", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%2g", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%2fb", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%2Fb", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%25b", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%252b", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%00b", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%5cb", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%20b", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%3fb", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%c3%a9b", StatusCode::BAD_REQUEST),
        ("/releases/release-a/a%ffb", StatusCode::BAD_REQUEST),
        ("/releases/release-a/%2e/InRelease", StatusCode::BAD_REQUEST),
        (
            "/releases/release-a/%2e%2e/InRelease",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(admit(uri), [status; 2], "{uri} (GET, HEAD)");
    }

    let encoded = [
        "/releases/release-a/pool/foo_1.2%2bdeb12u1_amd64.deb",
        "/releases/release-a/pool/foo_1.2%2Bdeb12u1_amd64.deb",
        "/releases/release-a/pool/foo_1.2%7erc1_amd64.deb",
        "/releases/release-a/pool/foo_1.2%7Erc1_amd64.deb",
        "/releases/release-a/%49%6eRelease",
    ];
    assert_eq!(
        encoded.map(admit),
        [[StatusCode::FORBIDDEN; 2]; 5],
        "{encoded:?} (GET, HEAD for each URI)"
    );
}
