// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use granary_artifact_distribution::Catalog;
use hyper::StatusCode;
use hyper::header::{AUTHORIZATION, HeaderMap, HeaderValue};

use super::admission;
use super::policy::Policy;

#[test]
fn forwarded_uri_must_name_a_relative_path_under_its_release() {
    // The malformed token ends every accepted path at FORBIDDEN, before the
    // catalog or the credentials are read.
    let policy = Policy {
        catalog: Catalog::new(PathBuf::new()),
        credentials: PathBuf::new(),
    };
    for (uri, status) in [
        ("/releases/release-a/InRelease", StatusCode::FORBIDDEN),
        (
            "/releases/release-a/dists/stable/a._-+=~b",
            StatusCode::FORBIDDEN,
        ),
        ("/releases/release-a", StatusCode::BAD_REQUEST),
        ("/releases/release-a/", StatusCode::BAD_REQUEST),
        ("/releases/release-b/InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a//InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a/../InRelease", StatusCode::BAD_REQUEST),
        ("/releases/release-a/dists/", StatusCode::BAD_REQUEST),
        ("/releases/release-a/%49nRelease", StatusCode::BAD_REQUEST),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer short"));
        for (name, value) in [
            ("x-granary-release", "release-a"),
            ("x-granary-root", "unused"),
            ("x-forwarded-method", "GET"),
            ("x-forwarded-uri", uri),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        assert_eq!(admission(&headers, &policy, false), (status, None), "{uri}");
    }
}
