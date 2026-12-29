// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{EndpointError, base_without_secrets, check_base, check_endpoint_userinfo};

#[test]
fn endpoint_base_matches_client_grammar() {
    for base in [
        "https://example.com/prefix/@name",
        "https://example.com:00443/prefix%20one",
        "https://example.com:",
        "https://[::1]",
        "https://[2001:db8::1]:8443/gran",
    ] {
        assert_eq!(check_base(base), Ok(base));
    }

    for base in [
        "https://:8443",
        "http://example.com",
        "https://example.com/path?q=1",
        "https://example.com/path#frag",
        "https://example.com/path/",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:abc",
        "https://example.com:8443[::1]",
        "https://[example.com]",
        "https://[::1]x:443",
    ] {
        assert!(
            matches!(check_base(base), Err(EndpointError::BadBase(_))),
            "{base}"
        );
    }
    assert_eq!(
        check_base("https://name@example.com"),
        Err(EndpointError::Userinfo)
    );
    assert_eq!(
        check_endpoint_userinfo("http://name@example.com"),
        Err(EndpointError::Userinfo)
    );
    assert_eq!(
        check_endpoint_userinfo("http://example.com/@name?q=@"),
        Ok(())
    );
}

/// What `gran status` shows must never hold a part of a secret, also not of one
/// that breaks the grammar of an address.
#[test]
fn a_shown_base_has_no_secret() {
    let mut cases = 0;
    for (endpoint, shown) in [
        ("https://example.com", Some("https://example.com")),
        ("https://example.com/base", Some("https://example.com/base")),
        ("https://SECRET@example.com", Some("https://example.com")),
        (
            "https://SECRET:SECRET@example.com:8443/a?token=SECRET#SECRET",
            Some("https://example.com:8443/a"),
        ),
        ("https://SECRET@[::1]:1/", Some("https://[::1]:1")),
        ("https://example.com/?SECRET", Some("https://example.com")),
        ("https://example.com#SECRET", Some("https://example.com")),
        (
            "https://SECRET@SECRET@example.com",
            Some("https://example.com"),
        ),
        // These end the host too early, also where what is left is a base.
        ("https://alice:443/SECRET@example.com/base", None),
        ("https://alice/SECRET@example.com", None),
        ("https://example.com/a/@b", None),
        ("https://SECRET:12?SECRET@example.com", None),
        ("https://SECRET:12#SECRET@example.com", None),
        ("https://SECRET:SECRET/SECRET@example.com/?q", None),
        // These are no base without them either.
        ("http://SECRET@example.com", None),
        ("https://SECRET@", None),
        ("https://SECRET@example.com:0", None),
        ("SECRET@example.com", None),
        ("SECRET", None),
        ("", None),
    ] {
        let got = base_without_secrets(endpoint);
        assert_eq!(got.as_deref(), shown, "{endpoint}");
        assert!(got.is_none_or(|base| check_base(&base).is_ok() && !base.contains("SECRET")));
        cases += 1;
    }
    assert_eq!(cases, 20);
}
