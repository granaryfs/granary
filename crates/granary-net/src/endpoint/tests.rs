// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{EndpointError, check_base, check_endpoint_userinfo};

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
