// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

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
