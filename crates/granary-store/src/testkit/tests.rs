// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use granary_core::root::decode_root;

use super::sign_root;
use crate::crypto::{SigningKey, TrustedKeys, check_head, draft};

#[test]
fn resigning_a_root_fixture_replaces_its_stale_signature() {
    let key = SigningKey::from_seed(&[38; 32]).unwrap_or_else(|error| panic!("{error}"));
    let doc = draft("vol", 1, None);
    let mut doc = decode_root(&sign_root(doc, &key)).unwrap_or_else(|error| panic!("{error}"));
    let timestamp = doc.timestamp.secs + 1;
    doc.timestamp.secs = timestamp;

    let bytes = sign_root(doc, &key);
    let keys = TrustedKeys::new([*key.public_key()]).unwrap_or_else(|error| panic!("{error}"));
    let verified = check_head(&bytes, "vol", 1, &keys).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(verified.timestamp.secs, timestamp);
    assert_eq!(verified.sigs.len(), 1);
}
