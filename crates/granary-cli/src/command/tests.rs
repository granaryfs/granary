// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
// @file-disposition-lines: 35

#![cfg(test)]

use super::{CAT_OPTIONS, OsString, Value};

#[test]
fn profile_cat_refuses_every_trust_option_in_the_catalog() {
    let trust_options: Vec<_> = CAT_OPTIONS
        .iter()
        .filter_map(|&(flag, kind)| matches!(kind, Value::TrustWord).then_some(flag))
        .collect();
    for flag in ["--endpoint", "--pin", "--root-key"] {
        assert!(trust_options.contains(&flag), "missing trust option {flag}");
    }

    for flag in trust_options {
        for args in [
            ["example@demo", "hello", flag, "bad"]
                .map(OsString::from)
                .to_vec(),
            ["example@demo", "hello", &format!("{flag}=bad")]
                .map(OsString::from)
                .to_vec(),
        ] {
            let error = crate::parse_cat(&args).expect_err("profile cat must refuse trust flags");
            assert!(
                error.contains(&format!("conflicts with {flag};")),
                "{args:?}: {error}"
            );
        }
    }
}
