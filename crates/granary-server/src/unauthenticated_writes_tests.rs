// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::unauthenticated_writes;
use std::ffi::OsStr;

#[test]
fn absent_does_not_opt_into_unauthenticated_writes() {
    assert_eq!(unauthenticated_writes(None, false), Ok(false));
    assert_eq!(unauthenticated_writes(None, true), Ok(false));
}

#[test]
fn only_the_exact_spellings_decide() {
    assert_eq!(
        unauthenticated_writes(Some(OsStr::new("true")), false),
        Ok(true)
    );
    assert_eq!(
        unauthenticated_writes(Some(OsStr::new("false")), false),
        Ok(false)
    );
    for value in ["", "TRUE", "1", "yes", " true", "true "] {
        assert!(
            unauthenticated_writes(Some(OsStr::new(value)), false).is_err(),
            "{value:?} must refuse"
        );
    }
}

#[test]
fn any_value_refuses_in_authority_mode() {
    for value in ["true", "false"] {
        let refusal = unauthenticated_writes(Some(OsStr::new(value)), true);
        assert!(
            refusal.is_err_and(|reason| reason.contains("authority mode")),
            "{value:?} must refuse in authority mode"
        );
    }
}
