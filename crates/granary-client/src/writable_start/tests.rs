// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{MountError, WritableStartError};

#[test]
fn degraded_cache_refusal_displays_separate_cache_guidance() {
    let error = WritableStartError::ReadView(MountError::DegradedCacheRefused);
    assert_eq!(error.name(), "DegradedCacheRefused");
    assert_eq!(
        error.to_string(),
        "DegradedCacheRefused: another writer holds the cache lock. Give this mount its own --cache-dir."
    );
}
