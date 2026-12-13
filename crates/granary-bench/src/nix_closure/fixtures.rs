// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::store_path::StoreBasename;

pub(super) const LIBIDN2: &str = "b595iz5p53fs9lgf9204vrcmis10b2pp-libidn2-2.3.8";

pub(super) fn n(s: &str) -> StoreBasename {
    StoreBasename::parse(s).expect(s)
}
