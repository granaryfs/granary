// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use granary_core::hash::GrainId;

use super::{
    ENV_SHIELD, ENV_SHIELD_CEILING_BYTES, ENV_SHIELD_EXPECT_ROOT, ENV_SHIELD_MAX_WORK,
    ENV_SHIELD_PUBLISHER_KEYS, ENV_SHIELD_SEQ, ENV_SHIELD_VOLUME, release,
};

/// Settings required in both shield modes, independent of the parser's inventory.
pub(crate) const REQUIRED_SHIELD_PARAMETERS: [&str; 6] = [
    "GRANARY_SHIELD_VOLUME",
    "GRANARY_SHIELD_SEQ",
    "GRANARY_SHIELD_PUBLISHER_KEYS",
    "GRANARY_SHIELD_EXPECT_ROOT",
    "GRANARY_SHIELD_CEILING_BYTES",
    "GRANARY_SHIELD_MAX_WORK",
];

pub(super) fn shield_env(mode: &str, root: GrainId, ceiling: u64) -> [(&'static str, String); 7] {
    [
        (ENV_SHIELD, mode.to_owned()),
        (ENV_SHIELD_VOLUME, release::VOLUME.to_owned()),
        (ENV_SHIELD_SEQ, "1".to_owned()),
        (ENV_SHIELD_PUBLISHER_KEYS, release::publisher_key()),
        (ENV_SHIELD_EXPECT_ROOT, root.to_string()),
        (ENV_SHIELD_CEILING_BYTES, ceiling.to_string()),
        (ENV_SHIELD_MAX_WORK, "100".to_owned()),
    ]
}
