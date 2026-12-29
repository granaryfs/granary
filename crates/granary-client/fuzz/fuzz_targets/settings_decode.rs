// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![expect(
    clippy::disallowed_methods,
    reason = "libfuzzer_sys::fuzz_target! opens its optional replay dump; the settings probe does no I/O"
)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    granary_client::fuzz_probe::settings_decode_probe(data);
});
