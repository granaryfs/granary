// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0
#![no_main]
#![expect(
    clippy::disallowed_methods,
    reason = "libfuzzer_sys::fuzz_target! opens its own debug input dump; the parser probe performs no I/O"
)]

use libfuzzer_sys::fuzz_target;

// Exercise the bounded writer settings and signing key file decoders.
fuzz_target!(|data: &[u8]| {
    granary_client::fuzz_probe::writer_settings_decode_probe(data);
});
