// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    granary_core::testkit::overlay_ownership_decode_probe(data);
    if let Some(progress) = granary_core::overlay_ownership::OverlayProgress::decode(data) {
        assert_eq!(progress.encode(), data);
    }
});
