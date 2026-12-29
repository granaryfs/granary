// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl ReportState {
    /// Adds the test's synthetic binmap charge before testing the threshold.
    pub(super) fn with_offset(&self, size: MetadataSize) -> MetadataSize {
        MetadataSize {
            binmap_bytes: size.binmap_bytes.saturating_add(self.metadata_offset),
            ..size
        }
    }
}

impl<R, P: OverlayIo> WritableMount<R, P> {
    /// Adds a test charge to the binmap subtotal for this run.
    pub(crate) fn set_metadata_offset_for_test(&mut self, bytes: u64) {
        self.report_state.lock().unwrap().metadata_offset = bytes;
    }
}

/// The threshold is applied to bytes, before rounding either subtotal.
#[test]
fn metadata_warning_compares_bytes_before_rounding() {
    const MIB: u64 = 1_048_576;
    let mut state = ReportState {
        attached: true,
        metadata_offset: 189 * MIB,
        ..ReportState::default()
    };
    let below = MetadataSize {
        binmap_bytes: MIB,
        structure_bytes: 2 * MIB - 1,
    };
    assert!(state.reserve(1, below).is_none());
    let exact = MetadataSize {
        structure_bytes: 2 * MIB,
        ..below
    };
    let warning = state.reserve(2, exact).unwrap();
    assert_eq!(warning.0, 2);
    let above = MetadataSize {
        binmap_bytes: 256 * MIB,
        ..exact
    };
    assert!(state.reserve(3, above).is_none());
    let mut fresh = ReportState {
        attached: true,
        ..ReportState::default()
    };
    assert!(fresh.reserve(1, above).is_some());
}
