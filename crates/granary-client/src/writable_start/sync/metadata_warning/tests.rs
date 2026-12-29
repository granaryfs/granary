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

/// Obsolete attempts leave the latch free and only a newer serving pin resets it.
#[test]
fn view_attempt_reservations_follow_the_serving_pin() {
    let mut state = ReportState::new(41, 1_048_576);
    for seq in [40, 41] {
        assert_eq!(state.reserve_attempt(seq, true), None);
        assert_eq!(state.reserve_attempt(seq, false), None);
    }
    assert_eq!(state.reserve_attempt(42, true), Some((41, 1_048_576)));
    assert_eq!(state.reserve_attempt(43, false), Some((41, 1_048_576)));
    state.serves(41);
    state.serves(40);
    assert_eq!(state.reserve_attempt(44, true), None);
    state.serves(42);
    assert_eq!(state.reserve_attempt(42, true), None);
    assert_eq!(state.reserve_attempt(44, false), Some((42, 1_048_576)));
    let due = state.reserve_attempt(45, true);
    let reports = Mutex::new(state);
    ReportState::end_reporting(&reports);
    assert_eq!(reports.lock().unwrap().reserve_attempt(46, false), None);
    assert_eq!(due, Some((42, 1_048_576)));
}
