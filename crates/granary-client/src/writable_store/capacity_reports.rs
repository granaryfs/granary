// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What the writable store tells the operator about the cap.

use super::{OverlayIo, OverlayStore, WritableStore, carrier_minimum, warn_carrier_refused};

impl<P: OverlayIo> WritableStore<P> {
    /// Tell the operator what an ownership record that does not fit needed.
    pub(super) fn report_carrier_refusal(&mut self, charged: u64) {
        let names = self.overlay.as_ref().and_then(OverlayStore::name_count);
        let now = self.overlay.as_ref().and_then(OverlayStore::coalesce_now);
        let figures = crate::local_report::RefusalFigures {
            names,
            minimum: carrier_minimum(charged),
            cap: self.config.cap,
        };
        if self.refusals.admit(figures, now) {
            warn_carrier_refused(&self.config, figures, self.cap_retry);
        }
    }

    /// Warn when the tree alone needs more than the cap, without refusing the mount.
    pub(crate) fn warn_if_tree_above_cap(&self) {
        let Some(overlay) = &self.overlay else { return };
        let Some(names) = overlay.name_count() else {
            return;
        };
        let cap = self.config.cap;
        let minimum = overlay.commit_minimum();
        if minimum.is_none_or(|minimum| cap < minimum) {
            let volume = self.config.volume.clone();
            crate::LocalReport::tree_above_cap(volume, names, minimum, cap).emit();
        }
    }
}
