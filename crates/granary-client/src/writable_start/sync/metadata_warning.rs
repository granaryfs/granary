// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Reservation and delivery of a writable mount's metadata warning.

use super::{OverlayIo, WritableMount};
use crate::resolve::{METADATA_BUDGET_BYTES, MetadataSize};
use granary_core::root::VolumeName;

/// A reservation for one serving version. Its delivery can outlive the view.
pub(super) type MetadataWarning = (u64, MetadataSize);

/// One mount's report state. The adapter may take this leaf lock under its gate.
#[derive(Debug, Default)]
pub(in crate::writable_start) struct ReportState {
    warned: bool,
    ended: bool,
    attached: bool,
    pending_start: Option<MetadataWarning>,
    #[cfg(test)]
    metadata_offset: u64,
}

impl ReportState {
    /// Reserves the mount's only warning when its estimate reaches 192 MiB.
    /// Before attachment, only the start callback can take the reservation.
    fn reserve(&mut self, seq: u64, size: MetadataSize) -> Option<MetadataWarning> {
        #[cfg(test)]
        let size = self.with_offset(size);
        if self.warned
            || self.ended
            || size.binmap_bytes.saturating_add(size.structure_bytes)
                < METADATA_BUDGET_BYTES * 3 / 4
        {
            return None;
        }
        self.warned = true;
        let warning = Some((seq, size));
        if self.attached {
            warning
        } else {
            self.pending_start = warning;
            None
        }
    }
}

/// Emits one reserved warning through the local report writer.
pub(super) fn emit_metadata_warning(volume: VolumeName, (seq, size): MetadataWarning) {
    crate::LocalReport::metadata_size(volume, seq, size).emit();
}

impl<R, P: OverlayIo> WritableMount<R, P> {
    /// Reserves the initial view's warning and returns a callback for successful attachment.
    ///
    /// Call before binding the engine. After attachment succeeds, invoke the
    /// callback to release whichever warning was reserved first.
    pub fn reserve_start_report(&self) -> impl FnOnce() + Send + 'static + use<R, P> {
        let pre = &self.session.pre;
        if let Ok(mut state) = self.report_state.lock()
            && !state.attached
        {
            let _ = state.reserve(pre.doc.seq, self.initial_metadata_size);
        }
        let reports = self.report_state.clone();
        let volume = pre.doc.volume.clone();
        move || {
            let warning = reports.lock().ok().and_then(|mut state| {
                state.attached = true;
                state.pending_start.take()
            });
            if let Some(warning) = warning {
                emit_metadata_warning(volume, warning);
            }
        }
    }

    /// Stops new reports when the view ceases serving.
    pub(in crate::writable_start) fn end_reporting(&self) {
        if let Ok(mut state) = self.report_state.lock() {
            state.ended = true;
        }
    }

    /// Reserves a warning for a newly installed view.
    pub(super) fn reserve_metadata_warning(
        &self,
        seq: u64,
        size: MetadataSize,
    ) -> Option<MetadataWarning> {
        self.report_state.lock().ok()?.reserve(seq, size)
    }
}

#[cfg(test)]
mod tests;
