// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Local report reservations for the lifetime of a writable view.

use super::{OverlayIo, WritableMount};
use crate::resolve::{METADATA_BUDGET_BYTES, MetadataSize};
use granary_core::root::VolumeName;
use std::sync::Mutex;

/// A reservation for one serving version. Its delivery can outlive the view.
pub(super) type MetadataWarning = (u64, MetadataSize);

/// One mount's report state. The adapter may take this leaf lock under its gate.
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent warning and attachment latches"
)]
pub(crate) struct ReportState {
    served_seq: u64,
    workspace_bytes: u64,
    load_failed_reported: bool,
    warned: bool,
    ended: bool,
    attached: bool,
    pending_start: Option<MetadataWarning>,
    #[cfg(test)]
    metadata_offset: u64,
}

impl ReportState {
    /// Starts reporting from the initial pin and its configured workspace.
    pub(in crate::writable_start) fn new(served_seq: u64, workspace_bytes: u64) -> Self {
        Self {
            served_seq,
            workspace_bytes,
            ..Self::default()
        }
    }

    /// Prevents new report reservations.
    pub(crate) fn end_reporting(reports: &Mutex<Self>) {
        if let Ok(mut state) = reports.lock() {
            state.ended = true;
        }
    }

    /// Records a successful switch under the adapter gate.
    pub(super) fn serves(&mut self, seq: u64) {
        if !self.ended && seq > self.served_seq {
            self.served_seq = seq;
            self.load_failed_reported = false;
        }
    }

    /// Reserves the line against the current pin before the observer starts another attempt.
    pub(crate) fn reserve_attempt(&mut self, seq: u64, failed_load: bool) -> Option<(u64, u64)> {
        if self.ended || seq <= self.served_seq {
            return None;
        }
        if failed_load && std::mem::replace(&mut self.load_failed_reported, true) {
            return None;
        }
        Some((self.served_seq, self.workspace_bytes))
    }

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
        ReportState::end_reporting(&self.report_state);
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
