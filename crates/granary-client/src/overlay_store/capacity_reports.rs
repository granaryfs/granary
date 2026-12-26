// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What a refusal for the cap or for a path limit tells the operator.

use super::{
    CapacityExhaustion, CapacityMeasurement, JournalPathLimit, Measured, OverlayError, OverlayIo,
    OverlayStore,
};
use crate::local_report::{PathLimitAction, RefusalFigures};
use granary_core::manifest::Name;

impl<P: OverlayIo> OverlayStore<P> {
    /// Reports the last cap refusal and names the error if the refusal was measured.
    pub(super) fn named_capacity_exhaustion(&mut self) -> Option<OverlayError> {
        self.report_capacity_exhaustion()
            .then_some(OverlayError::Refused("OverlayCapacityExhausted"))
    }

    /// Reports the last cap refusal and returns whether it was measured.
    fn report_capacity_exhaustion(&mut self) -> bool {
        let Some(exhausted) = self.capacity_exhaustion.take() else {
            return false;
        };
        let (minimum, cap) = match exhausted {
            CapacityExhaustion::Measured(measured) => (measured.minimum, measured.cap),
            CapacityExhaustion::Overflow => (None, self.config.cap),
        };
        let figures = RefusalFigures {
            names: self.name_count(),
            minimum,
            cap,
        };
        let now = self.coalesce_now();
        if self.refusals.admit(figures, now) {
            let volume = self.config.volume.clone();
            crate::LocalReport::overlay_exhausted(volume, figures, self.cap_retry).emit();
        }
        let CapacityExhaustion::Measured(exhausted) = exhausted else {
            return false;
        };
        crate::ClientEvent::overlay_cap_exhausted(
            exhausted.cap,
            exhausted.charged,
            exhausted.reserved,
            exhausted.captured,
            exhausted.needed,
        )
        .emit();
        true
    }

    /// Warns that a tree this store must hold has `path`, which passes a path
    /// limit of the journal. A retry that meets the same path does not repeat it.
    pub(crate) fn warn_path_limit(
        &mut self,
        path: &[Name],
        passed: JournalPathLimit,
        action: PathLimitAction,
    ) {
        let now = self.coalesce_now();
        if self.path_refusals.admit((path.to_vec(), passed), now) {
            crate::LocalReport::path_limit(&self.config.volume, path, passed, action).emit();
        }
    }

    /// Restates the last measured refusal against `measured`, the charges held now.
    pub(super) fn rebase_capacity_exhaustion(&mut self, measured: Measured) {
        let Some(CapacityExhaustion::Measured(exhausted)) = self.capacity_exhaustion else {
            return;
        };
        let attempted = exhausted
            .charged
            .saturating_add(exhausted.reserved)
            .saturating_add(exhausted.captured)
            .saturating_add(exhausted.needed);
        let held = measured
            .charged
            .saturating_add(measured.reserved)
            .saturating_add(measured.captured);
        self.capacity_exhaustion = Some(CapacityExhaustion::Measured(CapacityMeasurement {
            minimum: exhausted.minimum,
            cap: exhausted.cap,
            charged: measured.charged,
            reserved: measured.reserved,
            captured: measured.captured,
            needed: attempted.saturating_sub(held),
        }));
    }

    /// Replaces any earlier refusal when a cap calculation overflows.
    pub(super) fn record_capacity_overflow<T>(
        &mut self,
        calculation: Result<T, OverlayError>,
    ) -> Result<T, OverlayError> {
        if matches!(calculation, Err(OverlayError::NoSpace)) {
            self.capacity_exhaustion = Some(CapacityExhaustion::Overflow);
        }
        calculation
    }

    /// Reports overflow from a cap calculation without requiring a measurement.
    pub(super) fn report_capacity_overflow<T>(
        &mut self,
        calculation: Result<T, OverlayError>,
    ) -> Result<T, OverlayError> {
        let calculation = self.record_capacity_overflow(calculation);
        self.report_no_space(calculation)
    }

    /// Report a refusal for the cap and give it its name. Another error stays.
    pub(super) fn name_capacity_error(&mut self, error: OverlayError) -> OverlayError {
        if matches!(error, OverlayError::NoSpace) {
            self.named_capacity_exhaustion().unwrap_or(error)
        } else {
            error
        }
    }

    /// Tell the operator the figures of a step of a commit or sync that was
    /// refused for the cap. The refusal stays `NoSpace`.
    pub(super) fn report_no_space<T>(
        &mut self,
        step: Result<T, OverlayError>,
    ) -> Result<T, OverlayError> {
        if matches!(step, Err(OverlayError::NoSpace)) {
            self.report_capacity_exhaustion();
        }
        step
    }
}
