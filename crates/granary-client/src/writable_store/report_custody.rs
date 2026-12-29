// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Refusal-report custody during writable admission.

use super::{CoordinationError, OverlayIo, WritableStore};
use crate::observe::{self, FailureClass, OperationKind};
use crate::{overlay_store, recovery::reportable_refusal};
use granary_core::hash::GrainId;

impl<P: OverlayIo> WritableStore<P> {
    /// Refuses writable admission if refusal reports are pending or the archive cannot be read.
    pub(crate) fn check_refusal_report_custody(&mut self) -> Result<(), CoordinationError> {
        let writer = self.writer_uuid();
        let refuse = || {
            observe::op_failed(OperationKind::Session, FailureClass::Refused);
            CoordinationError::RefusalReportsPending { writer }
        };
        if self
            .carrier
            .refusal_reports
            .as_ref()
            .is_some_and(|reports| !reports.is_empty())
        {
            return Err(refuse());
        }
        let journal = overlay_store::landed_commits(&mut self.io, &self.area)?;
        if journal.open.is_empty() {
            return Ok(());
        }
        let archives = self
            .store
            .publications_read_only(self.config.euid)
            .map_err(|_| refuse())?;
        for boundary in journal.open {
            let archive = archives
                .observe_exact_archive(
                    &self.config.scope,
                    &self.config.volume,
                    boundary.publication,
                )
                .map_err(|_| refuse())?;
            if archive.is_some_and(|record| {
                // observe_exact_archive accepts only settled archives.
                GrainId::of(&record.frozen.initial_root) == boundary.candidate
                    && reportable_refusal(&record).is_some()
            }) {
                return Err(refuse());
            }
        }
        Ok(())
    }
}
