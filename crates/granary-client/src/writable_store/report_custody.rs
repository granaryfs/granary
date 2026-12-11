// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Refusal-report custody during writable admission.

use super::{CoordinationError, OverlayIo, WritableStore, refused};
use crate::{overlay_store, recovery::reportable_refusal};
use granary_core::hash::GrainId;

impl<P: OverlayIo> WritableStore<P> {
    pub(crate) fn check_refusal_report_custody(&mut self) -> Result<(), CoordinationError> {
        if self
            .carrier
            .refusal_reports
            .as_ref()
            .is_some_and(|reports| !reports.is_empty())
        {
            return Err(refused("WritableRefusalReportsPending"));
        }
        let journal = overlay_store::landed_commits(&mut self.io, &self.area)?;
        if journal.open.is_empty() {
            return Ok(());
        }
        let archives = self
            .store
            .publications_read_only(self.config.euid)
            .map_err(|_| refused("WritableRefusalReportsPending"))?;
        let mut open = journal.boundaries;
        for (index, _, _) in journal.commits {
            open.remove(&index);
        }
        for (publication, candidate) in open.into_values() {
            let archive = archives
                .observe_exact_archive(&self.config.scope, &self.config.volume, publication)
                .map_err(|_| refused("WritableRefusalReportsPending"))?;
            if archive.is_some_and(|record| {
                GrainId::of(&record.frozen.initial_root) == candidate
                    && reportable_refusal(&record).is_some()
            }) {
                return Err(refused("WritableRefusalReportsPending"));
            }
        }
        Ok(())
    }
}
