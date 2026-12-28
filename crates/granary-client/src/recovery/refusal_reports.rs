// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Local report delivery after the recovery writer has relinquished the store.

use std::sync::Arc;

use granary_core::overlay_ownership::{self as codec, Carrier, RefusalReport};
use granary_store::crypto::{TrustedKeys, check_signatures};

use crate::lock::LockedFile;
use crate::overlay_store::{
    LandedJournal, area_path, read_writer, refusal_report_journal, settle_area,
};
use crate::store::{RefusalReportBinding, StoreError};
use crate::writable_store::{
    carrier_charge, carrier_minimum, check_carrier_charge, read_carrier, replace_carrier,
    warn_carrier_refused,
};
use crate::{FaultControl, OverlayConfig, OverlayIo};

const UNAVAILABLE: &str = "report evidence unavailable";
const STILL_OPEN: &str = "refused boundary still open";
const ACKNOWLEDGEMENT_FAILED: &str = "report acknowledgement failed";

/// Delivery ownership shared with the sink until it can no longer write.
/// Holding this guard does not hold the recovery store lock.
#[derive(Debug, Clone)]
pub struct RefusalReportDeliveryLock {
    _guard: Arc<LockedFile>,
}

pub(super) struct ReportPass<'a, P> {
    pub binding: Result<RefusalReportBinding, StoreError>,
    pub io: P,
    pub config: OverlayConfig,
    pub writer: [u8; 16],
    pub faults: FaultControl,
    pub keys: &'a TrustedKeys,
}

impl<P: OverlayIo> ReportPass<'_, P> {
    pub(super) fn run(
        self,
        sink: impl FnOnce(&[RefusalReport], RefusalReportDeliveryLock) -> (usize, Option<&'static str>),
    ) -> Option<&'static str> {
        match self.deliver(sink) {
            Ok(pending) => pending,
            Err(reason) => Some(reason),
        }
    }

    /// Delivers eligible reports and durably acknowledges the accepted prefix.
    fn deliver(
        mut self,
        sink: impl FnOnce(&[RefusalReport], RefusalReportDeliveryLock) -> (usize, Option<&'static str>),
    ) -> Result<Option<&'static str>, &'static str> {
        // An open copy of the original flock would let a detached writer
        // retain authority while the report pass reads a stale carrier.
        let binding = self.binding.map_err(|_| UNAVAILABLE)?;
        let mut store = binding.reopen().map_err(|error| match error {
            StoreError::Locked => "report store busy",
            _ => UNAVAILABLE,
        })?;
        crate::writable_start::check_store_at_root(&store).map_err(|_| UNAVAILABLE)?;
        let root = store.publication_root().to_owned();
        let area =
            area_path(&root, &self.config.scope, &self.config.volume).map_err(|_| UNAVAILABLE)?;
        self.io
            .check_root(&root, self.config.euid)
            .map_err(|_| UNAVAILABLE)?;
        crate::overlay_discard::claims::gate_area(&mut self.io, &area).map_err(|_| UNAVAILABLE)?;
        settle_area(&mut self.io, &self.faults, &area).map_err(|_| UNAVAILABLE)?;
        crate::writable_store::check_saved_progress(
            &mut store,
            &mut self.io,
            &self.config.scope,
            &self.config.volume,
            self.config.euid,
        )
        .map_err(|_| UNAVAILABLE)?;
        crate::writable_start::check_store_at_root(&store).map_err(|_| UNAVAILABLE)?;
        let canonical = area.join("ownership");
        let Some(length) = self.io.length(&canonical).map_err(|_| UNAVAILABLE)? else {
            return Ok(None);
        };
        let writer = read_writer(&mut self.io, &area.join("writer")).map_err(|_| UNAVAILABLE)?;
        if writer.writer != self.writer {
            return Err(UNAVAILABLE);
        }
        let mut carrier = read_carrier(
            &mut self.io,
            &canonical,
            length,
            &self.config,
            &writer,
            |doc, prefix| check_signatures(doc, prefix, self.keys).is_ok(),
        )
        .map_err(|_| UNAVAILABLE)?;
        let Some(reports) = carrier
            .refusal_reports
            .as_deref()
            .filter(|entries| !entries.is_empty())
        else {
            return Ok(None);
        };
        let (journal, unmerged) =
            refusal_report_journal(&mut self.io, &area, &writer, self.config.cap)
                .map_err(|_| UNAVAILABLE)?;
        let (eligible, pending) = select(reports, &journal);
        if eligible.is_empty() {
            return Ok(pending);
        }

        let charged = carrier_charge(&mut self.io, &root, &area, &self.config, Some(&unmerged))
            .map_err(|_| UNAVAILABLE)?;
        if check_carrier_charge(charged, &self.config).is_err() {
            warn_carrier_refused(
                &self.config,
                crate::local_report::RefusalFigures {
                    names: None,
                    minimum: carrier_minimum(charged),
                    cap: self.config.cap,
                },
                crate::local_report::CapRetry::Recover,
            );
            return Err(UNAVAILABLE);
        }
        let revision = carrier
            .revision
            .checked_add(1)
            .ok_or(ACKNOWLEDGEMENT_FAILED)?;
        let lease = RefusalReportDeliveryLock {
            _guard: Arc::new(
                store
                    .lock_refusal_delivery()
                    .map_err(|_| "report delivery busy")?,
            ),
        };
        let (confirmed, failure) = sink(&eligible, lease.clone());
        let prefix = eligible.get(..confirmed).ok_or(ACKNOWLEDGEMENT_FAILED)?;
        if !prefix.is_empty() {
            let bytes = acknowledge(&mut carrier, prefix, revision)?;
            replace_carrier(&mut self.io, &area, &self.faults, &bytes, revision)
                .map_err(|_| ACKNOWLEDGEMENT_FAILED)?;
        }
        // Keep the lock in this caller until the acknowledgement is settled.
        drop(lease);
        Ok(failure
            .or_else(|| (confirmed < eligible.len()).then_some("stderr write failed"))
            .or(pending))
    }
}

fn select(
    reports: &[RefusalReport],
    journal: &LandedJournal,
) -> (Vec<RefusalReport>, Option<&'static str>) {
    let mut eligible = Vec::new();
    let mut pending = None;
    for report in reports {
        let mut matching = journal
            .boundaries
            .values()
            .filter(|(id, _)| *id == report.publication_id);
        if let Some((_, root)) = matching.next() {
            let open = journal
                .open
                .iter()
                .any(|boundary| boundary.publication == report.publication_id);
            if !open || root.digest() != &report.initial_root || matching.next().is_some() {
                pending = Some(UNAVAILABLE);
            } else if pending.is_none() {
                pending = Some(STILL_OPEN);
            }
        } else {
            eligible.push(*report);
        }
    }
    (eligible, pending)
}

fn acknowledge(
    carrier: &mut Carrier,
    confirmed: &[RefusalReport],
    revision: u64,
) -> Result<Vec<u8>, &'static str> {
    carrier.revision = revision;
    carrier
        .refusal_reports
        .as_mut()
        .ok_or(ACKNOWLEDGEMENT_FAILED)?
        .retain(|entry| !confirmed.contains(entry));
    codec::encode(carrier).map_err(|_| ACKNOWLEDGEMENT_FAILED)
}
