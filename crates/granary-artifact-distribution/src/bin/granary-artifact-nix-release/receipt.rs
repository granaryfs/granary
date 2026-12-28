// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Read back the receipt of a run that an earlier call finished.

use granary_bench::nix_closure::preflight::PublicationReceipt;
use granary_core::hash::GrainId;
use granary_core::rootstore::is_reserved_seq;
use serde::{Deserialize, Deserializer};

use super::run_folder::{RECEIPT_FILE, RunFolder, RunState, Step, read_grain, read_id};

/// Every field that `report_json` writes.
#[expect(dead_code, reason = "a receipt without one of these is refused")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishedReport {
    #[serde(deserialize_with = "read_grain")]
    descriptor_id: GrainId,
    object_count: u64,
    total_nar_bytes: u64,
    volume: String,
    #[serde(deserialize_with = "read_sequence")]
    seq: u64,
    #[serde(deserialize_with = "read_grain")]
    root: GrainId,
    #[serde(deserialize_with = "read_grain")]
    manifest_root: GrainId,
    #[serde(deserialize_with = "read_id")]
    publication_id: Option<[u8; 16]>,
    publisher: String,
    verification: Verification,
    leaked_roots: Vec<String>,
    receipt_fields: Fields,
}

#[expect(dead_code, reason = "a receipt without one of these is refused")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    root_identity: String,
    served_tree: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    volume: String,
    sequence: u64,
    publisher: String,
    #[serde(deserialize_with = "read_grain")]
    root: GrainId,
    #[serde(deserialize_with = "read_grain")]
    evidence: GrainId,
}

/// Reads a sequence in the range that a report of `gran` can have.
fn read_sequence<'de, D: Deserializer<'de>>(from: D) -> Result<u64, D::Error> {
    let sequence = u64::deserialize(from)?;
    if is_reserved_seq(sequence) {
        Err(serde::de::Error::custom("an invalid sequence"))
    } else {
        Ok(sequence)
    }
}

impl FinishedReport {
    /// Whether both halves name the same release, and it is the one of `state`.
    fn is_of(&self, state: &RunState) -> bool {
        let fields = &self.receipt_fields;
        state.step == Step::Publishing
            && self.descriptor_id == state.descriptor_id
            && self.volume == state.run.volume
            && self.publisher == state.run.signing_key
            && self.publication_id == state.publication_id
            && self.publication_id.is_some() == state.run.credential_context.is_some()
            && self.leaked_roots.is_empty()
            && fields.volume == self.volume
            && fields.sequence == self.seq
            && fields.publisher == self.publisher
            && fields.root == self.root
            && fields.evidence == self.descriptor_id
    }
}

/// The receipt of the run of `state`, if an earlier call finished it.
///
/// # Errors
/// There is a receipt, but it is not a complete receipt of this run.
pub(super) fn finished(
    folder: &RunFolder,
    state: &RunState,
) -> Result<Option<PublicationReceipt>, String> {
    let refused = |reason: String| format!("{reason}. Nothing was changed");
    let Some(bytes) = folder.receipt().map_err(refused)? else {
        return Ok(None);
    };
    let path = folder.path().join(RECEIPT_FILE);
    let report: FinishedReport = serde_json::from_slice(&bytes)
        .map_err(|e| refused(format!("{} is not a complete receipt: {e}", path.display())))?;
    if !report.is_of(state) {
        return Err(refused(format!(
            "{} is not the receipt of the run in run.json",
            path.display()
        )));
    }
    Ok(Some(PublicationReceipt {
        descriptor: report.descriptor_id,
        volume: report.volume,
        seq: report.seq,
        root: report.root,
    }))
}
