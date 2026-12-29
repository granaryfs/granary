// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Safe warning reasons for a numbered head observation.

use super::head_above_pin;
use crate::{CoordinationError, OverlayError, PublishError, RecoveryError};

/// The safe reason for an attempted takeover's Local warning.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ViewAttemptWarning {
    LoadFailed(&'static str),
    Metadata,
    Workspace,
    Unservable,
    Time,
    Floor,
    Range,
    Other,
}

impl ViewAttemptWarning {
    /// Selects wording for a refusal without carrying any store-supplied text.
    pub(crate) fn head_refused(seq: u64, cause: &CoordinationError) -> Self {
        use CoordinationError::Refused;
        match cause {
            Refused("SyncBase") => Self::Metadata,
            Refused("SyncWorkspaceExhausted") => Self::Workspace,
            Refused("ViewUnservable") => Self::Unservable,
            Refused("ViewTimeUnrepresentable") => Self::Time,
            Refused("ViewHeadRefused") if !head_above_pin(0, seq) => Self::Range,
            Refused("ViewHeadRefused") => Self::Floor,
            _ => Self::Other,
        }
    }

    /// Selects safe wording for a failed load, leaving journal path warnings to the journal.
    pub(crate) fn load_failed(error: &CoordinationError) -> Option<Self> {
        use CoordinationError::Refused;
        Some(Self::LoadFailed(match error {
            CoordinationError::Overlay(OverlayError::PathLimit(_)) => return None,
            Refused("ViewRootUnpublished") => "its version record was missing",
            Refused("ViewRootUnavailable" | "SyncCommitReadback") => {
                "its version record could not be read"
            }
            Refused("SyncCommitSignature") => "its version record did not verify",
            CoordinationError::Overlay(OverlayError::ContentUnavailable)
            | CoordinationError::Recovery(RecoveryError::Preparation(PublishError::Remote(_))) => {
                "its metadata could not be read"
            }
            Refused("SyncDeadline") => "the load reached its 30-second deadline",
            _ => "the mount could not finish loading its view",
        }))
    }
}
