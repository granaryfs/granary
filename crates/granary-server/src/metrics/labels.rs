// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The closed domains of server metric labels.

use super::OperationKind;
use crate::authority::{Answer, content::ValidationError};

// Define the array index, iteration order and label from one list.
macro_rules! labels {
    ($(#[$doc:meta])* $vis:vis enum $name:ident {
        $($(#[$variant_doc:meta])* $variant:ident => $label:expr),+ $(,)?
    }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $($(#[$variant_doc])* $variant),+
        }

        impl $name {
            pub(super) const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Returns the catalogue label.
            pub(super) const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $label),+
                }
            }
        }
    };
}

labels! {
    pub(super) enum RequestResult {
        Ok => "ok",
        Redirect => "redirect",
        Refused => "refused",
        Failed => "failed",
        Cancelled => "cancelled",
    }
}

labels! {
    /// Logical calls at the configured storage boundary.
    pub enum StorageOperation {
        /// Store a bin.
        PutBin => OperationKind::PutBin.name(),
        /// Read a complete bin.
        GetBin => "get_bin",
        /// Read an exact bin range.
        GetBinRange => OperationKind::GetBinRange.name(),
        /// Store metadata.
        PutMeta => OperationKind::PutMeta.name(),
        /// Read metadata.
        GetMeta => OperationKind::GetMeta.name(),
        /// Store a root.
        PutRoot => OperationKind::PutRoot.name(),
        /// Read a root.
        GetRoot => OperationKind::GetRoot.name(),
        /// Scan for the highest root sequence.
        MaxSeq => OperationKind::MaxSeq.name(),
        /// Read a hint.
        ReadHint => OperationKind::ReadHint.name(),
        /// Write a hint.
        WriteHint => OperationKind::WriteHint.name(),
    }
}

labels! {
    /// Terminal result of one logical storage call.
    pub enum StorageResult {
        /// The operation completed successfully.
        Ok => "ok",
        /// The operation reported typed absence.
        Missing => "missing",
        /// A create or precondition conflicted with existing state.
        Conflict => "conflict",
        /// The storage contract could not be fulfilled.
        Error => "error",
        /// The call's future was dropped before an outcome was observed.
        Cancelled => "cancelled",
    }
}

labels! {
    /// The resource limit that selected the final adapter refusal.
    pub(crate) enum Limit {
        /// Maximum extent size.
        ExtentBytes => "extent_bytes",
        /// Maximum request body size.
        BodyBytes => "body_bytes",
        /// Shared write body bytes.
        WriteBodyBudget => "write_body_budget",
        /// Time allowed between upload steps.
        UploadProgress => "upload_progress",
        /// Shared read response bytes.
        ReadResponseBudget => "read_response_budget",
        /// Wait for a read permit.
        ReadPermit => "read_permit",
        /// Wait for a verification permit.
        VerifyPermit => "verify_permit",
        /// Store dispatch deadline.
        StoreDispatchTime => "store_dispatch_time",
        /// Per-principal submission rate.
        PrincipalSubmissionRate => "principal_submission_rate",
        /// Per-principal byte rate.
        PrincipalByteRate => "principal_byte_rate",
        /// Per-principal concurrent writes.
        PrincipalInFlight => "principal_in_flight",
        /// Wait for an intent lookup permit.
        IntentLookupPermit => "intent_lookup_permit",
        /// Wait for an intent readback place.
        IntentReadbackPlace => "intent_readback_place",
        /// Intent reply deadline.
        IntentReplyTime => "intent_reply_time",
        /// Per-volume or per-principal intent quota.
        IntentQuota => "intent_quota",
        /// Publication validation work allowance.
        PublishWork => "publish_work",
        /// Publication length allowance.
        PublishLength => "publish_length",
        /// Publication reply deadline.
        PublishReplyTime => "publish_reply_time",
    }
}

impl Limit {
    pub(super) const COMMON_COUNT: usize = Self::PrincipalSubmissionRate as usize;
}

labels! {
    /// A confirmed timeout ending a data connection.
    pub(crate) enum ConnectionLimit {
        /// Time to finish the TLS handshake.
        TlsHandshake => "tls_handshake",
        /// Time to read an HTTP/1 head or HTTP/2 preface.
        HeaderOrPreface => "header_or_preface",
        /// Maximum connection lifetime.
        Lifetime => "lifetime",
    }
}

labels! {
    pub(super) enum Scrape {
        Ok => "ok",
        Refused => "refused",
        Limited => "limited",
        Failed => "failed",
    }
}

labels! {
    pub(super) enum SubmissionResult {
        Landed => "landed",
        Refused => "refused",
        Pending => "pending",
        Unconfigured => "unconfigured",
        Indeterminate => "indeterminate",
    }
}

impl SubmissionResult {
    /// Classifies a submission exchange from the authority answer, before wire encoding.
    pub(super) const fn classify(answer: Option<&Answer>) -> Self {
        match answer {
            Some(Answer::Landed { .. }) => Self::Landed,
            Some(Answer::Accepted { .. } | Answer::Open { .. }) => Self::Pending,
            Some(Answer::UnconfiguredVolume) => Self::Unconfigured,
            Some(
                Answer::Lost { .. }
                | Answer::StaleBase { .. }
                | Answer::OperationBound(_)
                | Answer::EpochMismatch { .. }
                | Answer::InvalidCandidate(_)
                | Answer::NoLog
                | Answer::VolumeDamaged
                | Answer::Validation(
                    ValidationError::MissingReference
                    | ValidationError::InvalidReference
                    | ValidationError::WorkLimit
                    | ValidationError::LengthLimit,
                ),
            ) => Self::Refused,
            None
            | Some(
                Answer::NotDecided { .. }
                | Answer::Validation(ValidationError::Unavailable)
                | Answer::Fenced
                | Answer::Stopped,
            ) => Self::Indeterminate,
        }
    }
}

labels! {
    pub(super) enum DecisionResult {
        Landed => "landed",
        Refused => "refused",
    }
}
