// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bounded structural encoding of the kind-10 volume birth.

use std::num::NonZeroU64;

use crate::encoding::control_cover::SLOT_BYTES_LIMIT;
use crate::encoding::control_slot::SLOT_MAX_BYTES;
use crate::encoding::record::{
    AuthoritySet, BIRTH_MAX_BYTES, ED25519, Extensions, HEADER_LEN, Line, RecordDecodeError,
    RecordKind, RecordOperation, SignedRecord, encode_record, hash_record,
    open_record_for_operation, open_signed_record, take_bounded_bytes, take_required_feature_ids,
    write_bytes,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION, take_optional, write_optional};
use crate::hash::{GrainId, HashAlgorithm};
use crate::lists::file::MAX_ROWS as FILE_MAX_ROWS;
use crate::lists::folder::{EMPTY_FOLDER_TAG, FolderProfile};
use crate::lists::{
    FILE_DIVISOR, FILE_LOOK_BACK, ListDecodeError, MAX_HEIGHT, RecordScope, SCOPED_ROW_MAX_BYTES,
    ScopedList, ScopedRowKind,
};
use crate::manifest::{GRAIN_UNPACKED_MAX, node::check_strictly_sorted};
use crate::sheaf::take_id;
use crate::thresh::CHUNKER_SPEC;

use super::grant::take_index;
use super::{ControlRoute, ReceiptSetup, VOLUME_NAME_MAX, VolumeName, invalid};

/// The structural declarations in a volume birth. A decoded birth carries no authority.
#[derive(Debug)]
pub struct Birth<'a> {
    /// Volume label.
    pub label: VolumeName,
    /// Nonce of the genesis grants and settings.
    pub nonce: [u8; 16],
    /// Declared instance identity.
    pub instance: [u8; 16],
    /// Initial line, at generation zero.
    pub line: Line,
    /// Declared control incarnation.
    pub incarnation: [u8; 16],
    /// Declared control layout.
    pub route: ControlRoute,
    /// Reference to the initial volume rules.
    pub rules: GrainId,
    /// Declared offline authority.
    pub offline: AuthoritySet,
    /// Declared recovery authority.
    pub recovery: RecoveryChoice,
    /// Positive package threshold for co-approval.
    pub approval_threshold: NonZeroU64,
    /// Initial co-approver choice.
    pub co_approver: CoApproverChoice,
    /// Nonce-scoped initial grants.
    pub grants: ScopedList,
    /// Ranges of file numbers set aside for this volume, both ends included.
    /// At least one. All numbers are positive, and a gap separates two ranges.
    pub number_ranges: Vec<(u64, u64)>,
    /// Declared receipt setup.
    pub receipt_setup: ReceiptSetup,
    /// Initial receipt round identity.
    pub receipt_round: [u8; 16],
    /// Declared backup copy identities, nonzero and in strictly increasing order.
    pub copy_ids: &'a [[u8; 16]],
    /// Nonce-scoped initial settings.
    pub settings: ScopedList,
    /// Pinned format profile. This selects the corresponding folder profile.
    pub profiles: BirthProfiles,
    /// Unknown optional extension frames preserved for the requested operation.
    pub extensions: Extensions<'a>,
}

/// The recovery authority declared by a birth.
#[derive(Debug)]
pub enum RecoveryChoice {
    /// The offline authority at birth is also the recovery authority.
    Shared,
    /// The birth declares another set for recovery. A copy of the offline set is refused.
    Separate(AuthoritySet),
}

/// The co-approval declaration of a birth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoApproverChoice {
    /// The birth declares permanent refusal of broad orders.
    RefuseBroadOrders,
    /// A positive index in the initial grants.
    Grant(NonZeroU64),
}

/// The two supported test birth profile tuples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BirthProfiles {
    /// The retained compatibility tuple.
    Compatibility,
    /// The working tuple.
    Working,
}

impl BirthProfiles {
    const LEN: usize = 174;

    /// Selects the folder cut parameters committed by the tuple.
    #[must_use]
    pub const fn folder(self) -> FolderProfile {
        match self {
            Self::Compatibility => FolderProfile::COMPATIBILITY,
            Self::Working => FolderProfile::WORKING,
        }
    }

    /// Takes a complete tuple, comparing all its bytes with the supported profiles.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        let wire = cursor.take(Self::LEN)?;
        [Self::Compatibility, Self::Working]
            .into_iter()
            .find(|profile| wire == profile.to_bytes())
            .ok_or_else(|| invalid("birth profiles"))
    }

    /// Serializes all profile parameters in wire order.
    fn to_bytes(self) -> [u8; Self::LEN] {
        // Chunker tag 1 names this algorithm and version. A cutter upgrade must account for it.
        const _: () = assert!(
            matches!(CHUNKER_SPEC.algorithm.as_bytes(), b"fastcdc-v2020")
                && matches!(CHUNKER_SPEC.crate_version.as_bytes(), b"4.0.1")
        );
        let folder = self.folder();
        let mut bytes = [0; Self::LEN];
        let (algorithms, rest) = bytes.split_at_mut(3);
        algorithms.copy_from_slice(&[HashAlgorithm::Blake3 as u8, ED25519, 1]);
        let (list_fields, rest) = rest.split_at_mut(9 * size_of::<u64>());
        let (selectors, grain_and_caps) = rest.split_at_mut(3);
        selectors.copy_from_slice(&[MAX_HEIGHT, MAX_HEIGHT, 1]);
        let list = [
            folder.mean_rows(),
            folder.row_limit() as u64,
            folder.divisor(),
            folder.look_back(),
            folder.byte_limit() as u64,
            1_024,
            FILE_MAX_ROWS as u64,
            FILE_DIVISOR,
            u64::from(FILE_LOOK_BACK),
        ];
        let chunk_and_caps = [
            4,
            0,
            1,
            CHUNKER_SPEC.min as u64,
            CHUNKER_SPEC.avg as u64,
            CHUNKER_SPEC.max as u64,
            u64::from(CHUNKER_SPEC.normalization),
            65_536, // Entry cap.
            SLOT_MAX_BYTES as u64,
            SLOT_BYTES_LIMIT as u64,
            SCOPED_ROW_MAX_BYTES as u64,
            u64::from(GRAIN_UNPACKED_MAX),
        ];
        for (field, value) in list_fields.chunks_exact_mut(8).zip(list) {
            field.copy_from_slice(&value.to_be_bytes());
        }
        for (field, value) in grain_and_caps.chunks_exact_mut(8).zip(chunk_and_caps) {
            field.copy_from_slice(&value.to_be_bytes());
        }
        bytes
    }
}

impl<'a> Birth<'a> {
    /// Decodes a complete birth, returning its declarations, exact signer evidence and hash.
    ///
    /// # Errors
    /// Refuses malformed or oversized births and unsupported requirements for `operation`.
    pub fn decode(
        bytes: &'a [u8],
        operation: RecordOperation,
    ) -> Result<(Self, SignedRecord<'a>, GrainId), RecordDecodeError> {
        let envelope = open_record_for_operation(
            bytes,
            RecordKind::Birth,
            TEST_VERSION,
            operation,
            BIRTH_MAX_BYTES,
        )?;
        let signed = open_signed_record(envelope)?;
        let birth = Self::take_body(envelope.body(), operation)?;
        Ok((birth, signed, hash_record(bytes, BIRTH_MAX_BYTES)?))
    }

    /// Encodes the header and body of this birth.
    ///
    /// The caller adds the signed trailer and checks the whole-record cap
    /// again with the trailer included.
    ///
    /// # Errors
    /// Refuses an oversized prefix, fields the body reader refuses for
    /// `operation`, inconsistent list scopes or extensions, and reservation failure.
    pub fn encode(&self, operation: RecordOperation) -> Result<Vec<u8>, RecordDecodeError> {
        let bytes = encode_record(RecordKind::Birth, BIRTH_MAX_BYTES, |out| {
            self.write_body(out)
        })?;
        let (_, body) = bytes.split_at(HEADER_LEN);
        let decoded = Birth::take_body(body, operation)?;
        if decoded.grants != self.grants || decoded.settings != self.settings {
            return Err(invalid("scoped list format").into());
        }
        if decoded.extensions != self.extensions {
            return Err(invalid("birth extensions").into());
        }
        Ok(bytes)
    }

    /// Takes the complete body, sharing field validation between encode and decode.
    fn take_body(bytes: &'a [u8], operation: RecordOperation) -> Result<Self, RecordDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let label = VolumeName::from_bytes(take_bounded_bytes(
            &mut cursor,
            VOLUME_NAME_MAX,
            "birth label",
        )?)
        .map_err(|_| invalid("birth label"))?;
        let nonce = take_nonzero_id(&mut cursor, "birth nonce")?;
        let instance = take_nonzero_id(&mut cursor, "birth instance")?;
        let line = Line::take(&mut cursor)?;
        if line.generation() != 0 {
            return Err(invalid("birth line generation").into());
        }
        let incarnation = take_nonzero_id(&mut cursor, "birth control incarnation")?;
        let route = ControlRoute::take(&mut cursor).map_err(list_field_error)?;
        let rules = take_id(&mut cursor, "birth rules id")?;
        if cursor.u8()? != EMPTY_FOLDER_TAG {
            return Err(invalid("birth empty folder").into());
        }
        if cursor.u8()? != 0 {
            return Err(invalid("birth initial policy").into());
        }
        let offline = AuthoritySet::take(&mut cursor)?;
        let recovery =
            match take_optional(&mut cursor, "birth recovery choice", AuthoritySet::take)? {
                None => RecoveryChoice::Shared,
                // The offline authority itself has one encoding: the shared choice.
                Some(set) if set == offline => {
                    return Err(invalid("birth recovery authority").into());
                }
                Some(set) => RecoveryChoice::Separate(set),
            };
        let approval_threshold =
            NonZeroU64::new(cursor.u64()?).ok_or_else(|| invalid("birth approval threshold"))?;
        let co_approver = match take_optional(&mut cursor, "birth co-approver choice", take_index)?
        {
            None => CoApproverChoice::RefuseBroadOrders,
            Some(index) => CoApproverChoice::Grant(index),
        };
        let scope = RecordScope::BirthNonce(nonce);
        let grants = ScopedList::take(&mut cursor, scope, ScopedRowKind::Grant)?;
        let number_ranges = take_number_ranges(&mut cursor)?;
        let receipt_setup = ReceiptSetup::take(&mut cursor).map_err(list_field_error)?;
        let receipt_round = take_nonzero_id(&mut cursor, "birth receipt round")?;
        let copy_ids = take_copy_ids(&mut cursor)?;
        let settings = ScopedList::take(&mut cursor, scope, ScopedRowKind::Setting)?;
        let profiles = BirthProfiles::take(&mut cursor)?;
        take_required_feature_ids(&mut cursor, operation)?;
        if cursor.u64()? != 1 {
            return Err(invalid("birth writer level").into());
        }
        let extensions = Extensions::take(&mut cursor, TEST_VERSION, operation)?;
        cursor.finish()?;
        Ok(Self {
            label,
            nonce,
            instance,
            line,
            incarnation,
            route,
            rules,
            offline,
            recovery,
            approval_threshold,
            co_approver,
            grants,
            number_ranges,
            receipt_setup,
            receipt_round,
            copy_ids,
            settings,
            profiles,
            extensions,
        })
    }

    /// Bounds the variable-size fields, then writes the body in wire order.
    fn write_body(&self, bytes: &mut Vec<u8>) -> Result<(), RecordDecodeError> {
        let recovery_len = match &self.recovery {
            RecoveryChoice::Shared => 0,
            RecoveryChoice::Separate(set) => set.encoded_len(),
        };
        // Bound the variable-size fields before writing. Framing checks the exact
        // size after the remaining, bounded fields have been added.
        let variable_len = self
            .offline
            .encoded_len()
            .saturating_add(recovery_len)
            .saturating_add(
                self.number_ranges
                    .len()
                    .saturating_mul(2 * size_of::<u64>()),
            )
            .saturating_add(size_of_val(self.copy_ids))
            .saturating_add(self.extensions.raw.len());
        if variable_len > BIRTH_MAX_BYTES {
            return Err(RecordDecodeError::TooLarge);
        }
        write_bytes(self.label.as_str().as_bytes(), &mut |field| {
            bytes.extend_from_slice(field);
        });
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.instance);
        bytes.extend_from_slice(&self.line.to_bytes());
        bytes.extend_from_slice(&self.incarnation);
        bytes.extend_from_slice(&self.route.encode());
        bytes.extend_from_slice(&self.rules.to_bytes());
        bytes.extend_from_slice(&[EMPTY_FOLDER_TAG, 0]); // Empty folder and initial policy.
        self.offline.write(bytes);
        let recovery = match &self.recovery {
            RecoveryChoice::Shared => None,
            RecoveryChoice::Separate(set) => Some(set),
        };
        write_optional(bytes, recovery, |bytes, set| set.write(bytes));
        bytes.extend_from_slice(&self.approval_threshold.get().to_be_bytes());
        let co_approver = match self.co_approver {
            CoApproverChoice::RefuseBroadOrders => None,
            CoApproverChoice::Grant(index) => Some(index),
        };
        write_optional(bytes, co_approver, |bytes, index| {
            bytes.extend_from_slice(&index.get().to_be_bytes());
        });
        self.grants.write(bytes);
        bytes.extend_from_slice(&(self.number_ranges.len() as u64).to_be_bytes());
        for (first, last) in &self.number_ranges {
            bytes.extend_from_slice(&first.to_be_bytes());
            bytes.extend_from_slice(&last.to_be_bytes());
        }
        bytes.extend_from_slice(&self.receipt_setup.encode());
        bytes.extend_from_slice(&self.receipt_round);
        bytes.extend_from_slice(&(self.copy_ids.len() as u64).to_be_bytes());
        bytes.extend_from_slice(self.copy_ids.as_flattened());
        self.settings.write(bytes);
        bytes.extend_from_slice(&self.profiles.to_bytes());
        // No required feature is supported for any operation.
        bytes.extend_from_slice(&0_u64.to_be_bytes());
        bytes.extend_from_slice(&1_u64.to_be_bytes());
        bytes.extend_from_slice(self.extensions.raw);
        Ok(())
    }
}

/// Takes a bounded sequence and checks its ranges and gaps.
fn take_number_ranges(cursor: &mut Cursor<'_>) -> Result<Vec<(u64, u64)>, RecordDecodeError> {
    let count = cursor.u64()?;
    if count == 0 || count > (cursor.remaining() / 16) as u64 {
        return Err(invalid("birth number range count").into());
    }
    let count = usize::try_from(count).map_err(|_| RecordDecodeError::LengthOverflow)?;
    let mut ranges = Vec::new();
    ranges
        .try_reserve_exact(count)
        .map_err(|_| RecordDecodeError::AllocationFailed)?;
    for _ in 0..count {
        let first = cursor.u64()?;
        let last = cursor.u64()?;
        if first == 0 || last < first {
            return Err(invalid("birth number range").into());
        }
        if ranges
            .last()
            .is_some_and(|&(_, end): &(u64, u64)| first <= end.saturating_add(1))
        {
            return Err(invalid("birth number range order").into());
        }
        ranges.push((first, last));
    }
    Ok(ranges)
}

/// Takes the finite ordered set of copy identities.
fn take_copy_ids<'a>(cursor: &mut Cursor<'a>) -> Result<&'a [[u8; 16]], DecodeError> {
    let count = cursor.u64()?;
    if count > (cursor.remaining() / 16) as u64 {
        return Err(invalid("birth copy id count"));
    }
    let count = usize::try_from(count).map_err(|_| DecodeError::Truncated)?;
    let bytes = cursor.take(count.saturating_mul(16))?;
    let (ids, _) = bytes.as_chunks::<16>();
    if ids.contains(&[0; 16]) {
        return Err(invalid("birth copy id"));
    }
    if !check_strictly_sorted(ids, |id| id) {
        return Err(invalid("birth copy id order"));
    }
    Ok(ids)
}

/// Takes an ID whose all-zero encoding is reserved.
fn take_nonzero_id(cursor: &mut Cursor<'_>, what: &'static str) -> Result<[u8; 16], DecodeError> {
    let id = cursor.array()?;
    if id == [0; 16] {
        return Err(invalid(what));
    }
    Ok(id)
}

/// Preserves the decode error from an embedded route or receipt setup.
/// Neither field holds a complete record or list block, so other errors do not occur.
fn list_field_error(error: ListDecodeError) -> RecordDecodeError {
    match error {
        ListDecodeError::Decode(error) => error.into(),
        _ => invalid("birth list field").into(),
    }
}

#[cfg(test)]
mod tests;
