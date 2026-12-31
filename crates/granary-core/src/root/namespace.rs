// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Storage namespace identity records for record grammar 03.
//!
//! The body carries birth, label, instance, namespace, use, root locator and
//! optional source instance, in that order. The signed trailer names a single
//! provisioner. Signature and actual route checks belong to the store opener.

use crate::encoding::record::{
    RecordDecodeError, RecordKind, RecordOperation, SignedRecord, encode_provisioner_signed_prefix,
    open_record_for_operation, open_signed_record,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION, take_optional, write_optional};
use crate::enrollment::PrincipalId;
use crate::hash::{DIGEST_LEN, GrainId};
use crate::sheaf::take_id;

use super::{RootLocator, VolumeName, invalid, list_field_error};

/// Maximum bytes in a complete signed namespace identity.
///
/// Grammar 03 budgets 19 bytes for the envelope, 239 for the largest body,
/// 8 for the signer count, 51 for the provisioner descriptor, and 64 for its
/// Ed25519 signature.
pub const NAMESPACE_IDENTITY_MAX_BYTES: usize = 381;

/// The configured use of a storage namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NamespaceUse {
    /// Active owner.
    Active = 1,
    /// Backup copy.
    Backup = 2,
    /// Regional copy.
    Regional = 3,
    /// Disposable scratch space.
    Scratch = 4,
}

impl NamespaceUse {
    /// Takes a defined namespace use tag.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            1 => Ok(Self::Active),
            2 => Ok(Self::Backup),
            3 => Ok(Self::Regional),
            4 => Ok(Self::Scratch),
            _ => Err(invalid("namespace use")),
        }
    }
}

/// The identity and provisioner claims carried by a storage namespace record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceIdentity {
    /// Hash of the complete birth record.
    pub birth: GrainId,
    /// Volume label.
    pub label: VolumeName,
    /// Configured instance identity.
    pub instance: [u8; 16],
    /// Configured namespace identity.
    pub namespace: [u8; 16],
    /// Configured use of the namespace.
    pub namespace_use: NamespaceUse,
    /// Locator for the namespace.
    pub locator: RootLocator,
    /// Upstream instance of a backup or regional copy.
    ///
    /// The codec allows equal source and instance IDs, leaving restore freshness to the caller.
    pub source_instance: Option<[u8; 16]>,
    /// Provisioner principal named in the descriptor.
    pub provisioner: PrincipalId,
    /// Provisioner key ID named in the descriptor.
    pub provisioner_key_id: [u8; DIGEST_LEN],
}

impl NamespaceIdentity {
    /// Encodes the exact prefix through the provisioner descriptor for the caller to sign.
    ///
    /// Append the signature over those bytes to form the complete record.
    ///
    /// # Errors
    /// Refuses invalid instance or namespace IDs, an invalid source instance,
    /// and oversized records or allocation failure.
    pub fn encode_signed_prefix(&self) -> Result<Vec<u8>, RecordDecodeError> {
        self.validate()?;
        encode_provisioner_signed_prefix(
            self.provisioner,
            &self.provisioner_key_id,
            NAMESPACE_IDENTITY_MAX_BYTES,
            |bytes| {
                bytes.extend_from_slice(&self.birth.to_bytes());
                self.label.write(bytes);
                bytes.extend_from_slice(&self.instance);
                bytes.extend_from_slice(&self.namespace);
                bytes.push(self.namespace_use as u8);
                self.locator.write(bytes);
                write_optional(bytes, self.source_instance, |bytes, id| {
                    bytes.extend_from_slice(&id);
                });
            },
        )
    }

    /// Decodes a complete namespace identity and returns its unverified signature evidence.
    ///
    /// # Errors
    /// Refuses malformed or oversized records and unsupported required
    /// features for `operation`.
    pub fn decode(
        bytes: &[u8],
        operation: RecordOperation,
    ) -> Result<(Self, SignedRecord<'_>), RecordDecodeError> {
        let envelope = open_record_for_operation(
            bytes,
            RecordKind::NamespaceIdentity,
            TEST_VERSION,
            operation,
            NAMESPACE_IDENTITY_MAX_BYTES,
        )?;
        let signed = open_signed_record(envelope)?;
        let provisioner = signed
            .descriptors()
            .first()
            .ok_or(RecordDecodeError::SignerCount)?;
        let mut cursor = Cursor::new(envelope.body());
        let identity = Self {
            birth: take_id(&mut cursor, "namespace birth")?,
            label: VolumeName::take(&mut cursor, "namespace label")?,
            instance: cursor.array()?,
            namespace: cursor.array()?,
            namespace_use: NamespaceUse::take(&mut cursor)?,
            locator: RootLocator::take(&mut cursor)
                .map_err(|error| list_field_error(error, "namespace root locator"))?,
            source_instance: take_optional(
                &mut cursor,
                "namespace source instance presence",
                Cursor::array,
            )?,
            provisioner: provisioner.principal,
            provisioner_key_id: *provisioner.key_id,
        };
        cursor.finish()?;
        identity.validate()?;
        Ok((identity, signed))
    }

    /// Checks that the unverified record matches the caller's independent expectation.
    ///
    /// # Errors
    /// Refuses any mismatch and reports the first differing field.
    pub fn check_unverified(&self, expected: &Self) -> Result<(), RecordDecodeError> {
        for (matches, field) in [
            (self.birth == expected.birth, "namespace birth mismatch"),
            (self.label == expected.label, "namespace label mismatch"),
            (
                self.instance == expected.instance,
                "namespace instance mismatch",
            ),
            (
                self.namespace == expected.namespace,
                "namespace id mismatch",
            ),
            (
                self.namespace_use == expected.namespace_use,
                "namespace use mismatch",
            ),
            (
                self.locator == expected.locator,
                "namespace root locator mismatch",
            ),
            (
                self.source_instance == expected.source_instance,
                "namespace source instance mismatch",
            ),
            (
                self.provisioner == expected.provisioner,
                "namespace provisioner principal mismatch",
            ),
            (
                self.provisioner_key_id == expected.provisioner_key_id,
                "namespace provisioner key id mismatch",
            ),
        ] {
            if !matches {
                return Err(invalid(field).into());
            }
        }
        Ok(())
    }

    /// Checks the opaque IDs and the role's source-instance requirement.
    fn validate(&self) -> Result<(), DecodeError> {
        if self.instance == [0; 16] {
            return Err(invalid("namespace instance"));
        }
        if self.namespace == [0; 16] {
            return Err(invalid("namespace id"));
        }
        let needs_source = matches!(
            self.namespace_use,
            NamespaceUse::Backup | NamespaceUse::Regional
        );
        if self.source_instance.is_some() != needs_source {
            return Err(invalid("namespace source instance presence"));
        }
        if self.source_instance == Some([0; 16]) {
            return Err(invalid("namespace source instance"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
