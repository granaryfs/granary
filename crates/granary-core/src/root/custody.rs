// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Directory custody and authority inventories for record grammar 03.
//!
//! A checksum gives no authority. The caller obtains the expected identities
//! and full inventory from protected configuration and supplies bytes from the
//! same held directory. The namespace identity reference binds the complete
//! kind-12 record. Its signature and its fit to the admitted route are checked
//! separately by the namespace opener.
//!
//! Both records use flags 07 and a 32-byte checksum over the envelope and body.
//! Kind 13 carries birth, label, instance, namespace, use, directory, optional
//! kind-14 hash, and kind-12 hash in that order. Kind 14 carries inventory ID,
//! directory ID, and a mode-03/fb scoped list descriptor. An fb member carries
//! birth, label, namespace, instance, use, directory, kind-12 hash, and locator.
//! Members sort by birth hash, directory use, then directory ID.

use std::error::Error;

use crate::encoding::record::{
    CUSTODY_CHECKSUM_CONTEXT, CUSTODY_CHECKSUM_LEN, RecordDecodeError, RecordKind, RecordOperation,
    encode_record, hash_record, open_custody_record, open_record_for_operation,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION};
use crate::hash::GrainId;
use crate::lists::build::ListBuildError;
use crate::lists::read::ListReadError;
use crate::lists::{ListDecodeError, ListEncodeError, RecordScope, ScopedList, ScopedRowKind};
use crate::sheaf::{push_optional_id, take_id, take_optional_id};

use super::{RootLocator, VolumeName, invalid};

const MARKER_MAX_BYTES: usize = 271;
const INVENTORY_MAX_BYTES: usize = 125;
const MEMBER_MIN_BYTES: usize = 209;
const MEMBER_MAX_BYTES: usize = 271;

/// The directory's configured use, carried by custody markers and inventory members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DirectoryUse {
    /// Authority state.
    Authority = 1,
    /// Writable local Store.
    Store = 2,
    /// Local cache.
    Cache = 3,
    /// Receipt state.
    Receipt = 4,
    /// Export data.
    Export = 5,
    /// Backup data.
    Backup = 6,
    /// Diagnostics.
    Diagnostics = 7,
}

impl DirectoryUse {
    /// Takes one of the defined directory use tags.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            1 => Ok(Self::Authority),
            2 => Ok(Self::Store),
            3 => Ok(Self::Cache),
            4 => Ok(Self::Receipt),
            5 => Ok(Self::Export),
            6 => Ok(Self::Backup),
            7 => Ok(Self::Diagnostics),
            _ => Err(invalid("custody directory use")),
        }
    }
}

/// The exact directory, volume and namespace identities shared by custody records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyBinding {
    /// Hash of the complete birth record.
    pub birth: GrainId,
    /// Volume label.
    pub label: VolumeName,
    /// Configured instance identity.
    pub instance: [u8; 16],
    /// Configured namespace identity.
    pub namespace: [u8; 16],
    /// Purpose of the directory.
    pub directory_use: DirectoryUse,
    /// Directory identity.
    pub directory: [u8; 16],
    /// Hash of the complete signed namespace identity record.
    pub namespace_identity: GrainId,
}

impl CustodyBinding {
    /// Checks the nonzero identities in either wire form.
    fn validate(&self) -> Result<(), DecodeError> {
        for (id, field) in [
            (self.instance, "custody instance"),
            (self.namespace, "custody namespace"),
            (self.directory, "custody directory"),
        ] {
            if id == [0; 16] {
                return Err(invalid(field));
            }
        }
        Ok(())
    }

    /// Takes the binding, using the containing form's identity order and extra field.
    fn take<T>(
        cursor: &mut Cursor<'_>,
        instance_first: bool,
        take_inventory: impl FnOnce(&mut Cursor<'_>) -> Result<T, DecodeError>,
    ) -> Result<(Self, T), DecodeError> {
        let birth = take_id(cursor, "custody birth")?;
        let label = VolumeName::take(cursor, "custody label")?;
        let first = cursor.array()?;
        let second = cursor.array()?;
        let (instance, namespace) = if instance_first {
            (first, second)
        } else {
            (second, first)
        };
        let directory_use = DirectoryUse::take(cursor)?;
        let directory = cursor.array()?;
        let inventory = take_inventory(cursor)?;
        let namespace_identity = take_id(cursor, "custody namespace identity")?;
        Ok((
            Self {
                birth,
                label,
                instance,
                namespace,
                directory_use,
                directory,
                namespace_identity,
            },
            inventory,
        ))
    }

    /// Appends the binding with the containing form's identity order and optional extra field.
    fn write(
        &self,
        bytes: &mut Vec<u8>,
        instance_first: bool,
        write_inventory: impl FnOnce(&mut Vec<u8>),
    ) {
        bytes.extend_from_slice(&self.birth.to_bytes());
        self.label.write(bytes);
        let (first, second) = if instance_first {
            (self.instance, self.namespace)
        } else {
            (self.namespace, self.instance)
        };
        bytes.extend_from_slice(&first);
        bytes.extend_from_slice(&second);
        bytes.push(self.directory_use as u8);
        bytes.extend_from_slice(&self.directory);
        write_inventory(bytes);
        bytes.extend_from_slice(&self.namespace_identity.to_bytes());
    }
}

/// Kind-13 binding of one directory to a volume and namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyMarker {
    /// Identity and use of the directory.
    pub binding: CustodyBinding,
    /// Hash of the complete inventory record, present exactly for authority use.
    pub inventory: Option<GrainId>,
}

impl CustodyMarker {
    /// Checks the directory identities and inventory presence rule.
    fn validate(&self) -> Result<(), DecodeError> {
        self.binding.validate()?;
        if self.inventory.is_some() != (self.binding.directory_use == DirectoryUse::Authority) {
            return Err(invalid("custody inventory presence"));
        }
        Ok(())
    }

    /// Encodes the complete marker and checksum.
    ///
    /// # Errors
    /// Refuses invalid identities, incorrect inventory presence and allocation failure.
    pub fn encode(&self) -> Result<Vec<u8>, RecordDecodeError> {
        self.validate()?;
        encode_checked(RecordKind::CustodyMarker, MARKER_MAX_BYTES, |bytes| {
            self.binding.write(bytes, true, |bytes| {
                push_optional_id(bytes, self.inventory.as_ref());
            });
        })
    }

    /// Decodes an exact marker and verifies its checksum over the received bytes.
    ///
    /// # Errors
    /// Refuses invalid identities, incorrect inventory presence, malformed bytes and a bad checksum.
    pub(crate) fn decode(
        bytes: &[u8],
        operation: RecordOperation,
    ) -> Result<Self, RecordDecodeError> {
        let mut cursor = open_checked(
            bytes,
            RecordKind::CustodyMarker,
            operation,
            MARKER_MAX_BYTES,
        )?;
        let (binding, inventory) = CustodyBinding::take(&mut cursor, true, |cursor| {
            take_optional_id(cursor, "custody inventory option", "custody inventory")
        })?;
        cursor.finish()?;
        let marker = Self { binding, inventory };
        marker.validate()?;
        Ok(marker)
    }
}

/// Verifies the received marker against the complete independently configured marker.
///
/// # Errors
/// Refuses invalid expected markers, malformed received markers and any mismatch in the directory, binding or inventory reference.
pub fn verify_custody(
    bytes: &[u8],
    operation: RecordOperation,
    expected: &CustodyMarker,
) -> Result<(), RecordDecodeError> {
    expected.validate()?;
    if CustodyMarker::decode(bytes, operation)? != *expected {
        return Err(invalid("custody marker mismatch").into());
    }
    Ok(())
}

/// An inline authority inventory member, including its exact root locator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyMember {
    /// The member's volume and directory binding.
    pub binding: CustodyBinding,
    /// Locator from the admitted route.
    pub locator: RootLocator,
}

impl CustodyMember {
    /// Encodes the member's inline fb row.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, RecordDecodeError> {
        self.binding.validate()?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(MEMBER_MAX_BYTES)
            .map_err(|_| RecordDecodeError::AllocationFailed)?;
        self.binding.write(&mut bytes, false, |_| {});
        self.locator.write(&mut bytes);
        Ok(bytes)
    }

    /// Decodes an exact fb row within the inventory member limit.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        if bytes.len() > MEMBER_MAX_BYTES {
            return Err(ListDecodeError::Record(RecordDecodeError::TooLarge));
        }
        let mut cursor = Cursor::new(bytes);
        let (binding, ()) = CustodyBinding::take(&mut cursor, false, |_| Ok(()))?;
        let locator = RootLocator::take(&mut cursor)?;
        cursor.finish()?;
        binding.validate()?;
        Ok(Self { binding, locator })
    }

    /// Returns the sort key defined by the inventory format.
    fn key(&self) -> (GrainId, DirectoryUse, [u8; 16]) {
        (
            self.binding.birth,
            self.binding.directory_use,
            self.binding.directory,
        )
    }
}

/// Kind-14 descriptor of the full inventory of one authority directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityInventory {
    id: [u8; 16],
    directory: [u8; 16],
    members: ScopedList,
}

impl AuthorityInventory {
    /// Builds the ordered inventory and delivers its blocks child-first.
    ///
    /// # Errors
    /// Refuses invalid identities, invalid member fields and unsorted or duplicate keys.
    /// Propagates allocation, list encoding and sink failures.
    pub fn build<E: Error + Send + Sync + 'static>(
        id: [u8; 16],
        directory: [u8; 16],
        members: &[CustodyMember],
        sink: impl FnMut(GrainId, &[u8]) -> Result<(), E>,
    ) -> Result<Self, ListBuildError<E>> {
        let scope = RecordScope::Inventory(id);
        let kind = ScopedRowKind::CustodyMember;
        scope
            .check_row_kind(kind)
            .map_err(ListEncodeError::OrderedBlock)?;
        Self::check_directory(directory).map_err(ListEncodeError::InvalidField)?;
        if !members.is_sorted_by(|a, b| a.key() < b.key()) {
            return Err(
                ListEncodeError::InvalidField(invalid("custody inventory member order")).into(),
            );
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(members.len())
            .map_err(|_| ListEncodeError::AllocationFailed)?;
        for member in members {
            rows.push(member.encode().map_err(ListEncodeError::Record)?);
        }
        let members = ScopedList::build(scope, kind, rows, sink)?;
        Ok(Self {
            id,
            directory,
            members,
        })
    }

    /// Encodes the exact inventory descriptor and checksum.
    ///
    /// # Errors
    /// Reports allocation or record framing failures.
    pub fn encode(self) -> Result<Vec<u8>, RecordDecodeError> {
        encode_checked(
            RecordKind::AuthorityInventory,
            INVENTORY_MAX_BYTES,
            |bytes| {
                bytes.extend_from_slice(&self.id);
                bytes.extend_from_slice(&self.directory);
                self.members.write(bytes);
            },
        )
    }

    /// Decodes the checksummed descriptor without fetching its referenced blocks.
    ///
    /// # Errors
    /// Refuses malformed bytes, invalid identities and a bad checksum.
    pub(crate) fn decode(
        bytes: &[u8],
        operation: RecordOperation,
    ) -> Result<Self, RecordDecodeError> {
        let mut cursor = open_checked(
            bytes,
            RecordKind::AuthorityInventory,
            operation,
            INVENTORY_MAX_BYTES,
        )?;
        let id = cursor.array()?;
        let directory = cursor.array()?;
        let members = ScopedList::take(
            &mut cursor,
            RecordScope::Inventory(id),
            ScopedRowKind::CustodyMember,
        )?;
        cursor.finish()?;
        Self::check_directory(directory)?;
        Ok(Self {
            id,
            directory,
            members,
        })
    }

    /// Verifies the received inventory and every member against independent configuration.
    ///
    /// Pass the configured marker, inventory ID, and complete member list in wire order.
    /// Member locators come from independently configured or already checked routes.
    /// The fetch callback supplies blocks from the same held directory, bounded by the
    /// given complete block byte limit.
    ///
    /// # Errors
    /// Refuses bad checksums, missing or foreign inventory references, foreign directory
    /// IDs, incomplete proofs, and missing, additional, foreign or out-of-order members.
    pub fn verify<E: Error + Send + Sync + 'static, B: AsRef<[u8]>>(
        bytes: &[u8],
        operation: RecordOperation,
        expected_marker: &CustodyMarker,
        expected_id: [u8; 16],
        expected_members: &[CustodyMember],
        fetch: impl FnMut(GrainId, usize) -> Result<Option<B>, E>,
    ) -> Result<(), ListReadError<E>> {
        expected_marker.validate().map_err(inventory_error)?;
        let expected_hash = expected_marker
            .inventory
            .ok_or_else(|| inventory_error(invalid("custody inventory reference")))?;
        let inventory = Self::decode(bytes, operation)
            .map_err(ListDecodeError::Record)
            .map_err(ListReadError::Decode)?;
        let hash = hash_record(bytes, INVENTORY_MAX_BYTES)
            .map_err(ListDecodeError::Record)
            .map_err(ListReadError::Decode)?;
        if expected_hash != hash {
            return Err(inventory_error(invalid("custody inventory reference")));
        }
        if inventory.id != expected_id || inventory.directory != expected_marker.binding.directory {
            return Err(inventory_error(invalid(
                "custody inventory identity mismatch",
            )));
        }

        let count = expected_members.len() as u64;
        if inventory.members.row_count() < count {
            return Err(inventory_error(invalid("missing custody inventory member")));
        }
        let rows = inventory.members.rows_bounded(
            count,
            operation,
            Some((MEMBER_MIN_BYTES, MEMBER_MAX_BYTES)),
            fetch,
            |bytes, _| {
                let member = CustodyMember::decode(bytes).map_err(ListReadError::Decode)?;
                let key = member.key();
                Ok((member, key))
            },
            |previous, next, _| Ok(previous.cmp(next)),
        )?;
        Self::verify_members(expected_members, rows)
    }

    /// Compares the walked inventory with the exact expected sequence.
    fn verify_members<E>(
        expected_members: &[CustodyMember],
        mut rows: impl Iterator<Item = Result<CustodyMember, ListReadError<E>>>,
    ) -> Result<(), ListReadError<E>> {
        for expected in expected_members {
            let member = rows
                .next()
                .transpose()?
                .ok_or_else(|| inventory_error(invalid("missing custody inventory member")))?;
            if member != *expected {
                return Err(inventory_error(invalid(
                    "custody inventory member mismatch",
                )));
            }
        }
        if rows.next().transpose()?.is_some() {
            return Err(inventory_error(invalid(
                "additional custody inventory member",
            )));
        }
        Ok(())
    }

    /// Checks the authority directory ID shared by the builder and decoder.
    fn check_directory(directory: [u8; 16]) -> Result<(), DecodeError> {
        if directory == [0; 16] {
            return Err(invalid("custody inventory directory"));
        }
        Ok(())
    }
}

/// Retains the inner error when reporting an inventory proof failure.
fn inventory_error<E>(error: impl Into<ListDecodeError>) -> ListReadError<E> {
    ListReadError::Decode(error.into())
}

/// Checks the exact envelope and checksum before returning the body cursor.
fn open_checked(
    bytes: &[u8],
    kind: RecordKind,
    operation: RecordOperation,
    cap: usize,
) -> Result<Cursor<'_>, RecordDecodeError> {
    let envelope = open_record_for_operation(bytes, kind, TEST_VERSION, operation, cap)?;
    let checked = open_custody_record(envelope)?;
    if blake3::derive_key(CUSTODY_CHECKSUM_CONTEXT, checked.authenticated_prefix())
        != *checked.checksum()
    {
        return Err(invalid("custody checksum").into());
    }
    Ok(Cursor::new(envelope.body()))
}

/// Appends the custody checksum to the canonical envelope and body.
fn encode_checked(
    kind: RecordKind,
    cap: usize,
    write_body: impl FnOnce(&mut Vec<u8>),
) -> Result<Vec<u8>, RecordDecodeError> {
    let mut bytes = encode_record(kind, cap, |bytes| {
        write_body(bytes);
        Ok(())
    })?;
    if bytes.len() > cap.saturating_sub(CUSTODY_CHECKSUM_LEN) {
        return Err(RecordDecodeError::TooLarge);
    }
    // encode_record reserved cap bytes, including the checksum room checked above.
    let checksum = blake3::derive_key(CUSTODY_CHECKSUM_CONTEXT, &bytes);
    bytes.extend_from_slice(&checksum);
    Ok(bytes)
}

#[cfg(test)]
mod tests;
