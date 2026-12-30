// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Bound grant records. An enclosing proof must establish the grant's authority.
//!
//! Grammar 03, flags 07, kind 70, no trailer. The body starts with the
//! birth hash or nonce and the row identity, then role, holder and key,
//! scope, active reference, expiry bound, end reference and rights.
//! Creating rows omit both references. The enclosing birth, counted item
//! or reset provides the introduction. Persist the bound bytes unchanged.

use std::num::NonZeroU64;

use crate::encoding::record::{
    AuthorityKey, HEADER_LEN, Line, RecordDecodeError, RecordKind, RecordOperation,
    open_record_for_operation, record_envelope,
};
use crate::encoding::{Cursor, DecodeError, TEST_VERSION, take_optional, write_optional};
use crate::hash::GrainId;
use crate::lists::{RecordScope, ScopedList, ScopedRowKind};
use crate::sheaf::take_id;

use super::invalid;

#[cfg(test)]
mod tests;

/// Grant identifier carried in a signer descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantId {
    Birth(NonZeroU64),
    Counted(GrainId),
    Reset { reset: GrainId, index: NonZeroU64 },
}

impl GrantId {
    /// Takes one grant identifier from a containing field.
    ///
    /// # Errors
    /// Refuses unknown forms, zero indices, malformed hashes and short fields.
    pub(crate) fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            0 => Ok(Self::Birth(take_index(cursor)?)),
            1 => Ok(Self::Counted(take_id(cursor, "grant id")?)),
            2 => Ok(Self::Reset {
                reset: take_id(cursor, "grant id")?,
                index: take_index(cursor)?,
            }),
            _ => Err(invalid("grant id form")),
        }
    }

    /// Appends the identifier without its enclosing option tag.
    pub(crate) fn write(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Birth(index) => {
                bytes.push(0);
                bytes.extend_from_slice(&index.get().to_be_bytes());
            }
            Self::Counted(item) => {
                bytes.push(1);
                bytes.extend_from_slice(&item.to_bytes());
            }
            Self::Reset { reset, index } => {
                bytes.push(2);
                bytes.extend_from_slice(&reset.to_bytes());
                bytes.extend_from_slice(&index.get().to_be_bytes());
            }
        }
    }
}

/// Identity relative to the context of a bound grant row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantIdentity {
    Birth(NonZeroU64),
    EnclosingCounted,
    EnclosingReset(NonZeroU64),
    EstablishedCounted(GrainId),
    EstablishedReset { reset: GrainId, index: NonZeroU64 },
}

impl GrantIdentity {
    /// Takes the row identity, whose tags differ from signer identifiers.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        match cursor.u8()? {
            0 => Ok(Self::Birth(take_index(cursor)?)),
            1 => Ok(Self::EnclosingCounted),
            2 => Ok(Self::EnclosingReset(take_index(cursor)?)),
            3 => Ok(Self::EstablishedCounted(take_id(
                cursor,
                "counted grant hash",
            )?)),
            4 => Ok(Self::EstablishedReset {
                reset: take_id(cursor, "reset grant hash")?,
                index: take_index(cursor)?,
            }),
            _ => Err(invalid("grant identity form")),
        }
    }

    /// Appends the row identity without asserting enclosing proof.
    fn write(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Birth(index) => {
                bytes.push(0);
                bytes.extend_from_slice(&index.get().to_be_bytes());
            }
            Self::EnclosingCounted => bytes.push(1),
            Self::EnclosingReset(index) => {
                bytes.push(2);
                bytes.extend_from_slice(&index.get().to_be_bytes());
            }
            Self::EstablishedCounted(item) => {
                bytes.push(3);
                bytes.extend_from_slice(&item.to_bytes());
            }
            Self::EstablishedReset { reset, index } => {
                bytes.push(4);
                bytes.extend_from_slice(&reset.to_bytes());
                bytes.extend_from_slice(&index.get().to_be_bytes());
            }
        }
    }
}

/// Takes a one-based grant index without narrowing its wire width.
fn take_index(cursor: &mut Cursor<'_>) -> Result<NonZeroU64, DecodeError> {
    NonZeroU64::new(cursor.u64()?).ok_or(invalid("zero grant index"))
}

/// Roles that can be declared by a grant record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Role {
    Publisher = 0x03,
    Landing = 0x04,
    Head = 0x05,
    PauseLift = 0x06,
    PolicyDefiner = 0x07,
    Operator = 0x08,
    CoApprover = 0x09,
    Witness = 0x0a,
    Serving = 0x0b,
    DestinationGrantIssuer = 0x0c,
    Purge = 0x0d,
    RegionalChecker = 0x0e,
    Exporter = 0x0f,
}

impl Role {
    /// Resolves a role byte carried by a grant.
    ///
    /// # Errors
    /// Refuses authority-set roles and unknown role bytes.
    const fn from_tag(tag: u8) -> Result<Self, DecodeError> {
        match tag {
            0x03 => Ok(Self::Publisher),
            0x04 => Ok(Self::Landing),
            0x05 => Ok(Self::Head),
            0x06 => Ok(Self::PauseLift),
            0x07 => Ok(Self::PolicyDefiner),
            0x08 => Ok(Self::Operator),
            0x09 => Ok(Self::CoApprover),
            0x0a => Ok(Self::Witness),
            0x0b => Ok(Self::Serving),
            0x0c => Ok(Self::DestinationGrantIssuer),
            0x0d => Ok(Self::Purge),
            0x0e => Ok(Self::RegionalChecker),
            0x0f => Ok(Self::Exporter),
            _ => Err(invalid("grant role")),
        }
    }

    /// Checks the complete rights value for this role.
    fn check_rights(self, rights: u64) -> Result<(), DecodeError> {
        // Storage rights stay refused until their role table and the one accepted
        // head storage form are defined. Zero always means no storage right.
        let valid = match self {
            Self::Head => rights == 0x200,
            Self::PauseLift => matches!(rights, 0x400 | 0x600 | 0xa00 | 0xe00),
            Self::Publisher
            | Self::Landing
            | Self::PolicyDefiner
            | Self::Operator
            | Self::CoApprover
            | Self::Witness
            | Self::Serving
            | Self::DestinationGrantIssuer
            | Self::Purge
            | Self::RegionalChecker
            | Self::Exporter => matches!(rights, 0 | 0x200),
        };
        if !valid {
            return Err(invalid("grant rights for role"));
        }
        Ok(())
    }
}

/// Applicability declared by a grant. Path descriptors name lists of
/// [`PathRow`](crate::lists::path::PathRow) for
/// [`verify_path_scope`](crate::lists::path::verify_path_scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantScope {
    Volume,
    Paths(ScopedList),
    Instance {
        instance: [u8; 16],
        line: Line,
    },
    Site([u8; 16]),
    Actions {
        actions: u8,
        paths: Option<ScopedList>,
    },
}

impl GrantScope {
    /// Takes a scope and binds any embedded path descriptor to the row's birth scope.
    fn take(cursor: &mut Cursor<'_>, binding: RecordScope) -> Result<Self, DecodeError> {
        let take_paths =
            |cursor: &mut Cursor<'_>| ScopedList::take(cursor, binding, ScopedRowKind::Path);
        match cursor.u8()? {
            0 => Ok(Self::Volume),
            1 => Ok(Self::Paths(take_paths(cursor)?)),
            2 => Ok(Self::Instance {
                instance: cursor.array()?,
                line: Line::take(cursor)?,
            }),
            3 => Ok(Self::Site(cursor.array()?)),
            4 => Ok(Self::Actions {
                actions: cursor.u8()?,
                paths: take_optional(cursor, "grant option tag", take_paths)?,
            }),
            _ => Err(invalid("grant scope")),
        }
    }

    /// Appends the applicability fields without reading path blocks.
    fn write(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Volume => bytes.push(0),
            Self::Paths(paths) => {
                bytes.push(1);
                paths.write(bytes);
            }
            Self::Instance { instance, line } => {
                bytes.push(2);
                bytes.extend_from_slice(&instance);
                bytes.extend_from_slice(&line.to_bytes());
            }
            Self::Site(site) => {
                bytes.push(3);
                bytes.extend_from_slice(&site);
            }
            Self::Actions { actions, paths } => {
                bytes.extend_from_slice(&[4, actions]);
                write_optional(bytes, paths, |bytes, paths| paths.write(bytes));
            }
        }
    }

    /// Checks local scope invariants without claiming the referenced paths.
    fn validate(self, binding: RecordScope) -> Result<(), DecodeError> {
        match self {
            Self::Instance { instance, .. } if instance == [0; 16] => {
                Err(invalid("grant scope instance"))
            }
            Self::Site(site) if site == [0; 16] => Err(invalid("grant scope site")),
            Self::Actions { actions, .. } if !(1..=0x1f).contains(&actions) => {
                Err(invalid("grant scope actions"))
            }
            Self::Paths(paths)
            | Self::Actions {
                paths: Some(paths), ..
            } => paths.check_nonempty(binding, ScopedRowKind::Path),
            _ => Ok(()),
        }
    }
}

/// Kind and hash declared for an established activation or end.
/// The history proof checks the kind, identity and effect at the claimed position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GrantReference {
    kind: u8,
    id: GrainId,
}

impl GrantReference {
    /// Takes a kind and its BLAKE3 record reference.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            kind: cursor.u8()?,
            id: take_id(cursor, "grant record reference")?,
        })
    }

    /// Appends the kind and record hash.
    fn write(self, bytes: &mut Vec<u8>) {
        bytes.push(self.kind);
        bytes.extend_from_slice(&self.id.to_bytes());
    }
}

/// Declared clock bound in nanoseconds. The row supplies no elapsed-time evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GrantBound {
    clock_domain: [u8; 16],
    start: u64,
    end: u64,
    allowance: u64,
    max_request_life: u64,
}

impl GrantBound {
    /// Takes the expiry declaration in wire order.
    fn take(cursor: &mut Cursor<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            clock_domain: cursor.array()?,
            start: cursor.u64()?,
            end: cursor.u64()?,
            allowance: cursor.u64()?,
            max_request_life: cursor.u64()?,
        })
    }

    /// Appends the expiry declaration in wire order.
    fn write(self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.clock_domain);
        for value in [self.start, self.end, self.allowance, self.max_request_life] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
    }

    /// Checks the declared clock domain and interval order.
    fn validate(self) -> Result<(), DecodeError> {
        if self.clock_domain == [0; 16] || self.end < self.start {
            return Err(invalid("grant expiry bound"));
        }
        Ok(())
    }
}

/// A decoded grant declaration. Establishing authority requires the exact
/// enclosing birth or history and, for path lists, a separate path proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub binding: RecordScope,
    identity: GrantIdentity,
    pub role: Role,
    pub holder: AuthorityKey,
    pub scope: GrantScope,
    active: Option<GrantReference>,
    expiry: Option<GrantBound>,
    end: Option<GrantReference>,
    pub rights: u64,
}

impl Grant {
    // Header, birth hash scope, established reset ID, role, holder and key,
    // actions and paths, both references, expiry and rights.
    const MAX_BYTES: usize = HEADER_LEN + 34 + 42 + 1 + 81 + 45 + 35 + 49 + 35 + 8;

    /// Decodes one complete, structurally valid kind-70 record.
    ///
    /// # Errors
    /// Refuses invalid framing, malformed fields and inconsistent declarations.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordDecodeError> {
        let envelope = open_record_for_operation(
            bytes,
            RecordKind::Grant,
            TEST_VERSION,
            RecordOperation::Read,
            Self::MAX_BYTES,
        )?;
        let mut cursor = Cursor::new(envelope.body());
        let binding =
            RecordScope::take_birth(&mut cursor, "grant birth scope mode", "grant birth hash")?;
        let row = Self {
            binding,
            identity: GrantIdentity::take(&mut cursor)?,
            role: Role::from_tag(cursor.u8()?)?,
            holder: AuthorityKey::take(&mut cursor)?,
            scope: GrantScope::take(&mut cursor, binding)?,
            active: take_optional(&mut cursor, "grant option tag", GrantReference::take)?,
            expiry: take_optional(&mut cursor, "grant option tag", GrantBound::take)?,
            end: take_optional(&mut cursor, "grant option tag", GrantReference::take)?,
            rights: cursor.u64()?,
        };
        cursor.finish()?;
        row.validate()?;
        Ok(row)
    }

    /// Encodes a structural declaration without fetching its references or granting authority.
    ///
    /// # Errors
    /// Refuses inconsistent fields or failure to allocate the bounded record.
    pub fn encode(&self) -> Result<Vec<u8>, RecordDecodeError> {
        self.validate()?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(Self::MAX_BYTES)
            .map_err(|_| RecordDecodeError::AllocationFailed)?;
        self.binding.with_wire(|mode, id| {
            bytes.push(mode);
            bytes.extend_from_slice(id);
        });
        self.identity.write(&mut bytes);
        bytes.push(self.role as u8);
        self.holder.write(&mut bytes);
        self.scope.write(&mut bytes);
        write_optional(&mut bytes, self.active, |bytes, value| value.write(bytes));
        write_optional(&mut bytes, self.expiry, |bytes, value| value.write(bytes));
        write_optional(&mut bytes, self.end, |bytes, value| value.write(bytes));
        bytes.extend_from_slice(&self.rights.to_be_bytes());
        bytes.extend_from_slice(&record_envelope(
            RecordKind::Grant,
            TEST_VERSION,
            bytes.len() as u64,
            Self::MAX_BYTES,
        )?);
        // Move the just-appended header ahead of the measured body.
        bytes.rotate_right(HEADER_LEN);
        Ok(bytes)
    }

    /// Checks declarations common to the encoder and decoder.
    fn validate(&self) -> Result<(), DecodeError> {
        self.binding.check_row_kind(ScopedRowKind::Grant)?;
        match (self.binding, self.identity) {
            (RecordScope::BirthNonce(_), identity)
                if !matches!(identity, GrantIdentity::Birth(_)) =>
            {
                return Err(invalid("grant identity and birth scope"));
            }
            // A creating row takes its active time from its enclosing record.
            (RecordScope::BirthNonce(_), GrantIdentity::Birth(_))
            | (_, GrantIdentity::EnclosingCounted | GrantIdentity::EnclosingReset(_))
                if self.active.is_some() || self.end.is_some() =>
            {
                return Err(invalid("introducing grant active or end reference"));
            }
            // Later lists can carry an end for a birth grant. Its active time
            // still comes from the birth.
            (RecordScope::Birth(_), GrantIdentity::Birth(_)) if self.active.is_some() => {
                return Err(invalid("birth grant active reference"));
            }
            _ => {}
        }
        self.scope.validate(self.binding)?;
        if let Some(expiry) = self.expiry {
            expiry.validate()?;
        }
        self.role.check_rights(self.rights)
    }
}
