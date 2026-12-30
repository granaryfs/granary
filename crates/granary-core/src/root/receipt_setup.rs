// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Receipt place declarations and structural checks against a pinned round.

use crate::encoding::record::{AuthorityKey, SignerDescriptor};
use crate::encoding::{Cursor, DecodeError};
use crate::lists::{ListDecodeError, RecordValue};
use crate::manifest::node::check_strictly_sorted;

use super::invalid;

const WITNESS_PURPOSE: u8 = 0x09;

/// The saves required by a receipt setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptMode {
    OneOfOne = 1,
    DesignatedOneOfTwo = 2,
    BothOfTwo = 3,
    TwoOfThree = 4,
}

impl ReceiptMode {
    /// Resolves the wire tag of a receipt mode.
    const fn from_tag(tag: u8) -> Result<Self, DecodeError> {
        match tag {
            1 => Ok(Self::OneOfOne),
            2 => Ok(Self::DesignatedOneOfTwo),
            3 => Ok(Self::BothOfTwo),
            4 => Ok(Self::TwoOfThree),
            _ => Err(invalid("receipt mode")),
        }
    }

    /// Returns the exact number of place declarations for the mode.
    const fn place_count(self) -> u8 {
        match self {
            Self::OneOfOne => 1,
            Self::DesignatedOneOfTwo | Self::BothOfTwo => 2,
            Self::TwoOfThree => 3,
        }
    }

    /// Returns whether this mode requires a designated place.
    const fn requires_designation(self) -> bool {
        matches!(self, Self::OneOfOne | Self::DesignatedOneOfTwo)
    }
}

/// The declared identity, witness and route of a receipt place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptPlace {
    pub place: [u8; 16],
    pub incarnation: [u8; 16],
    pub rollback_domain: [u8; 16],
    pub witness: AuthorityKey,
    pub route: RecordValue,
}

/// The structural receipt setup embedded in a birth or later round admission.
///
/// The field starts with a mode byte, a presence byte and the designated ID
/// when present. A big-endian u64 count precedes the place declarations.
/// Each declaration is three 16-byte IDs, the algorithm-tagged witness
/// declaration and a nonempty Value descriptor, for 171 bytes per place.
/// IDs are opaque and all-zero is reserved.
///
/// Its route descriptors commit to opaque bytes. The enclosing consumer
/// authenticates the setup and establishes the storage route separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptSetup {
    mode: ReceiptMode,
    designated: Option<[u8; 16]>,
    places: Vec<ReceiptPlace>,
}

impl ReceiptSetup {
    /// Constructs a setup from places in strict place ID order.
    ///
    /// # Errors
    /// Refuses a count or designation inconsistent with the mode, an invalid
    /// place or route, repeated places, rollback domains or witness keys.
    pub fn new(
        mode: ReceiptMode,
        designated: Option<[u8; 16]>,
        places: Vec<ReceiptPlace>,
    ) -> Result<Self, DecodeError> {
        let setup = Self {
            mode,
            designated,
            places,
        };
        if setup.places.len() != usize::from(mode.place_count()) {
            return Err(invalid("receipt place count"));
        }
        if mode.requires_designation() != designated.is_some()
            || designated.is_some_and(|id| setup.lookup(&id).is_none())
        {
            return Err(invalid("receipt designated place"));
        }
        for place in &setup.places {
            if [place.place, place.incarnation, place.rollback_domain].contains(&[0; 16]) {
                return Err(invalid("receipt place coordinates"));
            }
            if place.route.byte_len() == 0 {
                return Err(invalid("empty receipt route value"));
            }
        }
        if !check_strictly_sorted(&setup.places, |place| &place.place) {
            return Err(invalid("receipt place order"));
        }
        for (i, first) in setup.places.iter().enumerate() {
            for second in setup.places.iter().skip(i.saturating_add(1)) {
                if first.rollback_domain == second.rollback_domain {
                    return Err(invalid("repeated receipt rollback domain"));
                }
                if first.witness.key_id == second.witness.key_id
                    || first.witness.public == second.witness.public
                {
                    return Err(invalid("repeated receipt witness key"));
                }
            }
        }
        Ok(setup)
    }

    /// Decodes a complete setup field.
    ///
    /// # Errors
    /// Refuses malformed fields, an inconsistent setup or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ListDecodeError> {
        let mut cursor = Cursor::new(bytes);
        let setup = Self::take(&mut cursor)?;
        cursor.finish()?;
        Ok(setup)
    }

    /// Takes a setup from a containing record.
    ///
    /// # Errors
    /// Refuses malformed fields or an inconsistent setup.
    pub(crate) fn take(cursor: &mut Cursor<'_>) -> Result<Self, ListDecodeError> {
        let mode = ReceiptMode::from_tag(cursor.u8()?)?;
        let designated = match cursor.u8()? {
            0 => None,
            1 => Some(cursor.array()?),
            _ => return Err(invalid("receipt designation presence").into()),
        };
        let count = cursor.u64()?;
        if count != u64::from(mode.place_count()) {
            return Err(invalid("receipt place count").into());
        }
        let mut places = Vec::new();
        for _ in 0..mode.place_count() {
            places.push(ReceiptPlace {
                place: cursor.array()?,
                incarnation: cursor.array()?,
                rollback_domain: cursor.array()?,
                witness: AuthorityKey::take(cursor)?,
                route: RecordValue::take(cursor)?,
            });
        }
        Ok(Self::new(mode, designated, places)?)
    }

    /// Encodes the complete setup field without an envelope.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![self.mode as u8, u8::from(self.designated.is_some())];
        if let Some(place) = self.designated {
            bytes.extend_from_slice(&place);
        }
        bytes.extend_from_slice(&u64::from(self.mode.place_count()).to_be_bytes());
        for place in &self.places {
            bytes.extend_from_slice(&place.place);
            bytes.extend_from_slice(&place.incarnation);
            bytes.extend_from_slice(&place.rollback_domain);
            place.witness.write(&mut bytes);
            place.route.write(&mut bytes);
        }
        bytes
    }

    /// Returns the mode declared by the setup.
    #[must_use]
    pub const fn mode(&self) -> ReceiptMode {
        self.mode
    }

    /// Returns the designated place, when the mode requires one.
    #[must_use]
    pub const fn designated(&self) -> Option<[u8; 16]> {
        self.designated
    }

    /// Returns the declarations in place ID order.
    #[must_use]
    pub fn places(&self) -> &[ReceiptPlace] {
        &self.places
    }

    /// Looks up the declaration for a place ID.
    fn lookup(&self, id: &[u8; 16]) -> Option<&ReceiptPlace> {
        self.places.iter().find(|place| &place.place == id)
    }
}

/// The caller's receipt setup and round pin.
///
/// The caller establishes the applicable birth, instance, line and selected
/// round before using these structural checks. They confer no save credit.
#[derive(Debug)]
pub struct ReceiptRound<'a> {
    setup: &'a ReceiptSetup,
    round: [u8; 16],
}

impl<'a> ReceiptRound<'a> {
    /// Constructs a scope from the caller's pinned setup and round.
    ///
    /// # Errors
    /// Refuses a zero round ID.
    pub fn new(setup: &'a ReceiptSetup, round: [u8; 16]) -> Result<Self, DecodeError> {
        if round == [0; 16] {
            return Err(invalid("zero receipt round"));
        }
        Ok(Self { setup, round })
    }

    /// Checks the presented setup and round against the complete pin, including
    /// the mode, designation and every place's route commitment.
    ///
    /// # Errors
    /// Refuses a different setup or round.
    pub fn check_setup(&self, setup: &ReceiptSetup, round: [u8; 16]) -> Result<(), DecodeError> {
        self.check_round(round)?;
        if setup != self.setup {
            return Err(invalid("receipt setup differs from pin"));
        }
        Ok(())
    }

    /// Matches a witness descriptor and returns the pinned key for verification.
    ///
    /// The caller establishes that the grant applies and checks the signature
    /// and numbered save evidence separately.
    ///
    /// # Errors
    /// Refuses a different round, unknown place, incorrect incarnation,
    /// mismatched witness purpose, principal or key ID, or a missing or empty grant.
    pub fn check_witness(
        &self,
        round: [u8; 16],
        place: [u8; 16],
        incarnation: [u8; 16],
        signer: SignerDescriptor<'_>,
    ) -> Result<&AuthorityKey, DecodeError> {
        self.check_round(round)?;
        let place = self
            .setup
            .lookup(&place)
            .ok_or(invalid("unknown receipt place"))?;
        if place.incarnation != incarnation
            || signer.purpose != WITNESS_PURPOSE
            || signer.principal != place.witness.principal
            || signer.key_id != &place.witness.key_id
            || signer.grant_id.is_none_or(<[u8]>::is_empty)
        {
            return Err(invalid("receipt witness differs from pin"));
        }
        Ok(&place.witness)
    }

    /// Checks that the presented round is the pinned round.
    fn check_round(&self, round: [u8; 16]) -> Result<(), DecodeError> {
        if round != self.round {
            return Err(invalid("receipt round differs from pin"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
