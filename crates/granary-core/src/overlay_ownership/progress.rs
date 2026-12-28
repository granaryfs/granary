// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The progress record stored beside an overlay.

use crate::{encoding::Cursor, hash::GrainId};

const HEADER: &[u8] = b"GRNOVPRG\x00\x01";
/// Maximum encoded size of a progress record.
pub const PROGRESS_MAX_BYTES: usize = HEADER.len() + 3 * 8 + 16 + 32;

/// Progress that survives replacement of the overlay directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayProgress {
    pub armed: (u64, u64),
    pub installed_base_seq: u64,
    pub boundary_publication: Option<[u8; 16]>,
}

impl OverlayProgress {
    /// Encodes the versioned progress and checksum.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PROGRESS_MAX_BYTES);
        bytes.extend_from_slice(HEADER);
        for value in [self.armed.0, self.armed.1, self.installed_base_seq] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        if let Some(publication) = self.boundary_publication {
            bytes.extend_from_slice(&publication);
        }
        bytes.extend_from_slice(GrainId::of(&bytes).digest());
        bytes
    }

    /// Decodes a complete progress record with a valid version and checksum.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (payload, check) = bytes.split_last_chunk::<32>()?;
        let mut values = Cursor::new(payload.strip_prefix(HEADER)?);
        let armed = (values.u64().ok()?, values.u64().ok()?);
        let installed_base_seq = values.u64().ok()?;
        let boundary_publication = if values.remaining() == 0 {
            None
        } else {
            Some(values.take(16).ok()?.try_into().ok()?)
        };
        values.finish().ok()?;
        (GrainId::of(payload).digest() == check).then_some(Self {
            armed,
            installed_base_seq,
            boundary_publication,
        })
    }
}
