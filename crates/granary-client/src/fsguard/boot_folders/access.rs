// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! What an open directory gives to other users, by its mode and POSIX ACL.

use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt as _;

use rustix::buffer::spare_capacity;
use rustix::fs::{fgetxattr, fremovexattr};
use rustix::io::Errno;

pub(super) const ACCESS_ACL: &str = "system.posix_acl_access";
pub(super) const DEFAULT_ACL: &str = "system.posix_acl_default";

/// `XATTR_SIZE_MAX`, the most bytes that Linux allows for one attribute.
pub(crate) const MAX_BYTES: usize = 64 * 1024;

const WRITE: u16 = 0o2;
const SEARCH: u16 = 0o1;

/// The permissions that remain for each class of users after the ACL mask.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Access {
    owner: u16,
    /// Named users, all groups, and everybody else. An entry that names the
    /// owner is left out, because Linux never uses it for the owner.
    others: Vec<u16>,
}

impl Access {
    /// Take the mode from `metadata`, or read the access ACL if the directory
    /// has one.
    ///
    /// # Errors
    /// An attribute that cannot be read or is not a valid ACL.
    pub(super) fn of(directory: &File, metadata: &Metadata) -> io::Result<Self> {
        let mut value = Vec::with_capacity(MAX_BYTES);
        match fgetxattr(directory, ACCESS_ACL, spare_capacity(&mut value)) {
            Ok(_) => Self::parse(&value, metadata.uid())
                .ok_or_else(|| io::Error::other("its access list is not valid")),
            // No ACL, or a filesystem without ACLs: the mode is the answer.
            Err(Errno::NODATA | Errno::NOTSUP) => {
                let mode = metadata.mode();
                let class = |shift: u32| u16::from(((mode >> shift) & 0o7).to_le_bytes()[0]);
                Ok(Self {
                    owner: class(6),
                    others: vec![class(3), class(0)],
                })
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn others_can_write(&self) -> bool {
        self.others
            .iter()
            .any(|permissions| permissions & WRITE != 0)
    }

    pub(crate) fn others_have_access(&self) -> bool {
        self.others.iter().any(|permissions| *permissions != 0)
    }

    /// Whether every user can go through the directory, whatever entry applies.
    pub(super) fn everyone_can_search(&self) -> bool {
        [self.owner]
            .iter()
            .chain(&self.others)
            .all(|permissions| permissions & SEARCH != 0)
    }

    /// Decode version 2 of the attribute under the rules of the kernel's
    /// `posix_acl_valid`: a fixed order of entries, and a mask if any is named.
    pub(crate) fn parse(value: &[u8], owner_id: u32) -> Option<Self> {
        let (version, entries) = value.split_first_chunk()?;
        let (entries, []) = entries.as_chunks::<8>() else {
            return None;
        };
        if u32::from_le_bytes(*version) != 2 {
            return None;
        }
        let mut entries = entries
            .iter()
            .map(|&[tag, tag_high, bits, bits_high, id @ ..]| Entry {
                tag: u16::from_le_bytes([tag, tag_high]),
                permissions: u16::from_le_bytes([bits, bits_high]),
                id: u32::from_le_bytes(id),
            })
            .peekable();
        let owner = entries.next_if(|entry| entry.tag == USER_OBJ)?;
        let mut masked = Vec::new();
        while let Some(user) = entries.next_if(|entry| entry.tag == USER) {
            masked.push(user);
        }
        masked.push(entries.next_if(|entry| entry.tag == GROUP_OBJ)?);
        while let Some(group) = entries.next_if(|entry| entry.tag == GROUP) {
            masked.push(group);
        }
        let mask = entries.next_if(|entry| entry.tag == MASK);
        let other = entries.next_if(|entry| entry.tag == OTHER)?;
        if entries.next().is_some() || (mask.is_none() && masked.len() > 1) {
            return None;
        }
        let valid = |entry: &Entry| entry.permissions <= 0o7;
        if ![&owner, &other]
            .into_iter()
            .chain(&masked)
            .chain(&mask)
            .all(valid)
        {
            return None;
        }
        let limit = mask.map_or(0o7, |mask| mask.permissions);
        let others = masked
            .into_iter()
            .filter(|entry| entry.tag != USER || entry.id != owner_id)
            .map(|entry| entry.permissions & limit)
            .chain([other.permissions]);
        Some(Self {
            owner: owner.permissions,
            others: others.collect(),
        })
    }
}

/// Remove the ACLs that a new directory got from the default ACL of its parent.
pub(super) fn remove_acls(directory: &File) -> io::Result<()> {
    for name in [ACCESS_ACL, DEFAULT_ACL] {
        match fremovexattr(directory, name) {
            Ok(()) | Err(Errno::NODATA | Errno::NOTSUP) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

struct Entry {
    tag: u16,
    permissions: u16,
    /// Only [`USER`] and [`GROUP`] entries have one.
    id: u32,
}

// The tags of `include/uapi/linux/posix_acl.h`.
const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

#[cfg(test)]
pub(super) mod tests;
