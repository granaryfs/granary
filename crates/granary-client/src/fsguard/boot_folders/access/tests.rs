// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Encode an ACL as Linux stores it.
pub(in super::super) fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in entries {
        value.extend(tag.to_le_bytes());
        value.extend(permissions.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    value
}

const NONE: u32 = u32::MAX;
const OWNER: u32 = 7;

fn parse(value: &[u8]) -> Option<Access> {
    Access::parse(value, OWNER)
}

#[test]
fn the_mask_limits_named_entries_and_the_group_only() {
    let access = parse(&acl(&[
        (USER_OBJ, 7, NONE),
        (USER, 7, OWNER),
        (USER, 6, 1000),
        (GROUP_OBJ, 7, NONE),
        (GROUP, 3, 0),
        (MASK, 5, NONE),
        (OTHER, 2, NONE),
    ]))
    .unwrap();
    assert_eq!(
        access,
        Access {
            owner: 7,
            others: vec![4, 5, 1, 2],
        }
    );
    // Without named entries the mask may be absent.
    let access = parse(&acl(&[
        (USER_OBJ, 5, NONE),
        (GROUP_OBJ, 6, NONE),
        (OTHER, 1, NONE),
    ]));
    assert_eq!(
        access,
        Some(Access {
            owner: 5,
            others: vec![6, 1],
        })
    );
}

#[test]
fn an_invalid_acl_has_no_answer() {
    let valid = [(USER_OBJ, 7, NONE), (GROUP_OBJ, 5, NONE), (OTHER, 5, NONE)];
    assert!(parse(&acl(&valid)).is_some());

    let mut other_version = acl(&valid);
    if let Some(version) = other_version.first_mut() {
        *version = 1;
    }
    let mut cut = acl(&valid);
    cut.pop();
    let mut longer = acl(&valid);
    longer.push(0);
    for value in [
        Vec::new(),
        vec![2, 0, 0],
        acl(&[]),
        other_version,
        cut,
        longer,
    ] {
        assert_eq!(parse(&value), None, "{value:?}");
    }

    let [owner, group, other] = valid;
    let user = (USER, 7, 1000);
    let mask = (MASK, 7, NONE);
    for entries in [
        vec![group, owner, other],
        vec![owner, group],
        vec![owner, other],
        vec![group, other],
        vec![owner, owner, group, other],
        vec![owner, group, other, other],
        vec![owner, group, mask, mask, other],
        // A named entry needs a mask.
        vec![owner, user, group, other],
        vec![owner, group, (GROUP, 7, 1000), other],
        vec![owner, group, user, mask, other],
        vec![owner, group, other, mask],
        vec![owner, group, other, (0x40, 7, NONE)],
        vec![(USER_OBJ, 8, NONE), group, other],
        vec![owner, (GROUP_OBJ, 0x105, NONE), other],
        vec![owner, group, (MASK, 0xf, NONE), other],
        vec![owner, group, (OTHER, 8, NONE)],
    ] {
        assert_eq!(parse(&acl(&entries)), None, "{entries:?}");
    }
}
