// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn v1_selection_and_text_vectors() {
    let volume = VolumeName::from_bytes(b"vol").unwrap();
    let writer = [2; 16];
    let id = incarnation(
        b"/store",
        &[1; 32],
        &volume,
        &writer,
        &[(
            b"journal".to_vec(),
            Some((3, *crate::hash::GrainId::of(b"abc").digest())),
        )],
        &[],
    )
    .unwrap();
    assert_eq!(
        hex(&id),
        "63d0bf4e1f91ac1badce38f18d6b6ab01c1a9cb310a5ff1e214eeab6391634b9"
    );
    let row = Row {
        scope: [1; 32],
        name: DiscardName {
            volume,
            writer,
            incarnation: id,
        },
        bytes: 3,
        outcome: Outcome::Live(1),
    };
    for intent in [false, true] {
        let leaf = row.name.leaf(intent);
        assert_eq!(
            DiscardName::parse(leaf.as_bytes()),
            Ok(Some((row.name.clone(), intent)))
        );
        assert!(DiscardName::parse(leaf.replace("v1", "v2").as_bytes()).is_err());
    }
    let text = row.to_string();
    assert_eq!(Row::parse(text.as_bytes()), Ok(row));
    assert!(Row::parse(text.trim_end().as_bytes()).is_err());
    assert!(Row::parse(text.replace("\t3\t", "\t03\t").as_bytes()).is_err());
}

/// `parse_hex` takes only exact-width lowercase hex, the form `hex`
/// writes; every other spelling of the same bytes is refused.
#[test]
fn parse_hex_accepts_only_exact_width_lowercase() {
    assert_eq!(hex(&[]), "");
    assert_eq!(parse_hex::<0>(""), Ok([]));
    let bytes = [0x00, 0x9a, 0xff];
    let text = hex(&bytes);
    assert_eq!(text, "009aff");
    assert_eq!(parse_hex::<3>(&text), Ok(bytes));
    for bad in [
        "009AFF",     // uppercase
        "009af",      // one digit short
        "009aff0",    // one digit long
        "",           // empty
        "009agf",     // not a hex digit
        "+09aff",     // sign accepted by from_str_radix
        "009a\u{e9}", // non-ASCII with the right byte length
        "009\u{e9}f", // non-ASCII across two digit pairs
    ] {
        assert_eq!(parse_hex::<3>(bad), Err(InvalidDiscard), "{bad:?}");
    }
}
