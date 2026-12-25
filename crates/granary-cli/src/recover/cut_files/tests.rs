// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use granary_core::manifest::Name;

use crate::recover::tests::cut_root;
use crate::terminal;

/// The line ends with a complete command that `gran cat` accepts, or says
/// what is missing.
#[test]
fn a_cut_file_is_named_with_the_command_that_reads_its_content() {
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    let connection = Connection {
        volume: &volume,
        endpoint: "https://granary.example:8443",
        pins: &[[7; 32]],
    };
    let name = |bytes: &[u8]| Name::new(bytes.to_vec()).unwrap();
    let lines = |path: Option<Vec<Name>>, paths, publisher, retry| {
        let inventory = RecoveryConflictInventory::new(
            "ab".repeat(32),
            vec![
                RecoveryConflictStage::cut(path, 1, 6, 9, cut_root(), publisher),
                RecoveryConflictStage::new(None, 2, 17),
            ],
        );
        let lines = super::lines(&inventory, &connection, paths, retry);
        let [line] = lines.try_into().expect("one line for the cut file");
        line
    };
    let path = vec![name(b"a dir"), name(b"it's")];
    for (parts, operand) in [
        (path.clone(), "a dir/it's"),
        (vec![name(b"--seq")], "/--seq"),
    ] {
        let line = lines(Some(parts.clone()), LogPaths::Full, Some([9; 32]), None);
        let (_, command) = line.split_once("run: ").expect("a pasteable command");
        let args = terminal::shell_command_args(command, "cat");
        let cat = crate::parse_cat(&args).unwrap();
        assert_eq!(cat.path, operand);
        assert_eq!(crate::split_cat_path(cat.path.as_bytes()).unwrap(), parts);
        assert_eq!(cat.seq, Some(9));
        assert_eq!(cat.expected_root, Some(cut_root()));
        let crate::CatTrust::Explicit(trust) = cat.trust else {
            panic!("explicit trust expected");
        };
        assert_eq!(trust.endpoint, connection.endpoint);
        assert_eq!(trust.tls_pins, connection.pins);
        assert_eq!(trust.root_key, Some([9; 32]));
    }
    let retry = Some("gran --log-paths full recover");
    let hidden = lines(Some(path.clone()), LogPaths::Redacted, Some([9; 32]), retry);
    assert!(
        hidden.ends_with("run: gran --log-paths full recover"),
        "{hidden}"
    );
    assert!(!hidden.contains("a dir"), "{hidden}");
    let hidden = lines(Some(path.clone()), LogPaths::Redacted, None, retry);
    assert!(hidden.contains("To see the path, run: "), "{hidden}");
    assert!(!hidden.contains("command that reads it"), "{hidden}");
    let without_retry = lines(Some(path.clone()), LogPaths::Redacted, Some([9; 32]), None);
    assert!(
        without_retry.contains("repeat it with --log-paths full"),
        "{without_retry}"
    );
    assert!(
        !without_retry.contains("run: ") && !without_retry.contains("a dir"),
        "{without_retry}"
    );
    let without_key = lines(Some(path), LogPaths::Full, None, None);
    assert!(
        without_key.contains("No trusted publisher key that signed this version is available."),
        "{without_key}"
    );
    assert!(!without_key.contains("run: "), "{without_key}");
    for strange in [&b"line\nbreak"[..], b"\xff"] {
        let line = lines(
            Some(vec![name(strange)]),
            LogPaths::Full,
            Some([9; 32]),
            None,
        );
        assert!(
            line.contains("Supply the original path to gran cat")
                && line.contains("the B5-cut row names it with percent escapes")
                && line.contains("--seq 9")
                && line.contains(&format!("--expect-root {}", cut_root()))
                && line.contains(&format!("--root-key ed25519:{}", hex(&[9; 32])))
                && !line.contains("run: "),
            "{line}"
        );
    }
    for paths in [LogPaths::Full, LogPaths::Redacted] {
        let unnamed = lines(None, paths, Some([9; 32]), retry);
        assert!(
            unnamed.contains("No published content exists for it in version 9")
                && !unnamed.contains("gran cat")
                && !unnamed.contains("--log-paths full"),
            "{paths:?}: {unnamed}"
        );
    }
}

/// An endpoint that cannot be printed is named as the reason, not the path.
#[test]
fn an_endpoint_that_cannot_be_printed_gives_no_command() {
    let volume = VolumeName::new("vol".to_owned()).unwrap();
    let connection = Connection {
        volume: &volume,
        endpoint: "https://granary.example/\n",
        pins: &[[7; 32]],
    };
    let inventory = RecoveryConflictInventory::new(
        "ab".repeat(32),
        vec![RecoveryConflictStage::cut(
            Some(vec![Name::new(b"notes.txt".to_vec()).unwrap()]),
            1,
            6,
            9,
            cut_root(),
            Some([9; 32]),
        )],
    );
    let [line] = super::lines(&inventory, &connection, LogPaths::Full, None)
        .try_into()
        .expect("one line for the cut file");
    assert!(
        line.contains("The endpoint cannot be written on one line")
            && line.contains("the B5-cut row names the file")
            && !line.contains("Its path")
            && !line.contains("run: "),
        "{line}"
    );
}
