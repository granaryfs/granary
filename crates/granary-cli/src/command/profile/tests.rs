// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use std::os::unix::ffi::OsStringExt as _;

use super::*;

const ORDINARY_CREDENTIALS: ProcessCredentials = ProcessCredentials {
    ruid: 1_000,
    euid: 1_000,
    rgid: 2_000,
    egid: 2_000,
    set_id_tainted: false,
};

fn assert_import_refuses_before_read(credentials: &ProcessCredentials, condition: &str) {
    struct UnreadableStdin;

    impl Read for UnreadableStdin {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("refused import read stdin");
        }
    }

    let args = parse(&[]).unwrap();
    let mut lines = Vec::new();
    let result = import_with_credentials(
        &args,
        credentials,
        &mut UnreadableStdin,
        true,
        &mut |line| {
            lines.push(line.to_owned());
        },
    );
    assert_eq!(result, Err(ExitCode::FAILURE));
    assert_eq!(
        lines,
        [format!(
            "gran profile import: set-ID execution is unsupported; refusing: {condition}; run 'gran profile import --help' for usage."
        )]
    );
}

#[test]
fn profile_import_refuses_mismatched_ids_before_reading() {
    let credentials = ProcessCredentials {
        euid: 1_001,
        ..ORDINARY_CREDENTIALS
    };
    assert_import_refuses_before_read(
        &credentials,
        "real uid 1000 differs from effective uid 1001",
    );
}

#[test]
fn profile_import_refuses_taint_only_before_reading() {
    let credentials = ProcessCredentials {
        set_id_tainted: true,
        ..ORDINARY_CREDENTIALS
    };
    assert_import_refuses_before_read(
        &credentials,
        "platform set-ID taint probe returned set_id_tainted=true",
    );
}

#[test]
fn profile_import_parses_sources() {
    let native = OsString::from_vec(b"grancard-\xff".to_vec());
    for (argv, expected) in [
        (vec![], Source::Paste),
        (vec!["-".into()], Source::Stdin),
        (vec![native.clone()], Source::File(PathBuf::from(native))),
        (
            vec!["--".into(), "--name=card".into()],
            Source::File(PathBuf::from("--name=card")),
        ),
    ] {
        assert_eq!(parse(&argv).unwrap().source, expected);
    }

    let argv = ["grancard-file", "--replace", "--name=local", "--"].map(OsString::from);
    let parsed = parse(&argv).unwrap();
    assert_eq!(parsed.source, Source::File(PathBuf::from("grancard-file")));
    assert!(parsed.replace);
    assert_eq!(parsed.name.unwrap().as_str(), "local");

    let argv = ["--name", "alias-1", "-"].map(OsString::from);
    assert_eq!(parse(&argv).unwrap().name.unwrap().as_str(), "alias-1");
}

#[test]
fn profile_import_prompts_only_for_terminal_paste() {
    for (source, terminal, expected_prompt) in [
        (Source::Paste, true, true),
        (Source::Paste, false, false),
        (Source::Stdin, true, false),
        (Source::Stdin, false, false),
    ] {
        let mut lines = Vec::new();
        let mut stdin = &b"card bytes\n"[..];
        let bytes = read_source(&source, &mut stdin, terminal, &mut |line| {
            lines.push(line.to_owned());
        })
        .unwrap();
        assert_eq!(bytes, b"card bytes\n");
        if expected_prompt {
            assert_eq!(
                lines,
                ["Paste one connection card, then press Enter and Ctrl-D."]
            );
        } else {
            assert!(lines.is_empty());
        }
    }
}

#[test]
fn profile_import_store_paths_pre_rename_io() {
    let name = ProfileName::parse(b"local").unwrap();
    let error = ProfileStoreError::PreRenameIo {
        path: PathBuf::from("/private/store/.import.tmp"),
        source: io::Error::other("disk full"),
    };
    let mut lines = Vec::new();
    let status = store_refusal(&error, &name, None, &mut |line| lines.push(line.to_owned()));
    assert_eq!(status, ExitCode::FAILURE);
    assert_eq!(
        lines,
        [
            "gran profile import: profile store I/O failed (disk full); run 'gran profile import --help' for usage."
        ]
    );
}

#[test]
fn profile_import_store_paths_post_rename_sync() {
    let name = ProfileName::parse(b"local").unwrap();
    let mut lines = Vec::new();
    let error = granary_client::ProfileStoreError::PostRenameSync {
        path: PathBuf::from("/private/store/local.card"),
        source: io::Error::other("untrusted text\n\x1b"),
    };
    let status = store_refusal(&error, &name, Some(&name), &mut |line| {
        lines.push(line.to_owned());
    });
    assert_eq!(status, ExitCode::FAILURE);
    assert_eq!(
        lines,
        [
            "gran profile import: the complete new profile may already be installed; run 'gran profile import --name local' with the same trusted card to check the saved settings."
        ]
    );
}

#[test]
fn profile_import_conflict_requires_a_new_review() {
    let name = ProfileName::parse(b"alias").unwrap();
    let mut lines = Vec::new();
    let error = granary_client::ProfileStoreError::Conflict {
        path: PathBuf::from("/private/store/alias.card"),
    };
    let status = store_refusal(&error, &name, Some(&name), &mut |line| {
        lines.push(line.to_owned());
    });
    assert_eq!(status, ExitCode::FAILURE);
    assert_eq!(
        lines,
        [
            "gran profile import: profile changed before replacement; review the trusted card and run 'gran profile import --replace --name alias' to confirm replacement."
        ]
    );
}

#[test]
fn profile_import_quarantine_quotes_only_representable_paths() {
    let name = ProfileName::parse(b"alias").unwrap();
    for (path, expected) in [
        (
            PathBuf::from("/private/it's here/alias.card"),
            "gran profile import: profile alias is invalid (bad record); move it aside with mv -i '/private/it'\\''s here/alias.card' '/private/it'\\''s here/alias.card.unsafe', then run 'gran profile import --name alias' with a trusted card.",
        ),
        (
            PathBuf::from("/private/line\nbreak/alias.card"),
            "gran profile import: profile alias is invalid (bad record); check the selected profile directory or set GRANARY_PROFILE_DIR to an absolute private directory, then run 'gran profile import --help'.",
        ),
        (
            PathBuf::from("relative/alias.card"),
            "gran profile import: profile alias is invalid (bad record); check the selected profile directory or set GRANARY_PROFILE_DIR to an absolute private directory, then run 'gran profile import --help'.",
        ),
        (
            PathBuf::from(OsString::from_vec(b"/private/\xff/alias.card".to_vec())),
            "gran profile import: profile alias is invalid (bad record); check the selected profile directory or set GRANARY_PROFILE_DIR to an absolute private directory, then run 'gran profile import --help'.",
        ),
    ] {
        let mut lines = Vec::new();
        let error = granary_client::ProfileStoreError::InvalidRecord {
            path,
            reason: "bad record".to_owned(),
        };
        let status = store_refusal(&error, &name, None, &mut |line| lines.push(line.to_owned()));
        assert_eq!(status, ExitCode::FAILURE);
        assert_eq!(lines, [expected]);
    }
}

#[test]
fn profile_import_confirmation_line_is_exact_and_bounded() {
    for (response, expected) in [
        (&b"yes\n"[..], true),
        (&b"yes\r\n"[..], true),
        (&b"yes"[..], false),
        (&b""[..], false),
        (&b"yes \n"[..], false),
        (&b"YES\n"[..], false),
        (&b" yes\n"[..], false),
    ] {
        let mut response = response;
        assert_eq!(confirmed(&mut response), expected);
    }
    let mut long = &b"unbounded response without a newline"[..];
    assert!(!confirmed(&mut long));
    assert_eq!(long, b"nded response without a newline");
}
