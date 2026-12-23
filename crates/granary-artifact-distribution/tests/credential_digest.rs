// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use std::io::{self, Write as _};
use std::process::{Command, Output, Stdio};

fn credential_digest(token: &str) -> io::Result<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_granary-artifact-admin"))
        .arg("credential-digest")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Dropping the handle closes stdin. Every token here fits in a pipe buffer.
    let written = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing admin stdin"))
        .and_then(|mut stdin| stdin.write_all(token.as_bytes()));
    let output = child.wait_with_output()?;
    written.map(|()| output)
}

#[test]
fn credential_digest_hashes_a_token_as_given() -> io::Result<()> {
    let token = "0123456789abcdefABCDEF".repeat(2);
    let output = credential_digest(&token)?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}\n", blake3::hash(token.as_bytes()))
    );
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn credential_digest_refuses_other_input_with_one_message() -> io::Result<()> {
    for token in [
        "a".repeat(31),
        "a".repeat(257),
        format!("{}g", "a".repeat(31)),
        format!("{}\n", "a".repeat(32)),
    ] {
        let output = credential_digest(&token)?;
        assert_eq!(output.status.code(), Some(1), "{token:?}");
        assert!(output.stdout.is_empty(), "{token:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "Error: \"expected 32–256 hexadecimal characters without a newline on stdin\"\n",
            "{token:?}"
        );
    }
    Ok(())
}
