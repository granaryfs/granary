// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The text that `granary-artifact-nix-release` prints for a publishing route.

#![cfg(target_os = "linux")]

use std::process::Command;
use std::{fs, io};

#[path = "../src/scratch.rs"]
mod scratch;

use scratch::Scratch;

/// Runs the tool with a signing seed and no Nix. Returns the text of the error.
fn refused(options: &[&str]) -> io::Result<String> {
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let seed = dir.join("seed");
    fs::write(&seed, [1; 32])?;
    fs::write(dir.join("seed.pub"), [0xaa; 32])?;
    let output = Command::new(env!("CARGO_BIN_EXE_granary-artifact-nix-release"))
        .args(["--nix-bin", "/missing/nix", "--gran", "/missing/gran"])
        .args(["--volume", "tools", "--endpoint", "https://localhost:1"])
        .args(["--pin", "sha256/pin", "--publisher-key"])
        .arg(format!("ed25519:{}", "aa".repeat(32)))
        .args(["--root", "/nix/store/00000000000000000000000000000000-root"])
        .arg("--trusted-public-key")
        .arg("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")
        .arg("--key-seed")
        .arg(&seed)
        .arg("--output-dir")
        .arg(dir.join("out"))
        .args(options)
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(!dir.join("out").exists());
    String::from_utf8(output.stderr).map_err(io::Error::other)
}

#[test]
fn a_call_of_the_older_tool_names_what_the_new_default_needs() {
    assert_eq!(
        refused(&[]).unwrap(),
        "granary-artifact-nix-release: --client-cert is required with --publish-mode authority, \
         the default. Nothing was published. Give this option, or --publish-mode legacy-server \
         for a server without an authority\n"
    );
}

#[test]
fn the_route_without_an_authority_warns_first() {
    let text = refused(&["--publish-mode", "legacy-server"]).unwrap();
    let (warning, error) = text.split_once('\n').unwrap();
    assert_eq!(
        warning,
        "granary-artifact-nix-release: warning: --publish-mode legacy-server does not check who \
         writes, and after a stop nothing shows whether the release landed. Use it only on a \
         trusted network"
    );
    assert!(error.contains("/missing/nix"), "{error}");
}
