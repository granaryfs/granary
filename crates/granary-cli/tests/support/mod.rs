// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

pub(super) mod publication;

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use granary_core::{overlay_discard::hex, secure_random::SecureRandom as _};
use granary_net::{
    config::{ENV_ROOT_KEYS, ENV_TLS_PINS},
    secure_random::OsSecureRandom,
};

/// Asserts that a command exited with `code`, wrote nothing to stdout and
/// wrote exactly `line` and a newline to stderr.
#[track_caller]
pub(super) fn assert_refusal(output: &Output, code: i32, line: &str) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), format!("{line}\n"));
}

pub(super) fn card_fixture(name: &str) -> Vec<u8> {
    granary_net::connection_card::fixtures::fixture(name)
}

/// A `gran` command with no logging or color preference inherited, so the
/// caller's environment cannot change what a row reads back: the scrub
/// keeps that extra output out of the result a row asserts.
pub(super) fn gran_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gran"));
    for name in [
        "RUST_LOG",
        "GRANARY_LOG_FORMAT",
        "GRANARY_LOG_FILE",
        "GRANARY_LOG_FILTER",
        "GRANARY_LOG_CONFIG",
        "GRANARY_LOG_PATHS",
        "NO_COLOR",
        "TERM",
    ] {
        command.env_remove(name);
    }
    command
}

/// Run `gran <args>` without inheriting a logging or color preference, so
/// the caller's environment cannot change the result.
pub(super) fn run(args: &[&str]) -> Output {
    gran_command()
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("run gran {args:?}: {error}"))
}

/// `gran <args>` with stdout a socket whose reader is closed, so every
/// write fails with `EPIPE` (the runtime ignores `SIGPIPE`).
pub(super) fn gran_to_closed_stdout(dir: &Path, args: &[&std::ffi::OsStr]) -> std::process::Output {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let (closed, writer) =
        UnixStream::pair().unwrap_or_else(|error| panic!("socket pair: {error}"));
    drop(closed);
    gran_command()
        .current_dir(dir)
        .args(args)
        .stdout(std::process::Stdio::from(OwnedFd::from(writer)))
        .output()
        .unwrap_or_else(|error| panic!("spawn gran {args:?}: {error}"))
}

pub(super) fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap_or_else(|error| panic!("decode stdout: {error}"))
}

pub(super) struct Home(pub(super) PathBuf);

impl Home {
    #[expect(
        clippy::disallowed_methods,
        reason = "creates a fresh private home owned by the test"
    )]
    pub(super) fn new() -> Self {
        let mut suffix = [0; 16];
        OsSecureRandom::new()
            .fill(&mut suffix)
            .unwrap_or_else(|error| panic!("choose scratch directory: {error}"));
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap_or_else(|error| panic!("canonical temp dir: {error}"))
            .join(format!("gran-profile-test-{}", hex(&suffix)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
        Self(path)
    }

    pub(super) fn environment(&self, command: &mut Command) {
        command
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("GRANARY_PROFILE_DIR")
            .env_remove("GRANARY_ENDPOINT")
            .env_remove(ENV_TLS_PINS)
            .env_remove(ENV_ROOT_KEYS)
            .env_remove("GRANARY_ROOT_KEY");
    }

    pub(super) fn command(&self) -> Command {
        let mut command = gran_command();
        self.environment(&mut command);
        command
    }

    pub(super) fn profile(&self, name: &str) -> PathBuf {
        self.0.join(format!(".config/granary/profiles/{name}.card"))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "writes a fixture inside the test-owned home"
    )]
    pub(super) fn file(&self, leaf: &str, bytes: &[u8]) {
        fs::write(self.0.join(leaf), bytes)
            .unwrap_or_else(|error| panic!("write card fixture {leaf}: {error}"));
    }

    pub(super) fn paste(&self, raw: &[u8], options: &[&str]) -> Output {
        let mut python = Command::new("python3");
        self.environment(&mut python);
        python
            .args([
                "-I",
                "-c",
                include_str!("../fixtures/profile_import_pty.py"),
                env!("CARGO_BIN_EXE_gran"),
                std::str::from_utf8(raw).unwrap_or_else(|error| panic!("card fixture: {error}")),
            ])
            .args(options)
            .output()
            .unwrap_or_else(|error| panic!("run profile PTY fixture: {error}"))
    }
}

impl Drop for Home {
    #[expect(
        clippy::disallowed_methods,
        reason = "cleans up the test home after its child processes exit"
    )]
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
