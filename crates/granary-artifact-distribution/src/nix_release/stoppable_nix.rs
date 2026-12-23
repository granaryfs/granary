// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The Nix host and the stop results shared by the publisher and checker
//! executables, which stop for their own reasons.

use std::ffi::OsString;
use std::io;
use std::path::Path;

use nix::sys::signal::Signal;

use super::preflight::{CommandOutput, NixHost, ProcessHost, Program};
use super::store_path::StoreBasename;

/// The host that runs `nix` and `nix-store` from the `--nix-bin` directory.
///
/// # Errors
/// [`ProcessHost::new`] refuses one of the two programs.
pub fn process_host(nix_bin: &Path) -> Result<ProcessHost, String> {
    ProcessHost::new(nix_bin.join("nix"), nix_bin.join("nix-store"))
        .map_err(|error| format!("nix client: {error}"))
}

/// The error of a step refused because a stop signal was received.
#[must_use]
pub fn stop_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "stop requested")
}

/// The exit status that reports a stop by `signal`: 128 plus its number.
#[must_use]
pub fn exit_status(signal: Signal) -> u8 {
    u8::try_from(128 + signal as i32).unwrap_or(1)
}

/// A Nix host that also stops when its executable's own check refuses.
///
/// [`NixHost::check_stop`] asks the executable's check first and then the
/// wrapped host's. The other calls go straight to the wrapped host, so GC
/// roots can still be removed after a stop.
#[derive(Debug, Clone)]
pub struct StoppableNix<H, C> {
    host: H,
    check_stop: C,
}

impl<H: NixHost, C: Fn() -> io::Result<()>> StoppableNix<H, C> {
    /// Wraps `host` with the executable's `check_stop`.
    #[must_use]
    pub fn new(host: H, check_stop: C) -> Self {
        Self { host, check_stop }
    }
}

impl<H: NixHost, C: Fn() -> io::Result<()>> NixHost for StoppableNix<H, C> {
    fn check_stop(&self) -> io::Result<()> {
        (self.check_stop)()?;
        self.host.check_stop()
    }

    fn run(&mut self, program: Program, args: &[OsString]) -> io::Result<CommandOutput> {
        self.host.run(program, args)
    }

    fn restage(&mut self, object: &StoreBasename, dest: &Path) -> io::Result<u64> {
        self.host.restage(object, dest)
    }

    fn remove_root(&mut self, link: &Path) -> io::Result<()> {
        self.host.remove_root(link)
    }
}
