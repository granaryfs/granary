// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! The one owner of an acquired cache/store flock: a wrapper that
//! unlocks explicitly on drop, shared by the cache writer, the verify
//! lock and the store, so the three do not carry three copies of the
//! same best-effort unlock policy.

use std::fs::File;

/// A [`File`] whose flock is held — wrapped at the moment
/// `File::try_lock` succeeds, before any fallible work, so every path
/// that drops an acquired lock (including the error paths before the
/// guard that will own it is constructed) attempts the explicit
/// unlock below, rather than relying on the descriptor close alone.
///
/// On macOS and Linux `File::try_lock`/`unlock` are `flock(2)` in
/// this toolchain: `LOCK_UN` releases the lock even while another
/// descriptor of the same open file description is open, and a plain
/// close leaves it held while one is. That descriptor lifetime is
/// macOS/Linux's: platforms whose locks are process-associated
/// `fcntl` locks do not share it, and this wrapper's fix targets the
/// former.
///
/// What leaves such a duplicate open in a real failure is a
/// likelihood, not a proof: a child launched while the lock is held —
/// `std::process::Command` spawns it with `posix_spawn`, or
/// `fork`+`exec` when `posix_spawn` cannot run (a `pre_exec` closure,
/// uid/gid or group changes, …) — inherits the parent's open
/// descriptors until the exec applies close-on-exec, so a same-process
/// reopen right after a drop can observe `WouldBlock`/`Locked` on the
/// inherited copy's account. The deterministic rows establish the
/// reference mechanism only, not the launch that produced the
/// reference.
/// The unlock is best-effort: if it fails, the close below still
/// releases whatever it can.
#[derive(Debug)]
pub(crate) struct LockedFile(File);

impl LockedFile {
    /// Own a lock file whose `File::try_lock` just succeeded.
    pub(crate) fn new(file: File) -> Self {
        Self(file)
    }

    /// The held descriptor, for the cache and store test rows that
    /// duplicate it to hold the open file description open past the
    /// release point. Test-only: production code never reads the file
    /// back out.
    #[cfg(test)]
    pub(crate) fn file(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
