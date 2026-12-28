// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Linux `umount2(2)` path, implementing libfuse's own unmount shape.
//!
//! **The reason this exists at all**: `fuser` 0.18's own unmount
//! calls plain `umount(2)` and only falls back on `EPERM`, holds the
//! `/dev/fuse` fd open across the call, and `Drop for Mount` merely
//! `warn!`s on failure — so a busy root unmount returns `EBUSY` and
//! the daemon exits 0 with the mount still in place. Closing the fd
//! first is the caller's job; this file owns the syscall.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::mount::{MntFlags, umount2};

use crate::UnmountAction;

/// The `fusermount` helper binaries this module may run, in the order it
/// tries them, as ABSOLUTE paths — never bare names.
///
/// **Why absolute, and why a fixed list.** `Command::new("fusermount3")`
/// resolves the name through the process's INHERITED `PATH`. `gran
/// umount` can run as root (a root-owned systemd unit, or a `sudo`
/// invocation that keeps the caller's environment), and if `PATH` then
/// begins with any directory the caller can write, an attacker-supplied
/// binary is executed with this process's credentials. Even an
/// UNPRIVILEGED fake is a defect on its own: one that simply exits `0`
/// reproduces exactly the false-success this whole module exists to
/// prevent — `detach_unmount` would report the mount detached having
/// detached nothing.
///
/// The list is a compile-time constant for the same reason it is not an
/// environment variable (the way `fuser`'s own `FUSERMOUNT_PATH` is) and
/// not a public parameter: a gate whose set the caller picks is not a
/// gate. [`fusermount_lazy_unmount_with`] takes the list as an argument
/// so this module's tests (now `unmount/tests.rs`) can drive it with fakes, and it is private —
/// the only production call site is [`fusermount_lazy_unmount`], which
/// passes this constant and nothing else.
///
/// Both spellings of both names are listed because `/bin` is a symlink
/// to `/usr/bin` on merged-`/usr` distributions and a real directory on
/// the rest, and because a mount created through `fuser`'s legacy
/// `fusermount` binary-name resolution can only be detached by also
/// trying that name (see [`detach_unmount`]'s doc comment).
const FUSERMOUNT_CANDIDATES: &[&str] = &[
    "/usr/bin/fusermount3",
    "/bin/fusermount3",
    "/usr/bin/fusermount",
    "/bin/fusermount",
];

/// How long one `fusermount` helper may run before it counts as hung.
///
/// A mount needs no longer, and a lazy unmount detaches without waiting for
/// the filesystem to go idle. The lazy unmount in this module kills its helper
/// then. A caller that waits for a helper it cannot kill can use the same
/// time.
pub const FUSERMOUNT_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest wait between two checks for a running helper's exit. The
/// last wait is cut to the time left before the timeout.
const FUSERMOUNT_POLL: Duration = Duration::from_millis(10);

/// Failure detaching the mount at a target path.
#[derive(Debug)]
pub enum UnmountError {
    /// The caller could not confirm the target before an attempt.
    TargetCheck(std::io::Error),
    /// The target could not be resolved to an absolute path (this never
    /// touches the filesystem — [`std::path::absolute`] is lexical only —
    /// so the only realistic cause is `getcwd(2)` failing on a relative
    /// target, e.g. because the current directory was itself removed).
    AbsolutePath(std::io::Error),
    /// The absolute target does not end in an ordinary named component:
    /// it is a root (`/`, `//`) or it ends in `..`. Neither names a
    /// mountpoint this function is willing to act on — `gran umount /`
    /// is not a thing this function does, and a `..`-terminated spelling
    /// asks the kernel to re-resolve the path in a way the parent check
    /// below cannot vouch for.
    NoFinalComponent {
        /// The lexically-absolute form of the caller's input.
        requested: PathBuf,
    },
    /// `std::fs::canonicalize` on the target's PARENT directory failed —
    /// most commonly because the parent does not exist.
    ///
    /// **The parent, never the target.** The target is a FUSE mountpoint
    /// and may be wedged; see [`detach_unmount`]'s doc comment for why
    /// nothing on the path to the syscall is allowed to stat it.
    CanonicalizeParent {
        /// The lexical parent that could not be resolved.
        parent: PathBuf,
        /// Why it could not be resolved.
        source: std::io::Error,
    },
    /// The target's parent directory is not its own canonical form: its
    /// fully symlink- and `..`-resolved spelling does not byte-for-byte
    /// match the lexical one. A symlink anywhere in the ancestor chain,
    /// or a `..` component, produces exactly this — and neither is safe
    /// to unmount through, because `UMOUNT_NOFOLLOW` protects only the
    /// FINAL component and the kernel traverses ancestors regardless.
    ParentNotCanonical {
        /// The lexically-absolute form of the caller's input.
        requested: PathBuf,
        /// The lexical parent of that input.
        lexical_parent: PathBuf,
        /// What that parent actually resolves to on disk.
        canonical_parent: PathBuf,
    },
    /// `umount2(2)` failed with something other than `EPERM` (`EPERM` is
    /// not an error here — it is what routes to the `fusermount3`/
    /// `fusermount` fallback below, the same shape libfuse itself uses).
    Umount2(Errno),
    /// `umount2(2)` returned `EPERM`, so the fallback was needed, and
    /// none of the fixed absolute helper paths in `FUSERMOUNT_CANDIDATES`
    /// exists on this system. `PATH` is deliberately NOT consulted, so
    /// "the helper is installed somewhere else" is reported here rather
    /// than papered over by running whatever `PATH` happens to name.
    NoFusermountHelper {
        /// Every candidate path that was looked for and not found.
        searched: Vec<PathBuf>,
    },
    /// No `fusermount` helper on this system confirmed the unmount. Each
    /// attempt is carried separately, naming the absolute binary it ran,
    /// rather than collapsing to whichever failed last. The search ends early
    /// at a helper that did not report how it ended.
    FusermountFallbackFailed {
        /// One entry per helper that was actually run, in the order run.
        attempts: Vec<FusermountAttempt>,
    },
    /// A `fusermount` helper was still running when its timeout elapsed.
    /// This module then tried to kill and reap it, with the result in
    /// `reap`, and tried no later candidate.
    ///
    /// The later candidates are the same helper under another spelling
    /// (`/bin` and `/usr/bin` are one directory on merged-`/usr`
    /// distributions, and `fusermount` is usually a link to
    /// `fusermount3`), so trying them would most likely hang again and
    /// multiply the time a hung helper holds up teardown.
    ///
    /// The helper may have detached the mount before it was killed, so this
    /// error does not show that the mount is still attached.
    FusermountTimedOut {
        /// The absolute path of the helper that did not exit in time.
        binary: PathBuf,
        /// How long it was given to exit, not counting the kill and reap.
        timeout: Duration,
        /// The helpers tried before it, in order, with how each failed: it
        /// exited reporting failure or could not be started.
        attempts: Vec<FusermountAttempt>,
        /// `Ok` once the helper was killed and reaped; the error if it
        /// could not be.
        reap: std::io::Result<()>,
    },
    /// [`unmount_unused`] marked a mount for expiry, removed nothing and cannot
    /// tell that it took the mark back. The next such call by any program
    /// removes a marked mount if nothing uses it before.
    ExpiryMarkLeft {
        /// Why the mark can still be there.
        source: std::io::Error,
        /// Why nothing was removed. `None` if the mount had gone by itself.
        cause: Option<Box<UnmountError>>,
    },
}

/// One helper run that did not confirm the unmount.
#[derive(Debug)]
pub struct FusermountAttempt {
    /// The absolute path of the helper binary this attempt ran. Reported
    /// so a caller (and this module's own tests) can see that the binary
    /// came from `FUSERMOUNT_CANDIDATES` and not from `PATH`.
    pub binary: PathBuf,
    /// How the attempt failed.
    pub outcome: FusermountOutcome,
}

/// The ways one `fusermount` helper run can end before its timeout without
/// confirming the unmount.
#[derive(Debug)]
pub enum FusermountOutcome {
    /// The binary could not be spawned (it vanished between the
    /// existence check and the spawn, or is not executable).
    Spawn(std::io::Error),
    /// The binary was started, but checking whether it had exited failed,
    /// so how it ended is unknown.
    Wait {
        /// Why the check failed.
        source: std::io::Error,
        /// `Ok` once the helper was killed and reaped; the error if it
        /// could not be.
        reap: std::io::Result<()>,
    },
    /// The binary ran and exited reporting failure, or a signal ended it.
    Failed(ExitStatus),
}

impl FusermountOutcome {
    /// Whether the helper can have unmounted the mount without reporting it. It
    /// could not be waited for, or a signal ended it.
    fn is_unknown(&self) -> bool {
        match self {
            Self::Spawn(_) => false,
            Self::Wait { .. } => true,
            Self::Failed(status) => status.code().is_none(),
        }
    }
}

impl fmt::Display for FusermountOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FusermountOutcome::Spawn(err) => write!(f, "could not be started: {err}"),
            FusermountOutcome::Wait { source, reap } => {
                write!(f, "could not be waited for: {source}")?;
                match reap {
                    Ok(()) => write!(f, " (it was killed and reaped)"),
                    Err(err) => write!(f, " (it could not be killed and reaped: {err})"),
                }
            }
            FusermountOutcome::Failed(status) => write!(f, "exited with {status}"),
        }
    }
}

impl fmt::Display for FusermountAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.binary.display(), self.outcome)
    }
}

impl fmt::Display for UnmountError {
    /// Describes the failed path check, syscall or helper attempt.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnmountError::TargetCheck(err) => write!(f, "could not confirm the target: {err}"),
            UnmountError::AbsolutePath(err) => {
                write!(f, "could not resolve the target to an absolute path: {err}")
            }
            UnmountError::NoFinalComponent { requested } => write!(
                f,
                "refusing to unmount {}: it does not name a mountpoint -- it is a filesystem \
                 root, or it ends in `..`, and neither is something this command unmounts",
                requested.display()
            ),
            UnmountError::CanonicalizeParent { parent, source } => write!(
                f,
                "could not resolve the target's parent directory {} to its canonical \
                 (symlink-free) form: {source}",
                parent.display()
            ),
            UnmountError::ParentNotCanonical {
                requested,
                lexical_parent,
                canonical_parent,
            } => write!(
                f,
                "refusing to unmount {}: its parent directory {} resolves to {}, which is a \
                 different path -- a symlink somewhere in the ancestor chain, or a `..` \
                 component, would produce exactly this mismatch, and neither is safe to \
                 unmount through",
                requested.display(),
                lexical_parent.display(),
                canonical_parent.display()
            ),
            UnmountError::Umount2(errno) => write!(f, "umount2 failed: {errno}"),
            UnmountError::NoFusermountHelper { searched } => {
                write!(
                    f,
                    "umount2 was refused and no fusermount helper is installed at any of the \
                     paths this command will run ("
                )?;
                for (index, path) in searched.iter().enumerate() {
                    if index > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}", path.display())?;
                }
                write!(
                    f,
                    "); PATH is deliberately not searched, because this command can run as root"
                )
            }
            UnmountError::FusermountFallbackFailed { attempts } => {
                write!(f, "no fusermount helper confirmed the unmount:")?;
                for (index, attempt) in attempts.iter().enumerate() {
                    if index > 0 {
                        write!(f, ";")?;
                    }
                    write!(f, " {attempt}")?;
                }
                Ok(())
            }
            UnmountError::FusermountTimedOut {
                binary,
                timeout,
                attempts,
                reap,
            } => {
                write!(
                    f,
                    "fusermount helper {} did not exit within {timeout:?}",
                    binary.display()
                )?;
                match reap {
                    Ok(()) => write!(f, "; it was killed and reaped")?,
                    Err(err) => write!(f, "; it could not be killed and reaped: {err}")?,
                }
                for attempt in attempts {
                    write!(f, "; before it, {attempt}")?;
                }
                Ok(())
            }
            UnmountError::ExpiryMarkLeft { source, cause } => {
                if let Some(cause) = cause {
                    write!(f, "{cause}. ")?;
                }
                write!(
                    f,
                    "The expiry mark that this command set can still be on the mount: {source}"
                )
            }
        }
    }
}

impl std::error::Error for UnmountError {}

impl UnmountError {
    /// Whether an open file or another mount can be the reason. A helper that
    /// reported a failure does not say why, so that counts too.
    #[must_use]
    pub fn may_be_in_use(&self) -> bool {
        match self {
            Self::ExpiryMarkLeft { cause, .. } => {
                cause.as_ref().is_some_and(|cause| cause.may_be_in_use())
            }
            Self::Umount2(errno) => matches!(errno, Errno::EBUSY | Errno::EAGAIN),
            Self::FusermountFallbackFailed { attempts } => attempts.iter().any(|attempt| {
                matches!(attempt.outcome, FusermountOutcome::Failed(_))
                    && !attempt.outcome.is_unknown()
            }),
            _ => false,
        }
    }

    /// Whether the mount can be gone in spite of the error, because a helper
    /// did not report how it ended.
    #[must_use]
    pub fn leaves_result_unknown(&self) -> bool {
        match self {
            Self::FusermountTimedOut { .. } => true,
            Self::FusermountFallbackFailed { attempts } => {
                attempts.iter().any(|attempt| attempt.outcome.is_unknown())
            }
            _ => false,
        }
    }
}

/// Splits `target` into a canonical parent directory and a final
/// component, and returns the two joined back together — the path
/// `umount2(2)` will be given.
///
/// **The mountpoint itself is never touched.** See [`detach_unmount`]'s
/// doc comment: this is the whole point of the function.
fn resolve_target(target: &Path) -> Result<PathBuf, UnmountError> {
    // Lexical only: `std::path::absolute` reads `getcwd(2)` for a
    // relative input and otherwise performs no filesystem access at all.
    let requested = std::path::absolute(target).map_err(UnmountError::AbsolutePath)?;

    // Split lexically. `Components` normalises away trailing separators
    // and `.` components as it iterates, so `/mnt/gran/` and `/mnt/gran`
    // both yield the same (parent, final) pair -- which is what removes
    // the trailing-separator bypass entirely rather than trying to
    // detect it: the path handed to the kernel below is rebuilt from the
    // pair and can no longer carry a trailing separator. `..` and a
    // bare root are the two spellings with no ordinary final component,
    // and both are refused.
    let (lexical_parent, final_component) = {
        let mut components = requested.components();
        match components.next_back() {
            Some(Component::Normal(name)) => {
                (components.as_path().to_path_buf(), name.to_os_string())
            }
            _ => {
                return Err(UnmountError::NoFinalComponent {
                    requested: requested.clone(),
                });
            }
        }
    };

    // The ONE filesystem access on the path to the syscall, and it is on
    // the PARENT: an ordinary directory on an ordinary filesystem, not
    // the FUSE mountpoint.
    let canonical_parent = std::fs::canonicalize(&lexical_parent).map_err(|source| {
        UnmountError::CanonicalizeParent {
            parent: lexical_parent.clone(),
            source,
        }
    })?;
    if canonical_parent != lexical_parent {
        return Err(UnmountError::ParentNotCanonical {
            requested,
            lexical_parent,
            canonical_parent,
        });
    }

    Ok(canonical_parent.join(final_component))
}

/// Detaches the FUSE mount at `target`, following libfuse's own shape:
/// `umount2(target, MNT_DETACH | UMOUNT_NOFOLLOW)` first, and on `EPERM`
/// — which is what an unprivileged caller always gets from the raw
/// syscall on Linux — the setuid `fusermount3 -u -z --` helper, and if
/// THAT fails too, the plain `fusermount -u -z --` alias (fuser's own
/// mount path resolves either name — see `FUSERMOUNT_BIN`/
/// `FUSERMOUNT3_BIN` in fuser's `fuse_pure.rs` — so a mount made through
/// the legacy binary can only ever be detached by also trying it here).
/// The helpers are run from the fixed absolute paths in
/// `FUSERMOUNT_CANDIDATES`, never through `PATH`, and each run is
/// given `FUSERMOUNT_TIMEOUT` to exit. If a helper is still running then,
/// this function tries to kill and reap it, reports the result, and stops
/// the fallback there. The timeout does not bound that cleanup: the reap
/// waits for as long as the killed helper takes to exit.
///
/// `target` is resolved to an absolute path FIRST, before any of that.
/// This is not cosmetic: a relative, `-`-leading spelling (e.g. `-V`)
/// passed bare to `fusermount3` is parsed as an option rather than a
/// path — so a successful option invocation need not unmount anything.
/// Resolving to an absolute path means a `-`-leading spelling cannot
/// arise at all (an absolute path always starts with `/`); the
/// `--` terminator on every fallback call below is the second,
/// independent line of defence.
///
/// # The path guard: canonicalise the PARENT, never the target
///
/// The absolute target is split into a parent directory and a final
/// component, the PARENT is canonicalised, and the canonical parent is
/// required to match the lexical one byte for byte. The syscall is then
/// given `canonical_parent.join(final_component)`.
///
/// **Nothing on the path to the syscall stats the mountpoint**, and that
/// is a hard requirement, not an optimisation. The target of a `gran
/// umount` is by definition a FUSE mountpoint, and it may be wedged:
/// once its daemon dies, is killed, or deadlocks, anything reaching INTO
/// the filesystem either fails with `ENOTCONN` (the connection was
/// aborted) or never returns at all (the connection is up and nobody is
/// answering). Both shapes were built and measured directly, in a
/// privileged container with `/dev/fuse`: on an aborted mount `lstat`
/// returns `ENOTCONN`; on an unanswered one `lstat` hangs until killed.
/// A userspace probe of the target on the way to the syscall would
/// therefore turn "recover a wedged mount" — the single case a lazy
/// forced unmount exists for — into an error or a hang. The kernel's own
/// `umount2` path resolution stops AT the mountpoint instead of entering
/// the filesystem, so the syscall is safe on a wedged mount; only
/// userspace probing of the target is not.
///
/// The guard canonicalises only the parent, so recovery does not depend
/// on how `realpath` inspects a potentially wedged mountpoint.
///
/// What the parent comparison is guarding against: `gran umount` can run
/// as root against a mountpoint under a user-writable directory, and
/// `UMOUNT_NOFOLLOW` only protects the FINAL path component — the kernel
/// still traverses symlinks in every intermediate component, and
/// `std::path::absolute` is lexical, so it neither resolves nor rejects a
/// symlinked ancestor. An unprivileged user who owns any ancestor could
/// otherwise replace it with a symlink and choose which mount the root
/// process detaches. Requiring the parent to be its own canonical form
/// rejects a symlink ANYWHERE in the ancestor chain and any `..`
/// component in one comparison. `UMOUNT_NOFOLLOW` then guards the final
/// component, which is exactly and only what that flag does — so between
/// them the whole path is covered.
///
/// A trailing separator is handled by construction rather than by
/// detection. `std::path::absolute` preserves a trailing `/`, and the
/// kernel then dereferences a symlinked final component DESPITE
/// `UMOUNT_NOFOLLOW` (measured: `umount2("/tmp/link", NOFOLLOW)` is
/// refused with `EINVAL`; the same call on `"/tmp/link/"` dereferences
/// the symlink and succeeds). The split above discards the separator —
/// the path passed to the syscall is rebuilt from a parent and a single
/// component and cannot carry one — so the bypass has no spelling left.
///
/// # The residual, which is NOT closed
///
/// The parent comparison is a check-then-use. The check runs, and then
/// `umount2(2)` resolves the path again for itself; between those two
/// moments an attacker who owns an ancestor directory can swap that
/// component. **This is not a one-shot race they have to win on the
/// first try.** Nothing stops them exchanging a real directory and a
/// symlink in a loop, as fast as the kernel will let them, and
/// re-running that loop on every invocation of `gran umount` until one
/// lands. What the comparison buys is that a symlink planted and left in
/// place is refused outright, and that the window they must hit is
/// microseconds wide instead of unbounded. That raises the cost and
/// narrows the window. It does not close the class.
///
/// The complete fix is a resolution primitive that binds the check and
/// the use to the same object: `openat2(2)` with `RESOLVE_NO_SYMLINKS`
/// (nix 0.31.3 exposes this safely as `nix::fcntl::openat2`, `OpenHow`
/// and `ResolveFlag`; `unsafe` is therefore NOT the obstacle for this
/// option), or
/// a component-wise `O_NOFOLLOW | O_DIRECTORY` walk ending in an
/// operation relative to the resulting directory fd. Neither is taken,
/// for one reason: **`umount2(2)` takes a PATH, not a file descriptor.**
/// There is no `fumount2` and no `AT_`-style variant, so an fd obtained
/// by a symlink-free resolution cannot be handed to the syscall. Getting
/// back to a path means `/proc/self/fd/N` or a `fchdir`-relative
/// spelling, and this module has NOT established that either preserves
/// the binding through `umount2`'s own `LOOKUP_MOUNTPOINT` resolution
/// (and `fchdir` is process-global state this function cannot assume it
/// owns exclusively). Until that is established and tested, the residual
/// stands, and it is an ancestor-directory TOCTOU.
///
/// The caller owns mount identification. `gran umount` checks the FUSE
/// type and source label before calling this function. The daemon checks
/// its startup identity when available and uses
/// [`detach_unmount_with_retry_check`] to repeat that check on helper retries.
///
/// # Errors
///
/// Returns [`UnmountError`] if the target cannot be resolved to an
/// absolute path, does not end in an ordinary named component, has a
/// parent that cannot be canonicalised or is not already its own
/// canonical form, or if neither `umount2` nor any installed
/// `fusermount` helper detaches the mount, including when a helper is
/// still running when its timeout elapses.
pub fn detach_unmount(target: &Path) -> Result<(), UnmountError> {
    detach_unmount_with_retry_check(target, || Ok(UnmountAction::Proceed)).map(|_| ())
}

/// How a checked unmount completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachOutcome {
    /// The syscall or a helper reported success.
    Detached,
    /// The original mount disappeared before the attempt.
    AlreadyGone,
}

/// Detaches as [`detach_unmount`] does, rechecking the target before each helper.
///
/// The caller checks the initial target before calling. After a permission
/// failure each helper resolves the path afresh, so each needs a fresh check.
/// A check and the subsequent path operation are separate. If the original
/// mount disappeared, returns [`DetachOutcome::AlreadyGone`] without retrying.
///
/// # Errors
///
/// Returns [`UnmountError::TargetCheck`] on the first failed retry check,
/// or the same errors as [`detach_unmount`].
pub fn detach_unmount_with_retry_check(
    target: &Path,
    check: impl Fn() -> std::io::Result<UnmountAction>,
) -> Result<DetachOutcome, UnmountError> {
    let resolved = resolve_target(target)?;
    match umount2(&resolved, MntFlags::MNT_DETACH | MntFlags::UMOUNT_NOFOLLOW) {
        Ok(()) => Ok(DetachOutcome::Detached),
        Err(Errno::EPERM) => fusermount_lazy_unmount(&resolved, check),
        Err(errno) => Err(UnmountError::Umount2(errno)),
    }
}

/// How many calls [`unmount_unused`] makes at most. Two are enough unless the
/// mount is used or replaced between them.
const EXPIRE_CALLS: u32 = 10;

/// Unmounts the mount at `target` if nothing uses it, and never detaches one
/// that is in use.
///
/// It calls `umount2(target, MNT_EXPIRE | UMOUNT_NOFOLLOW)`, usually twice, with
/// a fresh `check` before each call. If the mount carries no mark yet, the call
/// removes nothing: it marks the mount and fails with `EAGAIN`. A call removes
/// only a mount that carries a mark and was not used since. Each call looks up
/// the path again. A mount without a mark that takes the place after a `check`
/// is only marked. An open file or a mount attached to it fails with `EBUSY`.
///
/// Without the privilege for `umount2(2)`, `fusermount` runs without `-z`,
/// with `check` before each helper as in [`detach_unmount_with_retry_check`].
/// A helper takes only a path, so an unused mount that takes the place between
/// `check` and the helper is removed.
///
/// If this function removes nothing, it takes its own mark back. It can only
/// reach the mount on top. One that was covered after the first call can keep
/// it, and the error says so. One that was moved keeps it without a word.
///
/// The kernel cannot tell whose mark a mount carries. So this limit holds for
/// every call, not only for the first: a mount that carries a mark, and that
/// takes the place between a `check` and the call after it, is removed by that
/// call if nothing uses it. Some other program can have marked it. So can an
/// earlier call of this function, if the mount took the place once before, after
/// an earlier `check`, and went away again.
///
/// # Errors
///
/// [`UnmountError::TargetCheck`] when `check` fails, [`UnmountError::Umount2`]
/// with `EBUSY` while the mount is in use, or with `EAGAIN` when it was used
/// or replaced during every attempt, [`UnmountError::ExpiryMarkLeft`] when the
/// mark can still be there, and otherwise the errors of
/// [`detach_unmount`].
pub fn unmount_unused(
    target: &Path,
    check: impl Fn() -> std::io::Result<UnmountAction>,
) -> Result<DetachOutcome, UnmountError> {
    unmount_unused_with(FUSERMOUNT_CANDIDATES, target, check)
}

/// [`unmount_unused`] with the helpers as an argument, for the reason that
/// [`fusermount_lazy_unmount_with`] gives.
fn unmount_unused_with(
    candidates: &[&str],
    target: &Path,
    check: impl Fn() -> std::io::Result<UnmountAction>,
) -> Result<DetachOutcome, UnmountError> {
    let resolved = resolve_target(target)?;
    let result = expire_with(
        &check,
        || umount2(&resolved, MntFlags::MNT_EXPIRE | MntFlags::UMOUNT_NOFOLLOW),
        || clear_expiry_mark(&resolved),
    );
    match result {
        Err(UnmountError::Umount2(Errno::EPERM)) => {
            fusermount_unmount_with(candidates, FUSERMOUNT_TIMEOUT, &["-u"], &resolved, check)
        }
        result => result,
    }
}

/// Runs the calls of [`unmount_unused`]. Unless the mount was removed, it then
/// tries to take the mark back, and reports a mark that may still be there.
fn expire_with(
    check: impl Fn() -> std::io::Result<UnmountAction>,
    expire: impl Fn() -> nix::Result<()>,
    clear: impl FnOnce() -> std::io::Result<()>,
) -> Result<DetachOutcome, UnmountError> {
    let marked = std::cell::Cell::new(false);
    // Whether the call removed the mount. `false` means that it is marked now.
    let expire = || match expire() {
        Ok(()) => Ok(true),
        Err(Errno::EAGAIN) => {
            marked.set(true);
            Ok(false)
        }
        Err(errno) => Err(UnmountError::Umount2(errno)),
    };
    let result = (|| {
        for _ in 0..EXPIRE_CALLS {
            if check().map_err(UnmountError::TargetCheck)? != UnmountAction::Proceed {
                return Ok(DetachOutcome::AlreadyGone);
            }
            // The very first call succeeds if the mount carried a mark
            // already, from an earlier run or another program. `check` has
            // just accepted the mount, so that is a finished unmount too.
            if expire()? {
                return Ok(DetachOutcome::Detached);
            }
        }
        Err(UnmountError::Umount2(Errno::EAGAIN))
    })();
    if marked.get()
        && !matches!(result, Ok(DetachOutcome::Detached))
        && let Err(source) = clear()
    {
        return Err(UnmountError::ExpiryMarkLeft {
            source,
            cause: result.err().map(Box::new),
        });
    }
    result
}

/// Takes the expiry mark off the mount on top at `target`.
///
/// # Errors
///
/// Fails if that mount cannot be opened, if another one lies below it, which
/// can be the one that was marked, or if the mount table cannot be read.
///
/// A mount that covers a parent folder is not noticed, so the mark can then
/// stay without an error. It does no harm to a later run of this command, which
/// checks the mount before its first call.
///
/// Any use of a mount does that when it ends. An `O_PATH` descriptor is a use
/// that sends no request to the filesystem.
fn clear_expiry_mark(target: &Path) -> std::io::Result<()> {
    use nix::fcntl::{OFlag, open};
    open(
        target,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map(drop)?;
    let table = crate::session_end::read_mountinfo()?;
    if crate::mountinfo_rows_at(&table, target)?.len() > 1 {
        return Err(std::io::Error::other("another mount covers it"));
    }
    Ok(())
}

/// Why one helper run did not confirm the unmount.
#[derive(Debug)]
enum HelperStop {
    /// The helper could not be started or waited for, exited reporting
    /// failure, or was ended by a signal.
    Outcome(FusermountOutcome),
    /// The helper was still running when its timeout elapsed; `reap` is
    /// the result of killing and reaping it.
    TimedOut { reap: std::io::Result<()> },
}

/// Runs `<binary> <flags> -- <target>`, giving it `timeout` to exit, and
/// reports why it did not confirm the unmount.
fn try_fusermount(
    binary: &Path,
    flags: &[&str],
    target: &Path,
    timeout: Duration,
) -> Result<(), HelperStop> {
    let child = Command::new(binary)
        .args(flags)
        .arg("--")
        .arg(target)
        .spawn()
        .map_err(|err| HelperStop::Outcome(FusermountOutcome::Spawn(err)))?;
    finish_helper(child, timeout)
}

/// Gives a started helper `timeout` to exit and reports how it ended.
///
/// This function owns the child's cleanup. If the helper is still running
/// when the timeout elapses, or cannot be waited for, it is killed and
/// reaped, and the returned value carries the result of that.
fn finish_helper(mut child: Child, timeout: Duration) -> Result<(), HelperStop> {
    match wait_within(&mut child, timeout) {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(HelperStop::Outcome(FusermountOutcome::Failed(status))),
        Ok(None) => Err(HelperStop::TimedOut {
            reap: kill_and_reap(&mut child),
        }),
        Err(source) => Err(HelperStop::Outcome(FusermountOutcome::Wait {
            source,
            reap: kill_and_reap(&mut child),
        })),
    }
}

/// Kills `child` and then waits for it to exit.
///
/// `Child::kill` succeeds for a child that has exited but not been reaped.
/// If the kill fails, the child is not waited for, because it may still be
/// running and the wait has no bound. After a kill, the wait lasts until the
/// child leaves any uninterruptible kernel wait it is in.
fn kill_and_reap(child: &mut Child) -> std::io::Result<()> {
    child.kill()?;
    child.wait().map(drop)
}

/// Waits up to `timeout` for `child` to exit. `Ok(None)` means it was still
/// running at a check made once `timeout` had elapsed; it is neither killed
/// nor reaped here.
#[expect(
    clippy::disallowed_methods,
    reason = "monotonic elapsed time for a real helper process, outside simulated logic"
)]
fn wait_within(child: &mut Child, timeout: Duration) -> std::io::Result<Option<ExitStatus>> {
    let started = Instant::now();
    // The sender stays alive, so each receive waits for its whole timeout.
    let (_never, poll) = mpsc::channel::<()>();
    poll_within(
        timeout,
        || child.try_wait(),
        || started.elapsed(),
        |delay| {
            let _ = poll.recv_timeout(delay);
        },
    )
}

/// Calls `check` until it returns a value or an error, or until `elapsed`
/// reaches `timeout`. One last check follows, and `Ok(None)` means that check
/// found nothing.
///
/// Each `wait` is asked for `FUSERMOUNT_POLL` or the time left, whichever is
/// shorter. Time is read from `elapsed`, never counted from the waits, so a
/// wait that overruns uses up the timeout.
fn poll_within<T>(
    timeout: Duration,
    mut check: impl FnMut() -> std::io::Result<Option<T>>,
    elapsed: impl Fn() -> Duration,
    mut wait: impl FnMut(Duration),
) -> std::io::Result<Option<T>> {
    while let Some(remaining) = timeout
        .checked_sub(elapsed())
        .filter(|remaining| !remaining.is_zero())
    {
        if let Some(value) = check()? {
            return Ok(Some(value));
        }
        wait(remaining.min(FUSERMOUNT_POLL));
    }
    check()
}

/// The production fallback: the fixed `FUSERMOUNT_CANDIDATES` list and
/// nothing else.
///
/// `target` must already have been through [`resolve_target`]: this
/// function does no path resolution of its own, and the helper binaries
/// have no `UMOUNT_NOFOLLOW` equivalent — they need the guarded path
/// even more than the raw `umount2` call does.
fn fusermount_lazy_unmount(
    target: &Path,
    check: impl Fn() -> std::io::Result<UnmountAction>,
) -> Result<DetachOutcome, UnmountError> {
    fusermount_lazy_unmount_with(FUSERMOUNT_CANDIDATES, FUSERMOUNT_TIMEOUT, target, check)
}

/// Checks the target before each installed helper and stops on refusal or success.
/// A candidate list lets the tests drive fake helpers without changing `PATH`,
/// and a per-helper timeout lets them drive a hanging one.
///
/// PRIVATE ON PURPOSE. The production call site passes the fixed
/// constant, and no public seam lets a caller choose the binary — a gate
/// whose set the caller picks is not a gate.
///
/// A candidate that is not ABSOLUTE is refused rather than run: that is
/// what makes "`PATH` is never consulted" a property of this mechanism
/// rather than a property of how the constant happens to be spelled
/// today. A candidate that does not exist is skipped, so an
/// installation carrying only one of the two helper names reports the
/// real failure of the one it has, not a spawn error for the one it does
/// not.
///
/// The timeout covers a helper's run, which starts after its check. A
/// candidate still running after `timeout` ends the search, after an attempt
/// to kill and reap it: the target is not checked again and no later
/// candidate is started (see [`UnmountError::FusermountTimedOut`]). A candidate
/// that could not be waited for, or that a signal ended, ends it too.
fn fusermount_lazy_unmount_with(
    candidates: &[&str],
    timeout: Duration,
    target: &Path,
    check: impl Fn() -> std::io::Result<UnmountAction>,
) -> Result<DetachOutcome, UnmountError> {
    fusermount_unmount_with(candidates, timeout, &["-u", "-z"], target, check)
}

/// Runs the helpers as [`fusermount_lazy_unmount_with`] does, with these
/// `flags`.
fn fusermount_unmount_with(
    candidates: &[&str],
    timeout: Duration,
    flags: &[&str],
    target: &Path,
    check: impl Fn() -> std::io::Result<UnmountAction>,
) -> Result<DetachOutcome, UnmountError> {
    try_helpers(candidates, timeout, check, |binary| {
        try_fusermount(binary, flags, target, timeout)
    })
}

/// The search of [`fusermount_lazy_unmount_with`], with `run` for one helper.
fn try_helpers(
    candidates: &[&str],
    timeout: Duration,
    check: impl Fn() -> std::io::Result<UnmountAction>,
    run: impl Fn(&Path) -> Result<(), HelperStop>,
) -> Result<DetachOutcome, UnmountError> {
    let mut attempts = Vec::new();
    let mut searched = Vec::new();
    for candidate in candidates {
        let binary = PathBuf::from(candidate);
        if !binary.is_absolute() || !binary.exists() {
            searched.push(binary);
            continue;
        }
        if check().map_err(UnmountError::TargetCheck)? != UnmountAction::Proceed {
            return Ok(DetachOutcome::AlreadyGone);
        }
        match run(&binary) {
            Ok(()) => return Ok(DetachOutcome::Detached),
            Err(HelperStop::Outcome(outcome)) => {
                // One whose end is unknown may have unmounted the mount. The
                // next check could refuse for that and hide it.
                let unknown = outcome.is_unknown();
                attempts.push(FusermountAttempt { binary, outcome });
                if unknown {
                    break;
                }
            }
            Err(HelperStop::TimedOut { reap }) => {
                return Err(UnmountError::FusermountTimedOut {
                    binary,
                    timeout,
                    attempts,
                    reap,
                });
            }
        }
    }
    if attempts.is_empty() {
        Err(UnmountError::NoFusermountHelper { searched })
    } else {
        Err(UnmountError::FusermountFallbackFailed { attempts })
    }
}

/// Is `path` a mount point right now, according to the kernel?
///
/// `Ok(true)` when field 5 (the mount point) of some `/proc/self/mountinfo`
/// line decodes to exactly `path`'s bytes, `Ok(false)` when no line does,
/// and `Err` when the answer could not be obtained at all — mountinfo
/// unreadable, or a row not in the format the kernel writes.
/// "Could not look" is never reported as "not mounted": every caller in
/// this crate's tests removes a scratch directory on `Ok(false)` ONLY, so a
/// blind check can never license `remove_dir_all` against a possibly-live
/// mount, and a "still mounted" assertion fails loudly on an unreadable
/// mountinfo rather than passing vacuously.
///
/// Shared by this module's tests (out of line at `unmount/tests.rs`) and by
/// `mechanism.rs` (which cannot reach into a `mod tests`), hence file scope,
/// `pub(crate)`, test-only. The row parser is the session-end module's, which
/// production uses to tell whether a session's mount is still listed.
#[cfg(test)]
pub(crate) fn mount_state(path: &Path) -> std::io::Result<bool> {
    let mountinfo = std::fs::read("/proc/self/mountinfo")?;
    crate::session_end::mountinfo_lists(&mountinfo, path)
}

#[cfg(test)]
mod tests;
