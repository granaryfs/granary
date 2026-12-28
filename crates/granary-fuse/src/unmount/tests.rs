// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::unmount` — the Linux `umount2(2)` path implementing
//! libfuse's own unmount shape (the PARENT `unmount.rs`'s test-only
//! `mount_state`, shared with `mechanism.rs`, stays at file scope and is
//! not part of this module; the mountinfo parser it calls is
//! `session_end.rs`'s, and its rows are there).
//!
//! Out-of-line: `granary-fuse`'s non-test artifact
//! has a workspace consumer (`granary-client`), so
//! the module's own tests move out of the parent file
//! while it keeps its path and declares `#[cfg(test)]
//! mod tests;` — the sibling-directory form.

use std::cell::Cell;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use nix::sys::wait::waitpid;
use nix::unistd::{Pid, Uid, setuid};

use super::{FusermountOutcome, UnmountError, detach_unmount, mount_state};
use crate::{DetachOutcome, UnmountAction, expire_once};

// This crate cannot be unit-tested on macOS: the whole module is
// `#[cfg(target_os = "linux")]`. These tests only compile and run
// under Linux CI; on the dev machine, `cargo check --target
// x86_64-unknown-linux-gnu` is the type-check proof instead.
//
// SEVERAL tests below need root: creating a bind mount, mounting a
// daemonless FUSE filesystem, or dropping privilege irreversibly all
// need `CAP_SYS_ADMIN`/`CAP_SETUID`. Each checks for it and SKIPS
// with a printed reason rather than silently asserting nothing — a
// skipped test is not the same claim as one that verified the
// behaviour, and the difference belongs in the test's own output.
//
// TESTS THAT CALL `setuid` RELY ON PROCESS-PER-TEST ISOLATION.
// `setuid(2)` drops privilege for the WHOLE calling process,
// irreversibly, and this workspace's test runner is `cargo nextest
// run` (required for process-per-test isolation), which gives every
// `#[test]` its own process. Under that runner a privilege drop in
// one test cannot reach any other test. Do not run this file's tests
// with plain `cargo test` sharing one process across threads; that
// would leak a dropped-privilege state into whichever test happens to
// run next on the same thread.

/// Prints a reason and returns `false` rather than asserting nothing:
/// several tests below need to start as root (to create a mount, or
/// to drop privilege irreversibly), and a `#[test]` that silently
/// "passes" on a machine that cannot supply that precondition is not
/// the same claim as one that verified the behaviour.
fn require_root(test_name: &str) -> bool {
    if Uid::effective().is_root() {
        true
    } else {
        eprintln!(
            "SKIPPED {test_name}: needs to start as root (mount \
             creation or an irreversible privilege drop both need \
             CAP_SYS_ADMIN / CAP_SETUID) — NOT EXECUTED on this run"
        );
        false
    }
}

/// Creates and returns a scratch directory unique to the CALLING TEST
/// and to this specific call, under a CANONICAL base, and verified to
/// be a real, freshly made directory before handing it back.
///
/// The predecessor of this function only ever COMPUTED a path
/// (`std::env::temp_dir().join(a-fixed-per-test-label)`) and left
/// creating it to each caller via `create_dir_all` — which descends
/// into a pre-existing path, symlink or not, rather than refusing
/// it. Its own doc comment reasoned about a stale leftover from a
/// crashed prior run, never about a HOSTILE one: any unprivileged
/// local user can predict that exact `/tmp` path (the label
/// is a literal in this source file) and pre-plant a symlink
/// at it before a root test run starts, and this function's
/// callers go on to `mount` and `remove_dir_all` inside
/// whatever that resolves to, as root.
///
/// This function closes that in three parts:
///
/// - **`create_dir`, never `create_dir_all`.** `create_dir` FAILS if
///   the path already exists — a pre-planted symlink or directory is
///   refused outright rather than silently reused or descended into.
///   `std::process::id()` plus a per-process-call atomic counter make
///   the name unpredictable enough in practice that a would-be
///   attacker cannot usefully pre-plant at the exact path this call
///   will use, but the refusal above is the load-bearing half: even
///   a correct guess is refused, not exploited. (`process::id` is
///   otherwise banned by the workspace's `disallowed-methods` lint as an
///   ambient-input seam for a hashed/signed preimage, which this is not — it names a
///   throwaway test fixture, the same exception the rest of the
///   workspace's test suites already take, e.g.
///   `granary-bench/tests/smoke.rs::scratch`.)
/// - **Verify what `create_dir` just made is really a directory**,
///   via `symlink_metadata` (which, unlike `metadata`, does not
///   itself follow a final symlink). This is defence in depth against
///   the narrow window between `create_dir` returning and this check
///   running, not a claim that the window is closed — the same
///   check-then-use residual [`super::detach_unmount`] documents for
///   its parent check applies here too.
/// - **A CANONICAL base.** `detach_unmount` now requires a target's
///   parent to be its own canonical form, so a fixture built under a
///   symlinked temp directory (a `TMPDIR` pointing through one, or a
///   `/tmp` that is itself a link) would be refused for a reason that
///   has nothing to do with the property under test. Canonicalising
///   the base once here keeps every fixture's parent canonical by
///   construction.
#[expect(
    clippy::disallowed_methods,
    reason = "test scratch-dir naming; disallowed_methods has no allow-in-tests knob"
)]
fn scratch_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::fs::canonicalize(std::env::temp_dir())
        .expect("canonicalize the temp directory these fixtures live under");
    create_verified_scratch_dir(base.join(format!(
        "granary-fuse-unmount-test-{label}-{}-{n}",
        std::process::id()
    )))
}

/// The actual create-and-verify mechanism, split out of `scratch_dir`
/// so it is unit-testable directly on a PATH THE TEST CHOOSES, rather
/// than only ever on `scratch_dir`'s own unpredictable pid+counter
/// name (see `create_verified_scratch_dir_refuses_a_preplanted_symlink`
/// below, which pre-plants a symlink at a path it controls and
/// asserts this function refuses it).
fn create_verified_scratch_dir(dir: PathBuf) -> PathBuf {
    std::fs::create_dir(&dir).expect(
        "create a fresh, exclusively-owned scratch directory (refused if the \
         path already exists, planted or stale)",
    );
    let file_type = std::fs::symlink_metadata(&dir)
        .expect("stat the directory this call just created")
        .file_type();
    assert!(
        file_type.is_dir(),
        "scratch directory {} was replaced between creation and this check — refusing to use it",
        dir.display()
    );
    dir
}

/// Writes an executable `/bin/sh` stand-in for a `fusermount` helper
/// that appends `<name>:<code>` to `log` and exits `code`.
///
/// The private `fusermount_lazy_unmount_with`
/// seam takes its candidate list as an
/// argument, so the fakes live in the test's
/// own scratch directory and are handed to it
/// directly: the two dispatch tests below
/// need no fake on `PATH`, no root and no
/// real mount, and no external harness is
/// involved.
fn write_fake_helper(path: &Path, name: &str, log: &Path, code: i32) {
    let script = format!(
        "#!/bin/sh\nprintf '{name}:{code}\\n' >> '{}'\nexit {code}\n",
        log.display()
    );
    std::fs::write(path, script).expect("write the fake fusermount helper");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("make the fake fusermount helper executable");
}

#[test]
fn nonexistent_target_fails_without_panicking() {
    let target = Path::new("/nonexistent/granary-fuse-unmount-test-target");
    match detach_unmount(target) {
        Ok(()) => panic!("umount2 on a nonexistent path must not report success"),
        // The guard canonicalises the target's PARENT, so a target
        // whose parent never existed fails HERE rather than reaching
        // `umount2` at all. Before any of this the same input
        // reached the kernel and came back ENOENT or EINVAL (kernel
        // path resolution fails before any capability check runs
        // against a path that does not exist, on BOTH a root and
        // an unprivileged caller); the practical meaning ("no such
        // target") is unchanged, only which layer reports it. The
        // fusermount fallback must not even fire here. Tightened
        // from a blanket `Err(_) => {}`: that catch-all is what
        // made several of this module's own defects invisible
        // to this suite.
        Err(UnmountError::CanonicalizeParent { parent, source }) => {
            assert_eq!(parent, Path::new("/nonexistent"));
            assert_eq!(
                source.kind(),
                std::io::ErrorKind::NotFound,
                "unexpected canonicalize failure: {source}"
            );
        }
        Err(other) => panic!("expected CanonicalizeParent(NotFound), got {other:?}"),
    }
}

/// The attack `create_verified_scratch_dir` refuses: a path is pre-planted as a symlink
/// before the real caller ever runs `create_dir` on it. The
/// predecessor of `create_verified_scratch_dir`
/// (`create_dir_all` with no verification) let this through
/// silently — `create_dir_all` treats an existing path that already
/// resolves to a directory (symlink or not) as success, since it
/// checks via `metadata`, which FOLLOWS the symlink. This test
/// exercises the mechanism directly, on a path it controls, rather
/// than trying to predict `scratch_dir`'s own pid+counter name.
///
/// No cleanup on the panic path below: `#[should_panic]` unwinds
/// past it, and the container directory used to hold the planted
/// symlink is uniquely named (via `scratch_dir` itself) and left for
/// the ephemeral test environment to reclaim, the same "best-effort
/// only" posture every other test in this file already takes for
/// its OWN cleanup.
#[test]
#[should_panic(expected = "create a fresh, exclusively-owned scratch directory")]
fn create_verified_scratch_dir_refuses_a_preplanted_symlink() {
    let container = scratch_dir("preplant-container");
    let attacked = container.join("attacked");
    std::os::unix::fs::symlink("/tmp", &attacked).expect("plant the hostile symlink");

    let _ = create_verified_scratch_dir(attacked);
}

/// `/`, `//` and any `..`-terminated spelling have no ordinary final
/// component, so there is no (parent, name) pair to guard and no
/// mountpoint being named. They are refused before any syscall.
///
/// **Driven through the private `resolve_target`, deliberately, not
/// through `detach_unmount`.** The mutation that proves this guard is
/// "delete the refusal", and if that mutation were applied to a test
/// calling `detach_unmount("/")` as root, the run would reach
/// `umount2("/", MNT_DETACH)` — whose Linux special case for the
/// process's own root is a remount, not a no-op. Proving a guard must
/// not require arming the thing it guards against.
#[test]
fn a_target_with_no_ordinary_final_component_is_refused() {
    for spelling in ["/", "//", "///", "/tmp/..", "/tmp/gran/.."] {
        match super::resolve_target(Path::new(spelling)) {
            Err(UnmountError::NoFinalComponent { requested }) => {
                assert!(requested.is_absolute(), "{spelling}: {requested:?}");
            }
            other => panic!(
                "`{spelling}` names no mountpoint and must be refused before any \
                 syscall; got {other:?}"
            ),
        }
    }
}

/// A `..` component in an ANCESTOR is refused by the byte-for-byte
/// parent comparison — `std::path::absolute` is lexical and preserves
/// `..`, so this is the check that catches it.
#[test]
fn a_dotdot_in_an_ancestor_is_refused() {
    let scratch = scratch_dir("dotdot");
    let sneaky = scratch.join("..").join(
        scratch
            .file_name()
            .expect("the scratch directory has a final component"),
    );
    let target = sneaky.join("mnt");

    let result = super::resolve_target(&target);
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Err(UnmountError::ParentNotCanonical {
            lexical_parent,
            canonical_parent,
            ..
        }) => {
            assert_eq!(canonical_parent, scratch);
            assert_ne!(lexical_parent, canonical_parent);
        }
        other => panic!("a `..` in an ancestor must be refused; got {other:?}"),
    }
}

/// A fully-real path resolves to itself and the mount detaches — the
/// positive control for every refusal above.
#[test]
fn mnt_detach_lazily_unmounts_a_busy_bind_mount() {
    if !require_root("mnt_detach_lazily_unmounts_a_busy_bind_mount") {
        return;
    }

    let scratch = scratch_dir("busy");
    let src = scratch.join("src");
    let dst = scratch.join("dst");
    std::fs::create_dir_all(&src).expect("create bind-mount source");
    std::fs::create_dir_all(&dst).expect("create bind-mount target");

    mount(
        Some(&src),
        &dst,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind mount for the test fixture");

    // Make the target BUSY: MNT_DETACH's entire reason to exist is
    // that it lets a busy mount detach immediately instead of failing
    // EBUSY, so the test must actually hold it open, not merely
    // create it (verified directly: a plain `umount2` on this exact
    // fixture returns EBUSY, and the same call WITH `MNT_DETACH`
    // returns success).
    let busy_fd = std::fs::File::open(&dst).expect("open the mount to make it busy");

    let result = detach_unmount(&dst);
    let still_mounted = mount_state(&dst);

    drop(busy_fd);
    // Best-effort cleanup regardless of the assertion below: this
    // must not leave a real mount behind in whatever environment ran
    // it.
    let _ = super::umount2(&dst, super::MntFlags::MNT_DETACH);
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Ok(()) => {}
        Err(other) => panic!(
            "a busy mount must detach lazily under MNT_DETACH, got \
             {other:?} instead — this is what the mutation \
             `MntFlags::MNT_DETACH -> MntFlags::empty()` would \
             produce (a plain umount2 on a busy target returns EBUSY)"
        ),
    }
    assert!(
        !still_mounted.expect("read /proc/self/mountinfo to verify the mount's state"),
        "the mount must actually be gone, not merely reported detached"
    );
}

/// A FUSE mount whose daemon is gone must still be detachable — that
/// is the single case a lazy forced unmount exists to recover.
///
/// The fixture is a real one: open `/dev/fuse`, `mount(2)` it, then
/// CLOSE the device fd. Closing the last reference to the device
/// aborts the connection, which is what makes every subsequent
/// operation INTO the filesystem fail fast with `ENOTCONN` instead of
/// blocking forever — so this test cannot hang the suite the way a
/// live-but-unanswered daemon would. (That second shape is real too,
/// and was measured out of band: holding the device fd open and never
/// answering makes `lstat` on the mountpoint hang until killed. It is
/// deliberately NOT the fixture here, because a test that HANGS on
/// regression is worse than no test.)
///
/// **What this test does and does not claim.** It asserts that every
/// direct stat of the mountpoint fails with `ENOTCONN`, and that
/// `detach_unmount` nevertheless succeeds — so any filesystem call
/// naming the target that is added on the way to the syscall turns
/// this red. It does NOT assert that whole-target canonicalisation fails
/// on this fixture: measurements on glibc 2.41, glibc 2.36 and musl show
/// `realpath(3)` succeeding because it probes components with `readlink(2)`
/// (answered locally for a FUSE root inode) rather than `lstat(2)`. What
/// it guards is a libc that does not make that choice, and any filesystem
/// probe added here by hand. See [`super::detach_unmount`]'s own doc
/// comment for the full measurement.
#[test]
fn a_wedged_enotconn_mount_is_still_detachable() {
    if !require_root("a_wedged_enotconn_mount_is_still_detachable") {
        return;
    }

    let scratch = scratch_dir("enotconn");
    let mountpoint = scratch.join("mnt");
    std::fs::create_dir(&mountpoint).expect("create the mountpoint");

    let device = std::fs::File::open("/dev/fuse")
        .expect("open /dev/fuse (the container needs --device /dev/fuse)");
    let data = format!(
        "fd={},rootmode=40000,user_id=0,group_id=0",
        device.as_raw_fd()
    );
    mount(
        Some("granary-wedged"),
        &mountpoint,
        Some("fuse"),
        MsFlags::empty(),
        Some(data.as_str()),
    )
    .expect("mount a daemonless fuse filesystem");
    // The daemon is now gone before it ever served a single request.
    drop(device);

    // Every DIRECT stat of the target, taken before the call under
    // test, so the fixture's wedged-ness is proved rather than
    // assumed.
    let probes = [
        ("metadata", std::fs::metadata(&mountpoint).map(|_| ())),
        (
            "symlink_metadata",
            std::fs::symlink_metadata(&mountpoint).map(|_| ()),
        ),
        ("read_dir", std::fs::read_dir(&mountpoint).map(|_| ())),
    ];
    let result = detach_unmount(&mountpoint);
    let still_mounted = mount_state(&mountpoint);

    let _ = super::umount2(&mountpoint, super::MntFlags::MNT_DETACH);
    let _ = std::fs::remove_dir_all(&scratch);

    for (name, probe) in probes {
        match probe {
            Err(err) => assert_eq!(
                err.raw_os_error(),
                Some(nix::errno::Errno::ENOTCONN as i32),
                "the fixture must be a WEDGED mount for this test to mean anything; \
                 {name} failed with something other than ENOTCONN: {err}"
            ),
            Ok(()) => panic!(
                "the fixture is not wedged: {name} on the mountpoint succeeded, so \
                 this test cannot show anything about a dead daemon"
            ),
        }
    }
    match result {
        Ok(()) => {}
        Err(other) => panic!(
            "a mount whose FUSE daemon is gone must STILL detach; got {other:?} \
             instead — every filesystem call naming this target fails ENOTCONN, so \
             any probe of it added on the way to umount2 produces exactly this and \
             leaves the wedged mount attached"
        ),
    }
    assert!(
        !still_mounted.expect("read /proc/self/mountinfo to verify the mount's state"),
        "the wedged mount must actually be gone, not merely reported detached"
    );
}

#[test]
fn umount_nofollow_refuses_a_symlinked_target() {
    if !require_root("umount_nofollow_refuses_a_symlinked_target") {
        return;
    }

    let scratch = scratch_dir("symlink");
    let src = scratch.join("src");
    let real_target = scratch.join("real");
    let link = scratch.join("link");
    std::fs::create_dir_all(&src).expect("create bind-mount source");
    std::fs::create_dir_all(&real_target).expect("create bind-mount target");

    mount(
        Some(&src),
        &real_target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind mount for the test fixture");
    std::os::unix::fs::symlink(&real_target, &link).expect("create the symlink");

    let result = detach_unmount(&link);
    let still_mounted = mount_state(&real_target);

    // Best-effort cleanup regardless of the assertion below: this
    // must not leave a real mount behind in whatever environment ran
    // it.
    let _ = super::umount2(&real_target, super::MntFlags::MNT_DETACH);
    let _ = std::fs::remove_dir_all(&scratch);

    // The FINAL component is where `UMOUNT_NOFOLLOW` does its job,
    // and this is the case that flag exists for: the parent is real
    // and canonical, so the guard passes it through, and the kernel
    // refuses the symlinked leaf itself with EINVAL (measured:
    // `umount2(a symlink, UMOUNT_NOFOLLOW)` -> EINVAL, and the SAME
    // call WITHOUT the flag dereferences the symlink and unmounts
    // the real target underneath it instead).
    match result {
        Err(UnmountError::Umount2(errno)) => assert_eq!(
            errno,
            nix::errno::Errno::EINVAL,
            "expected UMOUNT_NOFOLLOW's own refusal"
        ),
        other => panic!(
            "a symlinked target must be REFUSED, not dereferenced; got {other:?} \
             instead — dropping `MntFlags::UMOUNT_NOFOLLOW` makes this exact call \
             succeed and detach the real mount underneath the link"
        ),
    }
    assert!(
        still_mounted.expect("read /proc/self/mountinfo to verify the mount's state"),
        "the real mount under the symlink must survive a refused unmount"
    );
}

/// THE ESCALATION: a symlink in an INTERMEDIATE path component, with
/// the FINAL component real. `UMOUNT_NOFOLLOW` protects only the
/// final component — the kernel still traverses symlinks in every
/// ancestor — so this case is invisible to it. An unprivileged user
/// who owns `link_mid` (here: this test's own scratch directory,
/// standing in for a user-writable ancestor of a real mountpoint) can
/// point it at an ancestor of ANY directory and have a root `gran
/// umount` detach whatever is mounted there instead of the intended
/// target. The parent canonicalisation is what refuses it.
#[test]
fn intermediate_symlink_is_refused_even_though_the_final_component_is_real() {
    if !require_root("intermediate_symlink_is_refused_even_though_the_final_component_is_real") {
        return;
    }

    let scratch = scratch_dir("intermediate-symlink");
    let src = scratch.join("src");
    let real_mid = scratch.join("real_mid");
    let leaf = real_mid.join("leaf");
    let link_mid = scratch.join("link_mid");
    std::fs::create_dir_all(&src).expect("create bind-mount source");
    std::fs::create_dir_all(&leaf).expect("create bind-mount target (leaf is real)");
    std::os::unix::fs::symlink(&real_mid, &link_mid)
        .expect("create the INTERMEDIATE symlink (real_mid <- link_mid)");

    mount(
        Some(&src),
        &leaf,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind mount for the test fixture");

    // The FINAL component ("leaf") is real; only the ancestor
    // ("link_mid") is a symlink. This is exactly the shape
    // UMOUNT_NOFOLLOW cannot see.
    let attacker_view = link_mid.join("leaf");

    let result = detach_unmount(&attacker_view);
    let still_mounted = mount_state(&leaf);

    // Best-effort cleanup regardless of the assertion below: this
    // must not leave a real mount behind in whatever environment ran
    // it.
    let _ = super::umount2(&leaf, super::MntFlags::MNT_DETACH);
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Err(UnmountError::ParentNotCanonical {
            lexical_parent,
            canonical_parent,
            ..
        }) => {
            assert_eq!(lexical_parent, link_mid);
            assert_eq!(canonical_parent, real_mid);
        }
        other => panic!(
            "a target reached through a symlinked INTERMEDIATE directory must be \
             REFUSED; got {other:?} instead — dropping the parent-canonicalisation \
             comparison lets the kernel traverse `link_mid` and detach the real \
             mount outright, because UMOUNT_NOFOLLOW never protected intermediate \
             components in the first place"
        ),
    }
    assert!(
        still_mounted.expect("read /proc/self/mountinfo to verify the mount's state"),
        "the real mount under the symlinked ancestor must survive a refused unmount"
    );
}

/// THE TRAILING-SLASH BYPASS: a trailing separator on an otherwise
/// symlinked FINAL component defeats `UMOUNT_NOFOLLOW` outright.
/// `std::path::absolute` preserves a trailing `/` (it is lexical
/// only), and the kernel then dereferences the symlinked mountpoint
/// despite the flag (probed directly in a container:
/// `umount2("/tmp/link", MNT_DETACH|UMOUNT_NOFOLLOW)` -> EINVAL,
/// mount survives; `umount2("/tmp/link/", ...)` -> 0, mount gone).
/// `gran umount /mnt/gran/` is the spelling tab-completion produces,
/// so this is not an exotic input.
///
/// The guard removes the separator by CONSTRUCTION rather than
/// detecting it: the path handed to the syscall is rebuilt from a
/// parent and a single component, so it cannot carry one, and
/// `UMOUNT_NOFOLLOW` gets to do its job on the symlinked leaf.
#[test]
fn trailing_slash_on_a_symlinked_target_is_refused() {
    if !require_root("trailing_slash_on_a_symlinked_target_is_refused") {
        return;
    }

    let scratch = scratch_dir("trailing-slash");
    let src = scratch.join("src");
    let real_target = scratch.join("real");
    let link = scratch.join("link");
    std::fs::create_dir_all(&src).expect("create bind-mount source");
    std::fs::create_dir_all(&real_target).expect("create bind-mount target");

    mount(
        Some(&src),
        &real_target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind mount for the test fixture");
    std::os::unix::fs::symlink(&real_target, &link).expect("create the symlink");

    let mut with_trailing_slash = link.clone().into_os_string();
    with_trailing_slash.push("/");
    let with_trailing_slash = PathBuf::from(with_trailing_slash);

    let resolved = super::resolve_target(&with_trailing_slash);
    let result = detach_unmount(&with_trailing_slash);
    let still_mounted = mount_state(&real_target);

    // Best-effort cleanup regardless of the assertion below: this
    // must not leave a real mount behind in whatever environment ran
    // it.
    let _ = super::umount2(&real_target, super::MntFlags::MNT_DETACH);
    let _ = std::fs::remove_dir_all(&scratch);

    assert_eq!(
        resolved.ok().as_ref(),
        Some(&link),
        "the trailing separator must be gone from the path handed to the syscall — \
         that is what makes UMOUNT_NOFOLLOW effective on the leaf below"
    );
    match result {
        Err(UnmountError::Umount2(errno)) => assert_eq!(
            errno,
            nix::errno::Errno::EINVAL,
            "expected UMOUNT_NOFOLLOW's own refusal"
        ),
        other => panic!(
            "a trailing slash on a symlinked target must be REFUSED; got {other:?} \
             instead — keeping the separator makes the kernel dereference the \
             symlink despite UMOUNT_NOFOLLOW and detach the real mount underneath"
        ),
    }
    assert!(
        still_mounted.expect("read /proc/self/mountinfo to verify the mount's state"),
        "the real mount under the symlink must survive a refused unmount"
    );
}

#[test]
fn eperm_routes_to_the_fusermount_fallback_and_reports_its_failure() {
    if !require_root("eperm_routes_to_the_fusermount_fallback_and_reports_its_failure") {
        return;
    }
    // Drop to an unprivileged uid for the REST of this test's
    // process (relies on nextest's one-process-per-test isolation —
    // see the module doc comment above). An unprivileged caller's
    // raw umount2 on a real directory that is not a mountpoint
    // returns EPERM on Linux (verified: permission is checked before
    // "is this even a mountpoint", so a real, never-mounted directory
    // reaches the exact same EPERM branch a genuine FUSE mount
    // would).
    setuid(Uid::from_raw(65534)).expect("drop to an unprivileged uid");

    // Already created and verified real by scratch_dir — no
    // need to create_dir_all it again here.
    let target = scratch_dir("eperm");

    match detach_unmount(&target) {
        Ok(()) => panic!("must not report success for a real, unmounted directory"),
        // Collapsing the `Err(Errno::EPERM)` and `Err(errno)` arms
        // into one would return this variant directly instead of
        // ever running a fusermount helper.
        Err(UnmountError::Umount2(errno)) => panic!(
            "an unprivileged caller's EPERM must route to the \
             fusermount fallback, not stay a bare Umount2 error; got \
             Umount2({errno})"
        ),
        // The fallback must REPORT each helper's failure rather than
        // swallowing it (`let _ = status; Ok(())` would report a
        // false success).
        Err(UnmountError::FusermountFallbackFailed { attempts }) => {
            assert!(!attempts.is_empty());
            for attempt in &attempts {
                match &attempt.outcome {
                    FusermountOutcome::Failed(status) => assert!(
                        !status.success(),
                        "{} must have actually failed here: {status}",
                        attempt.binary.display()
                    ),
                    outcome @ FusermountOutcome::Spawn(_) => eprintln!(
                        "NOTE: {} not spawnable in this environment ({outcome}); the \
                         EPERM -> fallback routing is confirmed, but this binary's \
                         non-swallowing half is NOT exercised by this run",
                        attempt.binary.display()
                    ),
                    FusermountOutcome::Wait { .. } => panic!("unexpected wait failure: {attempt}"),
                }
            }
        }
        Err(UnmountError::NoFusermountHelper { searched }) => eprintln!(
            "NOTE: no fusermount helper installed at {searched:?}; the EPERM -> \
             fallback routing is confirmed, but no helper ran on this machine"
        ),
        Err(other) => panic!("unexpected error: {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&target);
}

#[test]
fn target_spelled_like_a_flag_does_not_report_false_success() {
    if !require_root("target_spelled_like_a_flag_does_not_report_false_success") {
        return;
    }

    let scratch = scratch_dir("flag");
    std::fs::create_dir_all(scratch.join("-V")).expect("create the fixture dir");

    setuid(Uid::from_raw(65534)).expect("drop to an unprivileged uid");
    std::env::set_current_dir(&scratch).expect("chdir into the fixture");

    // "-V" is fusermount3's own version flag. Handed the bare relative
    // path, `fusermount3 -u -z "-V"` parses it as a flag, prints its
    // version, and exits 0 — reporting success having unmounted
    // nothing (reproduced against a real `fusermount3 3.17.2`).
    // detach_unmount resolves the target to an absolute path (this
    // component becomes `<scratch>/-V`, which does not start with
    // `-`) and passes the `--` terminator, so the target is never
    // read as a flag.
    let target = Path::new("-V");
    match detach_unmount(target) {
        Ok(()) => panic!(
            "a target spelled like a flag must not report success — \
             this is exactly the false-success class this module \
             exists to prevent"
        ),
        Err(UnmountError::Umount2(errno)) => panic!(
            "an unprivileged caller must reach the fusermount \
             fallback here, not stay on the raw umount2 error; got \
             Umount2({errno})"
        ),
        Err(UnmountError::FusermountFallbackFailed { attempts }) => {
            for attempt in &attempts {
                match &attempt.outcome {
                    FusermountOutcome::Failed(status) => assert!(!status.success()),
                    outcome @ FusermountOutcome::Spawn(_) => eprintln!(
                        "NOTE: {} not spawnable here ({outcome})",
                        attempt.binary.display()
                    ),
                    FusermountOutcome::Wait { .. } => panic!("unexpected wait failure: {attempt}"),
                }
            }
        }
        Err(UnmountError::NoFusermountHelper { searched }) => {
            eprintln!("NOTE: no fusermount helper installed at {searched:?}");
        }
        Err(other) => panic!("unexpected error: {other:?}"),
    }

    let _ = std::env::set_current_dir("/");
    let _ = std::fs::remove_dir_all(&scratch);
}

/// A near-no-op `fuser::Filesystem`: every method keeps the trait's
/// own default (an `ENOSYS`/no-op reply) EXCEPT `getattr`, which the
/// kernel needs answered for the root inode before it will even let
/// `open(2)` succeed on the mountpoint — this crate's test needs that
/// open to make the mount busy. The property under test lives
/// entirely in `unmount.rs`, not in filesystem behaviour, so the root
/// directory's attributes themselves are otherwise arbitrary.
#[derive(Debug)]
struct NoopFs;

const ROOT_DIR_ATTR: fuser::FileAttr = fuser::FileAttr {
    ino: fuser::INodeNo::ROOT,
    size: 0,
    blocks: 0,
    atime: std::time::SystemTime::UNIX_EPOCH,
    mtime: std::time::SystemTime::UNIX_EPOCH,
    ctime: std::time::SystemTime::UNIX_EPOCH,
    crtime: std::time::SystemTime::UNIX_EPOCH,
    kind: fuser::FileType::Directory,
    perm: 0o755,
    nlink: 2,
    uid: 0,
    gid: 0,
    rdev: 0,
    blksize: 512,
    flags: 0,
};

impl fuser::Filesystem for NoopFs {
    fn getattr(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        _fh: Option<fuser::FileHandle>,
        reply: fuser::ReplyAttr,
    ) {
        reply.attr(&std::time::Duration::ZERO, &ROOT_DIR_ATTR);
    }
}

#[test]
fn fallback_needs_both_u_and_z_to_lazily_detach_a_busy_fuse_mount() {
    if !require_root("fallback_needs_both_u_and_z_to_lazily_detach_a_busy_fuse_mount") {
        return;
    }
    // Same isolation note as the EPERM test above: drop privilege for
    // the rest of THIS test's process. Reaching detach_unmount's
    // fusermount fallback at all needs umount2 to return EPERM,
    // which only an unprivileged caller gets — as root, umount2
    // succeeds directly and -u/-z are never exercised. The SAME uid
    // must mount and later unmount: fusermount3's own ownership
    // check (an `/etc/mtab` entry recording the mounting uid) refuses
    // -u/-z from any other caller.
    setuid(Uid::from_raw(65534)).expect("drop to an unprivileged uid");

    // Already created and verified real by scratch_dir.
    let mountpoint = scratch_dir("fuse");

    let config = crate::options::session_config(false);
    let session = match fuser::spawn_mount(NoopFs, &mountpoint, &config) {
        Ok(session) => session,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&mountpoint);
            panic!(
                "could not mount the no-op test filesystem (needs \
                 /dev/fuse access and fusermount3 on PATH): {err}"
            );
        }
    };

    let busy_fd = std::fs::File::open(&mountpoint).expect("open the mount to make it busy");

    let result = detach_unmount(&mountpoint);

    drop(busy_fd);
    drop(session);
    let _ = std::fs::remove_dir_all(&mountpoint);

    match result {
        Ok(()) => {}
        Err(other) => panic!(
            "a busy real FUSE mount, unmounted by its own \
             unprivileged owner, must detach via the `fusermount3 -u \
             -z --` fallback; got {other:?} instead — this is what \
             deleting `-u` (fusermount3 refuses the flag combination) \
             or `-z` (a plain unmount on a busy target fails EBUSY) \
             would produce"
        ),
    }
}

// ---- the helper never comes from PATH ------------------------------

/// The production constant is what the production call site passes,
/// and every entry in it must be an absolute path. This is half of
/// "`PATH` is never consulted"; the other half is
/// `a_relative_helper_that_really_exists_is_never_spawned` below, which
/// shows the MECHANISM refuses a non-absolute candidate even if the
/// constant were edited to contain one.
#[test]
fn every_fusermount_candidate_is_an_absolute_path() {
    assert!(
        !super::FUSERMOUNT_CANDIDATES.is_empty(),
        "an empty candidate list would make the fallback unreachable"
    );
    for candidate in super::FUSERMOUNT_CANDIDATES {
        let path = Path::new(candidate);
        assert!(
            path.is_absolute(),
            "`{candidate}` is not absolute, so Command::new would resolve it through \
             the inherited PATH — and this command can run as root"
        );
    }
}

/// A bare helper name is refused and reported as searched, never
/// run: what this row pins is that REPORT — both names, in order, in
/// `NoFusermountHelper`. On its own it cannot tell the `is_absolute()`
/// guard from "the bare name resolves to nothing": `Path::exists`
/// resolves a relative path against the WORKING DIRECTORY, never
/// `PATH`, so with the guard deleted `fusermount3` is still skipped,
/// as absent from whatever directory the test runs in. The row below,
/// whose relative candidate DOES resolve, is what shows the guard is
/// load-bearing.
#[test]
fn a_bare_helper_name_is_never_spawned() {
    let scratch = scratch_dir("bare-name");
    let result = super::fusermount_lazy_unmount_with(
        &["fusermount3", "fusermount"],
        super::FUSERMOUNT_TIMEOUT,
        &scratch.join("mnt"),
        || Ok(UnmountAction::Proceed),
    );
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Err(UnmountError::NoFusermountHelper { searched }) => assert_eq!(
            searched,
            vec![PathBuf::from("fusermount3"), PathBuf::from("fusermount")]
        ),
        other => panic!(
            "a bare binary name must never be spawned — `Command::new(\"fusermount3\")` \
             searches the INHERITED PATH, and this command can run as root; got \
             {other:?}"
        ),
    }
}

/// The mechanism, not the constant: a candidate that RESOLVES to a
/// real, executable helper is still refused if it is not spelled as
/// an ABSOLUTE path. That is what makes "`PATH` is never consulted" a
/// property of the code rather than of how the constant happens to be
/// spelled today.
///
/// The relative spelling is built from the working directory rather
/// than by changing it: one `..` per component of the current
/// directory reaches `/` (a `..` too many is a no-op there), then the
/// fake's own components follow, so it names the very script the
/// absolute path does. The precondition checks that it does, with the
/// same `exists()` test the mechanism applies, and the row refuses if
/// the working directory differs at its end from its start.
///
/// That check is not a guard against a shared process, and nothing
/// here is: this file relies on nextest's process-per-test isolation.
/// `target_spelled_like_a_flag_does_not_report_false_success` drops the
/// process to uid 65534 for good, changes into its scratch directory,
/// and ends at `/` — or, if it panics first, inside that removed
/// directory. Under a runner that shares one process, this row could
/// then see its candidate name nothing (and pass without testing the
/// guard), fail on the working-directory check, or fail to write its
/// fixture at all, depending on order.
///
/// The fake exits 0 and logs each run, so a spawn shows up both as a
/// success and in the log.
#[test]
fn a_relative_helper_that_really_exists_is_never_spawned() {
    let scratch = scratch_dir("relative-helper");
    let log = scratch.join("relative_log");
    let fake = scratch.join("fusermount3");
    write_fake_helper(&fake, "fusermount3", &log, 0);
    let cwd = std::env::current_dir().expect("read the working directory");
    let mut relative = PathBuf::new();
    for _ in cwd.components() {
        relative.push("..");
    }
    for component in fake.components() {
        if let std::path::Component::Normal(part) = component {
            relative.push(part);
        }
    }
    // Without this the row could pass on "the file does not exist",
    // which is exactly what the bare-name row above cannot rule out.
    let resolves = relative.exists();
    let candidate = relative.to_str().expect("utf-8 scratch path");
    let result = if resolves {
        Some(super::fusermount_lazy_unmount_with(
            &[candidate],
            super::FUSERMOUNT_TIMEOUT,
            &scratch.join("mnt"),
            || Ok(UnmountAction::Proceed),
        ))
    } else {
        None
    };
    let cwd_after = std::env::current_dir().expect("read the working directory");

    let invocations = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&scratch);

    assert!(
        resolves,
        "fixture precondition: {relative:?} must resolve to the fake at {fake:?}"
    );
    assert_eq!(
        cwd_after, cwd,
        "the working directory moved while this row ran, so its relative candidate may have \
         named nothing"
    );
    match result.expect("the precondition above held, so the mechanism ran") {
        Err(UnmountError::NoFusermountHelper { searched }) => {
            assert_eq!(searched, vec![relative]);
        }
        other => panic!(
            "a relative candidate must be refused even when it resolves to a real \
             helper — spawning it depends on the working directory; got {other:?}"
        ),
    }
    assert_eq!(
        invocations, "",
        "the refused helper must never have run; invocation log: {invocations:?}"
    );
}

/// The production entry point reports which binary it actually ran,
/// and every one of them must have come from the fixed absolute
/// list. Reverting the fallback to `Command::new("fusermount3")`
/// makes the reported binary a bare name and fails this outright.
#[test]
fn the_production_fallback_only_runs_candidates_from_the_fixed_list() {
    let scratch = scratch_dir("production-candidates");

    // A real directory that is not a mountpoint: every installed
    // helper will refuse it, so this exercises the reporting path
    // without detaching anything.
    let result = super::fusermount_lazy_unmount(&scratch, || Ok(UnmountAction::Proceed));
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Ok(_) => panic!("a helper must not report success on a directory that is not a mount"),
        Err(UnmountError::FusermountFallbackFailed { attempts }) => {
            for attempt in &attempts {
                assert!(
                    attempt.binary.is_absolute(),
                    "ran a non-absolute helper `{}` — that is a PATH lookup",
                    attempt.binary.display()
                );
                assert!(
                    super::FUSERMOUNT_CANDIDATES
                        .iter()
                        .any(|candidate| Path::new(candidate) == attempt.binary),
                    "ran `{}`, which is not in FUSERMOUNT_CANDIDATES",
                    attempt.binary.display()
                );
            }
        }
        Err(UnmountError::NoFusermountHelper { searched }) => assert_eq!(
            searched.len(),
            super::FUSERMOUNT_CANDIDATES.len(),
            "the searched list must be exactly the fixed candidate list"
        ),
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

/// When no candidate path exists, the fallback says so by name
/// rather than falling through to a `PATH` lookup or reporting a
/// spurious spawn failure.
#[test]
fn no_candidate_existing_reports_which_paths_were_searched() {
    let scratch = scratch_dir("no-helper");
    let absent3 = scratch.join("absent-fusermount3");
    let absent = scratch.join("absent-fusermount");
    let candidates = [
        absent3.to_str().expect("utf-8 scratch path"),
        absent.to_str().expect("utf-8 scratch path"),
    ];

    let result = super::fusermount_lazy_unmount_with(
        &candidates,
        super::FUSERMOUNT_TIMEOUT,
        &scratch.join("mnt"),
        || Ok(UnmountAction::Proceed),
    );
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Err(UnmountError::NoFusermountHelper { searched }) => {
            assert_eq!(searched, vec![absent3, absent]);
        }
        other => panic!("expected NoFusermountHelper, got {other:?}"),
    }
}

// ---- fusermount3 falls back to plain fusermount --------------------
//
// Both tests below call `super::fusermount_lazy_unmount_with`
// directly rather than going through `detach_unmount`+EPERM — that
// dispatch is already covered by the EPERM and flag tests above, and
// these two need no root and no real mount: they are unit tests of
// "try each candidate in order, stop at the first success, report
// every failure otherwise", the code `unmount.rs` owns rather than
// kernel behaviour.
//
// Neither test can be exercised with the REAL system binaries: a
// stock `fuse3` install makes `fusermount` a symlink to
// `fusermount3` (same inode, same behaviour always), so a genuine
// asymmetric outcome between the two names does not exist to
// observe. Each test therefore writes its OWN fake pair into its own
// `scratch_dir` and passes their absolute paths to the injectable
// seam — no external harness, no `PATH`, and no skip.

/// Only a still-authorized target can reach the second helper.
#[test]
fn fusermount3_failing_falls_back_to_plain_fusermount_and_succeeds() {
    let scratch = scratch_dir("fallback-dispatch-ok");
    let log = scratch.join("fallback_log");
    let fake3 = scratch.join("fusermount3");
    let fake = scratch.join("fusermount");
    write_fake_helper(&fake3, "fusermount3", &log, 1);
    write_fake_helper(&fake, "fusermount", &log, 0);
    let candidates = [
        fake3.to_str().expect("utf-8 scratch path"),
        fake.to_str().expect("utf-8 scratch path"),
    ];

    let target = scratch.join("mnt");
    let result = super::fusermount_lazy_unmount_with(
        &candidates,
        super::FUSERMOUNT_TIMEOUT,
        &target,
        || Ok(UnmountAction::Proceed),
    );
    let invocations = std::fs::read_to_string(&log).unwrap();
    std::fs::remove_file(&log).unwrap();
    for action in [
        Some(UnmountAction::AlreadyGone),
        Some(UnmountAction::LeaveReplacement),
        None,
    ] {
        let stopped = super::fusermount_lazy_unmount_with(
            &candidates,
            super::FUSERMOUNT_TIMEOUT,
            &target,
            || {
                if log.try_exists()? {
                    action.ok_or_else(|| std::io::Error::other("covered mount"))
                } else {
                    Ok(UnmountAction::Proceed)
                }
            },
        );
        match action {
            Some(_) => assert_eq!(stopped.unwrap(), DetachOutcome::AlreadyGone),
            None => assert!(matches!(stopped, Err(UnmountError::TargetCheck(_)))),
        }
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "fusermount3:1\n");
        std::fs::remove_file(&log).unwrap();
    }
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Ok(DetachOutcome::Detached) => {}
        other => panic!(
            "fusermount3 failing must fall back to plain fusermount \
             and succeed; got {other:?} instead — this is what \
             stopping at the first failing candidate would produce; \
             invocation log: {invocations:?}"
        ),
    }
    assert_eq!(
        invocations, "fusermount3:1\nfusermount:0\n",
        "expected fusermount3 to be tried before fusermount, exactly \
         once each; invocation log was: {invocations:?}"
    );
}

#[test]
fn both_fusermount_binaries_failing_reports_both_failures() {
    let scratch = scratch_dir("fallback-dispatch-both-fail");
    let log = scratch.join("fallback_log");
    let fake3 = scratch.join("fusermount3");
    let fake = scratch.join("fusermount");
    // Distinct, deliberately weird exit codes: if the combined error
    // ever collapsed to reporting only one attempt, or reported the
    // same status twice, these would not both show up distinctly.
    write_fake_helper(&fake3, "fusermount3", &log, 3);
    write_fake_helper(&fake, "fusermount", &log, 5);
    let candidates = [
        fake3.to_str().expect("utf-8 scratch path"),
        fake.to_str().expect("utf-8 scratch path"),
    ];

    let result = super::fusermount_lazy_unmount_with(
        &candidates,
        super::FUSERMOUNT_TIMEOUT,
        &scratch.join("mnt"),
        || Ok(UnmountAction::Proceed),
    );

    let invocations = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&scratch);

    match result {
        Err(UnmountError::FusermountFallbackFailed { attempts }) => {
            let codes: Vec<(PathBuf, Option<i32>)> = attempts
                .iter()
                .map(|attempt| {
                    let code = match &attempt.outcome {
                        FusermountOutcome::Failed(status) => status.code(),
                        FusermountOutcome::Spawn(_) | FusermountOutcome::Wait { .. } => None,
                    };
                    (attempt.binary.clone(), code)
                })
                .collect();
            assert_eq!(
                codes,
                vec![(fake3, Some(3)), (fake, Some(5))],
                "each helper's own absolute path and exit code must survive"
            );
        }
        other => panic!(
            "when every candidate fails, EVERY failure must be reported \
             distinctly; got {other:?} instead — this is what \
             reporting only the last attempt (or only the first) \
             would produce; invocation log: {invocations:?}"
        ),
    }
    assert_eq!(
        invocations, "fusermount3:3\nfusermount:5\n",
        "expected both fake helpers to be tried exactly once each; \
         invocation log was: {invocations:?}"
    );
}

// ---- each helper run is bounded by a timeout -----------------------
//
// A helper that never exits must not hold up teardown. These rows drive
// the same private seam with stub helpers in the test's own scratch
// directory, and run it under `within_wall_bound`, so a missing timeout
// fails the row instead of hanging the runner.

/// Long enough for a stub shell script to start and exit, short enough
/// that the hanging row finishes quickly.
const STUB_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a row waits for the seam to return before naming the hang.
const WATCHDOG: std::time::Duration = std::time::Duration::from_secs(20);

/// Writes an executable `/bin/sh` stand-in for a `fusermount` helper
/// that appends `<name>:<pid>` to `log`, then runs `then` in its place.
///
/// `then` is `exec`ed with its standard streams on `/dev/null`, so the
/// logged pid is the process the seam waits for, and a stub left running
/// cannot hold the test runner's output pipe open.
///
/// `write_fake_helper` cannot stand in here: its helper logs an exit code
/// and exits at once, and these rows need a known pid that keeps running.
fn write_stub_helper(path: &Path, name: &str, log: &Path, then: &str) {
    let script = format!(
        "#!/bin/sh\nprintf '{name}:%s\\n' \"$$\" >> '{}'\nexec {then} </dev/null >/dev/null 2>&1\n",
        log.display()
    );
    std::fs::write(path, script).expect("write the stub fusermount helper");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("make the stub fusermount helper executable");
}

/// Drives `poll_within` on a fake clock until its timeout, with each wait
/// taking `overrun` longer than asked. Returns the waits it asked for and
/// the clock at each check.
fn poll_to_timeout(timeout: Duration, overrun: Duration) -> (Vec<Duration>, Vec<Duration>) {
    let clock = Cell::new(Duration::ZERO);
    let mut waits = Vec::new();
    let mut checks = Vec::new();
    let found = super::poll_within(
        timeout,
        || {
            checks.push(clock.get());
            Ok(None::<()>)
        },
        || clock.get(),
        |delay| {
            waits.push(delay);
            clock.set(clock.get() + delay + overrun);
        },
    )
    .expect("the check never fails");
    assert_eq!(found, None);
    (waits, checks)
}

/// The last wait is cut to the time left, to the microsecond, and a last
/// check follows once the timeout has elapsed.
#[test]
fn the_last_wait_is_cut_to_the_time_left() {
    let us = Duration::from_micros;
    for (timeout, waits, checks) in [
        (us(0), vec![], vec![us(0)]),
        (us(500), vec![us(500)], vec![us(0), us(500)]),
        (
            us(11_000),
            vec![us(10_000), us(1_000)],
            vec![us(0), us(10_000), us(11_000)],
        ),
    ] {
        assert_eq!(
            poll_to_timeout(timeout, Duration::ZERO),
            (waits, checks),
            "timeout {timeout:?}"
        );
    }
}

/// A wait that runs long uses up the timeout: waits that overrun by 15 ms
/// leave a 30 ms timeout room for two, the second cut to 5 ms.
#[test]
fn a_wait_that_overruns_uses_up_the_timeout() {
    let ms = Duration::from_millis;
    assert_eq!(
        poll_to_timeout(ms(30), ms(15)),
        (vec![ms(10), ms(5)], vec![ms(0), ms(25), ms(45)])
    );
}

/// An exit during the last wait is still reported, not taken for a timeout,
/// and a failed check ends the polling with its own error.
#[test]
fn a_late_exit_and_a_failed_check_are_reported() {
    let clock = Cell::new(Duration::ZERO);
    let timeout = Duration::from_millis(11);
    let exited = super::poll_within(
        timeout,
        || Ok((clock.get() >= timeout).then_some("exited")),
        || clock.get(),
        |delay| clock.set(clock.get() + delay),
    );
    assert_eq!(exited.expect("the check never fails"), Some("exited"));

    let failed = super::poll_within(
        timeout,
        || Err::<Option<()>, _>(std::io::ErrorKind::PermissionDenied.into()),
        || Duration::ZERO,
        |_| panic!("a failed check must not be followed by a wait"),
    );
    assert_eq!(
        failed.expect_err("the check fails").kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

/// A helper that never exits is killed and reaped at its timeout, and
/// the error names it and the timeout. The helper that failed before it
/// is still reported, and the candidate after it is never run.
#[test]
fn a_hanging_helper_is_killed_and_reaped_at_its_timeout() {
    let scratch = scratch_dir("hanging-helper");
    let log = scratch.join("timeout_log");
    let failing = scratch.join("failing-fusermount3");
    let hanging = scratch.join("fusermount3");
    let succeeding = scratch.join("fusermount");
    write_fake_helper(&failing, "failing", &log, 3);
    write_stub_helper(&hanging, "hanging", &log, "sleep 600");
    write_stub_helper(&succeeding, "succeeding", &log, "true");
    let candidates = [&failing, &hanging, &succeeding]
        .map(|path| path.to_str().expect("utf-8 scratch path").to_owned());
    let target = scratch.join("mnt");

    let result = crate::within_wall_bound("the fusermount fallback", WATCHDOG, move || {
        super::fusermount_lazy_unmount_with(
            &candidates.each_ref().map(String::as_str),
            STUB_TIMEOUT,
            &target,
            || Ok(UnmountAction::Proceed),
        )
    });

    let invocations = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&scratch);

    let hanging_pid = invocations
        .lines()
        .find_map(|line| line.strip_prefix("hanging:"))
        .unwrap_or_else(|| panic!("the hanging stub never ran; invocation log: {invocations:?}"));
    assert_eq!(
        invocations,
        format!("failing:3\nhanging:{hanging_pid}\n"),
        "the failing helper runs, then the hanging one, and nothing after it"
    );
    assert!(
        !Path::new("/proc").join(hanging_pid).exists(),
        "the hanging helper (pid {hanging_pid}) is still running or was never reaped"
    );
    let error = result.expect_err("a helper that never exits must not report success");
    let message = error.to_string();
    match error {
        UnmountError::FusermountTimedOut {
            binary,
            timeout,
            attempts,
            reap,
        } => {
            assert_eq!(binary, hanging);
            assert_eq!(timeout, STUB_TIMEOUT);
            reap.expect("the hanging helper is killed and reaped");
            let earlier: Vec<(PathBuf, Option<i32>)> = attempts
                .iter()
                .map(|attempt| match &attempt.outcome {
                    FusermountOutcome::Failed(status) => (attempt.binary.clone(), status.code()),
                    FusermountOutcome::Spawn(_) | FusermountOutcome::Wait { .. } => {
                        (attempt.binary.clone(), None)
                    }
                })
                .collect();
            assert_eq!(earlier, vec![(failing, Some(3))]);
        }
        other => panic!("expected FusermountTimedOut, got {other:?}"),
    }
    assert_eq!(
        message,
        format!(
            "fusermount helper {} did not exit within 2s; it was killed and reaped; \
             before it, {}/failing-fusermount3 exited with exit status: 3",
            hanging.display(),
            scratch.display()
        )
    );
}

/// When the first helper times out, the fallback stops there: the second
/// helper is neither checked nor started.
#[test]
fn a_timeout_ends_the_fallback_before_the_next_check() {
    let scratch = scratch_dir("timeout-ends-fallback");
    let log = scratch.join("timeout_log");
    let hanging = scratch.join("fusermount3");
    let succeeding = scratch.join("fusermount");
    write_stub_helper(&hanging, "hanging", &log, "sleep 600");
    write_fake_helper(&succeeding, "succeeding", &log, 0);
    let candidates =
        [&hanging, &succeeding].map(|path| path.to_str().expect("utf-8 scratch path").to_owned());
    let target = scratch.join("mnt");

    let (result, checks) =
        crate::within_wall_bound("the fusermount fallback", WATCHDOG, move || {
            let checks = Cell::new(0);
            let result = super::fusermount_lazy_unmount_with(
                &candidates.each_ref().map(String::as_str),
                STUB_TIMEOUT,
                &target,
                || {
                    checks.set(checks.get() + 1);
                    Ok(UnmountAction::Proceed)
                },
            );
            (result, checks.get())
        });

    let invocations = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&scratch);

    assert!(
        matches!(&result, Err(UnmountError::FusermountTimedOut { binary, .. }) if *binary == hanging),
        "expected the first helper's timeout, got {result:?}"
    );
    assert_eq!(checks, 1, "only the first helper is checked");
    assert_eq!(invocations.lines().count(), 1, "{invocations:?}");
    assert!(invocations.starts_with("hanging:"), "{invocations:?}");
}

/// A helper that cannot be waited for is reported as that, and not as one
/// that never started. This one was already reaped elsewhere, so the kill
/// fails too, and its error is reported without a further wait.
#[test]
fn a_helper_that_cannot_be_waited_for_is_reported_as_that() {
    let child = std::process::Command::new("/bin/true")
        .spawn()
        .expect("start a helper");
    let pid = Pid::from_raw(i32::try_from(child.id()).expect("a pid fits in an i32"));
    waitpid(pid, None).expect("reap the helper behind the child handle's back");

    let outcome = match super::finish_helper(child, STUB_TIMEOUT) {
        Err(super::HelperStop::Outcome(outcome)) => outcome,
        other => panic!("expected a failed run, got {other:?}"),
    };

    let FusermountOutcome::Wait { source, reap } = &outcome else {
        panic!("expected a failed wait, got {outcome:?}");
    };
    let reap = reap.as_ref().expect_err("a reaped helper cannot be killed");
    assert_eq!(source.raw_os_error(), Some(Errno::ECHILD as i32));
    assert_eq!(reap.raw_os_error(), Some(Errno::ESRCH as i32));
    assert_eq!(
        outcome.to_string(),
        format!("could not be waited for: {source} (it could not be killed and reaped: {reap})")
    );
}

/// A helper whose end is unknown may have unmounted the mount. The next check
/// would refuse for that, and the caller would hear only of the refusal.
#[test]
fn a_helper_whose_end_is_unknown_ends_the_search() {
    let unwaited = || FusermountOutcome::Wait {
        source: std::io::Error::other("lost"),
        reap: Ok(()),
    };
    let killed = || {
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", "kill -KILL $$"])
            .status()
            .unwrap();
        FusermountOutcome::Failed(status)
    };
    let mut cases = 0;
    for outcome in [&unwaited as &dyn Fn() -> FusermountOutcome, &killed] {
        let checks = Cell::new(0);
        let runs = Cell::new(0);
        let result = super::try_helpers(
            &["/bin/sh", "/bin/true"],
            STUB_TIMEOUT,
            || {
                checks.set(checks.get() + 1);
                if checks.get() == 1 {
                    Ok(UnmountAction::Proceed)
                } else {
                    Err(std::io::Error::other("another mount"))
                }
            },
            |_| {
                runs.set(runs.get() + 1);
                Err(super::HelperStop::Outcome(outcome()))
            },
        );
        let error = result.unwrap_err();
        assert!(
            error.leaves_result_unknown() && !error.may_be_in_use(),
            "{error:?}"
        );
        assert_eq!((checks.get(), runs.get()), (1, 1));
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// The same through the lazy unmount, with a real helper that a signal ends.
#[test]
fn a_helper_that_a_signal_ends_stops_the_lazy_fallback() {
    let dir = scratch_dir("helper-killed");
    let log = dir.join("invocations.log");
    let [first, second] = ["fusermount3", "fusermount"].map(|name| dir.join(name));
    write_stub_helper(&first, "fusermount3", &log, "/bin/sh -c 'kill -KILL $$'");
    write_stub_helper(&second, "fusermount", &log, "/bin/true");
    let checks = Cell::new(0);
    let result = super::fusermount_lazy_unmount_with(
        &[first.to_str().unwrap(), second.to_str().unwrap()],
        STUB_TIMEOUT,
        Path::new("/nonexistent/target"),
        || {
            checks.set(checks.get() + 1);
            Ok(UnmountAction::Proceed)
        },
    );
    let invocations = std::fs::read_to_string(&log).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let error = result.unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "no fusermount helper confirmed the unmount: {} exited with signal: 9 (SIGKILL)",
            first.display()
        )
    );
    assert!(error.leaves_result_unknown());
    assert_eq!((checks.get(), invocations.lines().count()), (1, 1));
}

/// A helper that takes several polls to exit, well inside its timeout,
/// counts as detached: the timeout cuts only a helper that is still
/// running when it expires.
#[test]
fn a_helper_that_succeeds_within_its_timeout_detaches() {
    let scratch = scratch_dir("succeeding-helper");
    let log = scratch.join("timeout_log");
    let succeeding = scratch.join("fusermount3");
    write_stub_helper(&succeeding, "succeeding", &log, "sleep 0.2");
    let candidate = succeeding.to_str().expect("utf-8 scratch path").to_owned();
    let target = scratch.join("mnt");

    let result = crate::within_wall_bound("the fusermount fallback", WATCHDOG, move || {
        super::fusermount_lazy_unmount_with(&[candidate.as_str()], STUB_TIMEOUT, &target, || {
            Ok(UnmountAction::Proceed)
        })
    });

    let invocations = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&scratch);

    if let Err(error) = result {
        panic!("a helper exiting 0 within its timeout must detach; got {error:?}");
    }
    assert_eq!(
        invocations
            .lines()
            .filter(|line| line.starts_with("succeeding:"))
            .count(),
        1,
        "the helper runs exactly once; invocation log: {invocations:?}"
    );
}

/// Removes a test's mounts and its scratch directory, also after a failed assertion.
struct MountedScratch(PathBuf);

impl MountedScratch {
    fn new(label: &str) -> Self {
        let scratch = Self(scratch_dir(label));
        std::fs::create_dir(scratch.target()).unwrap();
        scratch
    }

    fn target(&self) -> PathBuf {
        self.0.join("mnt")
    }

    /// Mounts an empty tmpfs at the target.
    fn mount(&self) {
        mount(
            Some("none"),
            &self.target(),
            Some("tmpfs"),
            MsFlags::empty(),
            None::<&str>,
        )
        .expect("tmpfs for the test fixture");
    }

    /// The IDs of the mounts at the target.
    fn mounted(&self) -> Vec<u32> {
        let table = std::fs::read("/proc/self/mountinfo").unwrap();
        crate::mountinfo_rows_at(&table, &self.target())
            .unwrap()
            .iter()
            .map(|row| row.mount_id)
            .collect()
    }
}

impl Drop for MountedScratch {
    fn drop(&mut self) {
        while super::umount2(&self.target(), super::MntFlags::MNT_DETACH).is_ok() {}
        if matches!(super::mount_state(&self.target()), Ok(false)) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// A mark that is already there makes the first call the unmount, so the check
/// must come before it.
#[test]
fn an_unused_mount_is_removed_with_and_without_an_earlier_mark() {
    if !require_root("an_unused_mount_is_removed_with_and_without_an_earlier_mark") {
        return;
    }
    let mut cases = 0;
    for (marked, expected_checks) in [(false, 2), (true, 1)] {
        let scratch = MountedScratch::new("expire");
        scratch.mount();
        if marked {
            assert_eq!(expire_once(&scratch.target()), Err(super::Errno::EAGAIN));
        }
        let checks = std::cell::Cell::new(0);
        let result = super::unmount_unused(&scratch.target(), || {
            checks.set(checks.get() + 1);
            Ok(UnmountAction::Proceed)
        });
        assert_eq!(result.unwrap(), DetachOutcome::Detached);
        assert_eq!(checks.get(), expected_checks, "marked before: {marked}");
        assert_eq!(scratch.mounted(), []);
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// A foreign mount stays, also with a mark that another program set, and a
/// refusal after the first call leaves no mark behind.
#[test]
fn a_refused_check_leaves_the_mount_and_no_new_mark() {
    if !require_root("a_refused_check_leaves_the_mount_and_no_new_mark") {
        return;
    }
    let mut cases = 0;
    for (marked, accepted_checks) in [(false, 0), (true, 0), (false, 1)] {
        let scratch = MountedScratch::new("refuse");
        scratch.mount();
        let before = scratch.mounted();
        if marked {
            assert_eq!(expire_once(&scratch.target()), Err(super::Errno::EAGAIN));
        }
        let checks = std::cell::Cell::new(0);
        let result = super::unmount_unused(&scratch.target(), || {
            if checks.replace(checks.get() + 1) < accepted_checks {
                Ok(UnmountAction::Proceed)
            } else {
                Err(std::io::Error::other("another mount"))
            }
        });
        assert!(
            matches!(result, Err(UnmountError::TargetCheck(_))),
            "{result:?}"
        );
        assert_eq!(scratch.mounted(), before);
        if !marked {
            assert_eq!(
                expire_once(&scratch.target()),
                Err(super::Errno::EAGAIN),
                "the refused run left its mark after {accepted_checks} accepted checks"
            );
        }
        cases += 1;
    }
    assert_eq!(cases, 3);
}

/// Another mount on top between the two calls is never removed, nor is ours.
/// The error says that ours can have kept its mark. It has not if the other one
/// was mounted here, because `mount` uses ours to find the path. It has if
/// another mount namespace passed it on.
#[test]
fn a_mount_that_takes_the_place_between_the_calls_stays() {
    if !require_root("a_mount_that_takes_the_place_between_the_calls_stays") {
        return;
    }
    let mut cases = 0;
    for passed_on in [false, true] {
        let scratch = MountedScratch::new("replace");
        let _shared = passed_on.then(|| SharedFolder::new(&scratch.0));
        std::fs::create_dir_all(scratch.target()).unwrap();
        scratch.mount();
        let checks = std::cell::Cell::new(0);
        // The check answers from before the change, as if it came just after it.
        let result = super::unmount_unused(&scratch.target(), || {
            match checks.replace(checks.get() + 1) {
                0 => Ok(UnmountAction::Proceed),
                1 if passed_on => {
                    let status = std::process::Command::new("unshare")
                        .args(["--mount", "--propagation", "unchanged"])
                        .args(["mount", "-t", "tmpfs", "none"])
                        .arg(scratch.target())
                        .status()?;
                    assert!(status.success(), "{status}");
                    Ok(UnmountAction::Proceed)
                }
                1 => {
                    scratch.mount();
                    Ok(UnmountAction::Proceed)
                }
                _ => Err(std::io::Error::other("another mount")),
            }
        });
        let Err(UnmountError::ExpiryMarkLeft { source, cause }) = result else {
            panic!("{result:?}");
        };
        assert_eq!(source.to_string(), "another mount covers it");
        assert!(matches!(
            cause.as_deref(),
            Some(UnmountError::TargetCheck(_))
        ));
        assert_eq!(scratch.mounted().len(), 2);
        assert_eq!(expire_once(&scratch.target()), Err(super::Errno::EAGAIN));
        super::umount2(&scratch.target(), super::MntFlags::UMOUNT_NOFOLLOW).unwrap();
        assert_eq!(scratch.mounted().len(), 1);
        // The lower mount has kept its mark only if the other one was passed on.
        let kept = if passed_on {
            Ok(())
        } else {
            Err(super::Errno::EAGAIN)
        };
        assert_eq!(expire_once(&scratch.target()), kept);
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// A folder mounted on itself, which passes the mounts inside on to and from
/// the copies in other mount namespaces, and to no other mount of the machine.
struct SharedFolder(PathBuf);

impl SharedFolder {
    fn new(folder: &Path) -> Self {
        let none = None::<&str>;
        mount(Some(folder), folder, none, MsFlags::MS_BIND, none).unwrap();
        let shared = Self(folder.to_owned());
        for propagation in [MsFlags::MS_PRIVATE, MsFlags::MS_SHARED] {
            mount(none, folder, none, propagation, none).unwrap();
        }
        shared
    }
}

impl Drop for SharedFolder {
    fn drop(&mut self) {
        let _ = super::umount2(&self.0, super::MntFlags::MNT_DETACH);
    }
}

/// An open file and a mount inside both refuse the unmount and leave no mark.
#[test]
fn a_mount_in_use_stays_and_keeps_no_mark() {
    if !require_root("a_mount_in_use_stays_and_keeps_no_mark") {
        return;
    }
    let mut cases = 0;
    for nested in [false, true] {
        let scratch = MountedScratch::new("busy-expire");
        scratch.mount();
        let inside = scratch.target().join("inside");
        std::fs::create_dir(&inside).unwrap();
        let before = scratch.mounted();
        let used = std::cell::RefCell::new(None);
        // In use only from the second check on, so that the mark is there.
        let result = super::unmount_unused(&scratch.target(), || {
            if used.borrow().is_none() {
                used.replace(Some(None));
            } else if nested {
                mount(
                    Some("none"),
                    &inside,
                    Some("tmpfs"),
                    MsFlags::empty(),
                    None::<&str>,
                )?;
            } else {
                used.replace(Some(Some(std::fs::File::open(&inside)?)));
            }
            Ok(UnmountAction::Proceed)
        });
        assert!(
            matches!(&result, Err(error @ UnmountError::Umount2(super::Errno::EBUSY)) if error.may_be_in_use()),
            "{result:?}"
        );
        assert_eq!(scratch.mounted(), before);
        drop(used);
        if nested {
            super::umount2(&inside, super::MntFlags::UMOUNT_NOFOLLOW).unwrap();
        }
        assert_eq!(expire_once(&scratch.target()), Err(super::Errno::EAGAIN));
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// Every use between two calls costs one, and the calls end.
#[test]
fn the_calls_end_when_the_mount_is_always_in_use() {
    let calls = std::cell::Cell::new(0);
    let cleared = std::cell::Cell::new(0);
    let result = super::expire_with(
        || Ok(UnmountAction::Proceed),
        || {
            calls.set(calls.get() + 1);
            Err(super::Errno::EAGAIN)
        },
        || {
            cleared.set(cleared.get() + 1);
            Ok(())
        },
    );
    assert!(
        matches!(&result, Err(error @ UnmountError::Umount2(super::Errno::EAGAIN)) if error.may_be_in_use()),
        "{result:?}"
    );
    assert_eq!((calls.get(), cleared.get()), (super::EXPIRE_CALLS, 1));

    // Without the privilege nothing was marked, so nothing is taken back.
    let result = super::expire_with(
        || Ok(UnmountAction::Proceed),
        || Err(super::Errno::EPERM),
        || {
            cleared.set(cleared.get() + 1);
            Ok(())
        },
    );
    assert!(
        matches!(&result, Err(error @ UnmountError::Umount2(super::Errno::EPERM)) if !error.may_be_in_use()),
        "{result:?}"
    );
    assert_eq!(cleared.get(), 1);
}

/// The mark is taken back, or the caller hears that it was not, whatever the
/// check says after the first call.
#[test]
fn a_mark_that_stays_is_reported() {
    let run = |second: fn() -> std::io::Result<UnmountAction>, clear: std::io::Result<()>| {
        let checks = std::cell::Cell::new(0);
        super::expire_with(
            || match checks.replace(checks.get() + 1) {
                0 => Ok(UnmountAction::Proceed),
                _ => second(),
            },
            || Err(super::Errno::EAGAIN),
            || clear,
        )
    };
    let refused = || Err(std::io::Error::other("another mount"));
    let left = "The expiry mark that this command set can still be on the mount: covered";
    let mut cases = 0;
    for (second, cleared, not_cleared) in [
        (
            refused as fn() -> std::io::Result<UnmountAction>,
            Err("could not confirm the target: another mount".to_owned()),
            format!("could not confirm the target: another mount. {left}"),
        ),
        (
            || Ok(UnmountAction::AlreadyGone),
            Ok(DetachOutcome::AlreadyGone),
            left.to_owned(),
        ),
        (
            || Ok(UnmountAction::LeaveReplacement),
            Ok(DetachOutcome::AlreadyGone),
            left.to_owned(),
        ),
    ] {
        assert_eq!(
            run(second, Ok(())).map_err(|error| error.to_string()),
            cleared
        );
        let error = run(second, Err(std::io::Error::other("covered"))).unwrap_err();
        assert_eq!(error.to_string(), not_cleared);
        assert!(!error.may_be_in_use() && !error.leaves_result_unknown());
        cases += 1;
    }
    assert_eq!(cases, 3);
}

/// The check can say after the first call that the mount is gone or replaced.
/// That call may have marked the mount that is there now.
#[test]
fn a_mount_that_took_the_place_early_keeps_no_mark() {
    if !require_root("a_mount_that_took_the_place_early_keeps_no_mark") {
        return;
    }
    let mut cases = 0;
    for later in [UnmountAction::AlreadyGone, UnmountAction::LeaveReplacement] {
        let scratch = MountedScratch::new("early");
        scratch.mount();
        let before = scratch.mounted();
        let checks = std::cell::Cell::new(0);
        let result = super::unmount_unused(&scratch.target(), || {
            Ok(if checks.replace(checks.get() + 1) == 0 {
                UnmountAction::Proceed
            } else {
                later
            })
        });
        assert_eq!(result.unwrap(), DetachOutcome::AlreadyGone);
        assert_eq!((checks.get(), scratch.mounted()), (2, before));
        assert_eq!(expire_once(&scratch.target()), Err(super::Errno::EAGAIN));
        cases += 1;
    }
    assert_eq!(cases, 2);
}

/// The documented limit: the kernel does not say whose mark a mount carries.
/// So a mount that another program marked is removed if it takes the place
/// after a check, before a later call too. One in use stays.
#[test]
fn a_mount_marked_by_others_is_removed_if_it_takes_the_place_unused() {
    if !require_root("a_mount_marked_by_others_is_removed_if_it_takes_the_place_unused") {
        return;
    }
    let mut cases = 0;
    for (replaced_after, in_use) in [(1, false), (2, false), (2, true)] {
        let scratch = MountedScratch::new("marked");
        scratch.mount();
        let checks = std::cell::Cell::new(0);
        let used = std::cell::RefCell::new(None);
        let result = super::unmount_unused(&scratch.target(), || {
            checks.set(checks.get() + 1);
            if checks.get() == replaced_after {
                super::umount2(&scratch.target(), super::MntFlags::empty()).unwrap();
                scratch.mount();
                assert_eq!(expire_once(&scratch.target()), Err(super::Errno::EAGAIN));
                if in_use {
                    used.replace(Some(std::fs::File::open(scratch.target()).unwrap()));
                }
            }
            Ok(UnmountAction::Proceed)
        });
        if in_use {
            assert!(
                matches!(result, Err(UnmountError::Umount2(super::Errno::EBUSY))),
                "{result:?}"
            );
        } else {
            assert_eq!(result.unwrap(), DetachOutcome::Detached);
        }
        assert_eq!(checks.get(), replaced_after);
        assert_eq!(scratch.mounted().len(), usize::from(in_use));
        cases += 1;
    }
    assert_eq!(cases, 3);
}

/// An ordinary user's helper must not detach what is in use. Each function
/// chooses the flags itself.
#[test]
fn the_helper_gets_z_only_for_a_lazy_unmount() {
    // The kernel refuses `umount2` to an ordinary user, so the helper runs. The
    // rest of this process stays without privilege, see the start of this file.
    if Uid::effective().is_root() {
        setuid(Uid::from_raw(65534)).expect("drop to an unprivileged uid");
    }
    let scratch = scratch_dir("helper-flags");
    let log = scratch.join("log");
    let helper = scratch.join("fusermount3");
    std::fs::write(
        &helper,
        format!("#!/bin/sh\nprintf '%s ' \"$@\" > '{}'\n", log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let target = scratch.join("mnt");
    std::fs::create_dir(&target).unwrap();
    let candidates = [helper.to_str().unwrap()];
    let proceed = || Ok(UnmountAction::Proceed);
    super::unmount_unused_with(&candidates, &target, proceed).unwrap();
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        format!("-u -- {} ", target.display())
    );
    super::fusermount_lazy_unmount_with(&candidates, super::FUSERMOUNT_TIMEOUT, &target, proceed)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        format!("-u -z -- {} ", target.display())
    );
    let _ = std::fs::remove_dir_all(&scratch);
}
