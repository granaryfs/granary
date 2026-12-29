// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(any(test, feature = "test-support"))]

//! Test-only support shared with the test suites of dependent crates.

use std::panic::resume_unwind;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Duration;

/// Starts a prepared adapter for a mounted test.
///
/// # Errors
/// FUSE attachment or initialisation can fail, as can the caller's binding.
#[cfg(all(target_os = "linux", feature = "test-support"))]
pub fn spawn_filesystem<B: crate::MountBackend>(
    filesystem: crate::GranaryFs<B>,
    mountpoint: &std::path::Path,
    config: &fuser::Config,
    bind: impl FnOnce(crate::ViewHandle<B>) -> std::io::Result<()>,
) -> std::io::Result<fuser::BackgroundSession> {
    crate::options::spawn_filesystem(filesystem, mountpoint, config, bind)
}

/// Runs `body` on a worker thread and returns its result, failing the test if
/// it does not finish within `bound`.
///
/// On a timeout the worker is left running, because only the test knows what
/// it is held on.
///
/// # Panics
///
/// Resumes the worker's own panic if `body` panics. Panics with `name` if
/// `bound` elapses first.
#[track_caller]
pub fn within_wall_bound<T: Send + 'static>(
    name: &str,
    bound: Duration,
    body: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (sender, receiver) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let _ = sender.send(body());
    });
    match receive_within(name, bound, &receiver, worker) {
        Ok(value) => value,
        Err(running) => {
            drop(running);
            panic!("{name} exceeded its wall-clock failure bound")
        }
    }
}

/// Makes one expiry call of [`crate::unmount_unused`] from outside.
///
/// # Errors
///
/// `EAGAIN` says that the mount carried no expiry mark before and carries one
/// now. `Ok` says that it did, and that it is unmounted.
#[cfg(target_os = "linux")]
pub fn expire_once(target: &std::path::Path) -> nix::Result<()> {
    use nix::mount::{MntFlags, umount2};
    umount2(target, MntFlags::MNT_EXPIRE | MntFlags::UMOUNT_NOFOLLOW)
}

/// Receives the worker's result and joins the worker, or hands the worker
/// back if nothing arrives within `bound`.
#[track_caller]
fn receive_within<T>(
    name: &str,
    bound: Duration,
    receiver: &Receiver<T>,
    worker: JoinHandle<()>,
) -> Result<T, JoinHandle<()>> {
    match receiver.recv_timeout(bound) {
        Ok(value) => {
            join_resuming(worker);
            Ok(value)
        }
        Err(RecvTimeoutError::Timeout) => Err(worker),
        Err(RecvTimeoutError::Disconnected) => {
            join_resuming(worker);
            panic!("{name} worker exited without results")
        }
    }
}

/// Joins the worker and resumes its panic if it had one.
fn join_resuming(worker: JoinHandle<()>) {
    if let Err(payload) = worker.join() {
        resume_unwind(payload);
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, Mutex};

    use super::*;

    /// How long a row that must finish waits before it names the hang.
    const HANG: Duration = Duration::from_secs(20);

    #[test]
    fn a_finished_worker_returns_its_value() {
        assert_eq!(within_wall_bound("returning worker", HANG, || 7), 7);
    }

    #[test]
    #[should_panic(expected = "worker failure sentinel")]
    fn a_worker_panic_is_resumed_with_its_own_payload() {
        within_wall_bound("panicking worker", HANG, || {
            panic!("worker failure sentinel")
        });
    }

    #[test]
    #[should_panic(expected = "silent worker exited without results")]
    fn a_worker_that_ends_without_a_result_is_not_a_timeout() {
        let (sender, receiver) = mpsc::channel::<()>();
        let worker = std::thread::spawn(move || drop(sender));
        let _ = receive_within("silent", HANG, &receiver, worker);
    }

    #[test]
    fn an_elapsed_bound_hands_back_the_running_worker() {
        let (release, held) = mpsc::channel::<()>();
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            held.recv().unwrap();
            sender.send(7).unwrap();
        });

        let worker = receive_within("held worker", Duration::from_millis(10), &receiver, worker)
            .expect_err("a held worker cannot finish within its bound");
        assert!(!worker.is_finished());

        release.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(receiver.recv(), Ok(7));
    }

    #[test]
    fn an_elapsed_bound_fails_the_test_by_name() {
        let (release, held) = mpsc::channel::<()>();
        let (finished, joined) = mpsc::channel::<()>();
        let payload = catch_unwind(move || {
            within_wall_bound("held worker", Duration::from_millis(10), move || {
                let _finished = finished;
                let _ = held.recv();
            });
        })
        .expect_err("a held worker cannot finish within its bound");
        assert_eq!(
            payload.downcast_ref::<String>().map(String::as_str),
            Some("held worker exceeded its wall-clock failure bound")
        );

        // The worker owns `finished`, so the disconnect shows that it ended.
        release.send(()).unwrap();
        assert_eq!(
            joined.recv_timeout(HANG),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    /// Runs `call` and returns the source line its panic names.
    ///
    /// The panic hook is shared by the whole process, so it passes the other
    /// threads' panics on to the hook it replaced.
    fn panic_line(call: impl FnOnce()) -> Option<u32> {
        let caller = std::thread::current().id();
        let line = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&line);
        let previous = Arc::new(std::panic::take_hook());
        let others = Arc::clone(&previous);
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().id() == caller {
                *seen.lock().unwrap() = info.location().map(std::panic::Location::line);
            } else {
                others(info);
            }
        }));
        let caught = catch_unwind(AssertUnwindSafe(call));
        std::panic::set_hook(Box::new(move |info| previous(info)));
        caught.expect_err("the call must panic");
        let line = line.lock().unwrap();
        *line
    }

    #[test]
    fn both_failures_name_the_callers_line() {
        let (_release, held) = mpsc::channel::<()>();
        let mut expected = 0;
        let elapsed = panic_line(|| {
            expected = line!() + 1;
            within_wall_bound("held worker", Duration::from_millis(10), move || {
                let _ = held.recv();
            });
        });
        assert_eq!(elapsed, Some(expected));

        let silent = panic_line(|| {
            let (sender, receiver) = mpsc::channel::<()>();
            let worker = std::thread::spawn(move || drop(sender));
            expected = line!() + 1;
            let _ = receive_within("silent", HANG, &receiver, worker);
        });
        assert_eq!(silent, Some(expected));
    }
}
