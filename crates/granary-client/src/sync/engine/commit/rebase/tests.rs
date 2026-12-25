// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::overlay_test_support::vol;
use std::{
    future::Future as _,
    sync::{OnceLock, Weak, atomic::AtomicUsize},
    task::{Context, Wake, Waker},
};
use tokio::sync::Notify;

struct MapCountOnRelease {
    maps: Weak<DriveMaps>,
    count: OnceLock<usize>,
}

impl Wake for MapCountOnRelease {
    /// Records the map reference count at the driver's release notification.
    fn wake(self: Arc<Self>) {
        assert!(self.count.set(self.maps.strong_count()).is_ok());
    }
}

/// The worker frees its maps even if it is dropped before its first poll.
#[test]
fn merge_maps_drop_before_the_driver() {
    let maps = Arc::new(DriveMaps::new(vol("v")));
    let holders = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(Notify::new());
    let check = Arc::new(MapCountOnRelease {
        maps: Arc::downgrade(&maps),
        count: OnceLock::new(),
    });
    let waker = Waker::from(check.clone());
    let mut cx = Context::from_waker(&waker);
    let mut waiter = std::pin::pin!(released.notified());
    assert!(waiter.as_mut().poll(&mut cx).is_pending());

    let read = MergeReadGuard {
        maps,
        _driver: driver::DriverGuard::share(&holders, &released),
    };
    let worker = async move {
        let read = read;
        std::future::pending::<()>().await;
        drop(read);
    };
    drop(worker);
    assert!(waiter.as_mut().poll(&mut cx).is_ready());
    assert_eq!(
        check.count.get(),
        Some(&0),
        "maps held when the driver woke a waiter"
    );
}
