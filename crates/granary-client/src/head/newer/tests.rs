// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `crate::head::newer`: what a look finds, how many requests
//! it costs, and when it asks for a list.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use super::super::tests::{FakeRoots, locked, planned_failure, seeded, vol};
use super::*;
use crate::resolve::SharedNow;

const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;

/// The time at which every mount of these tests starts.
const START: i64 = 1_000_000;

/// A mount that serves one version, with its store and its clock.
struct Mount {
    store: FakeRoots,
    clock: Arc<AtomicI64>,
    ctx: HeadContext,
    newest: NewestVersion,
    served: u64,
}

impl Mount {
    /// A mount that started on `served`, with a list that confirmed it.
    fn serving(served: u64, seed: u64) -> Self {
        let clock = Arc::new(AtomicI64::new(START));
        let ctx = HeadContext::new(Box::new(SharedNow(Arc::clone(&clock))), seeded(seed));
        let newest = NewestVersion::confirmed_now(&ctx);
        Self {
            store: FakeRoots::with_max(served),
            clock,
            ctx,
            newest,
            served,
        }
    }

    /// Stores a version, as a publish does.
    fn publish(&self, seq: u64) {
        self.store.plant_root(seq);
        *locked(&self.store.max) = Some(seq);
    }

    /// Lets time pass, or takes it back.
    fn pass(&self, secs: i64) {
        self.clock.fetch_add(secs, Ordering::SeqCst);
    }

    /// Looks once. Answers what it found and the roots and lists it asked for.
    async fn look(&mut self) -> (Result<Found, RootStoreError>, u64, u64) {
        let found = self
            .newest
            .find_newer(&self.ctx, &self.store, vol().as_str(), self.served)
            .await;
        assert_eq!(
            self.store.read_hint_calls.load(Ordering::SeqCst),
            0,
            "a look never reads the hint"
        );
        (
            found,
            self.store.get_root_calls.swap(0, Ordering::SeqCst),
            self.store.max_seq_calls.swap(0, Ordering::SeqCst),
        )
    }

    fn confirmed(&self) -> i64 {
        self.newest.confirmed_at().secs
    }
}

#[tokio::test]
async fn a_look_that_finds_nothing_costs_one_request_and_confirms_nothing() {
    let mut mount = Mount::serving(5, 1);
    for _ in 0..19 {
        mount.pass(HOUR);
        assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
    }
    assert_eq!(mount.confirmed(), START);
}

#[tokio::test]
async fn a_look_walks_to_the_newest_of_several_versions() {
    let mut mount = Mount::serving(5, 1);
    for seq in 6..=8 {
        mount.publish(seq);
    }
    mount.pass(MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Newer(8)), 4, 0));
    assert_eq!(mount.confirmed(), START, "only accepting it confirms it");

    mount.served = 8;
    mount.newest = NewestVersion::confirmed_now(&mount.ctx);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
    assert_eq!(mount.confirmed(), START + MINUTE);
}

#[tokio::test]
async fn a_look_asks_for_one_list_after_32_versions_in_a_row() {
    let mut mount = Mount::serving(5, 1);
    for seq in 6..=45 {
        mount.publish(seq);
    }
    mount.pass(MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Newer(45)), 32, 1));
    assert_eq!(mount.confirmed(), START + MINUTE);

    // The list named more than the roots did, so the next one comes soon.
    mount.served = 45;
    mount.pass(59 * MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
    mount.pass(25 * MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 1));
}

#[tokio::test]
async fn a_list_that_fails_after_32_versions_in_a_row_hides_none_of_them() {
    for seed in 0..50 {
        let mut mount = Mount::serving(5, seed);
        for seq in 6..=45 {
            mount.publish(seq);
        }
        mount.store.list_failures.store(2, Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(mount.look().await, (Ok(Found::Newer(37)), 32, 1));
            assert_eq!(mount.confirmed(), START);
            mount.pass(59 * MINUTE);
            assert_eq!(mount.look().await, (Ok(Found::Newer(37)), 32, 0));
            mount.pass(25 * MINUTE);
        }
        assert_eq!(mount.look().await, (Ok(Found::Newer(45)), 32, 1));
    }
}

#[tokio::test]
async fn a_list_that_succeeds_ends_the_delay_after_a_failed_one() {
    let mut mount = Mount::serving(5, 1);
    mount.store.list_failures.store(1, Ordering::SeqCst);
    mount.pass(28 * HOUR);
    assert_eq!(mount.look().await, (Err(planned_failure()), 1, 1));
    mount.pass(84 * MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 1));

    for seq in 6..=45 {
        mount.publish(seq);
    }
    assert_eq!(mount.look().await, (Ok(Found::Newer(45)), 32, 1));
}

#[tokio::test]
async fn an_empty_list_after_32_versions_in_a_row_is_asked_for_once() {
    for since_start in [MINUTE, 28 * HOUR] {
        let mut mount = Mount::serving(5, 1);
        for seq in 6..=45 {
            mount.publish(seq);
        }
        *locked(&mount.store.max) = None;
        mount.pass(since_start);
        assert_eq!(mount.look().await, (Ok(Found::Newer(37)), 32, 1));
        assert_eq!(mount.confirmed(), START);

        mount.served = 45;
        mount.pass(59 * MINUTE);
        assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
        mount.pass(25 * MINUTE);
        assert_eq!(mount.look().await, (Ok(Found::Older(None)), 1, 1));
    }
}

#[tokio::test]
async fn a_slow_list_confirms_the_time_before_it_was_asked_for() {
    let mut mount = Mount::serving(5, 1);
    *locked(&mount.store.slow_list) = Some((Arc::clone(&mount.clock), HOUR));
    mount.pass(28 * HOUR);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 1));
    assert_eq!(mount.confirmed(), START + 28 * HOUR);
}

#[tokio::test]
async fn a_gap_in_the_numbers_hides_a_version_until_the_next_list() {
    let mut mount = Mount::serving(5, 1);
    mount.publish(9);
    mount.pass(20 * HOUR - 1);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
    mount.pass(8 * HOUR + 1);
    assert_eq!(mount.look().await, (Ok(Found::Newer(9)), 1, 1));
    assert_eq!(mount.confirmed(), START + 28 * HOUR);

    // Version 9 was not accepted. The next list finds it again.
    mount.pass(59 * MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
    mount.pass(25 * MINUTE);
    assert_eq!(mount.look().await, (Ok(Found::Newer(9)), 1, 1));
}

#[tokio::test]
async fn a_list_that_finds_nothing_newer_starts_a_new_wait() {
    let mut mount = Mount::serving(5, 1);
    for day in 1..=5 {
        mount.pass(28 * HOUR);
        assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 1));
        assert_eq!(mount.confirmed(), START + day * 28 * HOUR);
        assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
    }
}

#[tokio::test]
async fn a_list_finds_a_version_behind_a_gap_that_follows_newer_ones() {
    let mut mount = Mount::serving(5, 1);
    for seq in [6, 7, 12] {
        mount.publish(seq);
    }
    assert_eq!(mount.look().await, (Ok(Found::Newer(7)), 3, 0));
    mount.pass(28 * HOUR);
    assert_eq!(mount.look().await, (Ok(Found::Newer(12)), 3, 1));
}

#[tokio::test]
async fn a_store_set_back_is_reported_and_confirms_nothing() {
    for newest in [Some(3), None] {
        let mut mount = Mount::serving(5, 1);
        *locked(&mount.store.max) = newest;
        mount.pass(28 * HOUR);
        assert_eq!(mount.look().await, (Ok(Found::Older(newest)), 1, 1));
        assert_eq!(mount.confirmed(), START);

        mount.pass(59 * MINUTE);
        assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
        mount.pass(25 * MINUTE);
        assert_eq!(mount.look().await, (Ok(Found::Older(newest)), 1, 1));
    }
}

#[tokio::test]
async fn a_list_that_lags_behind_the_roots_hides_nothing() {
    let mut mount = Mount::serving(5, 1);
    mount.store.plant_root(6);
    mount.pass(28 * HOUR);
    assert_eq!(mount.look().await, (Ok(Found::Newer(6)), 2, 1));
    assert_eq!(mount.confirmed(), START);
}

/// Checks many random waits: none ends before an hour or after 84 minutes.
#[tokio::test]
async fn a_failed_list_waits_an_hour_and_hides_no_newer_version() {
    for seed in 0..50 {
        let mut mount = Mount::serving(5, seed);
        mount.store.list_failures.store(2, Ordering::SeqCst);
        mount.pass(28 * HOUR);
        assert_eq!(mount.look().await, (Err(planned_failure()), 1, 1));
        assert_eq!(mount.confirmed(), START);

        mount.publish(6);
        mount.pass(59 * MINUTE);
        assert_eq!(mount.look().await, (Ok(Found::Newer(6)), 2, 0));
        mount.pass(25 * MINUTE);
        assert_eq!(mount.look().await, (Ok(Found::Newer(6)), 2, 1));
        assert_eq!(mount.confirmed(), START);
    }
}

#[tokio::test]
async fn an_outage_costs_one_request_for_each_look() {
    let mut mount = Mount::serving(5, 1);
    mount.store.root_failures.store(3, Ordering::SeqCst);
    mount.pass(28 * HOUR);
    for _ in 0..3 {
        assert_eq!(mount.look().await, (Err(planned_failure()), 1, 0));
    }
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 1));
}

#[tokio::test]
async fn a_clock_set_back_does_not_postpone_the_next_list() {
    let mut mount = Mount::serving(5, 1);
    mount.pass(-HOUR);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 1));
    assert_eq!(mount.confirmed(), START - HOUR);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
}

#[tokio::test]
async fn the_last_usable_number_has_no_next_one() {
    let mut mount = Mount::serving(u64::MAX - 1, 1);
    assert_eq!(mount.look().await, (Ok(Found::Nothing), 0, 1));
    mount.pass(HOUR);
    *locked(&mount.store.max) = Some(4);
    assert_eq!(mount.look().await, (Ok(Found::Older(Some(4))), 0, 1));
    assert_eq!(
        mount.confirmed(),
        START,
        "a store set back confirms nothing"
    );
    *locked(&mount.store.max) = None;
    assert_eq!(mount.look().await, (Ok(Found::Older(None)), 0, 1));
    mount.store.list_failures.store(2, Ordering::SeqCst);
    for _ in 0..2 {
        assert_eq!(mount.look().await, (Err(planned_failure()), 0, 1));
    }
}

/// 1,000 mounts that started together ask for their lists in every hour of the
/// eight, and none asks outside them.
#[tokio::test]
async fn the_lists_of_many_mounts_are_spread() {
    let mut lists = [0_u64; 8];
    for seed in 0..1_000 {
        let mut mount = Mount::serving(5, seed);
        mount.pass(20 * HOUR - 1);
        assert_eq!(mount.look().await, (Ok(Found::Nothing), 1, 0));
        mount.pass(1);
        for hour in &mut lists {
            mount.pass(HOUR);
            let (found, roots, asked) = mount.look().await;
            assert_eq!((found, roots), (Ok(Found::Nothing), 1));
            *hour += asked;
        }
    }
    assert_eq!(lists.iter().sum::<u64>(), 1_000);
    for asked in lists {
        assert!((90..=160).contains(&asked), "uneven lists: {lists:?}");
    }
}
