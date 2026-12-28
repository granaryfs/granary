// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use granary_core::sheaf::Timestamp;

struct At(AtomicI64);

impl Clock for At {
    fn now(&self) -> Timestamp {
        Timestamp {
            secs: self.0.load(Ordering::Relaxed),
            nanos: 0,
        }
    }
}

fn facts() -> (Arc<At>, MountFacts) {
    let clock = Arc::new(At(AtomicI64::new(1_000)));
    (Arc::clone(&clock), MountFacts::new(clock, None, 1))
}

#[test]
fn a_new_mount_has_no_facts() {
    let (_, facts) = facts();
    assert_eq!(
        (
            facts.served_version(),
            facts.unreachable_since(),
            facts.read_failure(),
            facts.cache_used_bytes()
        ),
        (Some(1), None, None, None)
    );
}

#[test]
fn every_code_and_time_is_read_back() {
    let codes = [
        ReadFailureCode::Unreachable,
        ReadFailureCode::WrongPin,
        ReadFailureCode::Denied,
        ReadFailureCode::Missing,
        ReadFailureCode::Damaged,
        ReadFailureCode::Server,
        ReadFailureCode::Busy,
    ];
    let (clock, facts) = facts();
    let latest = (1 << TIME_BITS) - 1;
    for (now, at) in [
        (0, 0),
        (1_798_000_000, 1_798_000_000),
        (-5, 0),
        (i64::MAX, latest),
    ] {
        clock.0.store(now, Ordering::Relaxed);
        for code in codes {
            facts.read_failed(code);
            assert_eq!(facts.read_failure(), Some(ReadFailure { code, at }));
            facts.read_succeeded();
        }
    }
}

#[test]
fn a_read_from_the_server_ends_only_the_failure_of_a_read() {
    let (_, facts) = facts();
    facts.serves(7);
    facts.lost_server(-1);
    facts.read_failed(ReadFailureCode::Missing);
    facts.read_succeeded();
    assert_eq!(facts.read_failure(), None);
    assert_eq!(facts.unreachable_since(), Some(-1));
    assert_eq!(facts.served_version(), Some(7));
    facts.reached_server();
    assert_eq!(facts.unreachable_since(), None);
}

/// A later timeout says nothing about a refusal, which counts as a problem for
/// longer.
#[test]
fn a_transient_failure_does_not_end_a_lasting_one() {
    let (clock, facts) = facts();
    let code = |facts: &MountFacts| facts.read_failure().map(|failure| failure.code);
    let at = |facts: &MountFacts| facts.read_failure().unwrap().at;
    for transient in [ReadFailureCode::Unreachable, ReadFailureCode::Busy] {
        clock.0.store(1_000, Ordering::Relaxed);
        facts.read_failed(transient);
        facts.read_failed(ReadFailureCode::Denied);
        clock.0.store(1_100, Ordering::Relaxed);
        facts.read_failed(transient);
        clock.0.store(1_100 + 5 * 60, Ordering::Relaxed);
        assert_eq!(code(&facts), Some(ReadFailureCode::Denied));
        assert_eq!(at(&facts), 1_000);
        // Another reason that lasts is news.
        facts.read_failed(ReadFailureCode::Missing);
        assert_eq!(code(&facts), Some(ReadFailureCode::Missing));
        facts.read_succeeded();
        assert_eq!(code(&facts), None);
        facts.read_failed(transient);
        assert_eq!((code(&facts), at(&facts)), (Some(transient), 1_400));
        facts.read_succeeded();
    }
}
