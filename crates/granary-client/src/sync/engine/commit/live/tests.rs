// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::test_events::Events;

#[test]
fn live_driver_slows_after_eight_refusals_and_keeps_driving() {
    let events = Events::default();
    let mut schedule = Schedule::default();
    let mut rng = granary_core::rng::SeededRng::new(2);
    let first: Vec<_> = tracing::subscriber::with_default(events.subscriber(), || {
        (0..10).map(|_| schedule.stall(&mut rng).0).collect()
    });
    assert_eq!(
        first
            .iter()
            .map(|pause| pause.base.as_millis())
            .collect::<Vec<_>>(),
        vec![
            40, 80, 160, 320, 640, 1_280, 2_560, 600_000, 600_000, 600_000
        ],
        "seven fast pauses followed by three slow passes"
    );
    for pause in &first[7..] {
        let low = Duration::from_mins(8);
        let high = Duration::from_mins(12);
        assert!(
            (low..=high).contains(&pause.drawn),
            "slow draw {:?} is outside ±20% of 600000 ms",
            pause.drawn
        );
    }
    schedule.answered();
    let still_slow = schedule.stall(&mut rng).0.base;
    schedule.landed();
    let reset = schedule.stall(&mut rng).0.base;
    assert_eq!(
        (still_slow, reset),
        (Duration::from_mins(10), Duration::from_millis(40)),
        "an authority answer does not reset a refused streak; a landing does"
    );
    assert_eq!(
        events.lines_of("commit.backoff").len(),
        1,
        "one stall transition is emitted for the episode, not one per pass"
    );
}
