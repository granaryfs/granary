// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn live_driver_slows_after_eight_refusals_and_keeps_driving() {
    let mut schedule = Schedule::default();
    let mut rng = granary_core::rng::SeededRng::new(2);
    let first: Vec<_> = (0..10).map(|_| schedule.stall(&mut rng)).collect();
    assert_eq!(
        first
            .iter()
            .map(|(pause, _)| pause.base.as_millis())
            .collect::<Vec<_>>(),
        vec![
            40, 80, 160, 320, 640, 1_280, 2_560, 600_000, 600_000, 600_000
        ],
        "seven fast pauses followed by three slow passes"
    );
    for (pause, _) in first.iter().skip(7) {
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
        first
            .iter()
            .map(|(_, entered)| *entered)
            .collect::<Vec<_>>(),
        [
            false, false, false, false, false, false, false, true, false, false
        ],
        "only entry into the slow schedule produces a stall transition"
    );
}
