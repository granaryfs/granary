// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#![expect(
    clippy::disallowed_methods,
    reason = "the schedules and their durations are read from the runtime's paused clock"
)]

//! The accept clock at its shipped figures, on tokio's paused clock.

use super::super::{Accepted, UploadPace, accept_body};
use super::*;
use crate::race::{Raced, race};
use tokio::time::Instant;

const SHIPPED: UploadPace = UploadPace {
    step_bytes: WRITE_ACCEPT_STEP_BYTES_SHIPPED,
    step_wait: WRITE_ACCEPT_MAX_WAIT_SHIPPED,
};
const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// A body whose data frames arrive at set times: `(milliseconds after the
/// start, length)`. After the last one it ends, or stays silent.
pub(super) struct Schedule {
    frames: std::vec::IntoIter<(u64, usize)>,
    next: Option<(Pin<Box<tokio::time::Sleep>>, usize)>,
    started: Instant,
    ends: bool,
}

impl Schedule {
    pub(super) fn new(frames: Vec<(u64, usize)>, ends: bool) -> Self {
        Self {
            frames: frames.into_iter(),
            next: None,
            started: Instant::now(),
            ends,
        }
    }
}

impl Body for Schedule {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.next.is_none() {
            let started = this.started;
            this.next = this.frames.next().map(|(at, length)| {
                let at = started + Duration::from_millis(at);
                (Box::pin(tokio::time::sleep_until(at)), length)
            });
        }
        let Some((due, length)) = &mut this.next else {
            return if this.ends {
                Poll::Ready(None)
            } else {
                Poll::Pending
            };
        };
        std::task::ready!(due.as_mut().poll(context));
        let data = Bytes::from(vec![0x5A; *length]);
        this.next = None;
        Poll::Ready(Some(Ok(Frame::data(data))))
    }
}

/// How the accept of `body` ends, after how many whole seconds, and the bytes
/// it counted. Its charge covers those bytes and returns whole.
async fn accept(body: Schedule) -> (Accepted, u64, u64) {
    let budget = Arc::new(WriteBudget::new(WRITE_BODY_BUDGET_BYTES));
    let started = Instant::now();
    let mut charge = budget.claim();
    let (accepted, counted) = accept_body(body, BIN_MAX_BYTES, &mut charge, None, SHIPPED).await;
    let elapsed = started.elapsed().as_secs();
    assert!(charge.held() >= counted, "every kept byte is charged");
    assert_eq!(budget.in_flight(), charge.held());
    drop(charge);
    assert_eq!(budget.in_flight(), 0, "the charge comes back");
    (accepted, elapsed, counted)
}

/// A peer that stops or trickles is refused 30 seconds after its last full
/// step, however fast it was before.
#[tokio::test(start_paused = true)]
async fn an_upload_without_progress_is_refused_thirty_seconds_after_its_last_step() {
    let step = usize::try_from(WRITE_ACCEPT_STEP_BYTES_SHIPPED).unwrap();
    let jump = 2 * step + step / 2;
    for (name, frames, refused_at, counted) in [
        ("silence after one byte", vec![(0, 1)], 30, 1),
        (
            "silence after a fast start",
            vec![(1000, 8 * MIB); 25],
            31,
            200 * MIB,
        ),
        (
            "one byte a second",
            (0..100).map(|n| (n * 1000 + 500, 1)).collect(),
            30,
            30,
        ),
        (
            "empty frames",
            (0..100).map(|n| (n * 1000 + 500, 0)).collect(),
            30,
            0,
        ),
        (
            "one read of more than two steps, then a byte every 29 s",
            vec![(0, jump), (29_000, 1), (58_000, 1), (87_000, 1)],
            30,
            jump + 1,
        ),
    ] {
        let (accepted, elapsed, seen) = accept(Schedule::new(frames, false)).await;
        assert!(
            matches!(accepted, Accepted::TooSlow),
            "{name}: {accepted:?}"
        );
        assert_eq!((elapsed, seen), (refused_at, counted as u64), "{name}");
    }
}

/// A 64 MiB body at 300 KiB/s, whose frames cross the ends of steps, is
/// accepted within the age limit of a connection. Bytes past a step count for
/// the next one.
#[tokio::test(start_paused = true)]
async fn a_steady_upload_is_accepted_whatever_its_length() {
    let whole = 64 * MIB;
    let frame = 300 * KIB;
    let steady: Vec<_> = (0..whole.div_ceil(frame))
        .map(|n| ((n as u64 + 1) * 1000, frame.min(whole - n * frame)))
        .collect();
    let carried = vec![(1000, 8 * MIB), (29_000, 7 * MIB), (35_000, 1)];
    for (frames, ends_at, length) in [(steady, 219, whole), (carried, 35, 15 * MIB + 1)] {
        let (accepted, elapsed, counted) = accept(Schedule::new(frames, true)).await;
        assert!(matches!(accepted, Accepted::Body(content) if content.len() == length));
        assert_eq!((elapsed, counted), (ends_at, length as u64));
        assert!(Duration::from_secs(elapsed) < granary_net::accept::CONNECTION_MAX_LIFETIME);
    }
}

/// The clock runs out while the server is busy elsewhere. Of frames that are
/// always ready, it then takes one and refuses the upload. If that one was the
/// last and the body reports its end, the upload is accepted.
#[tokio::test(start_paused = true)]
async fn the_clock_runs_out_between_two_looks_at_the_body() {
    /// One wait, then `left` frames of one byte that are ready at once.
    struct ReadyLate {
        waited: bool,
        left: usize,
    }
    impl Body for ReadyLate {
        type Data = Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if !std::mem::replace(&mut self.waited, true) {
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
            let Some(left) = self.left.checked_sub(1) else {
                return Poll::Ready(None);
            };
            self.left = left;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b".")))))
        }
        fn is_end_stream(&self) -> bool {
            self.left == 0
        }
    }
    for left in [1, 100] {
        let budget = Arc::new(WriteBudget::new(WRITE_BODY_BUDGET_BYTES));
        let mut charge = budget.claim();
        let body = ReadyLate {
            waited: false,
            left,
        };
        let accepting = accept_body(body, BIN_MAX_BYTES, &mut charge, None, SHIPPED);
        let mut accepting = std::pin::pin!(accepting);
        let advancing = tokio::time::advance(WRITE_ACCEPT_MAX_WAIT_SHIPPED);
        let mut advancing = std::pin::pin!(advancing);
        let raced = race(accepting.as_mut(), advancing.as_mut()).await;
        let Raced::First((accepted, counted)) = raced else {
            panic!("the accept is polled first")
        };
        advancing.await;
        assert_eq!(counted, 1);
        match accepted {
            Accepted::Body(content) => assert_eq!((left, content.len()), (1, 1)),
            Accepted::TooSlow => assert_eq!(left, 100),
            other => panic!("{other:?}"),
        }
    }
}
