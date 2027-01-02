// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Simulated mounts on one paused clock. Each has its own random numbers, and
//! a server writes down when it was asked.

use super::*;
use crate::overlay_test_support::paused_runtime;
use crate::{SyncRuntimeError, TokioSyncRuntime};
use granary_core::rng::{Rng as _, SeededRng};
use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);
const DAY: Duration = Duration::from_hours(24);
const NONE: [Duration; 0] = [];

/// The paused clock of the test, with the random numbers of one mount.
struct Seeded(Mutex<SeededRng>);

impl Seeded {
    fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(SeededRng::new(seed))))
    }
}

impl SyncRuntime for Seeded {
    fn random_u64(&self) -> u64 {
        let mut rng = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        rng.next_u64()
    }
    fn now(&self) -> Instant {
        TokioSyncRuntime.now()
    }
    fn spawn<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> impl Future<Output = Result<T, SyncRuntimeError>> + Send {
        TokioSyncRuntime.spawn(work)
    }
    fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> impl Future<Output = Result<T, SyncRuntimeError>> + Send {
        TokioSyncRuntime.blocking(work)
    }
    fn blocking_async<T: Send + 'static, F: Future<Output = T> + Send + 'static>(
        &self,
        work: impl FnOnce() -> F + Send + 'static,
    ) -> impl Future<Output = Result<T, SyncRuntimeError>> + Send {
        TokioSyncRuntime.blocking_async(work)
    }
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        TokioSyncRuntime.sleep(duration)
    }
    fn timeout_at<T: Send>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T> + Send,
    ) -> impl Future<Output = Result<T, SyncRuntimeError>> + Send {
        TokioSyncRuntime.timeout_at(deadline, work)
    }
}

/// Answers every look after the same time, and writes down when each began.
struct Server {
    start: Instant,
    answers_after: Mutex<Duration>,
    asked: Mutex<Vec<Duration>>,
    /// The mounts that asked.
    mounts: Mutex<BTreeSet<u64>>,
    answered: AtomicU64,
}

impl Server {
    fn new(answers_after: Duration) -> Arc<Self> {
        Arc::new(Self {
            start: TokioSyncRuntime.now(),
            answers_after: Mutex::new(answers_after),
            asked: Mutex::default(),
            mounts: Mutex::default(),
            answered: AtomicU64::new(0),
        })
    }

    async fn look(self: Arc<Self>, mount: u64) {
        locked(&self.mounts).insert(mount);
        let wait = *locked(&self.answers_after);
        locked(&self.asked).push(self.passed());
        TokioSyncRuntime.sleep(wait).await;
        self.answered.fetch_add(1, Ordering::SeqCst);
    }

    /// The time since the start.
    fn passed(&self) -> Duration {
        TokioSyncRuntime.now() - self.start
    }

    /// When the looks since the last call began.
    fn asked(&self) -> Vec<Duration> {
        std::mem::take(&mut locked(&self.asked))
    }

    fn answered(&self) -> u64 {
        self.answered.load(Ordering::SeqCst)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Look = Pin<Box<dyn Future<Output = ()> + Send>>;
type Mount = Looks<Seeded, Box<dyn Fn() -> Look + Send + Sync>>;

/// A mount that starts now and asks `server`.
fn mount(server: &Arc<Server>, seed: u64) -> Arc<Mount> {
    let server = Arc::clone(server);
    let look = move || -> Look { Box::pin(Arc::clone(&server).look(seed)) };
    Arc::new(Looks::new(Seeded::new(seed), Box::new(look)))
}

async fn pass(time: Duration) {
    TokioSyncRuntime.sleep(time).await;
}

/// The times between the looks.
fn gaps(asked: &[Duration]) -> Vec<Duration> {
    asked
        .windows(2)
        .map(|pair| pair[1].saturating_sub(pair[0]))
        .collect()
}

#[test]
fn entries_look_at_most_once_a_minute() {
    paused_runtime().block_on(async {
        let server = Server::new(Duration::ZERO);
        let mount = mount(&server, 1);
        for _ in 0..59 {
            mount.enter().await;
            pass(SECOND).await;
        }
        assert_eq!(server.asked(), NONE, "the start of the mount was a look");

        while server.passed() < HOUR {
            mount.enter().await;
            pass(SECOND).await;
        }
        let every_minute = (1..60).map(|minute| MINUTE * minute).collect::<Vec<_>>();
        assert_eq!(server.asked(), every_minute);

        // Nobody enters, so nobody looks.
        pass(DAY).await;
        assert_eq!(server.asked(), NONE);
    });
}

#[test]
fn an_entry_waits_for_a_quick_look_and_sees_its_result() {
    paused_runtime().block_on(async {
        let server = Server::new(SECOND);
        let mount = mount(&server, 1);
        pass(MINUTE).await;
        mount.enter().await;
        assert_eq!(server.answered(), 1);
        assert_eq!(server.passed(), MINUTE + SECOND);
        mount.enter().await;
        assert_eq!(server.passed(), MINUTE + SECOND, "the next one is not due");
    });
}

#[test]
fn a_look_that_hangs_delays_entries_only_in_its_first_two_seconds() {
    paused_runtime().block_on(async {
        let server = Server::new(30 * SECOND);
        let mount = mount(&server, 1);
        pass(MINUTE).await;
        let first = Arc::clone(&mount);
        let first = TokioSyncRuntime.spawn(async move { first.enter().await });
        pass(SECOND).await;
        mount.enter().await;
        assert_eq!(
            server.passed(),
            MINUTE + 2 * SECOND,
            "it waits for the rest"
        );
        first.await.expect("the first entry goes on");
        assert_eq!(server.passed(), MINUTE + 2 * SECOND);
        for _ in 0..100 {
            mount.enter().await;
        }
        assert_eq!(
            server.passed(),
            MINUTE + 2 * SECOND,
            "later ones do not wait"
        );
        assert_eq!(server.answered(), 0);

        pass(29 * SECOND).await;
        assert_eq!(server.answered(), 1, "the look went on alone");
        assert_eq!(server.asked().len(), 1);
        pass(58 * SECOND).await;
        mount.enter().await;
        assert_eq!(server.asked(), NONE, "the wait begins at the end of a look");
        pass(SECOND).await;
        mount.enter().await;
        assert_eq!(server.asked().len(), 1);
    });
}

#[test]
fn a_timer_looks_every_15_to_20_minutes_with_a_new_random_wait_each_time() {
    paused_runtime().block_on(async {
        let server = Server::new(Duration::ZERO);
        let mount = mount(&server, 1);
        let _stopped = TokioSyncRuntime
            .timeout_at(TokioSyncRuntime.now() + 30 * DAY, mount.run_timer())
            .await;
        let asked = server.asked();
        assert!(asked[0] <= 20 * MINUTE, "{:?}", asked[0]);
        let mut gaps = gaps(&asked);
        assert!((2_400..=2_600).contains(&gaps.len()), "{}", gaps.len());
        gaps.sort();
        let (shortest, longest) = (gaps[0], gaps[gaps.len() - 1]);
        assert!(shortest >= 15 * MINUTE && shortest < 15 * MINUTE + 5 * SECOND);
        assert!(longest <= 20 * MINUTE && longest > Duration::from_secs(1_195));
    });
}

#[test]
fn a_look_by_an_entry_moves_the_timer_and_the_other_way_round() {
    paused_runtime().block_on(async {
        let server = Server::new(SECOND);
        let mount = mount(&server, 1);
        let timer = TokioSyncRuntime.spawn(Arc::clone(&mount).run_timer());
        // Entered every 10 seconds for a day: the timer never adds a look.
        while server.passed() < DAY {
            mount.enter().await;
            pass(10 * SECOND).await;
        }
        let asked = server.asked();
        let gaps_of_entries = gaps(&asked[1..]);
        assert!(
            gaps_of_entries.iter().all(|gap| *gap > MINUTE),
            "two looks in one minute: {gaps_of_entries:?}"
        );
        assert!(
            gaps_of_entries.iter().all(|gap| *gap <= 72 * SECOND),
            "an entry did not look: {gaps_of_entries:?}"
        );

        // Left alone: the timer goes on 15 to 20 minutes after the last entry.
        let last = asked[asked.len() - 1];
        let mut next = server.asked();
        while next.is_empty() {
            pass(SECOND).await;
            next = server.asked();
        }
        let gap = next[0].saturating_sub(last);
        assert!(gap >= 15 * MINUTE && gap <= 20 * MINUTE + SECOND, "{gap:?}");

        // The look of the timer ends first, so an entry cannot wait for it.
        let ended = next[0] + SECOND;
        pass((ended + 59 * SECOND).saturating_sub(server.passed())).await;
        mount.enter().await;
        assert_eq!(server.asked(), NONE, "the timer's look counts for an entry");
        pass(SECOND).await;
        mount.enter().await;
        assert_eq!(server.asked(), [ended + MINUTE]);
        drop(timer);
    });
}

#[test]
fn the_timer_and_entries_share_a_look_that_runs() {
    paused_runtime().block_on(async {
        // Every look hangs for longer than the timer's longest wait.
        let server = Server::new(HOUR);
        let mount = mount(&server, 1);
        let timer = TokioSyncRuntime.spawn(Arc::clone(&mount).run_timer());
        while server.passed() < DAY {
            mount.enter().await;
            pass(SECOND).await;
        }
        let asked = server.asked();
        assert!(
            gaps(&asked).iter().all(|gap| *gap >= HOUR + MINUTE),
            "two looks at once: {asked:?}"
        );
        assert_eq!(asked.len(), 24);
        drop(timer);
    });
}

#[test]
fn a_look_that_panics_keeps_the_normal_wait() {
    // Before the look starts, or while it runs.
    for at_once in [true, false] {
        paused_runtime().block_on(async {
            let asked = Arc::new(AtomicU64::new(0));
            let count = Arc::clone(&asked);
            let mount = Arc::new(Looks::new(Seeded::new(1), move || {
                count.fetch_add(1, Ordering::SeqCst);
                assert!(!at_once, "a planned panic");
                async { panic!("a planned panic") }
            }));
            for looks in 1..=3 {
                pass(MINUTE).await;
                for _ in 0..10 {
                    mount.enter().await;
                }
                assert_eq!(asked.load(Ordering::SeqCst), looks);
            }
            let timer = TokioSyncRuntime.spawn(Arc::clone(&mount).run_timer());
            pass(HOUR).await;
            let looks = asked.load(Ordering::SeqCst);
            assert!((6..=7).contains(&looks), "{looks} looks with a timer");
            drop(timer);
        });
    }
}

/// How many looks began in each minute.
fn by_minute(asked: &[Duration], minutes: usize) -> Vec<usize> {
    let mut counts = vec![0; minutes];
    for time in asked {
        let minute = usize::try_from(time.as_secs() / 60).expect("a short test");
        if let Some(count) = counts.get_mut(minute) {
            *count += 1;
        }
    }
    counts
}

/// 1,000 mounts start at the same moment. The server goes away for three hours,
/// where every look hangs for a minute, and comes back.
#[test]
fn a_thousand_mounts_stay_spread_through_an_outage() {
    paused_runtime().block_on(async {
        let server = Server::new(Duration::from_millis(50));
        for seed in 0..1_000 {
            let timer = mount(&server, seed).run_timer();
            drop(TokioSyncRuntime.spawn(timer));
        }
        pass(4 * HOUR).await;
        *locked(&server.answers_after) = MINUTE;
        pass(3 * HOUR).await;
        *locked(&server.answers_after) = Duration::from_millis(50);
        locked(&server.mounts).clear();
        // The longest wait, and the look that still hung.
        pass(21 * MINUTE).await;
        assert_eq!(locked(&server.mounts).len(), 1_000, "a mount is missing");
        pass(4 * HOUR).await;

        let asked = server.asked();
        let counts = by_minute(&asked, 11 * 60);
        // 1,000 mounts in 17.5 minutes are 57 a minute, and 286 in five. First
        // and second looks overlap in the first 40 minutes.
        assert!(counts.iter().all(|looks| *looks <= 100), "{counts:?}");
        let fives = counts
            .chunks(5)
            .map(|minutes| minutes.iter().sum::<usize>())
            .collect::<Vec<_>>();
        let (start, rest) = fives.split_at(8);
        assert!(
            start.iter().all(|looks| (220..=380).contains(looks)),
            "{start:?}"
        );
        assert!(
            rest.iter().all(|looks| (220..=350).contains(looks)),
            "{rest:?}"
        );
        let (calm, rest) = counts.split_at(4 * 60);
        let (outage, _after) = rest.split_at(3 * 60);
        let (calm, outage) = (
            calm.iter().sum::<usize>() / 4,
            outage.iter().sum::<usize>() / 3,
        );
        assert!(outage <= calm, "{outage} looks an hour, and {calm} before");
    });
}

/// 1,000 mounts that are entered every five seconds, all at the same moment.
#[test]
fn a_thousand_busy_mounts_look_once_a_minute_also_in_an_outage() {
    paused_runtime().block_on(async {
        let server = Server::new(Duration::from_millis(50));
        let mounts = (0..1_000)
            .map(|seed| mount(&server, seed))
            .collect::<Vec<_>>();
        for mount in &mounts {
            drop(TokioSyncRuntime.spawn(Arc::clone(mount).run_timer()));
            let mount = Arc::clone(mount);
            drop(TokioSyncRuntime.spawn(async move {
                loop {
                    mount.enter().await;
                    pass(5 * SECOND).await;
                }
            }));
        }
        for answers_after in [Duration::from_millis(50), 10 * SECOND] {
            *locked(&server.answers_after) = answers_after;
            pass(5 * MINUTE).await;
            let looks = server.asked().len();
            assert!((4_000..=5_000).contains(&looks), "{looks} in five minutes");
        }
    });
}
