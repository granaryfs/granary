// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Local content caches and the lifetime of a download shared by mount reads.

use std::collections::BTreeMap;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use granary_core::binmap::ShardEntry;
use granary_core::binstore::BinStore;
use granary_core::hash::GrainId;
use granary_core::manifest::GRAIN_UNPACKED_MAX;
use granary_core::mount_control::ReadFailureCode;
use granary_fuse::{GrainCompletion, READ_DOWNLOAD_WORKERS, ReadContent, ReadGrain, ReadPass};
use granary_vfs::{GrainFetch, GrainSlice, GrainUnavailable};
use tokio::sync::watch;

use super::{
    READ_STOPPED, binmap_want, check_fetched_grain, check_grain_delivery,
    fetch_checked_grain_async, fetch_probed_grain, ram, read_stopped, read_until_stopped,
    report_read_path_instrument,
};
use crate::cache::Cache;
use crate::fetcher::{
    CacheProbe, FETCH_INFLIGHT_BYTES, FetchState, Fetcher, Origin, Probe, ProbeAccounting,
    TouchingPair, Want, backoff,
};
use crate::http_store::pair_timeout;
use crate::observe::TeardownCause;
use crate::sync::TokioSyncRuntime;

const MAX_DOWNLOADS: usize = READ_DOWNLOAD_WORKERS;
const _: () = assert!(MAX_DOWNLOADS as u64 * GRAIN_UNPACKED_MAX as u64 <= FETCH_INFLIGHT_BYTES);
pub(super) const SHUT_DOWN: &str = "mount session has already shut down";
pub(super) const POISONED: &str = "mount cache poisoned by an earlier panic";

type SharedGrain = Result<Arc<Vec<u8>>, GrainUnavailable>;
type Waiters = Arc<Mutex<Vec<GrainCompletion>>>;

#[derive(Clone)]
struct DownloadResult {
    outcome: watch::Receiver<Option<SharedGrain>>,
    waiters: Waiters,
}

impl DownloadResult {
    /// Attaches a continuation or delivers an outcome that has already arrived.
    fn subscribe(self, resume: GrainCompletion) {
        let mut waiters = self
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let succeeded = self.outcome.borrow().as_ref().map(Result::is_ok);
        if let Some(succeeded) = succeeded {
            drop(waiters);
            resume(succeeded);
        } else {
            waiters.push(resume);
        }
    }
}

pub(super) struct ContentCache {
    pub(super) cache: Option<Cache>,
    pub(super) ram: ram::RetainedGrains,
    pub(super) fetch_state: FetchState,
    downloads: BTreeMap<Want, DownloadResult>,
    download_retired: SyncSender<()>,
    idle: Vec<FetchState>,
    #[cfg(all(test, target_os = "linux"))]
    pub(super) local_read_misses: usize,
}

impl ContentCache {
    /// Takes ownership of the caches and the preamble's fetch workspace.
    pub(super) fn new(
        cache: Cache,
        fetch_state: FetchState,
        download_retired: SyncSender<()>,
    ) -> Self {
        Self {
            cache: Some(cache),
            ram: ram::RetainedGrains::default(),
            fetch_state,
            downloads: BTreeMap::new(),
            download_retired,
            idle: Vec::new(),
            #[cfg(all(test, target_os = "linux"))]
            local_read_misses: 0,
        }
    }

    /// Returns a download's observations and workspace to the session.
    fn recycle(&mut self, state: FetchState) {
        self.fetch_state.merge_read_counters(state.counters());
        self.idle.push(state);
    }

    /// Whether every registered download has retired.
    pub(super) fn downloads_are_idle(&self) -> bool {
        self.downloads.is_empty()
    }

    /// Reports counters and either abandons the cache or transfers it for a clean close.
    pub(super) fn take_cache(&mut self, via: TeardownCause) -> Option<Cache> {
        let cache = self.cache.take()?;
        report_read_path_instrument(self, via);
        self.ram = ram::RetainedGrains::default();
        if matches!(via, TeardownCause::Abandon) {
            cache.abandon();
            None
        } else {
            Some(cache)
        }
    }

    /// Clones the outcome receiver for a test that delays its publication.
    #[cfg(test)]
    pub(super) fn download_result(
        &self,
        want: &Want,
    ) -> Option<watch::Receiver<Option<SharedGrain>>> {
        self.downloads
            .get(want)
            .map(|result| result.outcome.clone())
    }

    /// Counts parked readers whose continuations have reached the download.
    #[cfg(target_os = "linux")]
    #[cfg(test)]
    pub(super) fn parked_read_count(&self) -> usize {
        self.downloads
            .values()
            .map(|result| result.waiters.lock().unwrap().len())
            .sum()
    }
}

impl Drop for ContentCache {
    /// Abandons a cache that teardown did not take before the last reference was dropped.
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.take_cache(TeardownCause::Abandon);
        }
    }
}

/// Inserts verified bytes and retains them in RAM if disk admission was refused for space.
fn insert_retained(cache: &mut Cache, ram: &mut ram::RetainedGrains, id: GrainId, bytes: &[u8]) {
    let insert = cache.insert_with_outcome(&id, bytes);
    ram.retain_if_refused(id, bytes, Some(insert));
}

/// A pinned mapping and the resources needed to serve its content.
pub(super) struct Content<R> {
    pub(super) remote: Arc<R>,
    pub(super) runtime: Arc<tokio::runtime::Runtime>,
    // An idle handle must not retain the cache's writer lock after teardown.
    pub(super) local: Weak<Mutex<ContentCache>>,
    pub(super) entries: Arc<BTreeMap<GrainId, ShardEntry>>,
    pub(super) bins: Arc<Vec<[u8; 32]>>,
    pub(super) read_stop: Option<watch::Receiver<bool>>,
    pub(super) teardown_stop: watch::Receiver<bool>,
    pub(super) panic_notify: Option<Box<dyn Fn() + Send + Sync>>,
}

struct Download<'a> {
    local: &'a Mutex<ContentCache>,
    want: Want,
    result: watch::Sender<Option<SharedGrain>>,
    waiters: Waiters,
    panic_notify: Option<&'a (dyn Fn() + Send + Sync)>,
    state: Option<FetchState>,
}

impl Download<'_> {
    /// Publishes the outcome to synchronous and parked readers without holding the cache lock.
    fn publish(&self, outcome: &SharedGrain) {
        let mut guard = self
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.result.send_replace(Some(outcome.clone()));
        let waiters = std::mem::take(&mut *guard);
        drop(guard);
        for resume in waiters {
            resume(outcome.is_ok());
        }
    }

    /// Returns the workspace and frees the slot before any reader can join again.
    fn retire(&mut self, local: &mut ContentCache) {
        if let Some(state) = self.state.take() {
            local.recycle(state);
            local.downloads.remove(&self.want);
            // One outstanding notice is enough to make teardown recheck the table.
            let _ = local.download_retired.try_send(());
        }
    }

    /// Inserts verified bytes, retires the download, then publishes to its existing joiners.
    /// A poisoned cache instead publishes the error before drop retires the download.
    fn finish(
        mut self,
        id: GrainId,
        result: Result<Vec<u8>, GrainUnavailable>,
        stopped: impl Fn() -> bool,
    ) -> SharedGrain {
        let mut local = match self.local.lock() {
            Ok(local) => local,
            Err(error) => {
                drop(error);
                let result = Err(GrainUnavailable::new(POISONED));
                self.publish(&result);
                return result;
            }
        };
        let result = (|| {
            let bytes = result?;
            if stopped() {
                return Err(GrainUnavailable::new(READ_STOPPED));
            }
            let ContentCache { cache, ram, .. } = &mut *local;
            let cache = cache
                .as_mut()
                .ok_or_else(|| GrainUnavailable::new(SHUT_DOWN))?;
            insert_retained(cache, ram, id, &bytes);
            if stopped() {
                return Err(GrainUnavailable::new(READ_STOPPED));
            }
            Ok(Arc::new(bytes))
        })();
        self.retire(&mut local);
        drop(local);
        self.publish(&result);
        result
    }
}

impl Drop for Download<'_> {
    /// Retires an unfinished download and gives every joiner a final outcome.
    fn drop(&mut self) {
        if self.state.is_some() {
            let mut local = self
                .local
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.retire(&mut local);
            drop(local);
            if std::thread::panicking()
                && let Some(notify) = self.panic_notify
            {
                // Joiners can reply while the originating fetch is still unwinding.
                notify();
            }
            if self.result.borrow().is_none() {
                self.publish(&Err(GrainUnavailable::new(
                    "mount grain download ended during a panic",
                )));
            }
        }
    }
}

impl<R: BinStore> Content<R> {
    /// Gets a cache guard only while the session is admitting content reads.
    fn lock<'a>(
        &self,
        cache: &'a Mutex<ContentCache>,
    ) -> Result<MutexGuard<'a, ContentCache>, GrainUnavailable> {
        let local = cache.lock().map_err(|_| GrainUnavailable::new(POISONED))?;
        if local.cache.is_none() || read_stopped(&self.teardown_stop) {
            return Err(GrainUnavailable::new(SHUT_DOWN));
        }
        Ok(local)
    }

    /// Whether either session teardown or the daemon has stopped this read.
    fn stopped(&self) -> bool {
        read_stopped(&self.teardown_stop) || self.read_stop.as_ref().is_some_and(read_stopped)
    }

    /// Drives a cancellable read until completion or either stop signal.
    fn read_until_stopped<T>(
        &self,
        read: impl std::future::Future<Output = Result<T, GrainUnavailable>>,
    ) -> Result<T, GrainUnavailable> {
        let mut teardown = self.teardown_stop.clone();
        let mut daemon = self.read_stop.clone();
        self.runtime.block_on(read_until_stopped(
            Some(&mut teardown),
            read_until_stopped(daemon.as_mut(), read),
        ))
    }

    /// Probes the local caches then starts or joins the download for the mapped grain.
    pub(super) fn fetch_content(
        &self,
        id: &GrainId,
        unpacked_len: u32,
    ) -> Result<Vec<u8>, GrainUnavailable> {
        match self.fetch_grain(
            id,
            unpacked_len,
            ReadPass::Download {
                may_park: false,
                replay: false,
            },
        )? {
            ReadGrain::Ready(bytes) => Ok(bytes),
            ReadGrain::Miss | ReadGrain::Pending(_) => Err(GrainUnavailable::new(
                "synchronous mount read did not finish",
            )),
        }
    }
}

impl<R: BinStore> ReadContent for Content<R> {
    /// Keeps the pool's panic callback for downloads abandoned during unwind.
    fn set_panic_notify(&mut self, notify: Box<dyn Fn() + Send + Sync>) {
        self.panic_notify = Some(notify);
    }

    /// Checks local content and uses the caller's policy for unfinished downloads.
    #[expect(
        clippy::too_many_lines,
        reason = "probing local content and reserving a download are one cache-lock transaction"
    )]
    fn fetch_grain(
        &self,
        id: &GrainId,
        unpacked_len: u32,
        pass: ReadPass,
    ) -> Result<ReadGrain, GrainUnavailable> {
        if self.read_stop.as_ref().is_some_and(read_stopped) {
            return Err(GrainUnavailable::new(READ_STOPPED));
        }
        if read_stopped(&self.teardown_stop) {
            return Err(GrainUnavailable::new(SHUT_DOWN));
        }
        let want = binmap_want((&self.entries, &self.bins), id, unpacked_len);
        let shared = self
            .local
            .upgrade()
            .ok_or_else(|| GrainUnavailable::new(SHUT_DOWN))?;
        let mut local = self.lock(&shared)?;
        if self.stopped() {
            return Err(GrainUnavailable::new(READ_STOPPED));
        }
        let want = want?;
        if unpacked_len > GRAIN_UNPACKED_MAX {
            if let Some(facts) = local
                .fetch_state
                .metrics()
                .and_then(crate::ClientMetrics::mount_facts)
            {
                facts.read_failed(ReadFailureCode::Damaged);
            }
            return Err(GrainUnavailable::new(format!(
                "{id}: grain length exceeds the format bound"
            )));
        }
        let replay = matches!(pass, ReadPass::Download { replay: true, .. });
        if let Some(bytes) = local.ram.get(id, unpacked_len, replay)? {
            return Ok(ReadGrain::Ready(bytes));
        }
        let joined = local.downloads.get(&want).cloned();
        let ContentCache {
            cache,
            fetch_state,
            ram,
            ..
        } = &mut *local;
        let mut fetcher = Fetcher::new(self.remote.as_ref(), fetch_state);
        let accounting = match (pass, joined.is_some()) {
            (_, true) => ProbeAccounting::None,
            (ReadPass::Local, false) => ProbeAccounting::Hit,
            (ReadPass::Download { replay: false, .. }, false) => ProbeAccounting::All,
            // A replayed position can start a new download if neither cache kept it.
            (ReadPass::Download { replay: true, .. }, false) => ProbeAccounting::Miss,
        };
        let probe = fetcher.probe_one_with_accounting(
            cache.as_mut().filter(|_| joined.is_none()),
            want.clone(),
            accounting,
        );
        if let CacheProbe::Complete(delivery) = probe {
            ram.misses += u64::from(!replay);
            let facts = fetcher.mount_facts().cloned();
            drop(local);
            let result =
                check_grain_delivery(facts.as_ref(), delivery, Origin::Cache, id, unpacked_len);
            return if self.stopped() {
                Err(GrainUnavailable::new(READ_STOPPED))
            } else {
                result.map(ReadGrain::Ready)
            };
        }
        let ReadPass::Download { may_park, .. } = pass else {
            #[cfg(all(test, target_os = "linux"))]
            {
                local.local_read_misses += 1;
            }
            return Ok(ReadGrain::Miss);
        };
        ram.misses += u64::from(!replay);
        if let Some(joined) = joined {
            drop(local);
            if may_park {
                return Ok(ReadGrain::Pending(Box::new(move |resume| {
                    joined.subscribe(resume);
                })));
            }
            let mut joined = joined.outcome;
            return self.read_until_stopped(async {
                let result = joined
                    .wait_for(Option::is_some)
                    .await
                    .map_err(|_| {
                        GrainUnavailable::new("mount grain download ended during a panic")
                    })?
                    .clone();
                result
                    .ok_or_else(|| {
                        GrainUnavailable::new("mount grain download produced no outcome")
                    })?
                    .map(|bytes| ReadGrain::Ready(Arc::unwrap_or_clone(bytes)))
            });
        }
        // Each admitted want reserves at most one maximum-size decoded grain, including retries.
        if local.downloads.len() >= MAX_DOWNLOADS {
            return Err(GrainUnavailable::new("mount download limit reached"));
        }
        let idle = local.idle.pop();
        let state = local
            .fetch_state
            .for_mount_read(idle)
            .map_err(|error| GrainUnavailable::new(error.to_string()))?;
        let (result, receiver) = watch::channel(None);
        let waiters = Arc::new(Mutex::new(Vec::new()));
        local.downloads.insert(
            want.clone(),
            DownloadResult {
                outcome: receiver,
                waiters: Arc::clone(&waiters),
            },
        );
        let depth = local.downloads.len();
        local.fetch_state.observe_read_depth(depth);
        drop(local);

        let mut download = Download {
            local: &shared,
            want,
            result,
            waiters,
            panic_notify: self.panic_notify.as_deref(),
            state: None,
        };
        let state = download.state.insert(state);
        let mut fetcher = Fetcher::new(self.remote.as_ref(), state);
        let result = self.read_until_stopped(async {
            fetch_probed_grain(&mut fetcher, probe, None, id, unpacked_len)
                .await
                .map(|(bytes, _)| bytes)
        });
        download
            .finish(*id, result, || self.stopped())
            .map(|bytes| ReadGrain::Ready(Arc::unwrap_or_clone(bytes)))
    }
}

impl<R: BinStore> Content<R> {
    /// Tries a touching pair on the session's exclusive adapter path.
    pub(super) fn grain_pair(
        &mut self,
        first: GrainSlice,
        second: GrainSlice,
    ) -> Option<Result<[Vec<u8>; 2], GrainUnavailable>> {
        use crate::sync::SyncRuntime as _;

        let mapping = (self.entries.as_ref(), self.bins.as_slice());
        let first_want = binmap_want(mapping, &first.id, first.unpacked_len).ok()?;
        let second_want = binmap_want(mapping, &second.id, second.unpacked_len).ok()?;
        let pair = TouchingPair::new(&first_want, &second_want)?;
        let shared = self.local.upgrade()?;
        let mut local = self.lock(&shared).ok()?;
        let ContentCache {
            cache,
            ram,
            fetch_state,
            ..
        } = &mut *local;
        let cache = cache.as_mut()?;
        if ram.contains(&first.id)
            || ram.contains(&second.id)
            || !cache.definitely_missing(&first.id)
            || !cache.definitely_missing(&second.id)
        {
            return None;
        }
        let facts = fetch_state
            .metrics()
            .and_then(crate::ClientMetrics::mount_facts)
            .cloned();
        let read = async {
            let budget = pair.deadline_budget();
            let started = TokioSyncRuntime.now();
            let deadline = started + budget;
            let merged_deadline = started + budget / 3;
            let elapsed = || {
                if let Some(facts) = &facts {
                    facts.read_failed(ReadFailureCode::Unreachable);
                }
                GrainUnavailable::new(format!(
                    "touching pair network deadline expired after {budget:?}"
                ))
            };
            let grains = pair_timeout(deadline, async {
                let mut fetcher = Fetcher::new(self.remote.as_ref(), fetch_state);
                ram.misses += 2;
                fetcher.admit_pair(deadline);
                match fetcher.fetch_touching(pair, merged_deadline).await {
                    Probe::Verified([left, right]) => {
                        let damaged = |_: &GrainUnavailable| {
                            if let Some(facts) = &facts {
                                facts.read_failed(ReadFailureCode::Damaged);
                            }
                        };
                        let bytes = [
                            check_fetched_grain(&first.id, first.unpacked_len, left)
                                .inspect_err(damaged)?,
                            check_fetched_grain(&second.id, second.unpacked_len, right)
                                .inspect_err(damaged)?,
                        ];
                        for (slice, bytes) in [first, second].into_iter().zip(&bytes) {
                            insert_retained(cache, ram, slice.id, bytes);
                        }
                        if let Some(facts) = &facts {
                            facts.read_succeeded();
                        }
                        return Ok(bytes);
                    }
                    Probe::Shed => backoff().await,
                    Probe::Recover => {}
                }
                let mut grains = [Vec::new(), Vec::new()];
                for ((slice, want), bytes) in [first, second]
                    .into_iter()
                    .zip([first_want, second_want])
                    .zip(&mut grains)
                {
                    if TokioSyncRuntime.now() >= deadline {
                        return Err(elapsed());
                    }
                    let (grain, _) = fetch_checked_grain_async(
                        &mut fetcher,
                        None,
                        want,
                        &slice.id,
                        slice.unpacked_len,
                    )
                    .await?;
                    insert_retained(cache, ram, slice.id, &grain);
                    *bytes = grain;
                }
                Ok(grains)
            })
            .await
            .map_err(|_| elapsed())??;
            // A synchronous cache insert can cross the deadline in its last poll.
            if TokioSyncRuntime.now() >= deadline {
                return Err(elapsed());
            }
            Ok(grains)
        };
        Some(self.read_until_stopped(read))
    }
}

impl<R: BinStore> GrainFetch for Content<R> {
    fn grain(&mut self, id: &GrainId, unpacked_len: u32) -> Result<Vec<u8>, GrainUnavailable> {
        self.fetch_content(id, unpacked_len)
    }
}

impl<R> std::fmt::Debug for Content<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Content")
    }
}
