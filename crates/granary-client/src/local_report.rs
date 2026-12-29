// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Operator disclosures have a typed channel independent of telemetry policy.

use std::cmp::Ordering::{Equal, Greater, Less};
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::Mutex;
use std::sync::{Arc, OnceLock};

use granary_core::hash::GrainId;
use granary_core::root::VolumeName;

use crate::resolve::MetadataSize;
use crate::sync::ViewAttemptWarning;
use crate::{Age, CacheError, ClientEvent, CorrelationId, FailureClass, OperationKind, ViewMode};

static REPORTS: OnceLock<Arc<dyn LocalRecordWriter>> = OnceLock::new();
const MIB: u64 = 1024 * 1024;

/// A destination accepting only already-rendered local records.
pub trait LocalRecordWriter: Send + Sync {
    /// Submit one whole record without blocking on the destination.
    fn write_local(&self, record: &LocalRecord);

    /// Attempt delivery before the caller's first file write. Queued
    /// destinations can wait for confirmation within a bounded interval.
    fn write_before_output(&self, record: &LocalRecord) {
        self.write_local(record);
    }
}

/// Bind local reports to the process's bounded sink before mounting.
///
/// # Errors
/// Refuses replacement of an installed destination.
pub fn install_local_reports(
    writer: Arc<dyn LocalRecordWriter>,
) -> Result<(), LocalReportsInstalled> {
    REPORTS.set(writer).map_err(|_| LocalReportsInstalled)
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct Capture(Mutex<Vec<Vec<u8>>>);

#[cfg(test)]
std::thread_local! {
    static SCOPED_REPORTS: std::cell::RefCell<Option<Arc<Capture>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
impl LocalRecordWriter for Capture {
    fn write_local(&self, record: &LocalRecord) {
        SCOPED_REPORTS.with_borrow(|scoped| {
            let target = scoped.as_deref().unwrap_or(self);
            target.0.lock().unwrap().push(record.as_bytes().to_vec());
        });
    }
}

/// Restore the previous recipient on the thread that installed it.
#[cfg(test)]
pub(crate) struct CaptureGuard {
    previous: Option<Arc<Capture>>,
    thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(test)]
impl Drop for CaptureGuard {
    fn drop(&mut self) {
        SCOPED_REPORTS.set(self.previous.take());
    }
}

#[cfg(test)]
impl Capture {
    /// Shares the caller's scoped capture with a fixture worker.
    pub(crate) fn current() -> Option<Arc<Self>> {
        SCOPED_REPORTS.with_borrow(Clone::clone)
    }

    /// Bind the same local reports on each thread that drives this fixture.
    pub(crate) fn enter(self: &Arc<Self>) -> CaptureGuard {
        local_capture();
        CaptureGuard {
            previous: SCOPED_REPORTS.replace(Some(self.clone())),
            thread_bound: std::marker::PhantomData,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub(crate) fn since(&self, baseline: usize) -> Vec<String> {
        self.0.lock().unwrap()[baseline..]
            .iter()
            .map(|record| String::from_utf8(record.clone()).unwrap())
            .collect()
    }
}

#[cfg(test)]
pub(crate) fn local_capture() -> &'static Arc<Capture> {
    static CAPTURE: OnceLock<Arc<Capture>> = OnceLock::new();
    CAPTURE.get_or_init(|| {
        let capture = Arc::new(Capture::default());
        install_local_reports(capture.clone()).unwrap();
        capture
    })
}

/// Runs `run` and returns its result with reports scoped to this thread and
/// any `TokioSyncRuntime` blocking jobs it waits for.
#[cfg(test)]
pub(crate) fn reports_of<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
    let capture = Arc::new(Capture::default());
    let guard = capture.enter();
    let result = run();
    drop(guard);
    (result, capture.since(0))
}

/// The local destination has already been bound.
#[derive(Debug)]
pub struct LocalReportsInstalled;

/// Startup accepts typed reports; other operator results use `Write`.
/// A sink overrides `report` to route these records through its Local stream.
pub trait LocalReporter: Write {
    /// Render synchronously, before any queue or buffer sees the report.
    fn report(&mut self, report: &LocalReport) {
        let _delivery = self.write_all(report.render().as_bytes());
    }
}
impl LocalReporter for Vec<u8> {}
impl LocalReporter for std::io::Sink {}

/// Rendered operator information, never an input to telemetry or bundle records.
pub struct LocalRecord(Vec<u8>);
impl LocalRecord {
    /// Borrow the complete local spelling.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl std::fmt::Debug for LocalRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<local-record>")
    }
}

/// Retained mismatch evidence, independent of the report's delivery.
#[derive(Clone)]
pub struct EquivocationNotice {
    volume: VolumeName,
    seq: u64,
    wire: GrainId,
    cached: GrainId,
}
impl EquivocationNotice {
    /// Keep both digests and the accepted volume/sequence as typed evidence.
    #[must_use]
    pub fn new(volume: VolumeName, seq: u64, wire: GrainId, cached: GrainId) -> Self {
        Self {
            volume,
            seq,
            wire,
            cached,
        }
    }
    /// The local finding's spelling; no string is retained or forwarded to logs.
    #[must_use]
    pub fn render_finding(&self) -> String {
        format!(
            "cache/wire root mismatch at (volume={}, seq={}): wire={}, cached={}",
            self.volume.as_str(),
            self.seq,
            self.wire,
            self.cached
        )
    }
}
impl std::fmt::Debug for EquivocationNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<equivocation>")
    }
}

/// Which cleanup boundary failed.
#[derive(Clone, Copy, Debug)]
pub enum CloseStage {
    /// Cleanup after startup refusal; the original failure still wins.
    RefusedMount,
    /// Explicit filesystem shutdown.
    Shutdown,
    /// The session's final cleanup backstop.
    Drop,
}

/// A closed operator report, carrying only the fields its template needs.
///
/// ```compile_fail,E0423
/// use granary_client::LocalReport;
/// let report = LocalReport(String::from("synthetic arbitrary message"));
/// ```
/// ```compile_fail,E0308
/// use granary_client::LocalReport;
/// let report = LocalReport::commit_stalled("synthetic-volume");
/// ```
#[derive(Clone)]
pub struct LocalReport(Report);
#[derive(Clone)]
enum Report {
    Pinned(VolumeName, u64, GrainId, GrainId),
    CatPinned(VolumeName, u64, GrainId, GrainId),
    History,
    Equivocation(EquivocationNotice),
    CacheUnverified(VolumeName, u64),
    CacheDegraded,
    SignatureUnchecked,
    Degraded(VolumeName, u64, Age),
    ViewStale(VolumeName, u64, i64),
    MetadataSize(VolumeName, u64, MetadataSize),
    ViewAttempt(
        VolumeName,
        u64,
        u64,
        u64,
        crate::ViewMode,
        ViewAttemptWarning,
    ),
    CommitStalled(VolumeName),
    Workspace(WorkspaceSite, Option<PathBuf>, u64, u64),
    TreeAboveCap(VolumeName, u64, Option<u64>, u64),
    OverlayExhausted(VolumeName, RefusalFigures, CapRetry),
    CarrierExhausted(VolumeName, RefusalFigures, CapRetry),
    /// The volume, shown path, truncation, limit and next step.
    PathLimit(
        VolumeName,
        PathBuf,
        bool,
        crate::JournalPathLimit,
        PathLimitAction,
    ),
    CommitStopped(VolumeName, crate::CommitStopCause),
    Close(CloseStage, FailureClass, Option<i32>),
    CacheDrainTimeout,
    Conflict(LocalConflictStatus),
    LocalState(LocalState, VolumeName, PathBuf),
}
/// What a command found where a volume's local state is kept.
#[derive(Clone, Copy)]
enum LocalState {
    Opened,
    Created,
    Missing,
}
#[derive(Clone)]
pub(crate) enum WorkspaceSite {
    Boundary(u64),
    Volume(VolumeName),
}

/// How the operator can retry the work that was refused.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CapRetry {
    Mount,
    Recover,
}

/// What the operator can do when a tree passes a journal path limit.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PathLimitAction {
    /// Publish a fitting version for a later mount view check.
    Adopt,
    /// Publish a fitting version and run the refused command again.
    Retry(CapRetry),
    /// Publish a fitting version while the live commit loop keeps retrying.
    ResumeCommit,
}

impl CapRetry {
    fn command(self) -> &'static str {
        match self {
            Self::Mount => "gran mount",
            Self::Recover => "gran recover",
        }
    }

    /// Write the measured minimum and the cap option for the next attempt.
    fn write(self, out: &mut String, minimum: Option<u64>, lower_bound: bool) {
        let Some(minimum) = minimum else {
            out.push_str(". No overlay cap is enough.");
            return;
        };
        let cap = minimum.max(crate::MIN_OVERLAY_CAP_BYTES);
        let action = match self {
            Self::Mount => "Unmount, then mount again with",
            Self::Recover => "Run gran recover again with",
        };
        if lower_bound {
            let _ = write!(
                out,
                " (lower bound of {minimum} bytes). {action} --overlay-cap-bytes {cap} or higher."
            );
        } else {
            let _ = write!(
                out,
                " minimum={minimum}. {action} --overlay-cap-bytes {cap}."
            );
        }
    }
}

/// How long a warning with new figures waits after the last one of its kind.
const REPEAT_PAUSE: std::time::Duration = std::time::Duration::from_mins(1);

/// The figures in a warning about a refusal for the cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RefusalFigures {
    /// `None` before the names are known.
    pub(crate) names: Option<u64>,
    /// The minimum the refused step needed, or `None` if it overflowed.
    pub(crate) minimum: Option<u64>,
    pub(crate) cap: u64,
}

/// Limits one kind of local warning about a refusal, whichever step was
/// refused: the same figures, repeated, are admitted once, and new ones at most
/// once a minute. Replacing the limit admits the next refusal. It limits no log
/// event.
#[derive(Debug)]
pub(crate) struct RefusalWarningLimit<F = RefusalFigures> {
    last: Option<(F, Option<tokio::time::Instant>)>,
}
impl<F> Default for RefusalWarningLimit<F> {
    fn default() -> Self {
        Self { last: None }
    }
}
impl<F: PartialEq> RefusalWarningLimit<F> {
    /// Decide whether to warn the operator about `figures` now, and remember
    /// them if so. The one-minute pause applies only when both the previous
    /// warning and this check have a clock reading.
    pub(crate) fn admit(&mut self, figures: F, now: Option<tokio::time::Instant>) -> bool {
        if let Some((admitted, at)) = &self.last {
            let paused = at
                .zip(now)
                .is_some_and(|(at, now)| now.saturating_duration_since(at) < REPEAT_PAUSE);
            if *admitted == figures || paused {
                return false;
            }
        }
        self.last = Some((figures, now));
        true
    }
}
impl std::fmt::Debug for LocalReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<local-report>")
    }
}
impl LocalReport {
    /// The snapshot this mount accepted.
    #[must_use]
    pub fn pinned(volume: VolumeName, seq: u64, root: GrainId, manifest: GrainId) -> Self {
        Self(Report::Pinned(volume, seq, root, manifest))
    }
    /// The root selected for a file read, with or without a signing key.
    #[must_use]
    pub(crate) fn cat_pinned(
        volume: VolumeName,
        seq: u64,
        root: GrainId,
        manifest: GrainId,
    ) -> Self {
        Self(Report::CatPinned(volume, seq, root, manifest))
    }
    /// The explicit history-check disclosure.
    #[must_use]
    pub fn history() -> Self {
        Self(Report::History)
    }
    /// Both cached and wire roots, retained separately by the session.
    #[must_use]
    pub fn equivocation(notice: EquivocationNotice) -> Self {
        Self(Report::Equivocation(notice))
    }
    /// A cached root failed verification and was evicted.
    #[must_use]
    pub fn cache_unverified(volume: VolumeName, seq: u64) -> Self {
        Self(Report::CacheUnverified(volume, seq))
    }
    /// A cache writer already holds the lock; this mount keeps no floor.
    #[must_use]
    pub fn cache_degraded() -> Self {
        Self(Report::CacheDegraded)
    }
    /// This mount verifies structure/content without a root-signing key.
    #[must_use]
    pub fn signature_unchecked() -> Self {
        Self(Report::SignatureUnchecked)
    }
    /// A transport-down reader is serving its retained verified head.
    #[must_use]
    pub fn degraded(volume: VolumeName, seq: u64, age: Age) -> Self {
        Self(Report::Degraded(volume, seq, age))
    }
    /// A writable mount cannot reach its authority and serves its pinned view.
    #[must_use]
    pub fn view_stale(volume: VolumeName, seq: u64, since: i64) -> Self {
        Self(Report::ViewStale(volume, seq, since))
    }
    /// A writable mount's commit reached the slow retry cadence.
    #[must_use]
    pub fn commit_stalled(volume: &VolumeName) -> Self {
        Self(Report::CommitStalled(volume.clone()))
    }
    /// A locally exhausted construction budget, with bounded namespace context.
    pub(crate) fn workspace_exhausted(
        site: WorkspaceSite,
        path: Option<&Path>,
        needed: u64,
        limit: u64,
    ) -> Self {
        use std::os::unix::ffi::OsStrExt as _;
        let path = path.filter(|path| path.as_os_str().as_bytes().len() <= 4096);
        Self(Report::Workspace(
            site,
            path.map(Path::to_owned),
            needed,
            limit,
        ))
    }
    /// Report the tree floor above the mount cap, or an unrepresentable floor.
    pub(crate) fn tree_above_cap(
        volume: VolumeName,
        names: u64,
        minimum: Option<u64>,
        cap: u64,
    ) -> Self {
        Self(Report::TreeAboveCap(volume, names, minimum, cap))
    }
    /// Report a refused reservation under the overlay cap.
    pub(crate) fn overlay_exhausted(
        volume: VolumeName,
        figures: RefusalFigures,
        retry: CapRetry,
    ) -> Self {
        Self(Report::OverlayExhausted(volume, figures, retry))
    }
    /// Report an ownership record that did not fit under the overlay cap.
    pub(crate) fn carrier_exhausted(
        volume: VolumeName,
        figures: RefusalFigures,
        retry: CapRetry,
    ) -> Self {
        Self(Report::CarrierExhausted(volume, figures, retry))
    }

    /// A tree a writable mount cannot hold, with the first path past a limit.
    /// A path over 4096 bytes is cut to the leading folders that fit.
    pub(crate) fn path_limit(
        volume: &VolumeName,
        names: &[granary_core::manifest::Name],
        passed: crate::JournalPathLimit,
        action: PathLimitAction,
    ) -> Self {
        // Every name but the first follows one separator.
        let mut end = 0;
        let fitting = names
            .iter()
            .take_while(|name| {
                end += usize::from(end > 0) + name.as_bytes().len();
                end <= 4096
            })
            .count();
        let path = namespace_path(names.split_at(fitting).0);
        Self(Report::PathLimit(
            volume.clone(),
            path,
            fitting < names.len(),
            passed,
            action,
        ))
    }
    /// A writable mount's live commit loop ended before shutdown.
    #[must_use]
    pub fn commit_stopped(volume: &VolumeName, cause: crate::CommitStopCause) -> Self {
        Self(Report::CommitStopped(volume.clone(), cause))
    }
    /// Cleanup discloses only a closed class and optional numeric errno.
    #[must_use]
    pub fn close_warning(stage: CloseStage, class: FailureClass, errno: Option<i32>) -> Self {
        Self(Report::Close(stage, class, errno))
    }
    /// Project a cache error without displaying its context or source chain.
    #[must_use]
    pub fn cache_close_warning(stage: CloseStage, error: &CacheError) -> Self {
        let errno = match error {
            CacheError::Io { source, .. } => source.raw_os_error(),
            CacheError::Incompatible { .. } => None,
        };
        Self::close_warning(stage, error.failure_class(), errno)
    }
    /// Warns that mount cache operations did not drain before teardown's timeout.
    pub(crate) fn cache_drain_timeout() -> Self {
        Self(Report::CacheDrainTimeout)
    }
    /// The exact namespace conflict belongs to local status alone.
    #[must_use]
    pub fn conflict(status: LocalConflictStatus) -> Self {
        Self(Report::Conflict(status))
    }
    /// A command opened the local state that `store` already had for `volume`.
    pub(crate) fn opened_local_state(volume: &VolumeName, store: &Path) -> Self {
        Self(Report::LocalState(
            LocalState::Opened,
            volume.clone(),
            store.to_owned(),
        ))
    }
    /// A command creates the first local state for `volume` in `store`.
    pub(crate) fn created_local_state(volume: &VolumeName, store: &Path) -> Self {
        Self(Report::LocalState(
            LocalState::Created,
            volume.clone(),
            store.to_owned(),
        ))
    }
    /// A command found no local state for `volume` in `store`.
    #[must_use]
    pub fn no_local_state(volume: &VolumeName, store: &Path) -> Self {
        Self(Report::LocalState(
            LocalState::Missing,
            volume.clone(),
            store.to_owned(),
        ))
    }
    /// Describes the estimated metadata size of the version a writable mount serves.
    pub(crate) fn metadata_size(volume: VolumeName, seq: u64, size: MetadataSize) -> Self {
        Self(Report::MetadataSize(volume, seq, size))
    }

    /// Deliver through the installed local channel, even with logging OFF.
    /// An absent/closed recipient cannot cause a telemetry fallback.
    pub fn emit(&self) {
        if let Some(writer) = REPORTS.get() {
            writer.write_local(&self.render());
        }
    }
    /// Wait within the sink's bound when the destination supports confirmation.
    /// A withdrawn receipt or failed write counts as local loss. A write
    /// already in progress can finish after the caller continues.
    pub fn emit_before_output(&self) {
        if let Some(writer) = REPORTS.get() {
            writer.write_before_output(&self.render());
        }
    }
    /// Encodes the local operator record for delivery without a telemetry projection.
    #[must_use]
    #[expect(clippy::too_many_lines, reason = "one match owns the Local templates")]
    pub fn render(&self) -> LocalRecord {
        let mut out = String::new();
        match &self.0 {
            Report::Pinned(volume, seq, root, manifest) => {
                let _ = write!(out, "gran mount: pinned volume={} seq={seq} root={root} manifest-root={manifest}", volume.as_str());
            }
            Report::CatPinned(volume, seq, root, manifest) => {
                let _ = write!(out, "gran cat: pinned volume={} seq={seq} root={root} manifest-root={manifest}", volume.as_str());
            }
            Report::History => out.push_str("gran mount: history: not checked"),
            Report::Equivocation(notice) => {
                out.push_str("gran mount: EQUIVOCATION: "); out.push_str(&notice.render_finding());
            }
            Report::CacheUnverified(volume, seq) => {
                let _ = write!(out, "gran mount: warning: the cached root at (volume={}, seq={seq}) did not verify; evicting it and proceeding on the verified wire bytes.", volume.as_str());
            }
            Report::CacheDegraded => out.push_str("gran mount: warning: another process holds the writer lock on this cache directory; this session is read-only for the cache and may re-fetch content a live writer would have cached. No floor is kept under --manifest-root, so this costs only performance."),
            Report::SignatureUnchecked => out.push_str("gran mount: warning: no --root-key, so the root SIGNATURE is NOT checked.\ngran mount: warning: the content and structure checks still run — every object is re-hashed against the id that named it, the manifest tree is walked, and every grain is located and length-checked. That is INTEGRITY: the bytes are what SOME writer published, not a writer you trust."),
            Report::Degraded(volume, seq, age) => {
                let _ = write!(out, "gran cat: warning: the transport gave no answer; falling back to the cache's last verified head for this volume (possibly stale) — the read fails closed if the cache cannot fully satisfy it; volume={} seq={seq} age=", volume.as_str());
                match age { Age::Unknown => out.push_str("unknown"), Age::Seconds(n) => { let _ = write!(out, "{n}s"); } }

            }
            Report::ViewStale(volume, seq, since) => {
                let _ = write!(out, "gran mount: warning: STALE (pinned at seq {seq}, since {since}): the authority cannot be reached; this writable mount serves its pinned view of volume={}", volume.as_str());
            }
            Report::MetadataSize(volume, seq, size) => {
                let binmap = size.binmap_bytes.div_ceil(MIB);
                let structure = size.structure_bytes.div_ceil(MIB);
                let total = binmap.saturating_add(structure);
                let limit = crate::resolve::METADATA_BUDGET_BYTES / MIB;
                let _ = write!(out, "gran mount: warning: volume \"{}\": version {seq} uses about {total} MiB of metadata ({binmap} MiB for the list of stored chunks and {structure} MiB for folder and file maps). Readers have a {limit} MiB metadata budget. This running mount can keep serving and publishing above that budget. Plan a new volume or several smaller ones.", volume.as_str());
            }
            Report::ViewAttempt(volume, seq, served, workspace_bytes, mode, warning) => {
                warning.write(&mut out, volume, *seq, *served, *workspace_bytes, *mode);
            }
            Report::CommitStalled(volume) => {
                let _ = write!(out, "gran mount: warning: COMMIT STALLED: a commit of volume={} has been refused eight times and is now retried every 10 minutes; fsync fails until it lands or the mount is restarted", volume.as_str());
            }
            Report::Workspace(site, path, needed, limit) => {
                let _ = write!(out, "gran mount: warning: SyncWorkspaceExhausted: needed={needed} limit={limit}");
                match site {
                    WorkspaceSite::Boundary(id) => { let _ = write!(out, " boundary={id}"); }
                    WorkspaceSite::Volume(volume) => { let _ = write!(out, " volume={}", volume.as_str()); }
                }
                if let Some(path) = path {
                    out.push_str(" path=\"");
                    escaped_path(&mut out, path);
                    out.push('"');
                }
            }
            Report::TreeAboveCap(volume, names, minimum, cap) => {
                let retry = CapRetry::Mount;
                let _ = write!(out, "{}: warning: the overlay cap is too small to start a commit of this tree: volume={} names={names} cap={cap}", retry.command(), volume.as_str());
                retry.write(&mut out, *minimum, true);
            }
            Report::OverlayExhausted(volume, figures, retry) | Report::CarrierExhausted(volume, figures, retry) => {
                let failure = if matches!(&self.0, Report::OverlayExhausted(..)) {
                    "a step did not fit under the overlay cap (OverlayCapacityExhausted)"
                } else {
                    "the ownership record did not fit under the overlay cap (IntentCapExhausted)"
                };
                let _ = write!(out, "{}: warning: {failure}: volume={}", retry.command(), volume.as_str());
                if let Some(names) = figures.names {
                    let _ = write!(out, " names={names}");
                }
                let _ = write!(out, " cap={}", figures.cap);
                retry.write(&mut out, figures.minimum, false);
            }

            Report::PathLimit(volume, path, cut, passed, action) => {
                write_path_limit(&mut out, volume, path, *cut, *passed, *action);
            }
            Report::CommitStopped(volume, crate::CommitStopCause::Fenced) => {
                let _ = write!(out, "gran mount: error: COMMIT STOPPED (fenced): new writes are refused; pending changes are kept in the store, but nothing more is committed while this mount runs; volume={}", volume.as_str());
            }
            Report::CommitStopped(volume, crate::CommitStopCause::Closed) => {
                let _ = write!(out, "gran mount: error: COMMIT STOPPED (closed): the served view is closed or its session has ended; pending changes are kept in the store, but nothing more is committed while this mount runs; volume={}", volume.as_str());
            }
            Report::Close(stage, class, errno) => {
                let prefix = match stage {
                    CloseStage::RefusedMount => "gran mount: warning: closing the cache after a refused mount failed",
                    CloseStage::Shutdown => "mount session shutdown: closing the cache failed",
                    CloseStage::Drop => "mount session drop: closing the cache failed",
                };
                let _ = write!(out, "{prefix}: class={}", class.as_str());
                if let Some(errno) = errno { let _ = write!(out, " errno={errno}"); }
                out.push_str("; the crash guard may remain, and the next open may report an unclean exit that never happened.");
            }
            Report::CacheDrainTimeout => {
                out.push_str("mount session shutdown: warning: cache operations did not drain before the timeout");
            }
            Report::Conflict(status) => {
                out.push_str("gran mount: conflict path=\"");
                escaped_path(&mut out, &status.path);
                let _ = write!(out, "\" errno={} ESTALE op={}", status.errno(), status.operation);
            }
            Report::LocalState(state, volume, store) => {
                out.push_str(match state {
                    LocalState::Opened => "opened existing local state",
                    LocalState::Created => "created new local state",
                    LocalState::Missing => "no local state",
                });
                let _ = write!(out, " for volume {} in ", volume.as_str());
                escaped_path(&mut out, store);
                if !matches!(state, LocalState::Opened) {
                    out.push_str("; if you expected unpublished work here, stop and check that the disk with the store is mounted");
                }
            }
        }
        out.push('\n');
        LocalRecord(out.into_bytes())
    }
}

/// Appends a path-limit warning with the escaped path and what to do next.
fn write_path_limit(
    out: &mut String,
    volume: &VolumeName,
    path: &Path,
    cut: bool,
    passed: crate::JournalPathLimit,
    action: PathLimitAction,
) {
    let (command, advice) = match action {
        PathLimitAction::Adopt => (
            CapRetry::Mount.command(),
            "Use another store to publish a version that fits the journal limits, so the mount can adopt it on a later view check.",
        ),
        PathLimitAction::Retry(CapRetry::Mount) => (
            CapRetry::Mount.command(),
            "Use another store to publish a version that fits the journal limits, then run gran mount again.",
        ),
        PathLimitAction::Retry(CapRetry::Recover) => (
            CapRetry::Recover.command(),
            "Use another store to publish a version that fits the journal limits, then run gran recover again.",
        ),
        PathLimitAction::ResumeCommit => (
            CapRetry::Mount.command(),
            "The local change is kept, so use another store to publish a version that fits the journal limits and the mount will retry on its own.",
        ),
    };
    let _ = write!(
        out,
        "{command}: warning: {passed}: volume={} path=\"",
        volume.as_str()
    );
    escaped_path(out, path);
    out.push('"');
    if cut {
        out.push_str(" (the first folders of a longer path)");
    }
    let _ = write!(out, ". {advice}");
}

/// Caller-owned conflict status survives absent local delivery and logging OFF.
/// No conversion to an event, rendered log or bundle input is provided.
///
/// ```compile_fail,E0308
/// use granary_client::{BundleRecord, LocalConflictStatus};
/// fn tee(status: LocalConflictStatus) -> BundleRecord { status }
/// ```
#[derive(Clone)]
pub struct LocalConflictStatus {
    path: PathBuf,
    operation: CorrelationId,
}
impl std::fmt::Debug for LocalConflictStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<local-conflict>")
    }
}
/// Namespace status is refused before copying more than 4096 path bytes.
#[derive(Debug)]
pub struct ConflictPathTooLarge;
impl LocalConflictStatus {
    /// Keep the supplied path, without normalization, and the operation join.
    ///
    /// # Errors
    /// Refuses paths over 4096 source bytes before copying them.
    pub fn new(path: &Path, operation: CorrelationId) -> Result<Self, ConflictPathTooLarge> {
        use std::os::unix::ffi::OsStrExt as _;
        if path.as_os_str().as_bytes().len() > 4096 {
            return Err(ConflictPathTooLarge);
        }
        Ok(Self {
            path: path.to_owned(),
            operation,
        })
    }
    /// Exact conflict bytes remain available to the caller independently of logs.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Borrow the eligible namespace path through its fixed ordinary-file role.
    #[must_use]
    pub fn log_path(&self) -> crate::LogPath<'_> {
        crate::LogPath::file(&self.path)
    }
    /// The kernel receives the errno, without path bytes.
    #[must_use]
    pub fn errno(&self) -> i32 {
        libc::ESTALE
    }
    /// Independently project the two telemetry events and redacted bundle inputs.
    /// Local record bytes and paths are never inputs to either encoder.
    #[must_use]
    pub fn redacted_projections(&self) -> ([crate::LogRecord; 2], [crate::BundleRecord; 2]) {
        let (failed_log, failed_bundle) =
            ClientEvent::op_failed(OperationKind::Commit, FailureClass::Conflict)
                .project_operation(self.operation, OperationKind::Commit);
        let (detail_log, detail_bundle) =
            ClientEvent::conflict_detail().project_operation(self.operation, OperationKind::Commit);
        ([failed_log, detail_log], [failed_bundle, detail_bundle])
    }

    /// Emit two separately constructed telemetry events with the operation join.
    pub fn emit_telemetry(&self) {
        let span = crate::operation_span(OperationKind::Commit, &self.operation);
        let _entered = span.enter();
        ClientEvent::op_failed(OperationKind::Commit, FailureClass::Conflict).emit();
        ClientEvent::conflict_detail()
            .emit_paths(&[crate::observe::PathSlot::Path("path", self.log_path())]);
    }
}

/// Append the escaped path bytes without applying a disclosure policy or size limit.
pub fn escaped_path(out: &mut String, path: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(*byte)),
            byte => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
}

/// Preserve namespace components without a filesystem lookup or normalization.
pub(crate) fn namespace_path(names: &[granary_core::manifest::Name]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    names
        .iter()
        .map(|name| std::ffi::OsString::from_vec(name.as_bytes().to_vec()))
        .collect()
}

impl ViewAttemptWarning {
    /// Appends a numbered warning to the Local record.
    fn write(
        self,
        out: &mut String,
        volume: &VolumeName,
        seq: u64,
        served: u64,
        workspace_bytes: u64,
        mode: ViewMode,
    ) {
        let _ = write!(out, "gran mount: warning: volume \"{}\": ", volume.as_str());
        let reason = match self {
            Self::LoadFailed(reason) => {
                let _ = write!(
                    out,
                    "could not load version {seq} while serving version {served} because {reason}. The mount can try again at a later check."
                );
                if mode == ViewMode::Strict {
                    out.push_str(" With --view strict, opening files can fail with ETIMEDOUT while the mount cannot confirm its view.");
                }
                return;
            }
            Self::Metadata => "its metadata is missing, damaged or invalid",
            Self::Workspace => {
                "its files and folders need more memory than --construction-workspace-mib"
            }
            Self::Unservable => {
                "the mount cannot serve one of its entry types or symbolic link targets"
            }
            Self::Time => "its timestamp is outside the range the mount can use",
            Self::Floor => "it is below a version already recorded in the local cache",
            Self::Range => "its version number is outside the range a writable mount can use",
            Self::Other => "the mount cannot serve its view",
        };
        let mib = workspace_bytes.div_ceil(MIB);
        let _ = write!(out, "version {seq} is not taken over because {reason}");
        if matches!(self, Self::Workspace) {
            let _ = write!(out, " {mib} allows");
        }
        let _ = write!(out, ". This mount stays on version {served}.");
        if !matches!(self, Self::Range) {
            let _ = write!(
                out,
                " It does not try version {seq} again, but takes a newer one if it can."
            );
        }
        match self {
            Self::Metadata => {
                let _ = write!(
                    out,
                    " Restore missing or damaged objects from a backup. Restoring objects alone does not make this mount take over version {seq}. If the published metadata itself is wrong, have its publisher publish a corrected newer version."
                );
            }
            Self::Workspace => {
                let max = crate::MAX_CONSTRUCTION_WORKSPACE_MIB;
                let _ = match mib.cmp(&u64::from(max)) {
                    Less => write!(
                        out,
                        " A larger value, up to {max}, may help after a restart, if the version can also be read at startup."
                    ),
                    Equal => out.write_str(
                        " This is the largest value of this option, so a restart does not help.",
                    ),
                    Greater => write!(
                        out,
                        " The option accepts at most {max}, so a restart does not help."
                    ),
                };
                out.push_str(" At startup the same limit covers only one copy of the expanded files and folders. Opening and checking the metadata can need much more memory.");
                if mib < u64::from(max) {
                    out.push_str(" If memory is uncertain, publish a version with fewer files and folders, or split the volume.");
                } else {
                    out.push_str(
                        " Publish a version with fewer files and folders, or split the volume.",
                    );
                }
            }
            Self::Floor | Self::Range => {
                out.push_str(" Check that the authority is reporting the current version.");
            }
            Self::Unservable | Self::Time => {
                out.push_str(" Have its publisher publish a corrected newer version.");
            }
            Self::Other | Self::LoadFailed(_) => {}
        }
    }
}

impl LocalReport {
    /// Builds the Local record for a reserved warning about a takeover attempt.
    pub(crate) fn view_attempt(
        volume: VolumeName,
        seq: u64,
        served: u64,
        workspace_bytes: u64,
        mode: ViewMode,
        warning: ViewAttemptWarning,
    ) -> Self {
        Self(Report::ViewAttempt(
            volume,
            seq,
            served,
            workspace_bytes,
            mode,
            warning,
        ))
    }
}

#[cfg(test)]
mod tests;
