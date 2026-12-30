// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use object_store::aws::{AmazonS3Builder, S3ConditionalPut};
use object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
};
use object_store::memory::InMemory;
use object_store::{
    ClientOptions, CopyOptions, Extensions, GetOptions, GetResult, ListResult, MultipartUpload,
    ObjectMeta, PutMultipartOptions, PutOptions, PutPayload, PutResult, RetryConfig,
};
use std::cell::Cell;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type RecordedRequests = std::sync::Arc<Mutex<Vec<(Path, &'static str)>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    OverwriteTaken,
    AcceptTaken,
    BothCreate,
    NeitherCreate,
    AcceptStale,
    BothReplace,
    NeitherReplace,
    ReplaceMissing,
    StaleRead,
    OwnCreateTaken,
    OwnReplaceStale,
    RejectRecreate,
    EqualEtag,
    MissingPutRevision,
    MissingCreateAfterAck,
    Healthy,
    AliasRounds,
    LostCreate,
    LostUncommittedCreate,
    RefusedFreshCreate,
    DeniedFreshCreate,
    LostEqualReplace,
    RefusedEqualReplace,
    DeleteReportedMissing,
    DeleteDeadline,
    DeleteThenError,
    DeleteThenTimeout,
    CreateDeadline,
    ReplaceDeadline,
    LostCreateAndUnreadable,
    NoDelete,
    AcceptPreDeleteRevision,
    SizeRevision,
    InvisibleToFirst,
    RefuseWrites,
    CreateOverlapOnly,
    MissingS3Etag,
    ForeignCreate { over_cap: bool },
    CommitAfterDelete,
    DeleteError,
    EqualRevision,
    CleanupRefill,
    RaceConflict { late: bool, replay_connect: bool },
    RaceCommitFirst { replace: bool, retry: bool },
    RaceCommitLast { replace: bool },
    CommitAndDeny,
    CommitAndConflict,
    EmptyPutEtag,
    CommitBetweenReads,
    CommitThenMissing,
    ForeignRace,
    ForeignRaceThenMissing,
    ForeignConflict { over_cap: bool },
    LostRaceWinner,
    ContradictoryLostRaceWinner,
    RaceDeadline,
    ContradictoryRace,
    UnreadableRace,
    SlowRequests(Duration),
    Unresponsive,
    SlowCleanup,
    Connect { failures: usize, delay: Duration },
    ConnectRace,
    ConnectReadAndDelete,
    ConnectRaceEveryRound,
    ConnectRaceAlways,
    ConnectReplaceRace(ReplaceSetup),
    LateReplaceSetupRead,
    ConnectRaceSerialRetry,
    ConnectDelete { after: usize },
    SentTransportError(HttpErrorKind),
}

/// The store's response to reading the setup after an interrupted replace race.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplaceSetup {
    Unchanged,
    Missing,
    ChangedBody,
    ChangedRevision,
    ChangedVersion,
}

/// Models the typed error delivered when the HTTP connector fails before sending.
fn connect_error() -> StoreError {
    StoreError::Generic {
        store: "fixture",
        source: Box::new(HttpError::new(
            HttpErrorKind::Connect,
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        )),
    }
}

#[derive(Debug)]
struct FaultStore {
    inner: InMemory,
    stale: InMemory,
    fault: Fault,
    race: std::sync::Arc<tokio::sync::Barrier>,
    deleted_setup: AtomicBool,
    replaced: AtomicBool,
    read_count: AtomicUsize,
    put_count: AtomicUsize,
    delete_count: AtomicUsize,
    delete_setup_put_count: AtomicUsize,
    race_read_count: AtomicUsize,
    conflict_create_count: AtomicUsize,
    conflict_replace_count: AtomicUsize,
    late_commit: std::sync::Arc<tokio::sync::Notify>,
    committed: std::sync::Arc<tokio::sync::Notify>,
    requests: RecordedRequests,
}

impl FaultStore {
    /// Creates an in-memory store with a barrier for paired write attempts.
    fn new(fault: Fault) -> Self {
        Self {
            inner: InMemory::new(),
            stale: InMemory::new(),
            fault,
            race: std::sync::Arc::new(tokio::sync::Barrier::new(2)),
            deleted_setup: AtomicBool::new(false),
            replaced: AtomicBool::new(false),
            read_count: AtomicUsize::new(0),
            put_count: AtomicUsize::new(0),
            delete_count: AtomicUsize::new(0),
            delete_setup_put_count: AtomicUsize::new(0),
            race_read_count: AtomicUsize::new(0),
            conflict_create_count: AtomicUsize::new(0),
            conflict_replace_count: AtomicUsize::new(0),
            late_commit: std::sync::Arc::new(tokio::sync::Notify::new()),
            committed: std::sync::Arc::new(tokio::sync::Notify::new()),
            requests: std::sync::Arc::default(),
        }
    }

    /// Maps create-race keys to the first round when aliasing is enabled.
    fn alias(&self, path: &Path) -> Option<Path> {
        (self.fault == Fault::AliasRounds
            && path
                .filename()
                .is_some_and(|name| name.starts_with("create-race-")))
        .then(|| path.parent().unwrap().join("create-race-0"))
    }
}

#[derive(Debug, Clone, Copy)]
struct ConflictResponse(reqwest::StatusCode);

impl ConflictResponse {
    /// Returns the error from an S3 conditional PUT through an in-process HTTP service.
    async fn put(path: &Path, mode: PutMode) -> object_store::Result<PutResult> {
        Self(reqwest::StatusCode::CONFLICT)
            .put_with_status(path, mode, 0)
            .await
    }

    /// Sends an S3 conditional PUT to the configured wire response.
    async fn put_with_status(
        self,
        path: &Path,
        mode: PutMode,
        max_retries: usize,
    ) -> object_store::Result<PutResult> {
        AmazonS3Builder::new()
            .with_http_connector(self)
            .with_bucket_name("scratch")
            .with_skip_signature(true)
            .with_conditional_put(S3ConditionalPut::ETagMatch)
            .with_retry(RetryConfig {
                max_retries,
                ..Default::default()
            })
            .build()
            .unwrap()
            .put_opts(path, PutPayload::from_static(b"fixture"), mode.into())
            .await
    }
}

impl HttpConnector for ConflictResponse {
    fn connect(&self, _: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(HttpClient::new(*self))
    }
}

impl HttpService for ConflictResponse {
    // Return the wire status for either conditional request header.
    fn call<'a, 'f>(
        &'a self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send + 'f>>
    where
        'a: 'f,
        Self: 'f,
    {
        assert_eq!(request.method(), reqwest::Method::PUT);
        assert!(
            request.headers().contains_key("if-match")
                || request.headers().contains_key("if-none-match")
        );
        let mut response = HttpResponse::new(Vec::new().into());
        *response.status_mut() = self.0;
        Box::pin(std::future::ready(Ok(response)))
    }
}

impl fmt::Display for FaultStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("conditional-write fixture")
    }
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = object_store::Result<T>> + Send + 'a>>;
type BoxStream<T> = Pin<Box<dyn futures_core::Stream<Item = object_store::Result<T>> + Send>>;

impl ObjectStore for FaultStore {
    // Simulates conditional PUT outcomes and records attempted writes.
    #[expect(
        clippy::too_many_lines,
        reason = "keeps the independent PUT fault cases together"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "drives the paused Tokio clock in tests"
    )]
    /// Applies fixture write faults around an in-memory PUT.
    fn put_opts<'a, 'b, 'f>(
        &'a self,
        path: &'b Path,
        payload: PutPayload,
        mut opts: PutOptions,
    ) -> BoxFut<'f, PutResult>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.requests.lock().unwrap().push((
                path.clone(),
                match &opts.mode {
                    PutMode::Create => "create",
                    PutMode::Update(_) => "replace",
                    PutMode::Overwrite => "overwrite",
                },
            ));
            let attempt = self.put_count.fetch_add(1, Ordering::Relaxed);
            if let Fault::SentTransportError(kind) = self.fault
                && attempt == 0
            {
                return Err(StoreError::Generic {
                    store: "fixture",
                    source: Box::new(HttpError::new(
                        kind,
                        std::io::Error::from(std::io::ErrorKind::ConnectionReset),
                    )),
                });
            }
            if let Fault::Connect { failures, delay } = self.fault
                && attempt < failures
            {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                return Err(connect_error());
            }
            if let Fault::SlowRequests(delay) = self.fault {
                sleep(delay).await;
            }
            if self.fault == Fault::Unresponsive {
                return std::future::pending().await;
            }
            let name = path.filename().unwrap();
            if name == "deleted" && opts.mode == PutMode::Create {
                self.delete_setup_put_count.fetch_add(1, Ordering::Relaxed);
            }
            let create_race = name.starts_with("create-race-");
            let replace_race = self.fault != Fault::CreateOverlapOnly
                && name.starts_with("replace-race-")
                && matches!(opts.mode, PutMode::Update(_));
            let conflict_count = if create_race {
                &self.conflict_create_count
            } else {
                &self.conflict_replace_count
            };
            let race = create_race || replace_race;
            let repeat = race
                && matches!(self.fault, Fault::RaceConflict { .. })
                && conflict_count.fetch_add(1, Ordering::Relaxed) != 0;
            if repeat
                && matches!(
                    self.fault,
                    Fault::RaceConflict {
                        replay_connect: true,
                        ..
                    }
                )
            {
                return Err(connect_error());
            }
            let serial_retry =
                self.fault == Fault::ConnectRaceSerialRetry && name == "create-race-0-retry-2";
            if race && !repeat && !serial_retry {
                self.race.wait().await;
            }
            if let Fault::ConnectReplaceRace(setup) = self.fault
                && replace_race
                && !name.contains("-retry-")
            {
                if !self.deleted_setup.swap(true, Ordering::Relaxed) {
                    match setup {
                        ReplaceSetup::Missing => self.inner.delete(path).await?,
                        ReplaceSetup::ChangedBody => {
                            self.stale
                                .put(path, PutPayload::from_static(b"changed"))
                                .await?;
                        }
                        _ => {}
                    }
                }
                return Err(connect_error());
            }
            if race
                && ((self.fault == Fault::ConnectRace
                    && conflict_count.fetch_add(1, Ordering::Relaxed) == 0)
                    || (self.fault == Fault::ConnectRaceEveryRound && !name.contains("-retry-"))
                    || self.fault == Fault::ConnectRaceAlways
                    || (self.fault == Fault::ConnectRaceSerialRetry && name == "create-race-0"))
            {
                return Err(connect_error());
            }
            let alias = self.alias(path);
            let path = alias.as_ref().unwrap_or(path);
            let exists = self.inner.head(path).await.ok();
            let response_lost = || StoreError::Generic {
                store: "fixture",
                source: "response lost".into(),
            };
            let taken = || object_store::Error::AlreadyExists {
                path: path.to_string(),
                source: "fixture create refusal".into(),
            };
            let stale = || object_store::Error::Precondition {
                path: path.to_string(),
                source: "fixture replace refusal".into(),
            };
            match (&opts.mode, self.fault, name) {
                (_, Fault::RaceCommitFirst { replace, retry }, _)
                    if race && replace == replace_race =>
                {
                    let mode = std::mem::replace(&mut opts.mode, PutMode::Overwrite);
                    self.inner
                        .put_opts(path, payload.clone(), opts.clone())
                        .await?;
                    self.late_commit.notify_one();
                    let first_answer = Err(response_lost());
                    if retry {
                        self.committed.notified().await;
                        opts.mode = mode;
                        return self.inner.put_opts(path, payload, opts).await;
                    }
                    return first_answer;
                }
                (_, Fault::RaceCommitLast { replace }, _) if race && replace == replace_race => {
                    self.late_commit.notified().await;
                    opts.mode = PutMode::Overwrite;
                    let result = self.inner.put_opts(path, payload, opts).await?;
                    self.committed.notify_one();
                    return Ok(result);
                }
                (PutMode::Create, Fault::MissingCreateAfterAck, "create") => {
                    return Ok(PutResult {
                        e_tag: None,
                        version: None,
                        extensions: Extensions::default(),
                    });
                }
                (_, Fault::RaceConflict { late, .. }, _) if race && !repeat => {
                    let result = ConflictResponse::put(path, opts.mode).await;
                    if late {
                        tokio::task::yield_now().await;
                    }
                    let _ = EXPIRE_AFTER_CONFLICT.try_with(|reads| reads.set(Some(1)));
                    return result;
                }
                (PutMode::Create, Fault::CommitAndConflict, "create" | "create-retry") => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return ConflictResponse::put(path, PutMode::Create).await;
                }
                (PutMode::Create, Fault::CommitAndDeny, "create" | "create-retry") => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(StoreError::PermissionDenied {
                        path: path.to_string(),
                        source: "fixture put denied after commit".into(),
                    });
                }
                (PutMode::Create, Fault::MissingS3Etag, "create" | "create-retry") => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(StoreError::Generic {
                        store: "S3",
                        source: "Unable to extract metadata from headers: ETag Header missing from response".into(),
                    });
                }
                (PutMode::Create, Fault::RefusedFreshCreate, "create") => {
                    return Err(taken());
                }
                (PutMode::Create, Fault::DeniedFreshCreate, "create") => {
                    return Err(StoreError::PermissionDenied {
                        path: path.to_string(),
                        source: "fixture fresh create denied".into(),
                    });
                }
                (
                    PutMode::Create,
                    Fault::ForeignCreate { over_cap } | Fault::ForeignConflict { over_cap },
                    "create",
                ) if exists.is_none() => {
                    let foreign: &'static [u8] = if over_cap { &[b'x'; 129] } else { b"foreign" };
                    self.inner
                        .put(path, PutPayload::from_static(foreign))
                        .await?;
                    return if matches!(self.fault, Fault::ForeignConflict { .. }) {
                        ConflictResponse::put(path, PutMode::Create).await
                    } else {
                        Err(taken())
                    };
                }
                (PutMode::Create, Fault::CommitThenMissing, "create-race-0")
                    if !self.replaced.swap(true, Ordering::Relaxed) =>
                {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(response_lost());
                }
                (
                    PutMode::Create,
                    Fault::ForeignRace | Fault::ForeignRaceThenMissing,
                    "create-race-0",
                ) => {
                    if !self.replaced.swap(true, Ordering::Relaxed) {
                        self.inner
                            .put(path, PutPayload::from_static(b"foreign"))
                            .await?;
                        return Err(taken());
                    }
                    return Err(response_lost());
                }
                (
                    PutMode::Create,
                    Fault::CommitAfterDelete | Fault::CommitBetweenReads,
                    "create-race-0",
                ) if !self.replaced.swap(true, Ordering::Relaxed) => {
                    let inner = self.inner.clone();
                    let path = path.clone();
                    let commit = self.late_commit.clone();
                    let committed = self.committed.clone();
                    tokio::task::spawn_local(async move {
                        commit.notified().await;
                        inner.put_opts(&path, payload, opts).await.unwrap();
                        committed.notify_one();
                    });
                    return Err(response_lost());
                }
                (_, Fault::RefuseWrites, _)
                | (PutMode::Create, Fault::CommitBetweenReads, "create-race-0") => {
                    return Err(StoreError::PermissionDenied {
                        path: path.to_string(),
                        source: "fixture put denied".into(),
                    });
                }
                (PutMode::Update(_), Fault::EqualRevision, "equal")
                    if !self.replaced.swap(true, Ordering::Relaxed) =>
                {
                    let meta = exists.unwrap();
                    return Ok(PutResult {
                        e_tag: meta.e_tag,
                        version: meta.version,
                        extensions: Extensions::default(),
                    });
                }
                (PutMode::Create, Fault::OverwriteTaken, "create") if exists.is_some() => {
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Create, Fault::AcceptTaken, "create") if exists.is_some() => {
                    let meta = exists.unwrap();
                    return Ok(PutResult {
                        e_tag: meta.e_tag,
                        version: meta.version,
                        extensions: Extensions::default(),
                    });
                }
                (PutMode::Create, Fault::BothCreate | Fault::AcceptStale, n)
                    if n.starts_with("create-race-") =>
                {
                    // AcceptStale also breaks the race to check which failure is reported first.
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Create, Fault::NeitherCreate, n) if n.starts_with("create-race-") => {
                    return Err(taken());
                }
                (PutMode::Update(v), Fault::AcceptStale, "create")
                    if exists.as_ref().is_some_and(|meta| meta.e_tag != v.e_tag) =>
                {
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Update(_), Fault::ReplaceMissing, "missing")
                | (PutMode::Update(_), Fault::AcceptPreDeleteRevision, "deleted") => {
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Update(_), Fault::BothReplace, n) if n.starts_with("replace-race-") => {
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Update(_), Fault::NeitherReplace, n)
                    if n.starts_with("replace-race-") =>
                {
                    return Err(stale());
                }
                (PutMode::Create, Fault::OwnCreateTaken, "create") if exists.is_none() => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(taken());
                }
                (PutMode::Update(_), Fault::OwnReplaceStale, "replace-race-0") => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(stale());
                }
                (PutMode::Create, Fault::RejectRecreate, "deleted")
                    if self.deleted_setup.swap(true, Ordering::Relaxed) =>
                {
                    return Err(taken());
                }
                (PutMode::Update(version), Fault::EqualEtag, "equal")
                    if version.e_tag.as_deref() == Some("\"equal\"") =>
                {
                    opts.mode = PutMode::Update(UpdateVersion {
                        e_tag: version.version.clone(),
                        version: None,
                    });
                }
                (PutMode::Create, Fault::LostCreate | Fault::LostCreateAndUnreadable, "create")
                    if exists.is_none() =>
                {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(response_lost());
                }
                (PutMode::Create, Fault::LostUncommittedCreate, "create") => {
                    return Err(response_lost());
                }
                (PutMode::Create, Fault::CreateDeadline, "create") if exists.is_none() => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return std::future::pending().await;
                }
                (PutMode::Update(_), Fault::ReplaceDeadline, "create") => {
                    self.inner.put_opts(path, payload, opts).await?;
                    return std::future::pending().await;
                }
                (PutMode::Update(_), Fault::RefusedEqualReplace, "equal") => return Err(stale()),
                (PutMode::Update(_), Fault::LostEqualReplace, "equal")
                    if !self.replaced.swap(true, Ordering::Relaxed) =>
                {
                    self.inner.put_opts(path, payload, opts).await?;
                    return Err(stale());
                }
                (PutMode::Update(version), Fault::SizeRevision, "create")
                    if exists
                        .as_ref()
                        .is_some_and(|meta| version.e_tag == Some(meta.size.to_string())) =>
                {
                    opts.mode = PutMode::Overwrite;
                }
                (PutMode::Update(_), Fault::StaleRead, "create") => {
                    let body = self.inner.get(path).await?.bytes().await?;
                    self.stale.put(path, body.into()).await?;
                }
                _ => {}
            }
            let payload = if race
                && matches!(
                    self.fault,
                    Fault::ContradictoryRace | Fault::ContradictoryLostRaceWinner
                ) {
                PutPayload::from_static(b"unexpected bytes")
            } else {
                payload
            };
            let size = payload.content_length();
            let mut result = self.inner.put_opts(path, payload, opts).await?;
            if race {
                match self.fault {
                    Fault::LostRaceWinner | Fault::ContradictoryLostRaceWinner => {
                        return Err(response_lost());
                    }
                    Fault::RaceDeadline => return std::future::pending().await,
                    Fault::SlowCleanup if name == "create-race-64" => {
                        return std::future::pending().await;
                    }
                    _ => {}
                }
            }
            if self.fault == Fault::SizeRevision && name == "create" {
                result.e_tag = Some(size.to_string());
            }
            if self.fault == Fault::EqualEtag && name == "equal" {
                // InMemory changes the validator each write. Expose it as
                // the version ID alongside a stable content ETag.
                result.version = result.e_tag.replace("\"equal\"".to_owned());
            }
            if self.fault == Fault::ConnectReplaceRace(ReplaceSetup::ChangedVersion)
                && name == "replace-race-0"
            {
                result.version = None;
            }
            if matches!(self.fault, Fault::MissingPutRevision | Fault::EmptyPutEtag) {
                result.e_tag = (self.fault == Fault::EmptyPutEtag).then(String::new);
                result.version = None;
            }
            Ok(result)
        })
    }

    // Exposes the selected backend's stale body or revision metadata when requested.
    #[expect(
        clippy::too_many_lines,
        reason = "keeps the independent GET fault cases together"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "drives the paused Tokio clock in tests"
    )]
    /// Applies fixture read faults around an in-memory GET.
    fn get_opts<'a, 'b, 'f>(&'a self, path: &'b Path, opts: GetOptions) -> BoxFut<'f, GetResult>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.requests.lock().unwrap().push((path.clone(), "read"));
            let attempt = self.read_count.fetch_add(1, Ordering::Relaxed);
            if let Fault::SlowRequests(delay) = self.fault {
                sleep(delay).await;
            }
            if self.fault == Fault::Unresponsive {
                return std::future::pending().await;
            }
            if self.fault == Fault::ConnectReadAndDelete && attempt == 0 {
                return Err(connect_error());
            }
            if self.fault == Fault::SlowCleanup {
                let reads = if path.filename() == Some("create-race-64") {
                    self.race_read_count.fetch_add(1, Ordering::Relaxed)
                } else {
                    self.race_read_count.load(Ordering::Relaxed)
                };
                // Delay cleanup reads after the unanswered PUT or after
                // recreation starts. The recreation check only reads "deleted".
                if reads >= 2
                    || (path.filename() != Some("deleted")
                        && self.delete_setup_put_count.load(Ordering::Relaxed) >= 2)
                {
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
            }
            if self.fault == Fault::RaceDeadline && path.filename() == Some("create-race-0") {
                self.race_read_count.fetch_add(1, Ordering::Relaxed);
            }
            if self.fault == Fault::UnreadableRace
                && path.filename() == Some("create-race-0")
                && self.race_read_count.fetch_add(1, Ordering::Relaxed) < 2
            {
                return Err(StoreError::Generic {
                    store: "fixture",
                    source: "GET https://probe-user:probe-secret@example.invalid/ failed".into(),
                });
            }
            if self.fault == Fault::CleanupRefill {
                match path.filename() {
                    Some("00") => self.late_commit.notified().await,
                    Some("32") => self.late_commit.notify_one(),
                    _ => {}
                }
            }
            if self.fault == Fault::StaleRead
                && path.filename() == Some("create")
                && self.inner.head(path).await.is_ok()
                && let Ok(result) = self.stale.get_opts(path, opts.clone()).await
            {
                return Ok(result);
            }
            let alias = self.alias(path);
            let path = alias.as_ref().unwrap_or(path);
            if self.fault == Fault::CommitBetweenReads && path.filename() == Some("create-race-0") {
                match self.race_read_count.fetch_add(1, Ordering::Relaxed) {
                    0 => {
                        let missing = self.inner.get_opts(path, opts).await;
                        self.late_commit.notify_one();
                        return missing;
                    }
                    1 => self.committed.notified().await,
                    _ => {}
                }
            }
            if matches!(
                self.fault,
                Fault::CommitThenMissing | Fault::ForeignRaceThenMissing
            ) && path.filename() == Some("create-race-0")
                && self.race_read_count.fetch_add(1, Ordering::Relaxed) == 1
            {
                return Err(object_store::Error::NotFound {
                    path: path.to_string(),
                    source: "second handle cannot read the object".into(),
                });
            }
            if self.fault == Fault::InvisibleToFirst && path.filename() == Some("create-race-0") {
                return Err(object_store::Error::NotFound {
                    path: path.to_string(),
                    source: "first handle cannot read the race winner".into(),
                });
            }
            if self.fault == Fault::LostCreateAndUnreadable && self.inner.head(path).await.is_ok() {
                return Err(object_store::Error::Generic {
                    store: "fixture",
                    source: "read response lost".into(),
                });
            }
            let mut result = self.inner.get_opts(path, opts).await?;
            if path.filename() == Some("replace-race-0") {
                let interrupted = self.deleted_setup.load(Ordering::Relaxed);
                match self.fault {
                    Fault::ConnectReplaceRace(ReplaceSetup::ChangedVersion) => {
                        result.meta.version =
                            Some(if interrupted { "v2" } else { "v1" }.to_owned());
                    }
                    Fault::ConnectReplaceRace(setup) if interrupted => match setup {
                        ReplaceSetup::ChangedBody => {
                            let changed = self.stale.get(path).await?;
                            result.meta.size = changed.meta.size;
                            result.range = changed.range;
                            result.payload = changed.payload;
                        }
                        ReplaceSetup::ChangedRevision => {
                            result.meta.e_tag = Some("changed".to_owned());
                        }
                        _ => {}
                    },
                    Fault::LateReplaceSetupRead => tokio::task::yield_now().await,
                    _ => {}
                }
            }
            if self.fault == Fault::SizeRevision && path.filename() == Some("create") {
                result.meta.e_tag = Some(result.meta.size.to_string());
            }
            if self.fault == Fault::EqualEtag && path.filename() == Some("equal") {
                result.meta.version = result.meta.e_tag.replace("\"equal\"".to_owned());
            }
            Ok(result)
        })
    }

    fn put_multipart_opts<'a, 'b, 'f>(
        &'a self,
        path: &'b Path,
        opts: PutMultipartOptions,
    ) -> BoxFut<'f, Box<dyn MultipartUpload>>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        self.inner.put_multipart_opts(path, opts)
    }

    // Counts calls at the handle boundary even when the fixture refuses to delete.
    fn delete_stream(&self, paths: BoxStream<Path>) -> BoxStream<Path> {
        let paths: BoxStream<Path> = Box::pin(RecordDeletePaths(paths, self.requests.clone()));
        let count = self.delete_count.fetch_add(1, Ordering::Relaxed);
        if matches!(self.fault, Fault::ConnectDelete { after: 1 } if count == 1) {
            return Box::pin(DeleteThenError(paths, || StoreError::PermissionDenied {
                path: "fixture".to_owned(),
                source: "delete refused".into(),
            }));
        }
        if matches!(self.fault, Fault::ConnectDelete { after } if count >= after)
            || (self.fault == Fault::ConnectReadAndDelete && count == 0)
        {
            return Box::pin(DeleteThenError(paths, connect_error));
        }
        if self.fault == Fault::DeleteError {
            return Box::pin(DeleteReportedMissing(paths));
        }
        if self.fault == Fault::NoDelete {
            return paths;
        }
        let deleted = self.inner.delete_stream(paths);
        if self.fault == Fault::DeleteDeadline && count == 0 {
            return Box::pin(DeleteThenPending(deleted));
        }
        if self.fault == Fault::DeleteThenError {
            return Box::pin(DeleteThenError(deleted, || StoreError::Generic {
                store: "fixture",
                source: "delete response lost".into(),
            }));
        }
        if self.fault == Fault::DeleteThenTimeout {
            return Box::pin(DeleteThenError(deleted, || StoreError::Generic {
                store: "fixture",
                source: Box::new(HttpError::new(
                    HttpErrorKind::Timeout,
                    std::io::Error::from(std::io::ErrorKind::TimedOut),
                )),
            }));
        }
        if self.fault == Fault::DeleteReportedMissing {
            return Box::pin(DeleteReportedMissing(deleted));
        }
        deleted
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<ObjectMeta> {
        self.inner.list(prefix)
    }

    fn list_with_delimiter<'a, 'b, 'f>(&'a self, prefix: Option<&'b Path>) -> BoxFut<'f, ListResult>
    where
        'a: 'f,
        'b: 'f,
        Self: 'f,
    {
        self.inner.list_with_delimiter(prefix)
    }

    fn copy_opts<'a, 'b, 'c, 'f>(
        &'a self,
        from: &'b Path,
        to: &'c Path,
        opts: CopyOptions,
    ) -> BoxFut<'f, ()>
    where
        'a: 'f,
        'b: 'f,
        'c: 'f,
        Self: 'f,
    {
        self.inner.copy_opts(from, to, opts)
    }
}

/// Records each requested delete path even if the store refuses to delete it.
struct RecordDeletePaths(BoxStream<Path>, RecordedRequests);

impl futures_core::Stream for RecordDeletePaths {
    type Item = object_store::Result<Path>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let next = self.0.as_mut().poll_next(cx);
        if let Poll::Ready(Some(Ok(path))) = &next {
            self.1.lock().unwrap().push((path.clone(), "delete"));
        }
        next
    }
}

/// Reports missing keys after the underlying delete has completed.
struct DeleteReportedMissing(BoxStream<Path>);

impl futures_core::Stream for DeleteReportedMissing {
    type Item = object_store::Result<Path>;

    // Simulates a retry that receives NotFound after the first request deleted the key.
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.as_mut().poll_next(cx).map(|item| {
            item.map(|result| {
                result.and_then(|path| {
                    Err(object_store::Error::NotFound {
                        path: path.to_string(),
                        source: "delete retry found no object".into(),
                    })
                })
            })
        })
    }
}

/// Replaces successful results from a key stream with a delete error.
struct DeleteThenError(BoxStream<Path>, fn() -> StoreError);

impl futures_core::Stream for DeleteThenError {
    type Item = object_store::Result<Path>;

    // Replaces successful deletion results with adapter errors.
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        match self.0.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(_))) => Poll::Ready(Some(Err((self.1)()))),
            result => result,
        }
    }
}

/// Performs the DELETE and leaves its answer pending.
struct DeleteThenPending(BoxStream<Path>);

impl futures_core::Stream for DeleteThenPending {
    type Item = object_store::Result<Path>;

    // Drives the in-memory deletion without yielding its answer.
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let _ = self.0.as_mut().poll_next(cx);
        Poll::Pending
    }
}

/// Confirms cleanup leaves a previous run's scratch key in place.
#[tokio::test]
async fn memory_checks_and_cleans_only_its_own_keys() {
    let store = FaultStore::new(Fault::Healthy);
    let prefix = Path::from("probes");
    let leftover = prefix.clone().join("earlier-run").join("create");
    store
        .put(&leftover, PutPayload::from_static(b"leftover"))
        .await
        .unwrap();
    let report =
        check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::new(3).unwrap())
            .await
            .unwrap();
    assert!(!report.equal_bytes_keep_revision);
    assert_eq!(report.own_write_reported_taken_count, 0);
    assert_eq!(report.overlapped_round_count, 6);
    let mut listed = store.list(Some(&prefix));
    assert_eq!(
        std::future::poll_fn(|cx| listed.as_mut().poll_next(cx))
            .await
            .unwrap()
            .unwrap()
            .location,
        leftover
    );
    assert!(
        std::future::poll_fn(|cx| listed.as_mut().poll_next(cx))
            .await
            .is_none()
    );
}

/// A scratch destination with separate participant and cleanup handles.
struct ScopedStores {
    first: FaultStore,
    second: FaultStore,
    cleanup: FaultStore,
    prefix: Path,
}

impl ScopedStores {
    /// Shares object state and the race barrier across this destination's handles.
    fn new(prefix: &str, fault: Fault, cleanup_fault: Fault) -> Self {
        let first = FaultStore::new(fault);
        let second = FaultStore {
            inner: first.inner.clone(),
            stale: first.stale.clone(),
            race: first.race.clone(),
            ..FaultStore::new(fault)
        };
        let cleanup = FaultStore {
            inner: first.inner.clone(),
            ..FaultStore::new(cleanup_fault)
        };
        Self {
            first,
            second,
            cleanup,
            prefix: Path::from(prefix),
        }
    }

    fn target(&self) -> ProbeTarget<'_> {
        ProbeTarget {
            first: &self.first,
            second: &self.second,
            cleanup: &self.cleanup,
            prefix: &self.prefix,
        }
    }

    /// Checks the operation counts by key on the given handle.
    #[track_caller]
    fn assert_requests(&self, store: &FaultStore, expected: &[(&str, &str, usize)]) {
        let requests = store.requests.lock().unwrap();
        let mut counts = BTreeMap::new();
        for (path, operation) in &*requests {
            assert!(path.prefix_matches(&self.prefix), "{path}");
            *counts
                .entry((path.filename().unwrap(), *operation))
                .or_insert(0) += 1;
        }
        let expected = expected
            .iter()
            .map(|&(name, operation, count)| ((name, operation), count))
            .collect();
        assert_eq!(counts, expected, "{}", self.prefix);
    }
}

/// Checks every serial, racing and recreation request on its intended handle.
#[tokio::test]
async fn scoped_probe_routes_requests() {
    let data = ScopedStores::new("scratch/data", Fault::Healthy, Fault::Healthy);
    let control = ScopedStores::new("scratch/database", Fault::Healthy, Fault::Healthy);
    let reports = ProbeTargets {
        data: data.target(),
        control: control.target(),
    }
    .check_conditional_writes(NonZeroU32::MIN)
    .await
    .unwrap();
    let data_report = reports.data;
    let control_report = reports.control;
    assert!(data_report.scratch_prefix.prefix_matches(&data.prefix));
    assert!(
        control_report
            .scratch_prefix
            .prefix_matches(&control.prefix)
    );
    assert_eq!(data_report.overlapped_round_count, 1);
    assert_eq!(control_report.overlapped_round_count, 1);
    assert!(!control_report.equal_bytes_keep_revision);
    data.assert_requests(
        &data.first,
        &[
            ("create", "create", 2),
            ("create", "read", 2),
            ("create-race-0", "create", 1),
            ("create-race-0", "read", 3),
        ],
    );
    data.assert_requests(
        &data.second,
        &[
            ("create", "read", 2),
            ("create-race-0", "create", 1),
            ("create-race-0", "read", 1),
        ],
    );
    control.assert_requests(
        &control.first,
        &[
            ("create", "create", 1),
            ("create", "replace", 2),
            ("create", "read", 2),
            ("missing", "replace", 1),
            ("missing", "read", 1),
            ("replace-race-0", "create", 1),
            ("replace-race-0", "replace", 1),
            ("replace-race-0", "read", 3),
            ("equal", "create", 1),
            ("equal", "replace", 2),
            ("equal", "read", 2),
            ("deleted", "create", 2),
            ("deleted", "replace", 1),
            ("deleted", "read", 2),
        ],
    );
    control.assert_requests(
        &control.second,
        &[
            ("create", "read", 3),
            ("missing", "read", 1),
            ("replace-race-0", "replace", 1),
            ("replace-race-0", "read", 2),
            ("equal", "read", 3),
            ("deleted", "read", 4),
        ],
    );
    data.assert_requests(
        &data.cleanup,
        &[("create", "delete", 1), ("create-race-0", "delete", 1)],
    );
    control.assert_requests(
        &control.cleanup,
        &[
            ("create", "delete", 1),
            ("replace-race-0", "delete", 1),
            ("equal", "delete", 1),
            ("deleted", "delete", 2),
        ],
    );
    for scope in [&data, &control] {
        assert_eq!(scope.first.delete_count.load(Ordering::Relaxed), 0);
        assert_eq!(scope.second.delete_count.load(Ordering::Relaxed), 0);
        let mut keys = scope.first.inner.list(None);
        assert!(poll_fn(|cx| keys.as_mut().poll_next(cx)).await.is_none());
    }
}

/// The formatter displays both fields of a constructed report. A successful probe
/// scope may report late writes and always has zero inconclusive rounds.
#[test]
fn scoped_probe_displays_completed_scope_observations() {
    let path = Path::from("scratch/failed/create");
    let failure = || Box::new(failed("create refused", &path));
    let data = ConditionError::ControlCheck {
        check: failure(),
        data: Box::new(DataConditionReport {
            own_write_reported_taken_count: 0,
            overlapped_round_count: 1,
            inconclusive_round_count: 2,
            scratch_prefix: Path::from("scratch/data"),
            may_appear_later: BTreeSet::from([Path::from("scratch/data/create-race-0")]),
        }),
    };
    let control = ConditionError::DataCheck {
        check: failure(),
        control: Box::new(ConditionReport {
            equal_bytes_keep_revision: false,
            own_write_reported_taken_count: 0,
            overlapped_round_count: 1,
            inconclusive_round_count: 2,
            scratch_prefix: Path::from("scratch/control"),
            may_appear_later: BTreeSet::from([Path::from("scratch/control/replace-race-0")]),
        }),
    };
    for (error, prefix, late_key) in [
        (data, "scratch/data", "scratch/data/create-race-0"),
        (control, "scratch/control", "scratch/control/replace-race-0"),
    ] {
        let message = error.to_string();
        assert!(message.contains("create refused"), "{message}");
        assert!(message.lines().any(|line| line == late_key), "{message}");
        assert!(
            message.contains(&format!("Inconclusive rounds under {prefix}: 2")),
            "{message}"
        );
    }
}

/// Rejects shared, nested and root prefixes before either target sees a request.
#[tokio::test]
async fn scoped_probe_refuses_overlapping_prefixes() {
    for (data, control) in [
        ("scratch", "scratch"),
        ("scratch", "scratch/control"),
        ("scratch/data", "scratch"),
        ("scratch", ""),
    ] {
        let data = ScopedStores::new(data, Fault::Healthy, Fault::Healthy);
        let control = ScopedStores::new(control, Fault::Healthy, Fault::Healthy);
        let result = ProbeTargets {
            data: data.target(),
            control: control.target(),
        }
        .check_conditional_writes(NonZeroU32::MIN)
        .await;
        assert!(
            matches!(result, Err(ConditionError::ScratchPrefixesOverlap)),
            "{result:?}"
        );
        for store in [
            &data.first,
            &data.second,
            &data.cleanup,
            &control.first,
            &control.second,
            &control.cleanup,
        ] {
            assert!(store.requests.lock().unwrap().is_empty());
            assert_eq!(store.delete_count.load(Ordering::Relaxed), 0);
        }
    }
}

/// An unanswered race winner and failed cleanup report keys for each destination.
#[tokio::test(start_paused = true)]
async fn scoped_probe_reports_both_pending_ledgers() {
    let data = ScopedStores::new("scratch/data", Fault::RaceDeadline, Fault::NoDelete);
    let control = ScopedStores::new("scratch/control", Fault::RaceDeadline, Fault::NoDelete);
    let error = ProbeTargets {
        data: data.target(),
        control: control.target(),
    }
    .check_conditional_writes(NonZeroU32::MIN)
    .await
    .unwrap_err();
    let ConditionError::BothChecks {
        data: data_error,
        control: control_error,
    } = error
    else {
        panic!("missing scoped failures: {error:?}");
    };
    for (error, scope, race) in [
        (*data_error, &data, "create-race-0"),
        (*control_error, &control, "replace-race-0"),
    ] {
        let ConditionError::Observations {
            check,
            prefix,
            inconclusive_round_count,
            may_appear_later,
        } = error
        else {
            panic!("missing race evidence: {error:?}");
        };
        assert!(prefix.prefix_matches(&scope.prefix), "{prefix}");
        assert_eq!(inconclusive_round_count, 1);
        let race_key = prefix.clone().join(race);
        assert_eq!(may_appear_later, BTreeSet::from([race_key.clone()]));
        let ConditionError::Cleanup {
            check: Some(failure),
            remaining,
            ..
        } = *check
        else {
            panic!("missing cleanup evidence: {check:?}");
        };
        assert!(matches!(*failure, ConditionError::Timeout { ref path, .. } if path == &race_key));
        assert_eq!(remaining, BTreeSet::from([prefix.join("create"), race_key]));
    }
}

/// A failed scope preserves the completed scope's possible late write in the report and diagnostic.
#[tokio::test]
async fn scoped_probe_refuses_broken_checks() {
    for (data_fault, control_fault, diagnostic) in [
        (
            Fault::BothCreate,
            Fault::LostRaceWinner,
            "both racing creates succeeded",
        ),
        (
            Fault::NeitherCreate,
            Fault::LostRaceWinner,
            "neither racing create won",
        ),
        (
            Fault::LostRaceWinner,
            Fault::BothReplace,
            "both racing replaces succeeded",
        ),
        (
            Fault::LostRaceWinner,
            Fault::NeitherReplace,
            "neither racing replace won",
        ),
        (
            Fault::LostRaceWinner,
            Fault::StaleRead,
            "replace read-back differs",
        ),
    ] {
        let data = ScopedStores::new("scratch/data", data_fault, Fault::Healthy);
        let control = ScopedStores::new("scratch/control", control_fault, Fault::Healthy);
        let error = ProbeTargets {
            data: data.target(),
            control: control.target(),
        }
        .check_conditional_writes(NonZeroU32::MIN)
        .await
        .unwrap_err();
        let message = error.to_string();
        let (failure, scope, late_key) = match error {
            ConditionError::DataCheck {
                check,
                control: report,
            } if control_fault == Fault::LostRaceWinner => {
                assert_eq!(report.overlapped_round_count, 1);
                assert!(report.scratch_prefix.prefix_matches(&control.prefix));
                let key = report.scratch_prefix.join("replace-race-0");
                assert_eq!(report.may_appear_later, BTreeSet::from([key.clone()]));
                (check, data.prefix, key)
            }
            ConditionError::ControlCheck {
                check,
                data: report,
            } if data_fault == Fault::LostRaceWinner => {
                assert_eq!(report.overlapped_round_count, 1);
                assert!(report.scratch_prefix.prefix_matches(&data.prefix));
                let key = report.scratch_prefix.join("create-race-0");
                assert_eq!(report.may_appear_later, BTreeSet::from([key.clone()]));
                (check, control.prefix, key)
            }
            _ => panic!("expected one failed scope: {error:?}"),
        };
        assert!(
            matches!(*failure, ConditionError::Failed { condition, ref path }
            if condition == diagnostic && path.prefix_matches(&scope)),
            "{failure:?}"
        );
        assert!(
            message.lines().any(|line| line == late_key.as_ref()),
            "{message}"
        );
    }
}

/// Both scopes run the requested rounds, and control reports its equal-body observation.
#[tokio::test]
async fn scoped_probe_reports_multiple_rounds_and_equal_revision() {
    let data = ScopedStores::new("scratch/data", Fault::Healthy, Fault::Healthy);
    let control = ScopedStores::new("scratch/control", Fault::EqualRevision, Fault::Healthy);
    let reports = ProbeTargets {
        data: data.target(),
        control: control.target(),
    }
    .check_conditional_writes(NonZeroU32::new(2).unwrap())
    .await
    .unwrap();
    assert_eq!(reports.data.overlapped_round_count, 2);
    assert_eq!(reports.control.overlapped_round_count, 2);
    assert!(reports.control.equal_bytes_keep_revision);
}

/// Each scope can confirm a lost reply by matching the winner on both handles.
#[tokio::test]
async fn scoped_probe_confirms_lost_winners_by_read_back() {
    let data = ScopedStores::new("scratch/data", Fault::LostRaceWinner, Fault::Healthy);
    let control = ScopedStores::new("scratch/control", Fault::LostRaceWinner, Fault::Healthy);
    let reports = ProbeTargets {
        data: data.target(),
        control: control.target(),
    }
    .check_conditional_writes(NonZeroU32::MIN)
    .await
    .unwrap();
    assert_eq!(reports.data.overlapped_round_count, 1);
    assert_eq!(reports.control.overlapped_round_count, 1);
    assert_eq!(
        reports.data.may_appear_later,
        BTreeSet::from([reports.data.scratch_prefix.join("create-race-0")])
    );
    assert_eq!(
        reports.control.may_appear_later,
        BTreeSet::from([reports.control.scratch_prefix.join("replace-race-0")])
    );
}

/// A lost replacement reply and a refusal require a read-back matching the winner.
#[tokio::test]
async fn scoped_probe_refuses_contradictory_lost_replace_winner() {
    let data = ScopedStores::new("scratch/data", Fault::Healthy, Fault::Healthy);
    let control = ScopedStores::new(
        "scratch/control",
        Fault::ContradictoryLostRaceWinner,
        Fault::Healthy,
    );
    let error = ProbeTargets {
        data: data.target(),
        control: control.target(),
    }
    .check_conditional_writes(NonZeroU32::MIN)
    .await
    .unwrap_err();
    let ConditionError::ControlCheck { check, .. } = error else {
        panic!("expected a failed control scope: {error:?}");
    };
    let ConditionError::Observations {
        check,
        prefix,
        inconclusive_round_count,
        ..
    } = *check
    else {
        panic!("expected an inconclusive replacement: {check:?}");
    };
    assert_eq!(inconclusive_round_count, 1);
    assert!(prefix.prefix_matches(&control.prefix), "{prefix}");
    assert!(
        matches!(
            *check,
            ConditionError::Store { operation: "replace", ref path, source: StoreError::Generic { .. } }
            if *path == prefix.join("replace-race-0")
        ),
        "{check:?}"
    );
}

/// Checks the diagnostic for each independently injected fault.
#[tokio::test]
async fn names_each_broken_condition() {
    let prefix = Path::from("tests");
    for (fault, expected, name) in [
        (
            Fault::OverwriteTaken,
            "create overwrote a taken name",
            "create",
        ),
        (
            Fault::AcceptTaken,
            "create accepted a taken name without writing",
            "create",
        ),
        (
            Fault::BothCreate,
            "both racing creates succeeded",
            "create-race-0",
        ),
        (
            Fault::NeitherCreate,
            "neither racing create won",
            "create-race-0",
        ),
        (
            Fault::ContradictoryRace,
            "racing create read-back differs",
            "create-race-0",
        ),
        (Fault::UnreadableRace, "read failed", "create-race-0"),
        (
            Fault::AcceptStale,
            "replace accepted an old revision",
            "create",
        ),
        (
            Fault::BothReplace,
            "both racing replaces succeeded",
            "replace-race-0",
        ),
        (
            Fault::ReplaceMissing,
            "replace accepted a missing name",
            "missing",
        ),
        (Fault::StaleRead, "replace read-back differs", "create"),
        (
            Fault::MissingCreateAfterAck,
            "create read-back differs",
            "create",
        ),
        (
            Fault::RejectRecreate,
            "create after delete was refused",
            "deleted",
        ),
    ] {
        let store = FaultStore::new(fault);
        let result =
            check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN).await;
        let error = result.expect_err(expected);
        let guidance = match &error {
            ConditionError::Failed { condition, path } => {
                assert_ne!(fault, Fault::UnreadableRace);
                assert_eq!(*condition, expected, "{fault:?}");
                assert_eq!(path.filename(), Some(name), "{fault:?}");
                "check that the store enforces conditional writes and provides consistent reads"
            }
            ConditionError::Store {
                operation: "read",
                path,
                source: StoreError::Generic { .. },
            } if fault == Fault::UnreadableRace => {
                assert_eq!(path.filename(), Some(name));
                "check scratch read permissions and store availability"
            }
            _ => panic!("{fault:?}: expected {expected}, got {error:?}"),
        };
        let message = error.to_string();
        assert!(
            message.contains(expected) && message.contains(guidance),
            "{message}"
        );
        assert!(
            !message.contains("probe-secret") && !message.contains("https://"),
            "{message}"
        );
        if fault == Fault::ContradictoryRace {
            assert_eq!(only_object(&store, &prefix).await, b"unexpected bytes");
            continue;
        }
        let mut keys = store.inner.list(None);
        assert!(
            std::future::poll_fn(|cx| keys.as_mut().poll_next(cx))
                .await
                .is_none(),
            "{fault:?} left scratch keys"
        );
    }
}

/// Counts a serial create reported taken when read-back shows its body.
#[tokio::test]
async fn counts_own_write_reported_taken() {
    let store = FaultStore::new(Fault::OwnCreateTaken);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert_eq!(report.own_write_reported_taken_count, 1);
}

/// A new version ID can accompany an unchanged `ETag`.
#[tokio::test]
async fn reports_when_equal_bytes_change_the_enforced_version() {
    let store = FaultStore::new(Fault::EqualEtag);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert!(!report.equal_bytes_keep_revision);
}

/// A read-back revision cannot stand in for the first PUT's revision.
#[tokio::test]
async fn rejects_revision_supplied_only_by_read_back() {
    let store = FaultStore::new(Fault::MissingPutRevision);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("write returned no usable revision")
    );
}

/// Immediate calls exercise serial conditions without exercising overlap.
#[tokio::test]
async fn rejects_unobserved_overlap() {
    let store = InMemory::new();
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("no racing creates overlapped"));
}

/// A previous round's body cannot identify the winner of a later round.
#[tokio::test]
async fn rejects_aliased_rounds() {
    let store = FaultStore::new(Fault::AliasRounds);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(2).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("neither racing create won"));
}

/// A lost create answer is reported even when a fresh retry confirms the check.
#[tokio::test]
async fn accepts_commits_after_lost_responses() {
    let store = FaultStore::new(Fault::LostCreate);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert!(!report.equal_bytes_keep_revision);
    assert_eq!(report.may_appear_later.len(), 1);
    assert_eq!(
        report.may_appear_later.first().unwrap().filename(),
        Some("create")
    );
}

/// A fresh retry cannot qualify an earlier create whose lost answer is still unproved.
#[tokio::test]
async fn first_create_requires_evidence_after_a_lost_answer() {
    let store = FaultStore::new(Fault::LostUncommittedCreate);
    let prefix = Path::from("tests");
    let error = check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("create failed at"));
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
}

/// A lost winning answer can be proved in both races by the saved body and a refused loser.
#[tokio::test]
async fn lost_race_winner_is_proved_by_read_back() {
    let store = FaultStore::new(Fault::LostRaceWinner);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert_eq!(report.overlapped_round_count, 2);
    assert_eq!(report.inconclusive_round_count, 0);
}

/// A timed-out race cannot qualify the store even if the write reached storage.
#[tokio::test(start_paused = true)]
async fn race_deadline_refuses_even_when_the_winner_is_visible() {
    let store = FaultStore::new(Fault::RaceDeadline);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("create timed out at"), "{error}");
    assert!(
        error.contains("check store availability and latency"),
        "{error}"
    );
    assert!(store.race_read_count.load(Ordering::Relaxed) >= 2);
}

/// A timed-out first create cannot be replaced with evidence from a fresh name.
#[tokio::test(start_paused = true)]
async fn create_deadline_refuses_even_when_the_object_is_visible() {
    let store = FaultStore::new(Fault::CreateDeadline);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("create timed out at"), "{error}");
    assert!(
        error.contains("check store availability and latency"),
        "{error}"
    );
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
}

/// A serial replacement whose request runs out of time cannot qualify the store.
#[tokio::test(start_paused = true)]
async fn replace_deadline_refuses_even_when_the_object_is_visible() {
    let store = FaultStore::new(Fault::ReplaceDeadline);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("replace timed out at"), "{error}");
    assert!(
        error.contains("check store availability and latency"),
        "{error}"
    );
}

/// A write reported refused cannot be counted as a winner just because its body appeared.
#[tokio::test]
async fn race_refusal_must_match_read_back() {
    let store = FaultStore::new(Fault::OwnReplaceStale);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(2).unwrap(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("racing replace read-back contradicts a refusal"),
        "{error}"
    );
}

/// Both race handles can write and read the scratch objects without issuing a DELETE.
#[tokio::test]
async fn probe_deletes_only_through_cleanup_handle() {
    let first = FaultStore::new(Fault::NoDelete);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::NoDelete)
    };
    let cleanup = FaultStore {
        inner: first.inner.clone(),
        ..FaultStore::new(Fault::Healthy)
    };
    let result = check_conditional_writes(
        &first,
        &second,
        &cleanup,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await;
    assert_eq!(first.delete_count.load(Ordering::Relaxed), 0);
    assert_eq!(second.delete_count.load(Ordering::Relaxed), 0);
    assert!(cleanup.delete_count.load(Ordering::Relaxed) > 0);
    assert_eq!(result.unwrap().overlapped_round_count, 2);
    let mut keys = first.inner.list(None);
    assert!(poll_fn(|cx| keys.as_mut().poll_next(cx)).await.is_none());
}

/// A refused connection can be retried twice before the probe sends its first PUT.
#[tokio::test(start_paused = true)]
async fn retries_unopened_connections() {
    let store = FaultStore::new(Fault::Connect {
        failures: 2,
        delay: Duration::ZERO,
    });
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert_eq!(report.overlapped_round_count, 2);
    assert!(report.may_appear_later.is_empty());
}

/// No attempt starts before the 25 ms and 50 ms retry pauses elapse.
#[tokio::test(start_paused = true)]
async fn connect_retry_pauses_increase() {
    let mut starts = Vec::new();
    let path = Path::from("tests/key");
    let result = request("create", &path, RequestAttempts::RetryConnect, || {
        starts.push(now());
        std::future::ready(Err::<(), _>(store_error("create", &path, connect_error())))
    })
    .await
    .map_err(RequestError::into_error);
    assert!(matches!(
        result,
        Err(ConditionError::Connect {
            attempt_count: 3,
            ..
        })
    ));
    let [first, second, third] = starts.as_slice() else {
        panic!("expected three attempts: {starts:?}");
    };
    assert_eq!(*second - *first, Duration::from_millis(25));
    assert_eq!(*third - *second, Duration::from_millis(50));
}

/// Exhaustion reports the connection problem and counts only the attempted PUTs.
#[tokio::test(start_paused = true)]
async fn reports_exhausted_connections() {
    let store = FaultStore::new(Fault::Connect {
        failures: usize::MAX,
        delay: Duration::ZERO,
    });
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("could not open a connection to the store after 3 attempts"),
        "{message}"
    );
    assert!(
        message.contains("check the network and store address"),
        "{message}"
    );
    assert!(!message.contains("may appear later"), "{message}");
    assert_eq!(store.put_count.load(Ordering::Relaxed), 3);
    assert_eq!(store.read_count.load(Ordering::Relaxed), 0);
}

/// A timeout, reset or incomplete reply with no connector evidence remains ambiguous.
#[tokio::test(start_paused = true)]
async fn does_not_retry_ambiguous_transport_failures() {
    for kind in [
        HttpErrorKind::Timeout,
        HttpErrorKind::Interrupted,
        HttpErrorKind::Request,
    ] {
        let store = FaultStore::new(Fault::SentTransportError(kind));
        let error = check_conditional_writes(
            &store,
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::MIN,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("may appear later"), "{error}");
        assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
    }
}

/// An unsent PUT whose retry pause expires leaves no key for cleanup or late-write reporting.
#[tokio::test(start_paused = true)]
async fn connect_retries_share_request_timeout() {
    let store = FaultStore::new(Fault::Connect {
        failures: usize::MAX,
        delay: Duration::from_millis(4_990),
    });
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("create timed out"), "{error}");
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(store.read_count.load(Ordering::Relaxed), 0);
    assert!(matches!(error, ConditionError::Timeout { .. }), "{error}");
}

/// The original request deadline cuts off a second PUT attempt in progress.
#[tokio::test(start_paused = true)]
async fn request_deadline_cuts_off_second_attempt() {
    let store = FaultStore::new(Fault::Connect {
        failures: usize::MAX,
        delay: Duration::from_secs(3),
    });
    let path = Path::from("tests/key");
    let start = now();
    let result = put(
        &store,
        &path,
        "body",
        PutMode::Create,
        RequestAttempts::RetryConnect,
    )
    .await;
    assert_eq!(store.put_count.load(Ordering::Relaxed), 2);
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    assert!(matches!(
        result,
        Err(RequestError::Deadline(ConditionError::Timeout { .. }))
    ));
}

/// A task that wakes after both timers must not start another request.
#[tokio::test(start_paused = true)]
async fn late_wake_does_not_retry_request() {
    let store = FaultStore::new(Fault::Connect {
        failures: usize::MAX,
        delay: Duration::ZERO,
    });
    let prefix = Path::from("tests");
    let (result, (), _) = poll_pair(
        check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN),
        tokio::time::advance(REQUEST_TIMEOUT + Duration::from_millis(1)),
    )
    .await;
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1, "{result:?}");
    assert!(result.unwrap_err().to_string().contains("create timed out"));
}

/// A task that wakes after the check deadline starts neither a new pair nor its setup.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "schedules the late wake on the paused test clock"
)]
async fn late_wake_does_not_restart_races() {
    for fault in [
        Fault::ConnectRaceEveryRound,
        Fault::ConnectReplaceRace(ReplaceSetup::Unchanged),
    ] {
        let store = FaultStore::new(fault);
        let prefix = Path::from("tests");
        let (result, puts, _) = poll_pair(
            check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN),
            async {
                // Register after the pair's barrier wake has been handled.
                tokio::time::sleep(Duration::from_millis(1)).await;
                let puts = store.put_count.load(Ordering::Relaxed);
                // One create and replace pair adds six seconds.
                tokio::time::advance(Duration::from_secs(126)).await;
                puts
            },
        )
        .await;
        assert_eq!(store.put_count.load(Ordering::Relaxed), puts, "{fault:?}");
        assert!(
            matches!(
                result,
                Err(ConditionError::Timeout {
                    operation: "conditional-write checks",
                    ..
                })
            ),
            "{fault:?}: {result:?}"
        );
    }
}

/// A setup read that returns after the deadline leaves no unsettled race writes.
#[tokio::test(start_paused = true)]
async fn late_replace_setup_read_does_not_start_a_race() {
    let store = FaultStore::new(Fault::LateReplaceSetupRead);
    let mut probe = Probe::new(&store, &store, &Path::from("tests"));
    let deadline = now() + REQUEST_TIMEOUT;
    let (result, (), _) = poll_pair(
        CHECK_DEADLINE.scope(deadline, probe.check_race(RaceKind::Replace, 0)),
        tokio::time::advance(REQUEST_TIMEOUT + Duration::from_millis(1)),
    )
    .await;
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(store.read_count.load(Ordering::Relaxed), 1);
    assert_eq!(probe.pending.len(), 1);
    assert_eq!(probe.inconclusive_round_count, 0);
    assert!(probe.may_appear_later.is_empty());
    assert!(matches!(
        result,
        Err(ConditionError::Timeout {
            operation: "conditional-write checks",
            ..
        })
    ));
}

/// A late conflict response leaves no unsettled replay when the pair has answered.
#[tokio::test(start_paused = true)]
async fn late_race_conflict_does_not_start_a_replay() {
    let first = FaultStore::new(Fault::Healthy);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::RaceConflict {
            late: true,
            replay_connect: false,
        })
    };
    let mut probe = Probe::new(&first, &second, &Path::from("tests"));
    let deadline = now() + REQUEST_TIMEOUT;
    let (result, (), _) = poll_pair(
        CHECK_DEADLINE.scope(deadline, probe.check_race(RaceKind::Create, 0)),
        tokio::time::advance(REQUEST_TIMEOUT + Duration::from_millis(1)),
    )
    .await;
    assert_eq!(first.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(second.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(probe.pending.len(), 1);
    assert_eq!(probe.inconclusive_round_count, 0);
    assert!(probe.may_appear_later.is_empty());
    assert!(matches!(
        result,
        Err(ConditionError::Timeout {
            operation: "conditional-write checks",
            ..
        })
    ));
}

/// An unsent replay still leaves both writes settled when its retry pause cannot finish.
#[tokio::test(start_paused = true)]
async fn conflict_replay_unsent_at_check_deadline() {
    let first = FaultStore::new(Fault::Healthy);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::RaceConflict {
            late: false,
            replay_connect: true,
        })
    };
    let mut probe = Probe::new(&first, &second, &Path::from("tests"));
    let deadline = now() + Duration::from_millis(10);
    let result = CHECK_DEADLINE
        .scope(deadline, probe.check_race(RaceKind::Create, 0))
        .await;
    assert_eq!(now(), deadline);
    assert_eq!(first.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(second.put_count.load(Ordering::Relaxed), 2);
    assert_eq!(probe.pending.len(), 1);
    assert!(probe.may_appear_later.is_empty(), "{result:?}");
    assert_eq!(probe.inconclusive_round_count, 0, "{result:?}");
    assert!(
        matches!(
            result,
            Err(ConditionError::Connect {
                operation: "create",
                attempt_count: 1,
                ..
            })
        ),
        "{result:?}"
    );
}

tokio::task_local! {
    static EXPIRE_AFTER_CONFLICT: Cell<Option<u8>>;
}

/// Returns the check deadline once the scoped clock reads are exhausted.
pub(super) fn expired_conflict_replay_deadline() -> Option<Instant> {
    EXPIRE_AFTER_CONFLICT
        .try_with(|reads| match reads.get()? {
            0 => Some(CHECK_DEADLINE.get()),
            remaining => {
                reads.set(Some(remaining - 1));
                None
            }
        })
        .ok()
        .flatten()
}

/// A pair that expires before either PUT starts adds no cleanup or late-write key.
#[tokio::test(start_paused = true)]
async fn create_race_expires_before_either_request_send() {
    let store = FaultStore::new(Fault::Healthy);
    let mut probe = Probe::new(&store, &store, &Path::from("tests"));
    let deadline = now() + REQUEST_TIMEOUT;
    // Let the pair's guard pass and expire at each request's own guard.
    let result = EXPIRE_AFTER_CONFLICT
        .scope(
            Cell::new(Some(1)),
            CHECK_DEADLINE.scope(deadline, probe.check_race(RaceKind::Create, 0)),
        )
        .await;
    assert_eq!(store.put_count.load(Ordering::Relaxed), 0);
    assert!(probe.may_appear_later.is_empty(), "{result:?}");
    assert!(probe.pending.is_empty(), "{result:?}");
    assert!(matches!(result, Err(ConditionError::Timeout { .. })));
}

/// Expiry after the replay guard leaves the winning key settled and pending cleanup.
#[tokio::test(start_paused = true)]
async fn conflict_replay_expires_before_request_send() {
    let first = FaultStore::new(Fault::Healthy);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::RaceConflict {
            late: false,
            replay_connect: false,
        })
    };
    let mut probe = Probe::new(&first, &second, &Path::from("tests"));
    let deadline = now() + REQUEST_TIMEOUT;
    let result = EXPIRE_AFTER_CONFLICT
        .scope(
            Cell::new(None),
            CHECK_DEADLINE.scope(deadline, probe.check_race(RaceKind::Create, 0)),
        )
        .await;
    assert_eq!(first.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(second.put_count.load(Ordering::Relaxed), 1);
    assert_eq!(probe.pending.len(), 1);
    assert!(probe.may_appear_later.is_empty(), "{result:?}");
    assert_eq!(probe.inconclusive_round_count, 0);
    assert!(
        matches!(
            result,
            Err(ConditionError::Timeout {
                operation: "create",
                ..
            })
        ),
        "{result:?}"
    );
}

/// Both unopened create connections leave only the fresh key for cleanup.
#[tokio::test(start_paused = true)]
async fn both_unopened_creates_skip_read_back() {
    let store = FaultStore::new(Fault::ConnectRaceEveryRound);
    let mut probe = Probe::new(&store, &store, &Path::from("tests"));
    assert_eq!(probe.check_race(RaceKind::Create, 0).await.unwrap(), 1);
    assert_eq!(store.read_count.load(Ordering::Relaxed), 2);
    assert_eq!(
        probe.pending,
        BTreeSet::from([probe.prefix.clone().join("create-race-0-retry-2")])
    );
    assert_eq!(probe.inconclusive_round_count, 0);
    assert!(probe.may_appear_later.is_empty());
}

/// Three unsent pairs exhaust the race budget without read-backs or cleanup keys.
#[tokio::test(start_paused = true)]
async fn unopened_create_race_exhausts_attempts() {
    let store = FaultStore::new(Fault::ConnectRaceAlways);
    let mut probe = Probe::new(&store, &store, &Path::from("tests"));
    let error = probe.check_race(RaceKind::Create, 0).await.unwrap_err();
    assert!(
        matches!(
            error,
            ConditionError::Connect {
                operation: "create race",
                attempt_count: 3,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(store.put_count.load(Ordering::Relaxed), 6);
    assert_eq!(store.read_count.load(Ordering::Relaxed), 0);
    assert!(probe.pending.is_empty());
    assert_eq!(probe.inconclusive_round_count, 0);
}

/// A fresh replace pair requires the original setup to survive both unopened connections.
#[tokio::test(start_paused = true)]
async fn both_unopened_replaces_require_setup() {
    for setup in [
        ReplaceSetup::Missing,
        ReplaceSetup::ChangedBody,
        ReplaceSetup::ChangedRevision,
        ReplaceSetup::ChangedVersion,
        ReplaceSetup::Unchanged,
    ] {
        let store = FaultStore::new(Fault::ConnectReplaceRace(setup));
        let mut probe = Probe::new(&store, &store, &Path::from("tests"));
        let result = probe.check_race(RaceKind::Replace, 0).await;
        if setup == ReplaceSetup::Unchanged {
            assert_eq!(result.unwrap(), 1);
            assert_eq!(probe.pending.len(), 2);
        } else {
            assert!(
                matches!(
                    result,
                    Err(ConditionError::Failed {
                        condition: "replace race setup read-back differs",
                        ..
                    })
                ),
                "{setup:?}: {result:?}"
            );
            assert_eq!(store.put_count.load(Ordering::Relaxed), 3);
        }
    }
}

/// A serial retry contributes no overlap but another create round can supply it.
#[tokio::test(start_paused = true)]
async fn serial_retry_counts_like_any_other_round() {
    let store = FaultStore::new(Fault::ConnectRaceSerialRetry);
    let prefix = Path::from("tests");
    let result = check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN).await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("no racing creates overlapped"),
    );
    let report =
        check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::new(2).unwrap())
            .await
            .unwrap();
    assert_eq!(report.overlapped_round_count, 3);
}

/// A contender that never connected forces a fresh pair for both race modes.
#[tokio::test(start_paused = true)]
async fn repeats_races_after_connect_failure() {
    let first = FaultStore::new(Fault::Healthy);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::ConnectRace)
    };
    let report = check_conditional_writes(
        &first,
        &second,
        &first,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert_eq!(report.overlapped_round_count, 2);
    assert_eq!(report.inconclusive_round_count, 0);
    assert_eq!(second.conflict_create_count.load(Ordering::Relaxed), 2);
    assert_eq!(second.conflict_replace_count.load(Ordering::Relaxed), 2);
    let mut keys = first.inner.list(None);
    assert!(poll_fn(|cx| keys.as_mut().poll_next(cx)).await.is_none());
}

/// A GET or DELETE that never reached the store can recover inside the check.
#[tokio::test(start_paused = true)]
async fn retries_unopened_read_and_delete_connections() {
    let store = FaultStore::new(Fault::ConnectReadAndDelete);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert_eq!(report.overlapped_round_count, 2);
    let mut keys = store.inner.list(None);
    assert!(poll_fn(|cx| keys.as_mut().poll_next(cx)).await.is_none());
}

/// Retrying many interrupted pairs still observes the whole-check timer.
#[tokio::test(start_paused = true)]
async fn check_deadline_bounds_repeated_races() {
    // Uninterrupted pairs fit with this delay, but repeating each pair does not.
    let first = FaultStore::new(Fault::SlowRequests(Duration::from_secs(2)));
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::ConnectRaceEveryRound)
    };
    let error = timeout(
        Duration::from_secs(232),
        check_conditional_writes(
            &first,
            &second,
            &first,
            &Path::from("tests"),
            NonZeroU32::new(16).unwrap(),
        ),
    )
    .await
    .expect("the check must stop by its own deadline")
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("conditional-write checks timed out"),
        "{error}"
    );
}

/// Many individually timely writes still stop at the whole-check deadline.
#[tokio::test(start_paused = true)]
async fn check_deadline_bounds_slow_requests() {
    let store = FaultStore::new(Fault::SlowRequests(Duration::from_secs(4)));
    let start = now();
    let error = timeout(
        Duration::from_secs(232),
        check_conditional_writes(
            &store,
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::new(16).unwrap(),
        ),
    )
    .await
    .expect("the check must stop by its own deadline")
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("conditional-write checks timed out"),
        "{error}"
    );
    // 120 seconds plus 16 × 6, and at most 15 seconds for cleanup.
    let elapsed = start.elapsed();
    assert!(
        (Duration::from_secs(216)..=Duration::from_secs(231)).contains(&elapsed),
        "{elapsed:?}"
    );
}

/// A healthy store with 300 ms per PUT or GET completes both sets of 100 rounds.
#[tokio::test(start_paused = true)]
async fn check_deadline_allows_hundred_rounds_of_each_kind() {
    let store = FaultStore::new(Fault::SlowRequests(Duration::from_millis(300)));
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(100).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(report.overlapped_round_count, 200);
}

/// An unanswered first PUT ends the check before it tries to read back the write.
#[tokio::test(start_paused = true)]
async fn unresponsive_store_stops_at_first_request_deadline() {
    let store = FaultStore::new(Fault::Unresponsive);
    let start = now();
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(100).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().starts_with("create timed out"), "{error}");
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
    // Cleanup still tries one ownership read, which also times out.
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    assert_eq!(store.read_count.load(Ordering::Relaxed), 1);
}

/// The largest round count keeps its full deadline without wrapping.
#[tokio::test(start_paused = true)]
async fn largest_round_count_keeps_whole_check_deadline() {
    let store = FaultStore::new(Fault::CreateDeadline);
    let prefix = Path::from("tests");
    // One second before 120 + 6 × (2³² − 1).
    let (result, (), _) = poll_pair(
        check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MAX),
        tokio::time::advance(Duration::from_secs(25_769_803_889)),
    )
    .await;
    let error = result.unwrap_err();
    assert!(error.to_string().starts_with("create timed out"), "{error}");
}

/// An immediately ready store must still give the check timer a chance to expire.
#[tokio::test(start_paused = true)]
async fn check_deadline_runs_with_immediately_ready_requests() {
    let store = InMemory::new();
    let prefix = Path::from("tests");
    let (result, (), overlapped) = poll_pair(
        Box::pin(check_conditional_writes(
            &store,
            &store,
            &store,
            &prefix,
            NonZeroU32::new(1024).unwrap(),
        )),
        // One second beyond the budget for 1,024 rounds of each kind.
        tokio::time::advance(Duration::from_secs(6_265)),
    )
    .await;
    let error = result.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("conditional-write checks timed out"),
        "{error}"
    );
    assert!(overlapped, "the check must yield while the clock advances");
}

/// A cleanup deadline reports every unverified key and the unanswered PUT.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::disallowed_methods,
    reason = "measures elapsed paused test time"
)]
async fn cleanup_deadline_bounds_total_time() {
    let store = FaultStore::new(Fault::SlowCleanup);
    let start = tokio::time::Instant::now();
    let result = timeout(
        Duration::from_secs(35),
        check_conditional_writes(
            &store,
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::new(65).unwrap(),
        ),
    )
    .await
    .expect("the probe must stop cleanup within its own deadline");
    assert_eq!(start.elapsed(), Duration::from_secs(20));
    let Err(ConditionError::Observations {
        check,
        prefix,
        inconclusive_round_count: 1,
        may_appear_later,
    }) = result
    else {
        panic!("expected a deadline with an unanswered PUT: {result:?}");
    };
    let unanswered = prefix.clone().join("create-race-64");
    assert_eq!(may_appear_later, BTreeSet::from([unanswered.clone()]));
    let ConditionError::Cleanup {
        check: Some(check),
        remaining,
        ..
    } = *check
    else {
        panic!("expected a cleanup failure: {check:?}");
    };
    assert!(matches!(
        *check,
        ConditionError::Timeout { operation: "create", path } if path == unanswered
    ));
    // Only the first 32 sorted keys have completed their absence checks.
    let attempted: BTreeSet<_> = ["create", "missing"]
        .map(|name| prefix.clone().join(name))
        .into_iter()
        .chain((0..65).map(|round| prefix.clone().join(format!("create-race-{round}"))))
        .collect();
    assert_eq!(remaining, attempted.into_iter().skip(32).collect());
    assert!(store.delete_count.load(Ordering::Relaxed) <= 2 * CLEANUP_WIDTH);
}

/// The cleanup timer also applies when the checks succeed.
#[tokio::test(start_paused = true)]
async fn cleanup_deadline_after_successful_checks() {
    let store = FaultStore::new(Fault::SlowCleanup);
    let result = timeout(
        Duration::from_secs(35),
        check_conditional_writes(
            &store,
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::new(64).unwrap(),
        ),
    )
    .await
    .expect("the probe must stop cleanup within its own deadline");
    assert!(
        matches!(
            result,
            Err(ConditionError::Cleanup { check: None, ref remaining, .. }) if !remaining.is_empty()
        ),
        "{result:?}"
    );
    assert!(store.delete_count.load(Ordering::Relaxed) <= 2 * CLEANUP_WIDTH + 1);
}

/// Checks ambiguity in the equal-body case separately from a fresh create.
#[tokio::test]
async fn accepts_equal_replace_after_lost_response() {
    let store = FaultStore::new(Fault::LostEqualReplace);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert!(!report.equal_bytes_keep_revision);
}

/// Same-size writes expose validators based only on length.
#[tokio::test]
async fn rejects_size_based_revision() {
    let store = FaultStore::new(Fault::SizeRevision);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("replace accepted an old revision")
    );
}

/// A recreated name must refuse the revision preceding its deletion.
#[tokio::test]
async fn rejects_pre_delete_revision() {
    let store = FaultStore::new(Fault::AcceptPreDeleteRevision);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("replace accepted a pre-delete revision")
    );
}

/// The first handle must see the same race result as the second.
#[tokio::test]
async fn rejects_one_sided_visibility() {
    let first = FaultStore::new(Fault::InvisibleToFirst);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::Healthy)
    };
    let error = check_conditional_writes(
        &first,
        &second,
        &first,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("race read-back differs between handles")
    );
}

/// A deletion acknowledgement is insufficient while the key remains visible.
#[tokio::test]
async fn reports_failed_check_and_unremoved_keys() {
    let store = FaultStore::new(Fault::NoDelete);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("deleted name remains visible"));
    for name in [
        "/create",
        "/create-race-0",
        "/replace-race-0",
        "/equal",
        "/deleted",
    ] {
        assert!(error.contains(name), "{error}");
    }
}

/// An equal-body refusal with an unchanged revision cannot be attributed.
#[tokio::test]
async fn reports_unknown_equal_write() {
    let store = FaultStore::new(Fault::RefusedEqualReplace);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("equal-byte replace outcome is not known")
    );
}

/// Confirms absence after a delete whose retry reports `NotFound`.
#[tokio::test]
async fn accepts_delete_reported_missing() {
    let store = FaultStore::new(Fault::DeleteReportedMissing);
    check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    let mut keys = store.inner.list(None);
    assert!(
        std::future::poll_fn(|cx| keys.as_mut().poll_next(cx))
            .await
            .is_none()
    );
}

/// An object that cannot be read after a lost answer stays, and the error names its key.
#[tokio::test]
async fn unreadable_object_stays_and_is_reported() {
    let store = FaultStore::new(Fault::LostCreateAndUnreadable);
    let prefix = Path::from("tests");
    let error = check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("read failed"));
    let ConditionError::Observations { check, .. } = error else {
        panic!("expected the late write beside the failure: {error}");
    };
    let ConditionError::Cleanup { remaining, .. } = *check else {
        panic!("expected a cleanup failure: {check}");
    };
    for key in &remaining {
        store.inner.get(key).await.unwrap();
    }
    assert!(!remaining.is_empty());
}

/// A denied race participant supplies no evidence of conditional refusal.
#[tokio::test]
async fn denied_race_loser_is_inconclusive() {
    let first = FaultStore::new(Fault::Healthy);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::RefuseWrites)
    };
    let error = check_conditional_writes(
        &first,
        &second,
        &first,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ConditionError::Observations {
            inconclusive_round_count: 1,
            ..
        }
    ));
}

/// An HTTP conflict contributes evidence only when the same request is refused.
#[tokio::test]
async fn race_repeats_s3_conflict_for_a_conditional_refusal() {
    let first = FaultStore::new(Fault::Healthy);
    let second = FaultStore {
        inner: first.inner.clone(),
        race: first.race.clone(),
        ..FaultStore::new(Fault::RaceConflict {
            late: false,
            replay_connect: false,
        })
    };
    let report = check_conditional_writes(
        &first,
        &second,
        &first,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert_eq!(report.overlapped_round_count, 2);
    assert_eq!(report.inconclusive_round_count, 0);
    assert_eq!(second.conflict_create_count.load(Ordering::Relaxed), 2);
    assert_eq!(second.conflict_replace_count.load(Ordering::Relaxed), 2);
}

/// A hidden retry can report a refusal after both writes committed.
#[tokio::test]
async fn hidden_retry_can_mask_two_commits() {
    for replace in [false, true] {
        for retry in [true, false] {
            let first = FaultStore::new(Fault::RaceCommitLast { replace });
            let second = FaultStore {
                inner: first.inner.clone(),
                race: first.race.clone(),
                late_commit: first.late_commit.clone(),
                committed: first.committed.clone(),
                ..FaultStore::new(Fault::RaceCommitFirst { replace, retry })
            };
            let result = check_conditional_writes(
                &first,
                &second,
                &first,
                &Path::from("tests"),
                NonZeroU32::MIN,
            )
            .await;
            if retry {
                assert_eq!(result.unwrap().overlapped_round_count, 2);
                continue;
            }
            let Err(ConditionError::Observations {
                check,
                inconclusive_round_count: 1,
                ..
            }) = result
            else {
                panic!("expected refusal of a double commit: {result:?}");
            };
            let expected = if replace {
                "replace-race-0"
            } else {
                "create-race-0"
            };
            assert!(
                matches!(
                    *check,
                    ConditionError::Store { source: StoreError::Generic { .. }, ref path, .. }
                        if path.filename() == Some(expected)
                ),
                "{check:?}"
            );
        }
    }
}

/// Disabling retries preserves the S3 wire distinction between conflict and refusal.
#[tokio::test(start_paused = true)]
async fn s3_status_mapping_with_and_without_retries() {
    let path = Path::from("tests/key");
    for max_retries in [0, 1] {
        for mode in [
            PutMode::Create,
            PutMode::Update(UpdateVersion {
                e_tag: Some("\"old\"".into()),
                version: None,
            }),
        ] {
            let conflict = ConflictResponse(reqwest::StatusCode::CONFLICT)
                .put_with_status(&path, mode.clone(), max_retries)
                .await
                .unwrap_err();
            assert!(is_s3_conflict(&conflict), "{conflict:?}");
            let refused = ConflictResponse(reqwest::StatusCode::PRECONDITION_FAILED)
                .put_with_status(&path, mode.clone(), max_retries)
                .await
                .unwrap_err();
            assert!(
                match mode {
                    PutMode::Create =>
                        matches!(refused, StoreError::AlreadyExists { .. })
                            && !is_s3_conflict(&refused),
                    _ => matches!(refused, StoreError::Precondition { .. }),
                },
                "{refused:?}"
            );
        }
    }
}

/// Each race kind must produce an overlapping, decisive round.
#[tokio::test]
async fn create_overlap_cannot_cover_serial_replaces() {
    let store = FaultStore::new(Fault::CreateOverlapOnly);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("no racing replaces overlapped"));
}

/// Refusing the probe still reports a write that can appear after cleanup.
#[tokio::test]
async fn reports_late_create_after_refusing_the_check() {
    Box::pin(tokio::task::LocalSet::new().run_until(async {
        let store = FaultStore::new(Fault::CommitAfterDelete);
        let prefix = Path::from("tests");
        let error =
            check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::new(2).unwrap())
                .await
                .unwrap_err();
        store.late_commit.notify_one();
        store.committed.notified().await;
        let mut keys = store.inner.list(Some(&prefix));
        let key = poll_fn(|cx| keys.as_mut().poll_next(cx))
            .await
            .unwrap()
            .unwrap()
            .location;
        assert_eq!(key.filename(), Some("create-race-0"));
        assert!(matches!(
            error,
            ConditionError::Observations {
                inconclusive_round_count: 1,
                may_appear_later,
                ..
            } if may_appear_later == BTreeSet::from([key])
        ));
    }))
    .await;
}

/// Differing read-back leaves the race unproved even if a late write explains it.
#[tokio::test]
async fn late_create_between_reads_is_inconclusive() {
    Box::pin(tokio::task::LocalSet::new().run_until(async {
        let store = FaultStore::new(Fault::CommitBetweenReads);
        let error = check_conditional_writes(
            &store,
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::new(2).unwrap(),
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("race read-back differs between handles")
        );
        assert!(matches!(
            error,
            ConditionError::Observations {
                prefix,
                inconclusive_round_count: 1,
                may_appear_later,
                ..
            } if may_appear_later == BTreeSet::from([prefix.clone().join("create-race-0")])
        ));
    }))
    .await;
}

/// A first create must get a usable PUT revision, even when it wrote our bytes.
#[tokio::test]
async fn first_create_retries_without_acknowledged_revision() {
    let mut wrong = Vec::new();
    for fault in [
        Fault::CommitAndDeny,
        Fault::CommitAndConflict,
        Fault::EmptyPutEtag,
    ] {
        let store = FaultStore::new(fault);
        let result = check_conditional_writes(
            &store,
            &store,
            &store,
            &Path::from("tests"),
            NonZeroU32::MIN,
        )
        .await;
        if !matches!(
            result,
            Err(ConditionError::Failed { condition: "write returned no usable revision", ref path })
                if path.filename() == Some("create-retry")
        ) {
            wrong.push((fault, result));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Refusing a free name fails the probe even when the fallback name would work.
#[tokio::test]
async fn refuses_a_fresh_create() {
    let store = FaultStore::new(Fault::RefusedFreshCreate);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            ConditionError::Failed { condition: "fresh create was refused", ref path }
                if path.filename() == Some("create")
        ),
        "{error:?}"
    );
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
}

/// A denied first create keeps its store error and stops before the next name.
#[tokio::test]
async fn preserves_first_create_permission_error() {
    let store = FaultStore::new(Fault::DeniedFreshCreate);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            ConditionError::Store {
                operation: "create",
                source: StoreError::PermissionDenied { ref source, .. },
                ref path,
            } if path.filename() == Some("create") && source.to_string() == "fixture fresh create denied"
        ),
        "{error:?}"
    );
    assert_eq!(store.put_count.load(Ordering::Relaxed), 1);
}

/// The check error displays every key that can still appear after cleanup.
#[test]
fn observations_name_all_late_keys() {
    let prefix = Path::from("tests");
    let keys = (0..12)
        .map(|index| prefix.clone().join(format!("{index:02}")))
        .collect();
    let error = ConditionError::Observations {
        check: Box::new(failed("test condition failed", &prefix)),
        prefix,
        inconclusive_round_count: 1,
        may_appear_later: keys,
    };
    assert!(error.to_string().ends_with("tests/11"));
}

/// S3's missing response `ETag` is a store error even when GET has an `ETag`.
#[tokio::test]
async fn rejects_s3_creates_without_acknowledged_revision() {
    let store = FaultStore::new(Fault::MissingS3Etag);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("write returned no usable revision")
    );
}

#[test]
fn matches_only_shared_revision_fields() {
    let both = UpdateVersion {
        e_tag: Some("tag".into()),
        version: Some("version".into()),
    };
    let tag = UpdateVersion {
        e_tag: both.e_tag.clone(),
        version: None,
    };
    let version = UpdateVersion {
        e_tag: None,
        version: both.version.clone(),
    };
    assert!(revision_matches(&both, &tag));
    assert!(revision_matches(&version, &both));
    assert!(!revision_matches(&tag, &version));
    assert!(!revision_matches(
        &UpdateVersion {
            e_tag: None,
            version: None
        },
        &tag
    ));
}

/// A refused fresh create cannot claim or delete a foreign object.
#[tokio::test]
async fn refused_foreign_create_survives_cleanup() {
    for (over_cap, foreign) in [(false, b"foreign".as_slice()), (true, &[b'x'; 129])] {
        let store = FaultStore::new(Fault::ForeignCreate { over_cap });
        let prefix = Path::from("tests");
        let result =
            check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN).await;
        assert_eq!(only_object(&store, &prefix).await, foreign);
        result.unwrap();
    }
}

/// Foreign bytes cannot prove a winner or become eligible for cleanup.
#[tokio::test]
async fn foreign_race_refuses_without_removing_the_foreign_object() {
    let store = FaultStore::new(Fault::ForeignRace);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(2).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ConditionError::Observations {
            prefix,
            may_appear_later,
            ..
        } if may_appear_later == BTreeSet::from([prefix.clone().join("create-race-0")])
    ));
    assert_eq!(
        only_object(&store, &Path::from("tests")).await,
        b"foreign"[..]
    );
}

/// A foreign object that only one handle can read is not deleted.
#[tokio::test]
async fn half_visible_foreign_race_survives_cleanup() {
    let store = FaultStore::new(Fault::ForeignRaceThenMissing);
    let prefix = Path::from("tests");
    let error = check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("race read-back differs between handles")
    );
    assert_eq!(only_object(&store, &prefix).await, b"foreign"[..]);
}

/// A 409 answer to the first create does not claim the foreign object behind it.
#[tokio::test]
async fn conflicting_foreign_create_survives_cleanup() {
    for (over_cap, foreign) in [(false, b"foreign".as_slice()), (true, &[b'x'; 129])] {
        let store = FaultStore::new(Fault::ForeignConflict { over_cap });
        let prefix = Path::from("tests");
        let result =
            check_conditional_writes(&store, &store, &store, &prefix, NonZeroU32::MIN).await;
        assert_eq!(only_object(&store, &prefix).await, foreign);
        result.unwrap();
    }
}

/// A create that the earlier read shows cannot be missing from the later one.
#[tokio::test]
async fn read_that_goes_back_fails_the_race() {
    let store = FaultStore::new(Fault::CommitThenMissing);
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::new(2).unwrap(),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("race read-back differs between handles")
    );
}

/// Reads the body of the only object that is left below `prefix`.
async fn only_object(store: &FaultStore, prefix: &Path) -> Vec<u8> {
    let mut keys = store.inner.list(Some(prefix));
    let key = poll_fn(|cx| keys.as_mut().poll_next(cx))
        .await
        .unwrap()
        .unwrap()
        .location;
    assert!(poll_fn(|cx| keys.as_mut().poll_next(cx)).await.is_none());
    let body = store.inner.get(&key).await.unwrap().bytes().await.unwrap();
    body.to_vec()
}

/// Cleanup of a check deletes only objects with a body of that check.
#[tokio::test]
async fn cleanup_leaves_objects_of_other_writers() {
    // This fault changes only creates, and there are none here.
    let store = FaultStore::new(Fault::OverwriteTaken);
    let prefix = Path::from("tests");
    let objects = [
        ("own", b"run-1/original".to_vec()),
        ("foreign", b"run-10/original".to_vec()),
        ("long", vec![b'x'; usize::try_from(READ_CAP).unwrap() + 1]),
    ]
    .map(|(name, body)| (prefix.clone().join(name), body));
    for (key, body) in &objects {
        store.inner.put(key, body.clone().into()).await.unwrap();
    }
    let absent = prefix.clone().join("absent");
    let mut pending = objects.iter().map(|(key, _)| key.clone()).collect();
    BTreeSet::insert(&mut pending, absent);
    delete_objects(
        &store,
        &store,
        &prefix,
        &mut pending,
        Some("run-1/"),
        &mut BTreeMap::new(),
    )
    .await;
    assert!(pending.is_empty(), "{pending:?}");
    // One read of each key, and one after the only DELETE.
    assert_eq!(store.read_count.load(Ordering::Relaxed), 5);
    let [own, others @ ..] = &objects;
    assert!(matches!(
        store.get(&own.0).await,
        Err(StoreError::NotFound { .. })
    ));
    for (key, body) in others {
        let left = store.get(key).await.unwrap().bytes().await.unwrap();
        assert_eq!(left, body[..], "{key}");
    }
}

/// Cleanup gives up after one uninterrupted window of failed deletions.
#[tokio::test]
async fn cleanup_stops_after_consecutive_failures() {
    let store = FaultStore::new(Fault::NoDelete);
    let prefix = Path::from("tests");
    let mut pending = BTreeSet::new();
    for index in 0..64 {
        let key = prefix.clone().join(format!("{index:02}"));
        store
            .inner
            .put(&key, PutPayload::from_static(b"body"))
            .await
            .unwrap();
        pending.insert(key);
    }
    delete_scratch_objects(&store, &prefix, &mut pending).await;
    assert_eq!(store.read_count.load(Ordering::Relaxed), 32);
    assert_eq!(pending.len(), 64);
}

/// Cleanup starts a new delete while the first verification is still pending.
#[tokio::test]
async fn cleanup_refills_while_a_request_is_pending() {
    let store = FaultStore::new(Fault::CleanupRefill);
    let prefix = Path::from("tests");
    let mut pending = (0..33)
        .map(|index| prefix.clone().join(format!("{index:02}")))
        .collect();
    timeout(
        Duration::from_secs(1),
        delete_scratch_objects(&store, &prefix, &mut pending),
    )
    .await
    .unwrap();
    assert!(pending.is_empty());
}

/// A failed DELETE followed by a visible object retains the store error.
#[tokio::test]
async fn visible_object_preserves_delete_error() {
    let store = FaultStore::new(Fault::DeleteError);
    let key = Path::from("tests/key");
    store
        .inner
        .put(&key, PutPayload::from_static(b"body"))
        .await
        .unwrap();
    assert!(matches!(
        delete(&store, &store, &key, DeletePurpose::Cleanup).await.1,
        Err(ConditionError::Store {
            operation: "delete",
            source: StoreError::NotFound { .. },
            ..
        })
    ));
}

/// An absent read-back cannot authorize recreation while a DELETE is unsettled.
#[tokio::test(start_paused = true)]
async fn delete_deadline_blocks_recreation() {
    let store = FaultStore::new(Fault::DeleteDeadline);
    let result = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await;
    assert!(
        matches!(
            result,
            Err(ConditionError::Timeout { operation: "delete", ref path })
                if path.filename() == Some("deleted")
        ),
        "{result:?}"
    );
    assert_eq!(store.delete_setup_put_count.load(Ordering::Relaxed), 1);
}

/// An ordinary DELETE error refuses recreation even when the object is gone.
#[tokio::test]
async fn delete_error_blocks_recreation() {
    let store = FaultStore::new(Fault::DeleteThenError);
    let result = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await;
    assert_eq!(
        store.delete_setup_put_count.load(Ordering::Relaxed),
        1,
        "{result:?}"
    );
    assert!(
        matches!(
            result,
            Err(ConditionError::Store {
                operation: "delete",
                source: StoreError::Generic { .. },
                ref path,
            }) if path.filename() == Some("deleted")
        ),
        "{result:?}"
    );
}

/// Recreation returns an ordinary DELETE error without issuing a GET.
#[tokio::test]
async fn recreation_skips_read_after_delete_error() {
    let store = FaultStore::new(Fault::DeleteThenError);
    let key = Path::from("tests/key");
    let (_, result) = delete(&store, &store, &key, DeletePurpose::Recreation).await;
    assert!(
        matches!(
            result,
            Err(ConditionError::Store {
                operation: "delete",
                source: StoreError::Generic { .. },
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(store.read_count.load(Ordering::Relaxed), 0);
}

/// Standalone cleanup verifies absence after a DELETE error or client timeout.
/// Its own DELETE deadline leaves the key pending and skips read-back.
#[tokio::test(start_paused = true)]
async fn cleanup_accepts_delete_error_after_absent_read_back() {
    for (fault, get_count, remains_pending) in [
        (Fault::DeleteThenError, 1, false),
        (Fault::DeleteThenTimeout, 1, false),
        (Fault::DeleteDeadline, 0, true),
    ] {
        let store = FaultStore::new(fault);
        let prefix = Path::from("tests");
        let key = prefix.clone().join("key");
        store
            .inner
            .put(&key, PutPayload::from_static(b"body"))
            .await
            .unwrap();
        let mut pending = BTreeSet::from([key.clone()]);
        delete_scratch_objects(&store, &prefix, &mut pending).await;
        assert_eq!(
            store.read_count.load(Ordering::Relaxed),
            get_count,
            "{fault:?}"
        );
        assert_eq!(
            pending.contains(&key),
            remains_pending,
            "{fault:?}: {pending:?}"
        );
        assert!(matches!(
            store.inner.get(&key).await,
            Err(StoreError::NotFound { .. })
        ));
    }
}

/// A cleanup DELETE that never connected leaves the key without an extra read.
#[tokio::test(start_paused = true)]
async fn cleanup_skips_read_after_unopened_delete() {
    let store = FaultStore::new(Fault::ConnectDelete { after: 0 });
    let key = Path::from("tests/key");
    let (_, result) = delete(&store, &store, &key, DeletePurpose::Cleanup).await;
    assert_eq!(store.read_count.load(Ordering::Relaxed), 0);
    assert!(
        matches!(
            result,
            Err(ConditionError::Connect {
                operation: "delete",
                attempt_count: 3,
                ..
            })
        ),
        "{result:?}"
    );
}

/// Cleanup displays general advice alongside the connection failure for its key.
#[tokio::test(start_paused = true)]
async fn cleanup_reports_connection_detail_with_general_advice() {
    let store = FaultStore::new(Fault::ConnectDelete { after: 1 });
    let error = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap_err();
    let ConditionError::Cleanup {
        check: None,
        ref remaining,
        ..
    } = error
    else {
        panic!("expected unverified cleanup keys: {error:?}");
    };
    assert!(matches!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<ConditionError>()),
        Some(ConditionError::Connect {
            operation: "delete",
            attempt_count: 3,
            ..
        })
    ));
    let message = error.to_string();
    assert!(
        message.contains("check scratch delete permissions and store availability"),
        "{message}"
    );
    assert_eq!(
        remaining
            .iter()
            .filter(|key| {
                message.contains(&format!("delete at {key} could not open a connection"))
            })
            .count(),
        remaining.len() - 1,
        "{message}"
    );
}

/// A store can acknowledge an equal-body replacement and keep its validator.
#[tokio::test]
async fn reports_when_equal_bytes_keep_the_revision() {
    let store = FaultStore::new(Fault::EqualRevision);
    let report = check_conditional_writes(
        &store,
        &store,
        &store,
        &Path::from("tests"),
        NonZeroU32::MIN,
    )
    .await
    .unwrap();
    assert!(report.equal_bytes_keep_revision);
}
